//! Async job execution engine: spawns jobs as child processes and drains their
//! stdout/stderr into each job's replay log.
//!
//! # Concurrency model
//!
//! Unlike the rest of `axp-core`, this module is **async** — it brings in tokio
//! to spawn child processes and read their piped output without blocking.  The
//! job model itself ([`Job`], [`JobStore`]) stays purely `std::sync`; the engine
//! holds the async machinery (the drainer task and the cancellation senders) so
//! the model never has to.
//!
//! # Locking discipline
//!
//! A `std::sync` lock guard is **never** held across an `.await`.  Every critical
//! section acquires its guard, performs only synchronous work (a clone, a log
//! push, a status write), and drops the guard before any await point.  See
//! [`JobEngine::push_log`] and the terminal-state write in
//! [`JobEngine::run_to_completion`] for the canonical pattern.
//!
//! # Panic policy
//!
//! No `unwrap`/`expect`/`panic!` in non-test code.  Poisoned locks are recovered
//! with `unwrap_or_else(|p| p.into_inner())`; this is correct because every
//! critical section performs only infallible operations and is held briefly with
//! no await inside, so a poisoned guard cannot expose a logically broken state.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
#[cfg(feature = "codemode")]
use std::sync::atomic::AtomicBool;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime};

#[cfg(feature = "codemode")]
use axp_codemode::{
    CapabilityInvokeHandler, CodeModeEngine, CodeModeInterruptHandle, CodeModeRunner,
    DEFAULT_MAX_COMPONENT_BYTES, RunnerConfig,
};
use base64::{Engine as _, engine::general_purpose};
use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;

use axp_proto::{
    ArtifactRef, EnforcementTier, JobAttachRequest, JobCancelRequest, JobCancelResponse,
    JobEventFrame, JobId, JobPayload, JobRespondRequest, JobRespondResponse, JobStartRequest,
    JobStartResponse, JobStatusProto, SessionId,
};
#[cfg(not(target_os = "windows"))]
use axp_sandbox::SandboxError;
use axp_sandbox::SandboxPolicy;

use super::log::{AppendLogEvent, DEFAULT_LOG_BYTE_CAP, InMemoryJobReplayLog};
use super::store::KeyedJobs;
#[cfg(target_os = "windows")]
use super::windows_profile;
#[cfg(any(unix, windows))]
use crate::egress::{EgressProxyHandle, generate_proxy_password};
use crate::{
    ArtifactStore, Error, Result,
    builtins::validate_read_file_path,
    capability::{CapabilitySet, RuntimeCapability},
    egress::{EgressOwner, EgressPolicy, EgressRuntimeState, EnvironmentTreeGuard, proxy_env_vars},
    environment::{
        BoundEnvironmentInfo, EnvironmentExec, EnvironmentJobStopMode, EnvironmentProcess,
        EnvironmentRegistry, ProcessOutput, resolve_environment_cwd,
    },
    job::{Job, JobStatus, JobStore, LogEvent, LogStream, Seq},
    provider::{
        ApprovalResponse, CancellationToken, ExecutionTrust, InProcessOutput, InvocationContext,
        JobEmitter, JobEmitterParts, Provider, ResolvedCommand, SharedApprovals,
    },
    registry::ProviderRegistry,
    schema::validate_schema,
    session::{AuditEventKind, SessionStore},
    workspace::Workspace,
};
#[cfg(not(target_os = "windows"))]
use crate::{capability::NetConnectTarget, egress::FdBudgetGuard};

/// Read buffer size for draining a child's stdout/stderr pipes.
const DRAIN_BUF_SIZE: usize = 8192;

/// Grace period after cancellation to drain buffered pipe output before abandoning pipes.
const DRAIN_GRACE_TIMEOUT: Duration = Duration::from_millis(250);

/// Maximum time to wait for a child process to exit after pipes finish or drain times out.
const WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-job execution timeout before the engine kills the job.
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(300);

/// Default maximum number of retained jobs per session in [`JobStore`].
pub const DEFAULT_MAX_RETAINED_JOBS_PER_SESSION: usize = 128;

/// Default maximum concurrent `TrustedInProcess` capability invocations per engine.
pub const DEFAULT_IN_PROCESS_CONCURRENCY: usize = 32;

/// Fallback `PATH` used when the host `PATH` is unset or has no absolute entries.
#[cfg(not(target_os = "windows"))]
const DEFAULT_SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// A job admitted to the durable store before it starts (RFC 0002 §5).
///
/// Dropping it without [`Admission::keep`] removes the job record and its
/// idempotency entry again, so a start that failed leaves nothing behind.
struct Admission {
    id: JobId,
    store: Option<(Arc<crate::durable::DurableStore>, crate::durable::JobRecord)>,
}

impl Admission {
    /// The job started: keep its record.
    fn keep(mut self) {
        self.store = None;
    }

    /// The spawn log for the job's process groups, on a durable host.
    /// Windows has none: the job's Job Object ends the tree with the host.
    #[cfg(not(target_os = "windows"))]
    fn spawn_log(&self) -> Result<Option<axp_sandbox::SpawnLog>> {
        match &self.store {
            Some((store, _)) => store.spawn_log(self.id.as_str()),
            None => Ok(None),
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Some((store, record)) = self.store.take() {
            if let Err(err) = store.discard_admission(&record) {
                crate::durable::log_line(&format!(
                    "cannot undo the admission of job `{}`: {err}",
                    record.id.as_str()
                ));
            }
        }
    }
}

/// The per-job identity handed to the drainer task: the bits it needs to push
/// logs, record audit events, and clean up its cancellation entry.
struct JobTask {
    job_id: JobId,
    session_id: SessionId,
    handle: Arc<RwLock<Job>>,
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

#[cfg(any(unix, windows))]
struct KeeperSlotGuard(Arc<AtomicUsize>);

#[cfg(any(unix, windows))]
impl Drop for KeeperSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(any(unix, windows))]
struct KeeperDirGuard(Option<PathBuf>);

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

struct CancelEntry {
    signal: oneshot::Sender<()>,
    #[cfg(feature = "codemode")]
    code_interrupt: Option<CodeModeInterruptHandle>,
    #[cfg(feature = "codemode")]
    host_capability_cancel: Option<Arc<HostCapabilityCancelState>>,
    cancel_token: Option<CancellationToken>,
    environment_binding: Option<(String, u64)>,
    env_stop_mode: Option<Arc<Mutex<Option<EnvironmentJobStopMode>>>>,
}

#[cfg(feature = "codemode")]
#[derive(Debug, Default)]
struct HostCapabilityCancelState {
    cancelled: AtomicBool,
}

#[cfg(feature = "codemode")]
struct CodeJobParams {
    bytes: Vec<u8>,
    capabilities: CapabilitySet,
    workspace: Workspace,
    tier: EnforcementTier,
    allow_in_process_providers: bool,
    implicit_workspace_read: bool,
}

#[cfg(feature = "codemode")]
struct CodeJobRun {
    task: JobTask,
    runner: CodeModeRunner,
    interrupt: CodeModeInterruptHandle,
    host_cancel: Arc<HostCapabilityCancelState>,
    cancel_token: CancellationToken,
    bytes: Vec<u8>,
    cancel_rx: oneshot::Receiver<()>,
}

struct InProcessJobParams {
    provider: Arc<dyn Provider>,
    local_name: String,
    params: serde_json::Value,
    effective_caps: CapabilitySet,
    workspace: Option<Workspace>,
}

struct InProcessJobRun {
    task: JobTask,
    provider: Arc<dyn Provider>,
    local_name: String,
    params: serde_json::Value,
    ctx: InvocationContext,
    dry_run: bool,
    cancel_rx: oneshot::Receiver<()>,
}

#[cfg(feature = "codemode")]
struct CodeCapabilityContext {
    session_id: SessionId,
    job_id: Arc<std::sync::OnceLock<JobId>>,
    #[cfg(not(target_os = "windows"))]
    sessions: SessionStore,
    registry: Arc<RwLock<ProviderRegistry>>,
    capabilities: CapabilitySet,
    workspace: Workspace,
    tier: EnforcementTier,
    cwd: std::path::PathBuf,
    stdout_byte_cap: usize,
    cancel: Arc<HostCapabilityCancelState>,
    runtime_handle: tokio::runtime::Handle,
    allow_in_process_providers: bool,
    in_process_semaphore: Arc<tokio::sync::Semaphore>,
    cancel_token: CancellationToken,
    deadline: Option<std::time::Instant>,
    implicit_workspace_read: bool,
    /// Windows runs no egress proxy: it refuses `net.connect` at `process-token`.
    #[cfg(not(target_os = "windows"))]
    egress_policy: Arc<RwLock<EgressPolicy>>,
    #[cfg(not(target_os = "windows"))]
    egress_state: Arc<EgressRuntimeState>,
    /// The engine that starts capability trees on Windows, each under a Job Object.
    #[cfg(target_os = "windows")]
    engine: JobEngine,
}

#[cfg(feature = "codemode")]
impl HostCapabilityCancelState {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Runs jobs as child processes, capturing their output into each job's replay log.
///
/// The engine does NOT own a tokio runtime — its async methods run on the ambient
/// runtime (call them from within one). Cancellation senders live here (not on `Job`),
/// keeping the job model free of async machinery.
#[derive(Clone)]
pub struct JobEngine {
    sessions: SessionStore,
    jobs: JobStore,
    next_id: Arc<AtomicU64>,
    /// Set when the host shuts down: jobs it kills then end as `interrupted`.
    shutting_down: Arc<std::sync::atomic::AtomicBool>,
    cancels: Arc<Mutex<HashMap<JobId, CancelEntry>>>,
    /// Per-job replay-log byte cap. A job whose output exceeds this is killed and
    /// marked `Failed` (output is never silently dropped).
    log_byte_cap: usize,
    /// Optional per-job execution timeout; `None` disables timeouts.
    job_timeout: Option<Duration>,
    /// Maximum number of retained jobs per session before terminal jobs are evicted.
    max_retained_jobs_per_session: usize,
    /// Capability provider registry, shared (typically with `AppState.registry`).
    /// Read under a short-lived guard to resolve a [`JobPayload::Capability`] to an
    /// argv command; the guard is never held across an `.await`.
    registry: Arc<RwLock<ProviderRegistry>>,
    /// Shared WebAssembly engine initialized lazily for code-mode jobs.
    #[cfg(feature = "codemode")]
    code_engine: Arc<Mutex<Option<CodeModeEngine>>>,
    /// Concurrency limit for `TrustedInProcess` capability executions.
    in_process_semaphore: Arc<tokio::sync::Semaphore>,
    /// Shared content-addressed artifact store passed to in-process emitters.
    artifacts: ArtifactStore,
    /// Pending approval responders keyed by `(job_id, approval_id)`.
    approvals: SharedApprovals,
    /// Active job completion notifiers for `cancel_for_session_and_wait`.
    active_tasks: Arc<Mutex<HashMap<JobId, tokio::sync::watch::Sender<bool>>>>,
    /// Shared runtime egress policy.
    egress_policy: Arc<RwLock<EgressPolicy>>,
    /// Shared runtime egress resource accounting.
    egress_state: Arc<EgressRuntimeState>,
    /// Optional execution environment registry (RFC 0006).
    environments: Arc<RwLock<Option<EnvironmentRegistry>>>,
    /// Maximum number of filesystem objects walked during a Windows AppContainer ACL grant.
    max_grant_walk_objects: usize,
    /// Additional reserved directories checked during Windows AppContainer ACL grants.
    reserved_extra_dirs: Vec<PathBuf>,
    /// Reattach-running keeper configuration (RFC 0009 §3, §5).
    reattach: Arc<RwLock<ReattachConfig>>,
    /// Number of currently running keeper-supervised jobs.
    active_keepers: Arc<AtomicUsize>,
    /// Clean-shutdown detach signals for keeper-supervised jobs.
    detach_senders: Arc<Mutex<HashMap<JobId, oneshot::Sender<()>>>>,
    /// Windows sandbox of each session: its AppContainer profile or `dev-none` temp directory.
    #[cfg(target_os = "windows")]
    sandboxes: super::windows_profile::SessionSandboxes,
}

impl JobEngine {
    /// Create a new engine over the given session and job stores, sharing the
    /// given capability provider `registry` (used to resolve capability payloads).
    ///
    /// Job ids begin at `j_1`; the cancellation table starts empty; the per-job
    /// replay-log cap defaults to [`DEFAULT_LOG_BYTE_CAP`]. Use
    /// [`with_log_byte_cap`](Self::with_log_byte_cap) to override it.
    pub fn new(
        sessions: SessionStore,
        jobs: JobStore,
        registry: Arc<RwLock<ProviderRegistry>>,
    ) -> Self {
        let default_policy = EgressPolicy::default();
        Self {
            sessions,
            jobs,
            next_id: Arc::new(AtomicU64::new(1)),
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cancels: Arc::new(Mutex::new(HashMap::new())),
            log_byte_cap: DEFAULT_LOG_BYTE_CAP,
            job_timeout: Some(DEFAULT_JOB_TIMEOUT),
            max_retained_jobs_per_session: DEFAULT_MAX_RETAINED_JOBS_PER_SESSION,
            registry,
            #[cfg(feature = "codemode")]
            code_engine: Arc::new(Mutex::new(None)),
            in_process_semaphore: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_IN_PROCESS_CONCURRENCY,
            )),
            artifacts: ArtifactStore::new(),
            approvals: Arc::new(Mutex::new(HashMap::new())),
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
            egress_state: Arc::new(EgressRuntimeState::new(&default_policy)),
            egress_policy: Arc::new(RwLock::new(default_policy)),
            environments: Arc::new(RwLock::new(None)),
            max_grant_walk_objects: 1_000_000,
            reserved_extra_dirs: Vec::new(),
            reattach: Arc::new(RwLock::new(ReattachConfig::default())),
            active_keepers: Arc::new(AtomicUsize::new(0)),
            detach_senders: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(target_os = "windows")]
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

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
    fn try_acquire_keeper_slot(&self, max_keepers: usize) -> Option<KeeperSlotGuard> {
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

    /// Configure the maximum number of objects walked during a Windows ACL grant.
    pub fn with_max_grant_walk_objects(mut self, max: usize) -> Self {
        self.max_grant_walk_objects = max;
        self
    }

    /// Set the maximum number of objects walked during a Windows ACL grant.
    pub fn set_max_grant_walk_objects(&mut self, max: usize) {
        self.max_grant_walk_objects = max;
        crate::windows_host::update_windows_host_config(|cfg| cfg.max_grant_walk_objects = max);
    }

    /// Configure additional reserved directories for Windows ACL grants.
    pub fn with_reserved_extra_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.reserved_extra_dirs = dirs;
        self
    }

    /// Set additional reserved directories for Windows ACL grants.
    pub fn set_reserved_extra_dirs(&mut self, dirs: Vec<PathBuf>) {
        crate::windows_host::set_windows_reserved_extra_dirs(dirs.clone());
        self.reserved_extra_dirs = dirs;
    }

    /// Share a caller-supplied [`EnvironmentRegistry`] with this engine.
    pub fn with_environments(self, environments: EnvironmentRegistry) -> Self {
        self.set_environments(environments);
        self
    }

    /// Attach or replace the [`EnvironmentRegistry`] used for bound-environment jobs.
    pub fn set_environments(&self, environments: EnvironmentRegistry) {
        *self.environments.write().unwrap_or_else(|p| p.into_inner()) = Some(environments);
    }

    /// Share a caller-supplied [`ArtifactStore`] with this engine.
    pub fn with_artifacts(mut self, artifacts: ArtifactStore) -> Self {
        self.artifacts = artifacts;
        self
    }

    /// Share a caller-supplied egress policy handle with this engine.
    pub fn with_egress_policy(mut self, egress_policy: Arc<RwLock<EgressPolicy>>) -> Self {
        self.egress_policy = egress_policy;
        self
    }

    /// Share a caller-supplied [`EgressRuntimeState`] with this engine.
    pub fn with_egress_state(mut self, egress_state: Arc<EgressRuntimeState>) -> Self {
        self.egress_state = egress_state;
        self
    }

    /// Borrow the engine's [`ArtifactStore`].
    pub fn artifacts(&self) -> &ArtifactStore {
        &self.artifacts
    }

    /// Override the per-job replay-log byte cap (default [`DEFAULT_LOG_BYTE_CAP`]).
    ///
    /// A job whose combined stdout+stderr exceeds this is killed and marked
    /// `Failed { reason: "log buffer overflow" }`.
    pub fn with_log_byte_cap(mut self, cap: usize) -> Self {
        self.log_byte_cap = cap;
        self
    }

    /// Override the per-job execution timeout (default `Some(DEFAULT_JOB_TIMEOUT)`).
    ///
    /// When `Some(duration)` elapses, the running job is terminated and marked
    /// `Failed { reason: "job timed out" }`.
    pub fn with_job_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.job_timeout = timeout;
        self
    }

    /// Override the maximum retained jobs per session (default
    /// [`DEFAULT_MAX_RETAINED_JOBS_PER_SESSION`]).
    pub fn with_max_retained_jobs_per_session(mut self, max: usize) -> Self {
        self.max_retained_jobs_per_session = max;
        self
    }

    /// Override the maximum concurrent `TrustedInProcess` capability invocations
    /// permitted by this engine (default [`DEFAULT_IN_PROCESS_CONCURRENCY`];
    /// values below `1` are clamped to `1`).
    pub fn with_in_process_concurrency(mut self, max: usize) -> Self {
        self.in_process_semaphore = Arc::new(tokio::sync::Semaphore::new(max.max(1)));
        self
    }

    /// Borrow the engine's [`JobStore`] so callers can read job state.
    pub fn jobs(&self) -> &JobStore {
        &self.jobs
    }

    /// No Windows sandbox exists on this host.
    #[cfg(not(target_os = "windows"))]
    pub(crate) fn release_windows_session(&self, _session_id: &SessionId) {}

    /// Make the next allocated job number at least `next`, so restored job ids
    /// are never issued again.
    pub(crate) fn raise_next_job_id(&self, next: u64) {
        self.next_id.fetch_max(next, Ordering::Relaxed);
    }

    /// The configured per-job log byte cap.
    pub(crate) fn log_byte_cap(&self) -> usize {
        self.log_byte_cap
    }

    /// Allocate the next monotonic [`JobId`] (`j_1`, `j_2`, …).
    fn next_job_id(&self) -> Result<JobId> {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .note_issued_id(crate::durable::IdKind::Job, n)?;
        Ok(JobId(format!("j_{n}")))
    }

    /// Admit a job before it starts (RFC 0002 §5): on a durable host, store the
    /// job and its idempotency entry in one commit. Dropping the returned
    /// [`Admission`] without [`Admission::keep`] undoes it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the commit fails. The job must not start.
    fn admit(
        &self,
        req: &JobStartRequest,
        cwd: &std::path::Path,
        environment_binding: Option<(String, u64)>,
    ) -> Result<Admission> {
        let id = self.next_job_id()?;
        let Some(store) = self.sessions.durable_for(&req.session_id) else {
            return Ok(Admission { id, store: None });
        };
        let record = crate::durable::JobRecord {
            id: id.clone(),
            session_id: req.session_id.clone(),
            payload: req.payload.clone(),
            cwd: cwd.to_path_buf(),
            created_at_ms: crate::durable::to_millis(SystemTime::now()),
            environment_binding,
            idempotency: req
                .idempotency_key
                .clone()
                .map(|key| (key, crate::runtime::request_fingerprint(req))),
            released_log_seq: None,
            keeper: None,
            env_tree_id: None,
        };
        store.admit_job(&record)?;
        Ok(Admission {
            id,
            store: Some((store, record)),
        })
    }

    /// Build the job for an admission: with a log file and an event file when
    /// the admission is durable, in memory otherwise.
    fn new_job(&self, admission: &Admission, req: &JobStartRequest, cwd: PathBuf) -> Result<Job> {
        let Some((store, _)) = &admission.store else {
            let mut job = Job::new(
                admission.id.clone(),
                req.session_id.clone(),
                req.payload.clone(),
                cwd,
                Box::new(InMemoryJobReplayLog::with_cap(self.log_byte_cap)),
            );
            job.keyed = req.idempotency_key.is_some();
            return Ok(job);
        };
        let log = crate::job::FileJobReplayLog::with_cap(
            store.job_log_path(&admission.id)?,
            self.log_byte_cap,
        )?;
        let events = crate::durable::JobEventFile::create(&store.job_events_path(&admission.id)?)?;
        let mut job = Job::new(
            admission.id.clone(),
            req.session_id.clone(),
            req.payload.clone(),
            cwd,
            Box::new(log),
        );
        job.event_file = Some(events);
        job.keyed = req.idempotency_key.is_some();
        Ok(job)
    }

    /// Acquire the cancellation table, recovering from a poisoned lock.
    ///
    /// The guard is held only briefly to insert/remove/send a `oneshot` sender;
    /// no `.await` ever happens while it is held, so poison recovery cannot expose
    /// a logically broken state.
    fn cancels(&self) -> std::sync::MutexGuard<'_, HashMap<JobId, CancelEntry>> {
        self.cancels.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn is_session_open(&self, session_id: &SessionId) -> bool {
        self.sessions.get(session_id).is_some_and(|session| {
            let s = session.read().unwrap_or_else(|p| p.into_inner());
            !s.closing && !s.is_expired()
        })
    }

    /// Record an audit event on the owning session, if it still exists.
    ///
    /// A closed or removed session is silently skipped — jobs can outlive their
    /// session and the drainer may fire the `JobFinished` event after the session
    /// is gone.  This call is synchronous (no `.await`) and drops its lock guard
    /// before returning, preserving the no-lock-across-await discipline.
    fn record_session_audit(&self, session_id: &SessionId, kind: AuditEventKind) {
        if let Some(s) = self.sessions.get(session_id) {
            s.write()
                .unwrap_or_else(|p| p.into_inner())
                .record_audit(kind);
        }
    }

    /// Start a job: validate, spawn the work, and launch its completion task.
    ///
    /// All synchronous validation (session lookup, capability checks, cwd
    /// resolution, job-level attenuation) happens BEFORE the process is spawned.
    /// A [`Job`] is created only after work has enough validated state to run —
    /// a job exists iff it started. The actual completion runs on a detached
    /// tokio task.
    ///
    /// # Errors
    ///
    /// - [`Error::SessionNotFound`] if the session id is unknown.
    /// - [`Error::CapabilityDenied`] if the effective job capabilities lack
    ///   `proc.spawn` for a command payload, lack `tool:<name>` for a capability
    ///   payload, or if the session lacks any requested job-level capability.
    /// - [`Error::InvalidCodePayload`] if a code-mode payload has an unsupported
    ///   language or invalid base64.
    /// - [`Error::CapabilityNotFound`] if a capability payload names an unknown
    ///   capability.
    /// - [`Error::WorkspaceViolation`] if `cwd` resolves outside the workspace.
    /// - [`Error::CapabilityParse`] if a requested capability is malformed, or a
    ///   capability payload's params fail to bind.
    /// - [`Error::SchemaValidation`] if capability parameters violate the schema.
    /// - [`Error::JobSpawn`] if the child process fails to spawn.
    pub async fn start(&self, req: &JobStartRequest) -> Result<JobId> {
        // 1. Resolve the session and clone out the bits we need under a short read
        //    lock, dropping the guard before any await.
        let session = self
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Error::SessionNotFound(req.session_id.clone()))?;
        let (
            workspace,
            session_caps,
            tier,
            allow_in_process_providers,
            current_revision,
            is_v0_2,
            opaque_workspace,
        ) = {
            let s = session.read().unwrap_or_else(|p| p.into_inner());
            if s.closing || s.is_expired() {
                return Err(Error::SessionNotFound(req.session_id.clone()));
            }
            (
                s.workspace.clone(),
                s.capabilities.clone(),
                s.tier,
                s.allow_in_process_providers,
                s.current_revision.clone(),
                s.is_v0_2(),
                s.opaque_workspace,
            )
        };

        if let Some(expected) = req
            .expected_revision
            .as_deref()
            .filter(|expected| current_revision.as_deref() != Some(*expected))
        {
            return Err(Error::RevisionConflict {
                expected: expected.to_owned(),
                current: current_revision,
            });
        }

        if let Some(ws) = workspace.as_ref() {
            ws.verify_identity()?;
        }

        // 2. Job-level capability attenuation: compute the effective capability set
        //    for this job (narrowed to `req.capabilities` when non-empty).
        let effective_caps =
            self.validate_job_capabilities(&req.capabilities, &session_caps, workspace.as_ref())?;
        if let Some(durable) = self.sessions.durable() {
            crate::capability::check_grants_against_state_dir(
                &effective_caps,
                workspace.as_ref(),
                opaque_workspace,
                durable.dir(),
            )?;
        }

        let bound_env = {
            let env_reg = self
                .environments
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            match env_reg {
                Some(reg) => reg
                    .get_bound_environment_for_session(&req.session_id)?
                    .map(|info| (reg, info)),
                None => None,
            }
        };

        // 3. Resolve the working directory against the workspace when present
        //    (unless a bound environment is active for a Command payload).
        let is_command = matches!(&req.payload, JobPayload::Command { .. });
        let cwd = if is_command && bound_env.is_some() {
            None
        } else {
            match workspace.as_ref() {
                Some(ws) => Some(crate::job::store::resolve_cwd_with_opacity(
                    req.cwd.as_deref(),
                    ws,
                    opaque_workspace,
                )?),
                None => {
                    if req.cwd.is_some() {
                        return Err(Error::WorkspaceRequired);
                    }
                    None
                }
            }
        };
        let implicit_workspace_read = !is_v0_2;

        // 4. Enforce payload-level requirements against `effective_caps` and build
        //    the command + sandbox policy (or dispatch code/in-process jobs).
        #[cfg_attr(target_os = "windows", allow(unused_variables))]
        let (cmd, policy): (tokio::process::Command, SandboxPolicy) = match &req.payload {
            JobPayload::Command { command } => {
                if !effective_caps.permits(&RuntimeCapability::ProcSpawn) {
                    return Err(Error::CapabilityDenied {
                        required: "proc.spawn".into(),
                    });
                }
                if let Some((env_reg, env)) = bound_env {
                    env_reg.check_binding_invariant(
                        &env.environment_id,
                        &req.session_id,
                        &effective_caps,
                        workspace.as_ref(),
                    )?;
                    let env_cwd =
                        resolve_environment_cwd(req.cwd.as_deref(), workspace.as_ref(), &env)?;
                    if req.dry_run {
                        return self.finish_dry_run_job(
                            req,
                            env_cwd,
                            serde_json::json!({
                                "dry_run": true,
                                "kind": "command",
                                "command": command,
                            }),
                        );
                    }
                    return self
                        .start_env_command_job(req, env_reg, env, env_cwd, command)
                        .await;
                }
                if tier == EnforcementTier::Container {
                    return Err(Error::EnvironmentRequired);
                }
                let ws = workspace.as_ref().ok_or(Error::WorkspaceRequired)?;
                let cmd_cwd = cwd.as_deref().ok_or(Error::WorkspaceRequired)?;
                if req.dry_run {
                    return self.finish_dry_run_job(
                        req,
                        cmd_cwd.to_path_buf(),
                        serde_json::json!({
                            "dry_run": true,
                            "kind": "command",
                            "command": command,
                        }),
                    );
                }
                #[cfg(target_os = "windows")]
                {
                    axp_sandbox::windows::process::validate_cmd_command_line(command)
                        .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
                    let cmd_exe = axp_sandbox::windows::process::windows_system_directory()
                        .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?
                        .join("cmd.exe");
                    let cmd_line =
                        axp_sandbox::windows::process::format_cmd_command_line(&cmd_exe, command)
                            .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
                    let policy = build_sandbox_policy(
                        tier,
                        Some(ws),
                        &effective_caps,
                        implicit_workspace_read,
                    );
                    let reattach_cfg = self
                        .reattach
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    if !reattach_cfg.reattach_window.is_zero()
                        && policy.tier != EnforcementTier::Container
                        && let Some(keeper_exe) = reattach_cfg.keeper_exe
                        && let Some(store) = self.sessions.durable_for(&req.session_id)
                        && let Some(slot_guard) =
                            self.try_acquire_keeper_slot(reattach_cfg.max_keepers)
                    {
                        let mut cmd = tokio::process::Command::new(&cmd_exe);
                        cmd.args(["/d", "/s", "/c", command]);
                        return self
                            .spawn_host_job_via_keeper(
                                req,
                                cmd,
                                policy,
                                workspace,
                                Some(cmd_cwd.to_path_buf()),
                                effective_caps,
                                store,
                                keeper_exe,
                                reattach_cfg.reattach_window,
                                slot_guard,
                            )
                            .await;
                    }
                    return self
                        .start_windows_process_job(
                            req,
                            cmd_cwd.to_path_buf(),
                            cmd_exe,
                            cmd_line,
                            policy,
                            tier,
                            Some(ws.root().to_path_buf()),
                        )
                        .await;
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let mut cmd = tokio::process::Command::new("sh");
                    cmd.arg("-c").arg(command);
                    let policy = build_sandbox_policy(
                        tier,
                        Some(ws),
                        &effective_caps,
                        implicit_workspace_read,
                    );
                    (cmd, policy)
                }
            }
            #[cfg(feature = "codemode")]
            JobPayload::Code { code, lang } => {
                let ws = workspace.clone().ok_or(Error::WorkspaceRequired)?;
                let code_cwd = cwd.ok_or(Error::WorkspaceRequired)?;
                let bytes = decode_code_payload(code, lang.as_deref())?;
                if req.dry_run {
                    return self.finish_dry_run_job(
                        req,
                        code_cwd,
                        serde_json::json!({
                            "dry_run": true,
                            "kind": "code",
                            "lang": lang,
                            "byte_len": bytes.len(),
                        }),
                    );
                }
                return self.start_code_job(
                    req,
                    code_cwd,
                    CodeJobParams {
                        bytes,
                        capabilities: effective_caps,
                        workspace: ws,
                        tier,
                        allow_in_process_providers,
                        implicit_workspace_read,
                    },
                );
            }
            #[cfg(not(feature = "codemode"))]
            JobPayload::Code { .. } => {
                let _ = workspace.as_ref().ok_or(Error::WorkspaceRequired)?;
                return Err(Error::NotImplemented(
                    "code mode requires the `codemode` feature",
                ));
            }
            JobPayload::Capability { name, params } => {
                let (provider, local_name) =
                    resolve_validated_capability(&self.registry, &effective_caps, name, params)?;

                match provider.trust() {
                    ExecutionTrust::SandboxedSubprocess => {
                        if bound_env.is_some() {
                            return Err(Error::EnvironmentJobUnsupported { kind: name.clone() });
                        }
                        let (resolved, policy) = prepare_subprocess_capability(
                            &*provider,
                            SubprocessCapMeta {
                                provider_id: provider.id(),
                                local_name: &local_name,
                                exposed_name: name,
                            },
                            &effective_caps,
                            workspace.as_ref(),
                            tier,
                            cwd.as_deref(),
                            params,
                            implicit_workspace_read,
                        )?;
                        if req.dry_run {
                            return self.finish_dry_run_job(
                                req,
                                cwd.unwrap_or_default(),
                                serde_json::json!({
                                    "dry_run": true,
                                    "kind": "capability",
                                    "name": name,
                                    "params": params,
                                }),
                            );
                        }
                        #[cfg(target_os = "windows")]
                        {
                            let path_env = axp_sandbox::windows::process::build_windows_system_path(
                                &axp_sandbox::windows::process::windows_system_root()
                                    .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?,
                                std::env::var("PATH").ok().as_deref(),
                            );
                            let resolved_prog =
                                axp_sandbox::windows::process::resolve_windows_program(
                                    &resolved.program,
                                    cwd.as_deref().unwrap_or_else(|| std::path::Path::new(".")),
                                    &path_env,
                                )
                                .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
                            let cmd_line = axp_sandbox::windows::process::build_windows_argv_line(
                                &resolved_prog.to_string_lossy(),
                                &resolved.args,
                            );
                            let reattach_cfg = self
                                .reattach
                                .read()
                                .unwrap_or_else(|p| p.into_inner())
                                .clone();
                            if !reattach_cfg.reattach_window.is_zero()
                                && policy.tier != EnforcementTier::Container
                                && let Some(keeper_exe) = reattach_cfg.keeper_exe
                                && let Some(store) = self.sessions.durable_for(&req.session_id)
                                && let Some(slot_guard) =
                                    self.try_acquire_keeper_slot(reattach_cfg.max_keepers)
                            {
                                let mut cmd = tokio::process::Command::new(&resolved_prog);
                                cmd.args(&resolved.args);
                                return self
                                    .spawn_host_job_via_keeper(
                                        req,
                                        cmd,
                                        policy,
                                        workspace,
                                        cwd,
                                        effective_caps,
                                        store,
                                        keeper_exe,
                                        reattach_cfg.reattach_window,
                                        slot_guard,
                                    )
                                    .await;
                            }
                            return self
                                .start_windows_process_job(
                                    req,
                                    cwd.unwrap_or_default(),
                                    resolved_prog,
                                    cmd_line,
                                    policy,
                                    tier,
                                    workspace.as_ref().map(|w| w.root().to_path_buf()),
                                )
                                .await;
                        }
                        #[cfg(not(target_os = "windows"))]
                        {
                            let mut cmd = tokio::process::Command::new(&resolved.program);
                            cmd.args(&resolved.args);
                            (cmd, policy)
                        }
                    }
                    ExecutionTrust::TrustedInProcess => {
                        if !allow_in_process_providers {
                            return Err(Error::CapabilityDenied {
                                required: format!("in_process:{name}"),
                            });
                        }
                        return self.start_in_process_job(
                            req,
                            cwd,
                            InProcessJobParams {
                                provider,
                                local_name,
                                params: params.clone(),
                                effective_caps,
                                workspace,
                            },
                        );
                    }
                }
            }
        };

        // On Windows every arm above returns: process jobs start through
        // `start_windows_process_job`.
        #[cfg(not(target_os = "windows"))]
        {
            self.spawn_host_job(req, cmd, policy, workspace, cwd, effective_caps)
                .await
        }
    }

    /// Steps 5 to 9 of [`Self::start`] for a host process job on Unix.
    #[cfg(not(target_os = "windows"))]
    async fn spawn_host_job(
        &self,
        req: &JobStartRequest,
        cmd: tokio::process::Command,
        policy: SandboxPolicy,
        workspace: Option<Workspace>,
        cwd: Option<PathBuf>,
        effective_caps: CapabilitySet,
    ) -> Result<JobId> {
        #[cfg(unix)]
        {
            let reattach_cfg = self
                .reattach
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if !reattach_cfg.reattach_window.is_zero()
                && policy.tier != EnforcementTier::Container
                && let Some(keeper_exe) = reattach_cfg.keeper_exe
                && let Some(store) = self.sessions.durable_for(&req.session_id)
                && let Some(slot_guard) = self.try_acquire_keeper_slot(reattach_cfg.max_keepers)
            {
                return self
                    .spawn_host_job_via_keeper(
                        req,
                        cmd,
                        policy,
                        workspace,
                        cwd,
                        effective_caps,
                        store,
                        keeper_exe,
                        reattach_cfg.reattach_window,
                        slot_guard,
                    )
                    .await;
            }
        }

        // 5. Configure env/stdio/process-group, apply sandbox, and spawn.
        //    Only after a successful spawn do we create a Job.
        let egress_policy = self
            .egress_policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let admission = self.admit(req, &cwd.clone().unwrap_or_default(), None)?;
        let spawn_log = admission.spawn_log()?;
        let (mut child, mut pg_guard, prepared_proxy) = spawn_sandboxed_command(
            cmd,
            workspace.as_ref(),
            cwd.as_deref(),
            std::process::Stdio::piped(),
            &policy,
            &effective_caps,
            &egress_policy,
            &self.egress_state,
            spawn_log.as_ref(),
        )?;

        // 6. Register cancellation, insert the Running job, re-check session,
        //    and record the JobStarted audit event.
        let (task, cancel_rx) =
            match self.register_running_job(&admission, req, cwd.unwrap_or_default(), None) {
                Ok(registered) => registered,
                Err(err) => {
                    drop(prepared_proxy);
                    abort_child_tree(&mut child, &mut pg_guard).await;
                    return Err(err);
                }
            };
        admission.keep();
        let id = task.job_id.clone();

        let egress_proxy = prepared_proxy.map(|prep| {
            let resolver = self.egress_state.resolver();
            EgressProxyHandle::spawn(
                prep.listeners,
                EgressOwner::Job(id.clone()),
                req.session_id.clone(),
                self.sessions.clone(),
                prep.grants,
                prep.password,
                prep.policy,
                (*self.egress_state).clone(),
                resolver,
                Some(prep.fd_guard),
            )
        });

        // 7. Take the child's piped stdout/stderr.
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        // 8. Spawn the drainer on the ambient runtime.
        let engine = self.clone();
        tokio::spawn(async move {
            engine
                .run_to_completion(
                    task,
                    child,
                    pg_guard,
                    stdout,
                    stderr,
                    cancel_rx,
                    egress_proxy,
                )
                .await;
        });

        // 9. Return the new job id.
        Ok(id)
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    async fn spawn_host_job_via_keeper(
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
    ) -> Result<JobId> {
        use crate::keeper::job_runner::{
            KeeperJobConnection, KeeperSpawnRequest, spawn_keeper_job,
        };
        use crate::keeper::protocol::{KeeperControl, KeeperSpawnSpec};
        use crate::keeper::records::{
            KeeperExitReason, KeeperRef, create_keeper_dir, generate_keeper_key, sha256_hex,
            write_key_file,
        };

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

        let first_net_grant = effective_caps
            .grants()
            .iter()
            .find_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
                _ => None,
            })
            .unwrap_or_else(|| "net.connect".to_owned());

        let job_id = self.next_job_id()?;
        let owner = job_id.as_str().to_owned();

        #[cfg(target_os = "windows")]
        let (windows_app_container, windows_profile, windows_dev_none_tmp, env) = {
            let mut profile: Option<Arc<windows_profile::SharedProfile>> = None;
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
            let (session_profile, dev_none_tmp) = sandbox.unwrap_or((None, None));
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
            let temp_dir = match (&profile, &dev_none_tmp) {
                (Some(p), _) => p.temp_dir.clone(),
                (None, Some(t)) => t.path().to_string_lossy().into_owned(),
                (None, None) => std::env::temp_dir().to_string_lossy().into_owned(),
            };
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
            env_pairs.push((
                "SystemRoot".to_owned(),
                system_root.to_string_lossy().into_owned(),
            ));
            env_pairs.push((
                "WINDIR".to_owned(),
                system_root.to_string_lossy().into_owned(),
            ));
            env_pairs.push(("PATH".to_owned(), system_path));
            env_pairs.push(("TEMP".to_owned(), temp_dir.clone()));
            env_pairs.push(("TMP".to_owned(), temp_dir));
            (ac_spec, profile, dev_none_tmp, env_pairs)
        };
        #[cfg(not(target_os = "windows"))]
        let (windows_app_container, env) = (None, sanitized_env_pairs(workspace.as_ref()));

        let key = generate_keeper_key()?;
        let key_sha256 = sha256_hex(&key);
        let keeper_dir = create_keeper_dir(store.dir(), &owner)?;
        let mut keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));
        write_key_file(&keeper_dir, &key)?;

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
            }),
            env_tree_id: None,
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
        let spawn_log_path = if cfg!(any(target_os = "linux", target_os = "macos")) {
            Some(store.dir().join("spawn").join(&owner))
        } else {
            None
        };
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
        };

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
                    drop(windows_dev_none_tmp);
                }
                return Err(err);
            }
        };

        #[cfg(windows)]
        if let Some(pipe_name) = conn.pipe_name.clone()
            && let Some((store, record)) = &mut admission.store
        {
            if let Some(keeper) = record.keeper.as_mut() {
                keeper.pipe_name = Some(pipe_name);
            }
            let _ = store.admit_job(record);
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
            let grants = effective_caps
                .grants()
                .iter()
                .filter_map(|g| match g {
                    RuntimeCapability::NetConnect(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            let resolver = self.egress_state.resolver();
            Some(EgressProxyHandle::spawn(
                tokio_listeners,
                EgressOwner::Job(job_id.clone()),
                req.session_id.clone(),
                self.sessions.clone(),
                grants,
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

        let mut job = Job::new(
            job_id.clone(),
            req.session_id.clone(),
            req.payload.clone(),
            cwd_path,
            Box::new(InMemoryJobReplayLog::with_cap(self.log_byte_cap)),
        );
        job.event_file = Some(events);
        job.keyed = req.idempotency_key.is_some();
        job.reattachable = true;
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
                environment_binding: None,
                env_stop_mode: None,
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
            let _ = crate::keeper::job_runner::send_control_async(
                &mut conn.link,
                &KeeperControl::Kill {
                    reason: KeeperExitReason::Killed,
                },
            )
            .await;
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
                drop(windows_dev_none_tmp);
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
                    key,
                    log_path,
                    (session_expires_at_ms, session_idle_deadline_ms),
                    cancel_rx,
                    detach_rx,
                    egress_proxy,
                    #[cfg(target_os = "windows")]
                    windows_profile,
                    #[cfg(target_os = "windows")]
                    windows_dev_none_tmp,
                    slot_guard,
                )
                .await;
        });

        Ok(job_id)
    }

    #[cfg(any(unix, windows))]
    fn session_deadline_snapshot(&self, session_id: &SessionId) -> (Option<u64>, Option<u64>) {
        use crate::keeper::job_runner::system_time_to_unix_ms;

        let Some(session_handle) = self.sessions.get(session_id) else {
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

    #[cfg(any(unix, windows))]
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

    #[cfg(any(unix, windows))]
    fn sync_tail_reader_into_job_unlocked(
        reader: &mut crate::keeper::tail_reader::JobLogTailReader,
        handle: &Arc<RwLock<Job>>,
        job_id: &JobId,
    ) -> Result<()> {
        let events = reader.poll()?;
        if events.is_empty() {
            return Ok(());
        }
        let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
        let mut existing_log_frames = job
            .structured_events
            .iter()
            .filter(|f| matches!(f, JobEventFrame::Log { .. }))
            .count() as u64;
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
            let ts_millis = ev
                .timestamp
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let stream_proto = match ev.stream {
                LogStream::Stdout => axp_proto::LogStreamProto::Stdout,
                LogStream::Stderr => axp_proto::LogStreamProto::Stderr,
            };
            let raw_copy = ev.data.clone();
            job.replay_log.append(AppendLogEvent {
                stream: ev.stream,
                data: ev.data,
                timestamp: ev.timestamp,
            })?;
            if ev.seq >= existing_log_frames {
                let encoded = general_purpose::STANDARD.encode(&raw_copy);
                job.push_structured_event(|jid, seq, _| JobEventFrame::Log {
                    job_id: jid.clone(),
                    seq,
                    ts_millis,
                    stream: stream_proto,
                    data: encoded,
                });
                existing_log_frames = existing_log_frames.saturating_add(1);
            }
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    #[allow(clippy::too_many_arguments)]
    async fn run_keeper_job_to_completion(
        &self,
        task: JobTask,
        mut conn: crate::keeper::job_runner::KeeperJobConnection,
        keeper_dir: PathBuf,
        key: [u8; 32],
        log_path: PathBuf,
        mut last_deadlines: (Option<u64>, Option<u64>),
        mut cancel_rx: oneshot::Receiver<()>,
        mut detach_rx: oneshot::Receiver<()>,
        egress_proxy: Option<EgressProxyHandle>,
        #[cfg(target_os = "windows")] windows_profile: Option<Arc<windows_profile::SharedProfile>>,
        #[cfg(target_os = "windows")] windows_dev_none_tmp: Option<
            Arc<windows_profile::DevNoneTmp>,
        >,
        slot_guard: KeeperSlotGuard,
    ) {
        use crate::keeper::job_runner::exit_record_to_job_status;
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::records::{KeeperExitReason, read_and_verify_exit};
        use crate::keeper::tail_reader::JobLogTailReader;

        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;
        let owner = job_id.as_str().to_owned();

        let mut tail_reader = match JobLogTailReader::open(&log_path, self.log_byte_cap) {
            Ok(r) => Some(r),
            Err(err) => {
                crate::durable::log_line(&format!(
                    "cannot open tail reader for job `{}`: {err}",
                    job_id.as_str()
                ));
                None
            }
        };

        let mut cancel_sent: Option<KeeperExitReason> = None;
        let mut cancel_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut detached = false;
        let mut final_status: Option<JobStatus> = None;
        let mut last_deadline_sent_at = tokio::time::Instant::now();
        let mut deadline_tick = tokio::time::interval(Duration::from_secs(15));
        deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = deadline_tick.tick().await;

        #[cfg(unix)]
        {
            use crate::keeper::job_runner::{recv_control_buffered, send_control_async};
            use crate::keeper::records::KeeperExitRecord;

            let mut read_buf = Vec::new();
            loop {
                tokio::select! {
                    biased;

                    _ = &mut detach_rx => {
                        let _ = send_control_async(&mut conn.link, &KeeperControl::Detach).await;
                        detached = true;
                        break;
                    }

                    _ = &mut cancel_rx, if cancel_sent.is_none() => {
                        let reason = if self.shutting_down.load(Ordering::SeqCst) {
                            KeeperExitReason::Interrupted
                        } else {
                            KeeperExitReason::Killed
                        };
                        cancel_sent = Some(reason);
                        if send_control_async(&mut conn.link, &KeeperControl::Kill { reason })
                            .await
                            .is_err()
                        {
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

                    _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => {
                        let _ = conn.keeper_child.kill();
                        final_status = Some(match cancel_sent {
                            Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                            _ => JobStatus::Killed,
                        });
                        break;
                    }

                    msg = recv_control_buffered(&mut conn.link, &mut read_buf) => {
                        match msg {
                            Ok(KeeperControl::Appended { .. }) => {
                                if let Some(reader) = tail_reader.as_mut()
                                    && let Err(err) = Self::sync_tail_reader_into_job_unlocked(
                                        reader,
                                        &handle,
                                        &job_id,
                                    )
                                {
                                    crate::durable::log_line(&format!(
                                        "tail reader error on job `{}`: {err}",
                                        job_id.as_str()
                                    ));
                                }
                            }
                            Ok(KeeperControl::Exited {
                                reason,
                                exit_code,
                                signal,
                            }) => {
                                if let Some(reader) = tail_reader.as_mut() {
                                    let _ = Self::sync_tail_reader_into_job_unlocked(
                                        reader,
                                        &handle,
                                        &job_id,
                                    );
                                }
                                let record = match read_and_verify_exit(&keeper_dir, &key, &owner) {
                                    Ok(Some(rec)) => rec,
                                    _ => KeeperExitRecord {
                                        owner: owner.clone(),
                                        exit_code,
                                        signal,
                                        reason,
                                        retained_frames: Vec::new(),
                                        hmac_hex: String::new(),
                                    },
                                };
                                final_status = Some(exit_record_to_job_status(&record));
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                let reap_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
                                while tokio::time::Instant::now() < reap_deadline {
                                    if matches!(conn.keeper_child.try_wait(), Ok(Some(_))) {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                                if let Some(reader) = tail_reader.as_mut() {
                                    let _ = Self::sync_tail_reader_into_job_unlocked(
                                        reader,
                                        &handle,
                                        &job_id,
                                    );
                                }
                                final_status = Some(match read_and_verify_exit(&keeper_dir, &key, &owner) {
                                    Ok(Some(rec)) => exit_record_to_job_status(&rec),
                                    _ => match cancel_sent {
                                        Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                        _ => JobStatus::Interrupted,
                                    },
                                });
                                break;
                            }
                        }
                    }

                    _ = deadline_tick.tick() => {
                        let current = self.session_deadline_snapshot(&session_id);
                        if Self::should_send_deadlines(last_deadlines, current, last_deadline_sent_at) {
                            last_deadlines = current;
                            last_deadline_sent_at = tokio::time::Instant::now();
                            let _ = send_control_async(
                                &mut conn.link,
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
        }

        #[cfg(windows)]
        {
            let mut link = Some(conn.link);
            let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;

                    _ = &mut detach_rx => {
                        if let Some(mut l) = link.take() {
                            let _ = tokio::task::spawn_blocking(move || {
                                l.send_control(&KeeperControl::Detach)
                            })
                            .await;
                        }
                        detached = true;
                        break;
                    }

                    _ = &mut cancel_rx, if cancel_sent.is_none() => {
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

                    _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => {
                        let _ = conn.keeper_child.kill();
                        final_status = Some(match cancel_sent {
                            Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                            _ => JobStatus::Killed,
                        });
                        break;
                    }

                    _ = poll_tick.tick() => {
                        if let Some(reader) = tail_reader.as_mut()
                            && let Err(err) = Self::sync_tail_reader_into_job_unlocked(
                                reader,
                                &handle,
                                &job_id,
                            )
                        {
                            crate::durable::log_line(&format!(
                                "tail reader error on job `{}`: {err}",
                                job_id.as_str()
                            ));
                        }
                        if matches!(conn.keeper_child.try_wait(), Ok(Some(_))) {
                            if let Some(reader) = tail_reader.as_mut() {
                                let _ = Self::sync_tail_reader_into_job_unlocked(
                                    reader,
                                    &handle,
                                    &job_id,
                                );
                            }
                            final_status = Some(match read_and_verify_exit(&keeper_dir, &key, &owner) {
                                Ok(Some(rec)) => exit_record_to_job_status(&rec),
                                _ => match cancel_sent {
                                    Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                    _ => JobStatus::Interrupted,
                                },
                            });
                            break;
                        }
                    }

                    _ = deadline_tick.tick() => {
                        let current = self.session_deadline_snapshot(&session_id);
                        if Self::should_send_deadlines(last_deadlines, current, last_deadline_sent_at)
                            && let Some(mut l) = link.take()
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

        if detached {
            #[cfg(unix)]
            drop(conn.link);
            if let Some(proxy) = egress_proxy {
                proxy.shutdown().await;
            }
            #[cfg(target_os = "windows")]
            {
                if let Some(p) = windows_profile {
                    p.set_keep_on_drop(true);
                }
                drop(windows_dev_none_tmp);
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
            drop(windows_dev_none_tmp);
        }
        drop(slot_guard);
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
                let mut drain_tasks = Vec::new();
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
        let job_id = job.id.clone();
        let session_id = job.session_id.clone();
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
                environment_binding: None,
                env_stop_mode: None,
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
            rt.spawn(async move {
                engine
                    .reattach_keeper_job_task(
                        task,
                        store,
                        kref,
                        log_path,
                        tail_reader,
                        reattach_window,
                        reconnect_sem,
                        cancel_rx,
                        detach_rx,
                        slot_guard,
                    )
                    .await;
            });
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (
                store,
                kref,
                log_path,
                tail_reader,
                reattach_window,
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
    fn finalize_reattached_job(
        &self,
        task: JobTask,
        kref: &crate::keeper::records::KeeperRef,
        key: Option<&[u8; 32]>,
        log_path: &std::path::Path,
        mut tail_reader: Option<crate::keeper::tail_reader::JobLogTailReader>,
        fallback_status: JobStatus,
        prefer_exit_record: bool,
        slot_guard: KeeperSlotGuard,
    ) {
        self.detach_senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&task.job_id);
        if let Some(reader) = tail_reader.as_mut() {
            let _ = Self::sync_tail_reader_into_job_unlocked(reader, &task.handle, &task.job_id);
        } else if log_path.exists() {
            let _ = crate::job::FileJobReplayLog::open_recovering(log_path, self.log_byte_cap);
        }
        let status = if prefer_exit_record {
            key.and_then(|k| {
                crate::keeper::records::read_and_verify_exit(&kref.dir, k, &kref.owner)
                    .ok()
                    .flatten()
            })
            .map_or(fallback_status, |rec| {
                crate::keeper::job_runner::exit_record_to_job_status(&rec)
            })
        } else {
            fallback_status
        };
        self.finish_job(task.job_id, task.session_id, task.handle, status);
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
        reattach_window: Duration,
        reconnect_sem: Arc<tokio::sync::Semaphore>,
        mut cancel_rx: oneshot::Receiver<()>,
        mut detach_rx: oneshot::Receiver<()>,
        slot_guard: KeeperSlotGuard,
    ) {
        use crate::keeper::job_runner::exit_record_to_job_status;
        use crate::keeper::link::connect_and_authenticate;
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::records::{
            KeeperExitReason, is_keeper_identity_alive, read_and_verify_exit, read_and_verify_key,
            read_identity,
        };
        use crate::keeper::restart::stop_keeper_by_identity;

        let spawn_log_path = store.dir().join("spawn").join(&kref.owner);

        let permit = {
            let mut tail_poll = tokio::time::interval(Duration::from_millis(100));
            tail_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let acquire_fut = reconnect_sem.acquire();
            tokio::pin!(acquire_fut);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut detach_rx => {
                        self.cleanup_detached_reattach(&task.job_id, slot_guard);
                        return;
                    }
                    _ = &mut cancel_rx => {
                        let _ = stop_keeper_by_identity(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        );
                        let key = read_and_verify_key(&kref.dir, &kref.key_sha256).ok();
                        self.finalize_reattached_job(
                            task,
                            &kref,
                            key.as_ref(),
                            &log_path,
                            tail_reader,
                            JobStatus::Killed,
                            false,
                            slot_guard,
                        );
                        return;
                    }
                    res = &mut acquire_fut => {
                        match res {
                            Ok(p) => break p,
                            Err(_) => {
                                self.finalize_reattached_job(
                                    task,
                                    &kref,
                                    None,
                                    &log_path,
                                    tail_reader,
                                    JobStatus::Interrupted,
                                    true,
                                    slot_guard,
                                );
                                return;
                            }
                        }
                    }
                    _ = tail_poll.tick(), if tail_reader.is_some() => {
                        if let Some(reader) = tail_reader.as_mut() {
                            let _ = Self::sync_tail_reader_into_job_unlocked(
                                reader,
                                &task.handle,
                                &task.job_id,
                            );
                        }
                    }
                }
            }
        };

        let Ok(key) = read_and_verify_key(&kref.dir, &kref.key_sha256) else {
            let _ =
                stop_keeper_by_identity(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5));
            self.finalize_reattached_job(
                task,
                &kref,
                None,
                &log_path,
                tail_reader,
                JobStatus::Interrupted,
                true,
                slot_guard,
            );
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

        let deadline = tokio::time::Instant::now() + reattach_window;
        let mut backoff = Duration::from_millis(250);
        let mut connected: Option<ReattachedLink> = None;
        let mut prefer_exit_record = true;

        loop {
            let dir = kref.dir.clone();
            let owner_for_log = kref.owner.clone();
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
                    let mut listeners = Vec::new();
                    if egress_credential.is_some() {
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

            tokio::select! {
                biased;
                _ = &mut detach_rx => {
                    drop(permit);
                    self.cleanup_detached_reattach(&task.job_id, slot_guard);
                    return;
                }
                _ = &mut cancel_rx => {
                    drop(permit);
                    let _ = stop_keeper_by_identity(
                        &kref.dir,
                        Some(&spawn_log_path),
                        Duration::from_secs(5),
                    );
                    self.finalize_reattached_job(
                        task,
                        &kref,
                        Some(&key),
                        &log_path,
                        tail_reader,
                        JobStatus::Killed,
                        false,
                        slot_guard,
                    );
                    return;
                }
                res = attempt => {
                    match res {
                        #[cfg(unix)]
                        Ok(Ok((std_stream, _running, egress_cred, listeners))) => {
                            if let Ok(tokio_stream) = tokio::net::UnixStream::from_std(std_stream) {
                                connected = Some(ReattachedLink::Unix(
                                    tokio_stream,
                                    egress_cred,
                                    listeners,
                                ));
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
                        Ok(Err(Error::ExecutionFailed { ref reason }))
                            if reason.contains("incompatible keeper protocol range") =>
                        {
                            eprintln!(
                                "[axp-keeper] protocol version mismatch for `{}` ({reason}) — stopping by identity",
                                task.job_id.as_str()
                            );
                            break;
                        }
                        Ok(Err(_)) | Err(_) => {}
                    }
                }
            }

            let alive = read_identity(&kref.dir)
                .ok()
                .flatten()
                .is_some_and(|id| is_keeper_identity_alive(&id));
            if !alive || tokio::time::Instant::now() >= deadline {
                break;
            }

            let sleep_dur =
                backoff.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            let sleep_fut = tokio::time::sleep(sleep_dur);
            tokio::pin!(sleep_fut);
            let mut retry_poll = tokio::time::interval(Duration::from_millis(100));
            retry_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut detach_rx => {
                        drop(permit);
                        self.cleanup_detached_reattach(&task.job_id, slot_guard);
                        return;
                    }
                    _ = &mut cancel_rx => {
                        drop(permit);
                        let _ = stop_keeper_by_identity(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        );
                        self.finalize_reattached_job(
                            task,
                            &kref,
                            Some(&key),
                            &log_path,
                            tail_reader,
                            JobStatus::Killed,
                            false,
                            slot_guard,
                        );
                        return;
                    }
                    _ = &mut sleep_fut => break,
                    _ = retry_poll.tick(), if tail_reader.is_some() => {
                        if let Some(reader) = tail_reader.as_mut() {
                            let _ = Self::sync_tail_reader_into_job_unlocked(
                                reader,
                                &task.handle,
                                &task.job_id,
                            );
                        }
                    }
                }
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }

        drop(permit);

        let Some(reattached_link) = connected else {
            let _ =
                stop_keeper_by_identity(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5));
            self.finalize_reattached_job(
                task,
                &kref,
                Some(&key),
                &log_path,
                tail_reader,
                JobStatus::Interrupted,
                prefer_exit_record,
                slot_guard,
            );
            return;
        };

        if let Some(reader) = tail_reader.as_mut() {
            let _ = Self::sync_tail_reader_into_job_unlocked(reader, &task.handle, &task.job_id);
        }

        match reattached_link {
            #[cfg(unix)]
            ReattachedLink::Unix(mut stream, egress_cred, listeners) => {
                use crate::keeper::job_runner::{recv_control_buffered, send_control_async};
                use crate::keeper::records::KeeperExitRecord;

                let egress_proxy = if let Some(password) = egress_cred {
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
                            let grants = self
                                .sessions
                                .get(&task.session_id)
                                .map(|s| {
                                    s.read()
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

                let mut last_deadlines = self.session_deadline_snapshot(&task.session_id);
                let mut last_deadline_sent_at = tokio::time::Instant::now();
                let _ = send_control_async(
                    &mut stream,
                    &KeeperControl::Deadlines {
                        session_expires_at_ms: last_deadlines.0,
                        session_idle_deadline_ms: last_deadlines.1,
                    },
                )
                .await;

                let mut read_buf = Vec::new();
                let mut cancel_sent: Option<KeeperExitReason> = None;
                let mut cancel_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
                let mut detached = false;
                let mut final_status: Option<JobStatus> = None;
                let mut deadline_tick = tokio::time::interval(Duration::from_secs(15));
                deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let _ = deadline_tick.tick().await;

                loop {
                    tokio::select! {
                        biased;

                        _ = &mut detach_rx => {
                            let _ = send_control_async(&mut stream, &KeeperControl::Detach).await;
                            detached = true;
                            break;
                        }

                        _ = &mut cancel_rx, if cancel_sent.is_none() => {
                            let reason = if self.shutting_down.load(Ordering::SeqCst) {
                                KeeperExitReason::Interrupted
                            } else {
                                KeeperExitReason::Killed
                            };
                            cancel_sent = Some(reason);
                            if send_control_async(&mut stream, &KeeperControl::Kill { reason })
                                .await
                                .is_err()
                            {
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

                        _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => {
                            let _ = stop_keeper_by_identity(
                                &kref.dir,
                                Some(&spawn_log_path),
                                Duration::from_secs(5),
                            );
                            final_status = Some(match cancel_sent {
                                Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                                _ => JobStatus::Killed,
                            });
                            break;
                        }

                        msg = recv_control_buffered(&mut stream, &mut read_buf) => {
                            match msg {
                                Ok(KeeperControl::Appended { .. }) => {
                                    if let Some(reader) = tail_reader.as_mut() {
                                        let _ = Self::sync_tail_reader_into_job_unlocked(
                                            reader,
                                            &task.handle,
                                            &task.job_id,
                                        );
                                    }
                                }
                                Ok(KeeperControl::Exited {
                                    reason,
                                    exit_code,
                                    signal,
                                }) => {
                                    if let Some(reader) = tail_reader.as_mut() {
                                        let _ = Self::sync_tail_reader_into_job_unlocked(
                                            reader,
                                            &task.handle,
                                            &task.job_id,
                                        );
                                    }
                                    let record = match read_and_verify_exit(&kref.dir, &key, &kref.owner) {
                                        Ok(Some(rec)) => rec,
                                        _ => KeeperExitRecord {
                                            owner: kref.owner.clone(),
                                            exit_code,
                                            signal,
                                            reason,
                                            retained_frames: Vec::new(),
                                            hmac_hex: String::new(),
                                        },
                                    };
                                    final_status = Some(exit_record_to_job_status(&record));
                                    break;
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    if let Some(reader) = tail_reader.as_mut() {
                                        let _ = Self::sync_tail_reader_into_job_unlocked(
                                            reader,
                                            &task.handle,
                                            &task.job_id,
                                        );
                                    }
                                    final_status = Some(match read_and_verify_exit(&kref.dir, &key, &kref.owner) {
                                        Ok(Some(rec)) => exit_record_to_job_status(&rec),
                                        _ => match cancel_sent {
                                            Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                            _ => JobStatus::Interrupted,
                                        },
                                    });
                                    break;
                                }
                            }
                        }

                        _ = deadline_tick.tick() => {
                            let current = self.session_deadline_snapshot(&task.session_id);
                            if Self::should_send_deadlines(last_deadlines, current, last_deadline_sent_at) {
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

                if detached {
                    drop(stream);
                    if let Some(proxy) = egress_proxy {
                        proxy.shutdown().await;
                    }
                    self.cleanup_detached_reattach(&task.job_id, slot_guard);
                    return;
                }

                self.detach_senders
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&task.job_id);
                if let Some(proxy) = egress_proxy {
                    proxy.shutdown().await;
                }
                drop(store);
                let status = final_status.unwrap_or(JobStatus::Interrupted);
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
                    tokio::select! {
                        biased;

                        _ = &mut detach_rx => {
                            if let Some(mut l) = link.take() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    l.send_control(&KeeperControl::Detach)
                                })
                                .await;
                            }
                            detached = true;
                            break;
                        }

                        _ = &mut cancel_rx, if cancel_sent.is_none() => {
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
                                let _ = stop_keeper_by_identity(
                                    &kref.dir,
                                    Some(&spawn_log_path),
                                    Duration::from_secs(5),
                                );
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

                        _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => {
                            let _ = stop_keeper_by_identity(
                                &kref.dir,
                                Some(&spawn_log_path),
                                Duration::from_secs(5),
                            );
                            final_status = Some(match cancel_sent {
                                Some(KeeperExitReason::Interrupted) => JobStatus::Interrupted,
                                _ => JobStatus::Killed,
                            });
                            break;
                        }

                        _ = poll_tick.tick() => {
                            if let Some(reader) = tail_reader.as_mut() {
                                let _ = Self::sync_tail_reader_into_job_unlocked(
                                    reader,
                                    &task.handle,
                                    &task.job_id,
                                );
                            }
                            if let Ok(Some(rec)) = read_and_verify_exit(&kref.dir, &key, &kref.owner) {
                                final_status = Some(exit_record_to_job_status(&rec));
                                break;
                            }
                            let alive = read_identity(&kref.dir)
                                .ok()
                                .flatten()
                                .is_some_and(|id| is_keeper_identity_alive(&id));
                            if !alive {
                                final_status = Some(
                                    match read_and_verify_exit(&kref.dir, &key, &kref.owner) {
                                        Ok(Some(rec)) => exit_record_to_job_status(&rec),
                                        _ => match cancel_sent {
                                            Some(KeeperExitReason::Killed) => JobStatus::Killed,
                                            _ => JobStatus::Interrupted,
                                        },
                                    },
                                );
                                break;
                            }
                        }

                        _ = deadline_tick.tick() => {
                            let current = self.session_deadline_snapshot(&task.session_id);
                            if Self::should_send_deadlines(last_deadlines, current, last_deadline_sent_at)
                                && let Some(mut l) = link.take()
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

    fn register_running_job(
        &self,
        admission: &Admission,
        req: &JobStartRequest,
        cwd: std::path::PathBuf,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(JobTask, oneshot::Receiver<()>)> {
        self.register_running_entry(admission, req, cwd, |signal| CancelEntry {
            signal,
            #[cfg(feature = "codemode")]
            code_interrupt: None,
            #[cfg(feature = "codemode")]
            host_capability_cancel: None,
            cancel_token,
            environment_binding: None,
            env_stop_mode: None,
        })
    }

    async fn start_env_command_job(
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

    fn register_running_entry(
        &self,
        admission: &Admission,
        req: &JobStartRequest,
        cwd: std::path::PathBuf,
        build_entry: impl FnOnce(oneshot::Sender<()>) -> CancelEntry,
    ) -> Result<(JobTask, oneshot::Receiver<()>)> {
        let id = admission.id.clone();
        let mut job = self.new_job(admission, req, cwd)?;
        job.status = JobStatus::Running;
        job.started_at = Some(SystemTime::now());

        // Register the cancellation channel BEFORE inserting into
        // `self.jobs` so cancel_for_session never sees a job without a cancel entry.
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancels().insert(id.clone(), build_entry(cancel_tx));
        let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
        self.active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), done_tx);

        // Insert the job in the Running state.
        let handle = self.jobs.insert(job);

        // Re-check that the session is still open after registration.
        if !self.is_session_open(&req.session_id) {
            self.cancels().remove(&id);
            self.active_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
            self.jobs.remove(&id);
            return Err(Error::SessionNotFound(req.session_id.clone()));
        }

        // Record the JobStarted audit event now that the job truly exists.
        self.record_session_audit(
            &req.session_id,
            AuditEventKind::JobStarted { job_id: id.clone() },
        );

        Ok((
            JobTask {
                job_id: id,
                session_id: req.session_id.clone(),
                handle,
            },
            cancel_rx,
        ))
    }

    fn validate_job_capabilities(
        &self,
        requested: &[axp_proto::Capability],
        session_caps: &CapabilitySet,
        workspace: Option<&Workspace>,
    ) -> Result<CapabilitySet> {
        if requested.is_empty() {
            return Ok(session_caps.clone());
        }
        let mut attenuated = Vec::with_capacity(requested.len());
        for wire_cap in requested {
            let rc = RuntimeCapability::parse(wire_cap)?;
            let resolved = CapabilitySet::new(vec![rc]).resolve_workspace(workspace)?;
            for cap in resolved.grants() {
                if !session_caps.permits(cap) {
                    return Err(Error::CapabilityDenied {
                        required: wire_cap.0.clone(),
                    });
                }
                attenuated.push(cap.clone());
            }
        }
        Ok(CapabilitySet::new(attenuated))
    }

    #[cfg(feature = "codemode")]
    fn code_mode_engine(&self) -> Result<CodeModeEngine> {
        let mut guard = self.code_engine.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(engine) = guard.as_ref() {
            return Ok(engine.clone());
        }
        let engine = CodeModeEngine::new().map_err(|e| Error::JobSpawn {
            reason: e.to_string(),
        })?;
        *guard = Some(engine.clone());
        Ok(engine)
    }

    #[cfg(feature = "codemode")]
    fn start_code_job(
        &self,
        req: &JobStartRequest,
        cwd: std::path::PathBuf,
        code_job: CodeJobParams,
    ) -> Result<JobId> {
        let host_cancel = Arc::new(HostCapabilityCancelState::default());
        let cancel_token = CancellationToken::new();
        let deadline = self.job_timeout.map(|d| std::time::Instant::now() + d);
        let job_id_slot = Arc::new(std::sync::OnceLock::new());
        let capability_context = CodeCapabilityContext {
            session_id: req.session_id.clone(),
            job_id: Arc::clone(&job_id_slot),
            #[cfg(not(target_os = "windows"))]
            sessions: self.sessions.clone(),
            registry: self.registry.clone(),
            capabilities: code_job.capabilities,
            workspace: code_job.workspace,
            tier: code_job.tier,
            cwd: cwd.clone(),
            stdout_byte_cap: self.log_byte_cap,
            cancel: host_cancel.clone(),
            runtime_handle: tokio::runtime::Handle::current(),
            allow_in_process_providers: code_job.allow_in_process_providers,
            in_process_semaphore: self.in_process_semaphore.clone(),
            cancel_token: cancel_token.clone(),
            deadline,
            implicit_workspace_read: code_job.implicit_workspace_read,
            #[cfg(not(target_os = "windows"))]
            egress_policy: Arc::clone(&self.egress_policy),
            #[cfg(not(target_os = "windows"))]
            egress_state: Arc::clone(&self.egress_state),
            #[cfg(target_os = "windows")]
            engine: self.clone(),
        };
        let capability_invoke: CapabilityInvokeHandler = Arc::new(move |name, params_json| {
            invoke_code_capability(&capability_context, name, params_json)
                .map_err(|e| e.to_string())
        });
        let code_engine = self.code_mode_engine()?;
        let runner = CodeModeRunner::with_engine(
            &code_engine,
            RunnerConfig {
                capability_invoke: Some(capability_invoke),
                ..RunnerConfig::default()
            },
        );
        let interrupt = runner.interrupt_handle();
        let admission = match self.admit(req, &cwd, None) {
            Ok(admission) => admission,
            Err(err) => {
                cancel_code_signals(&interrupt, &host_cancel, &cancel_token);
                return Err(err);
            }
        };
        let (task, cancel_rx) =
            match self.register_running_entry(&admission, req, cwd, |signal| CancelEntry {
                signal,
                code_interrupt: Some(interrupt.clone()),
                host_capability_cancel: Some(host_cancel.clone()),
                cancel_token: Some(cancel_token.clone()),
                environment_binding: None,
                env_stop_mode: None,
            }) {
                Ok(registered) => registered,
                Err(err) => {
                    cancel_code_signals(&interrupt, &host_cancel, &cancel_token);
                    return Err(err);
                }
            };
        admission.keep();
        let id = task.job_id.clone();
        let _ = job_id_slot.set(id.clone());

        let engine = self.clone();
        let code_run = CodeJobRun {
            task,
            runner,
            interrupt,
            host_cancel,
            cancel_token,
            bytes: code_job.bytes,
            cancel_rx,
        };
        tokio::spawn(async move {
            engine.run_code_to_completion(code_run).await;
        });

        Ok(id)
    }

    fn finish_dry_run_job(
        &self,
        req: &JobStartRequest,
        cwd: std::path::PathBuf,
        planned: serde_json::Value,
    ) -> Result<JobId> {
        let admission = self.admit(req, &cwd, None)?;
        let (task, _cancel_rx) = self.register_running_job(&admission, req, cwd, None)?;
        admission.keep();
        let id = task.job_id.clone();
        {
            let mut job = task.handle.write().unwrap_or_else(|p| p.into_inner());
            job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Result {
                job_id: job_id.clone(),
                seq,
                ts_millis,
                value: planned,
                revision: None,
                undo_token: None,
            });
        }
        self.finish_job(
            id.clone(),
            task.session_id,
            task.handle,
            JobStatus::Exited { code: 0 },
        );
        Ok(id)
    }

    fn start_in_process_job(
        &self,
        req: &JobStartRequest,
        cwd: Option<std::path::PathBuf>,
        job: InProcessJobParams,
    ) -> Result<JobId> {
        let cancel_token = CancellationToken::new();
        let admission = self.admit(req, &cwd.clone().unwrap_or_default(), None)?;
        let (task, cancel_rx) = self.register_running_job(
            &admission,
            req,
            cwd.clone().unwrap_or_default(),
            Some(cancel_token.clone()),
        )?;
        admission.keep();
        let id = task.job_id.clone();
        let deadline = self.job_timeout.map(|d| std::time::Instant::now() + d);
        let emitter = JobEmitter::new(JobEmitterParts {
            job_id: id.clone(),
            session_id: req.session_id.clone(),
            job: Arc::clone(&task.handle),
            artifacts: self.artifacts.clone(),
            sessions: self.sessions.clone(),
            approvals: Arc::clone(&self.approvals),
            cancel_token: cancel_token.clone(),
        });
        let ctx = InvocationContext {
            workspace: job.workspace,
            cwd,
            effective_capabilities: job.effective_caps,
            cancel_token,
            byte_cap: self.log_byte_cap,
            deadline,
            emitter: Some(emitter),
            dry_run: req.dry_run,
        };
        let run = InProcessJobRun {
            task,
            provider: job.provider,
            local_name: job.local_name,
            params: job.params,
            ctx,
            dry_run: req.dry_run,
            cancel_rx,
        };
        let engine = self.clone();
        tokio::spawn(async move {
            engine.run_in_process_to_completion(run).await;
        });
        Ok(id)
    }

    async fn run_in_process_to_completion(&self, run: InProcessJobRun) {
        let InProcessJobRun {
            task,
            provider,
            local_name,
            params,
            ctx,
            dry_run,
            cancel_rx,
        } = run;
        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;

        let outcome = execute_in_process_guarded(
            provider,
            local_name,
            params,
            ctx,
            self.in_process_semaphore.clone(),
            Some(cancel_rx),
        )
        .await;

        let final_status = match outcome {
            InProcessGuardOutcome::Completed(Ok(output)) => {
                match self.push_in_process_output(&session_id, &handle, output, dry_run) {
                    Ok(()) => JobStatus::Exited { code: 0 },
                    Err(err) => JobStatus::Failed {
                        reason: err.to_string(),
                        detail: None,
                    },
                }
            }
            InProcessGuardOutcome::Completed(Err(Error::JobCancelled)) => JobStatus::Killed,
            InProcessGuardOutcome::Completed(Err(err)) => {
                let reason = err.to_string();
                let _ = self.push_text_result(&handle, LogStream::Stderr, &reason);
                JobStatus::Failed {
                    reason,
                    detail: None,
                }
            }
            InProcessGuardOutcome::Panicked(reason) => {
                let _ = self.push_text_result(&handle, LogStream::Stderr, &reason);
                JobStatus::Failed {
                    reason,
                    detail: None,
                }
            }
            InProcessGuardOutcome::Cancelled(maybe_res) => {
                if let Some(Ok(output)) = maybe_res {
                    let _ = self.push_in_process_output(&session_id, &handle, output, dry_run);
                }
                JobStatus::Killed
            }
            InProcessGuardOutcome::TimedOut(maybe_res) => {
                if let Some(Ok(output)) = maybe_res {
                    let _ = self.push_in_process_output(&session_id, &handle, output, dry_run);
                }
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
            }
            InProcessGuardOutcome::SemaphoreClosed => JobStatus::Failed {
                reason: "in-process concurrency semaphore closed".into(),
                detail: None,
            },
        };

        self.finish_job(job_id, session_id, handle, final_status);
    }

    fn push_in_process_output(
        &self,
        session_id: &SessionId,
        handle: &Arc<RwLock<Job>>,
        output: InProcessOutput,
        dry_run: bool,
    ) -> Result<()> {
        if !output.stdout.is_empty() {
            self.push_log(handle, LogStream::Stdout, output.stdout)?;
        }
        if !output.stderr.is_empty() {
            self.push_log(handle, LogStream::Stderr, output.stderr)?;
        }
        let has_result =
            output.result.is_some() || output.revision.is_some() || output.undo_token.is_some();
        if has_result {
            let value = output.result.unwrap_or(serde_json::Value::Null);
            let revision = output.revision.clone();
            let undo_token = output.undo_token;
            let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
            job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Result {
                job_id: job_id.clone(),
                seq,
                ts_millis,
                value,
                revision,
                undo_token,
            });
        }
        if let Some(new_rev) = output.revision.filter(|_| !dry_run) {
            // A session that closed meanwhile keeps no revision.
            let _ = self
                .sessions
                .set_current_revision(session_id, Some(new_rev));
        }
        Ok(())
    }

    #[cfg(feature = "codemode")]
    async fn run_code_to_completion(&self, code_run: CodeJobRun) {
        let CodeJobRun {
            task,
            runner,
            interrupt,
            host_cancel,
            cancel_token,
            bytes,
            mut cancel_rx,
        } = code_run;
        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;

        let run_interrupt = interrupt.clone();
        let mut run = tokio::task::spawn_blocking(move || {
            runner
                .run_component_with_interrupt(&bytes, &run_interrupt)
                .map_err(|e| e.to_string())
        });
        let mut timeout_sleep: Option<Pin<Box<tokio::time::Sleep>>> =
            self.job_timeout.map(|d| Box::pin(tokio::time::sleep(d)));

        let final_status = tokio::select! {
            biased;

            res = (&mut cancel_rx) => {
                let _ = res;
                cancel_code_signals(&interrupt, &host_cancel, &cancel_token);
                let _ = run.await;
                JobStatus::Killed
            }

            _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
                cancel_code_signals(&interrupt, &host_cancel, &cancel_token);
                let _ = run.await;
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
            }

            joined = &mut run => {
                match joined {
                    Ok(Ok(output)) => {
                        match output.result {
                            Some(result) => match self.push_text_result(
                                &handle,
                                LogStream::Stdout,
                                &result,
                            ) {
                                Ok(()) => JobStatus::Exited { code: 0 },
                                Err(e) => JobStatus::Failed {
                                    reason: e.to_string(),
                                    detail: None,
                                },
                            },
                            None => {
                                JobStatus::Exited { code: 0 }
                            }
                        }
                    }
                    Ok(Err(reason)) => {
                        let _ = self.push_text_result(&handle, LogStream::Stderr, &reason);
                        JobStatus::Failed { reason, detail: None }
                    }
                    Err(e) => {
                        let reason = e.to_string();
                        let _ = self.push_text_result(&handle, LogStream::Stderr, &reason);
                        JobStatus::Failed { reason, detail: None }
                    }
                }
            }
        };

        self.finish_job(job_id, session_id, handle, final_status);
    }

    /// Drive a spawned job to completion: drain its output, honour cancellation,
    /// reap the process, and record the terminal status.
    ///
    /// This runs on a detached tokio task.  It concurrently reads both pipes and
    /// listens for a cancellation signal via `tokio::select!`; on cancellation it
    /// best-effort kills the child but keeps draining until both pipes hit EOF so
    /// no buffered output is lost.  If the replay log overflows, the job is killed
    /// and marked `Failed`.
    #[allow(clippy::too_many_arguments)]
    #[cfg(not(target_os = "windows"))]
    async fn run_to_completion(
        &self,
        task: JobTask,
        mut child: tokio::process::Child,
        mut pg_guard: ProcessGroupGuard,
        stdout: Option<tokio::process::ChildStdout>,
        stderr: Option<tokio::process::ChildStderr>,
        mut cancel_rx: oneshot::Receiver<()>,
        egress_proxy: Option<EgressProxyHandle>,
    ) {
        let JobTask {
            job_id,
            session_id,
            handle,
        } = task;
        let mut stdout = stdout;
        let mut stderr = stderr;

        // A pipe that was never piped is "done" up front; we never poll a None pipe.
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
                    // Either an explicit cancel or the sender was dropped; treat
                    // both as a one-shot trigger and stop listening afterwards.
                    let _ = res;
                    cancelled = true;
                    timeout_sleep = None;
                    kill_child_tree(&mut child, &pg_guard);
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }

                _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
                    timed_out = true;
                    timeout_sleep = None;
                    kill_child_tree(&mut child, &pg_guard);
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
                                kill_child_tree(&mut child, &pg_guard);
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
                                kill_child_tree(&mut child, &pg_guard);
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

        // Reap the process with a bounded wait so a wedged child cannot hang the drainer.
        let wait_result = tokio::time::timeout(WAIT_TIMEOUT, child.wait()).await;
        if wait_result.is_err() {
            kill_child_tree(&mut child, &pg_guard);
        }
        pg_guard.disarm();

        if let Some(proxy) = egress_proxy {
            proxy.shutdown().await;
        }

        // Compute the terminal status.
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
            JobStatus::Killed
        } else {
            match wait_result {
                Ok(Ok(es)) => match es.code() {
                    Some(c) => JobStatus::Exited { code: c },
                    None => JobStatus::Killed,
                },
                Ok(Err(e)) => JobStatus::Failed {
                    reason: e.to_string(),
                    detail: None,
                },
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

    /// Push a chunk of output into a job's replay log.
    ///
    /// The write lock is acquired and dropped entirely within this synchronous
    /// function — there is no `.await` inside — so the locking discipline holds.
    ///
    /// # Errors
    ///
    /// Propagates [`Error::LogBufferOverflow`] from the underlying replay log.
    fn push_log(&self, handle: &Arc<RwLock<Job>>, stream: LogStream, data: Bytes) -> Result<()> {
        let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
        let raw_copy = data.clone();
        job.replay_log.append(AppendLogEvent {
            stream,
            data,
            timestamp: SystemTime::now(),
        })?;
        let encoded = general_purpose::STANDARD.encode(&raw_copy);
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Log {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            stream: stream_to_proto(stream),
            data: encoded,
        });
        Ok(())
    }

    fn push_text_result(
        &self,
        handle: &Arc<RwLock<Job>>,
        stream: LogStream,
        text: &str,
    ) -> Result<()> {
        let data = if text.as_bytes().ends_with(b"\n") {
            Bytes::copy_from_slice(text.as_bytes())
        } else {
            let mut bytes = Vec::with_capacity(text.len() + 1);
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(b'\n');
            Bytes::from(bytes)
        };
        self.push_log(handle, stream, data)
    }

    fn finish_job(
        &self,
        job_id: JobId,
        session_id: SessionId,
        handle: Arc<RwLock<Job>>,
        final_status: JobStatus,
    ) {
        // Write the terminal state under a short lock with no await inside.
        // The final state write does NOT push a log event, so it would not
        // otherwise wake live subscribers. Capture the buffer's notify and fire
        // it AFTER the terminal status is written so any `JobLogStream` waiting
        // on a quiet-then-finished job observes the terminal state and returns
        // `None` instead of hanging forever.
        let final_status =
            if final_status == JobStatus::Killed && self.shutting_down.load(Ordering::SeqCst) {
                JobStatus::Interrupted
            } else {
                final_status
            };
        let proto_status: JobStatusProto = final_status.clone().into();
        // On a durable host the job's output reaches the disk before its
        // terminal frame is written, so a stored terminal status always comes
        // with the whole log. A read lock keeps readers unblocked meanwhile.
        {
            let job = handle.read().unwrap_or_else(|p| p.into_inner());
            if job.event_file.is_some()
                && let Err(err) = job.replay_log.flush_sync()
            {
                crate::durable::log_line(&format!(
                    "cannot flush the log of job `{}`: {err}",
                    job_id.as_str()
                ));
            }
        }
        let (log_notify, structured_notify) = {
            let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
            job.status = final_status;
            job.finished_at = Some(SystemTime::now());
            let terminal_status = proto_status.clone();
            job.push_structured_event(|jid, seq, ts_millis| JobEventFrame::Terminal {
                job_id: jid.clone(),
                seq,
                ts_millis,
                status: terminal_status,
            });
            // The terminal frame reaches the disk before anyone learns that
            // the job ended. When it cannot, a restart reports the job
            // `interrupted`, because its outcome is not stored.
            if let Some(file) = job.event_file.as_ref()
                && let Err(err) = file.sync()
            {
                crate::durable::log_line(&format!(
                    "cannot store the end of job `{}`: {err}; a restart reports it interrupted",
                    job_id.as_str()
                ));
            }
            (
                job.replay_log.subscribe(),
                Arc::clone(&job.structured_notify),
            )
        };
        log_notify.notify_waiters();
        structured_notify.notify_waiters();

        // Clean up any pending approvals associated with this job.
        {
            let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
            map.retain(|(jid, _), _| jid != &job_id);
        }

        // Record the JobFinished audit event. This is a synchronous call that
        // acquires and drops its lock guard internally — no .await is held.
        self.record_session_audit(
            &session_id,
            AuditEventKind::JobFinished {
                job_id: job_id.clone(),
                status: proto_status,
            },
        );

        // Drop the cancellation sender; the job is finished.
        self.cancels().remove(&job_id);
        if let Some(done_tx) = self
            .active_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id)
        {
            let _ = done_tx.send(true);
        }

        // Enforce per-session terminal job retention cap (0 when session is already closed so
        // finishing cancelled jobs do not leak in JobStore).
        let (max_retained, keyed) = if self.sessions.get(&session_id).is_some() {
            (self.max_retained_jobs_per_session, KeyedJobs::Release)
        } else {
            (0, KeyedJobs::Remove)
        };
        let eviction = self
            .jobs
            .evict_terminal_ids_for_session(&session_id, max_retained, keyed);
        if let Some(store) = self.sessions.durable() {
            if let Err(err) = store.remove_jobs(&session_id, &eviction.removed) {
                crate::durable::log_line(&format!(
                    "cannot remove evicted jobs of session `{}`: {err}",
                    session_id.as_str()
                ));
            }
            if let Err(err) = store.release_job_outputs(&eviction.released) {
                crate::durable::log_line(&format!(
                    "cannot release the output of jobs of session `{}`: {err}",
                    session_id.as_str()
                ));
            }
        }
    }

    /// Send the cancellation signal for a job (best-effort SIGKILL via the drainer).
    ///
    /// Returns `Err(JobNotFound)` if the job's cancel sender is absent — i.e. the
    /// job is unknown to the cancel table, already signalled, or already finished.
    ///
    /// This is a private helper; callers must perform ownership checks before
    /// invoking it.
    fn kill_job(&self, job_id: &JobId) -> Result<()> {
        match self.cancels().remove(job_id) {
            Some(entry) => {
                let _ = entry.signal.send(());
                #[cfg(feature = "codemode")]
                if let Some(interrupt) = entry.code_interrupt {
                    interrupt.interrupt();
                }
                #[cfg(feature = "codemode")]
                if let Some(host_cancel) = entry.host_capability_cancel {
                    host_cancel.cancel();
                }
                if let Some(token) = entry.cancel_token {
                    token.cancel();
                }
                Ok(())
            }
            None => Err(Error::JobNotFound(job_id.clone())),
        }
    }

    /// Cancel a running job the caller owns (best-effort SIGKILL via the drainer).
    ///
    /// Returns `ok: true` if a running job was signalled, `ok: false` if the job
    /// exists and is owned by the caller but is already signalled or finished.
    ///
    /// # Errors
    ///
    /// [`Error::JobNotFound`] if the job is unknown or owned by a different session.
    pub fn cancel(&self, req: &JobCancelRequest) -> Result<JobCancelResponse> {
        // Ownership check first: unknown or wrong-session → JobNotFound.
        self.lookup_owned(&req.session_id, &req.job_id)?;
        match self.kill_job(&req.job_id) {
            Ok(()) => Ok(JobCancelResponse { ok: true }),
            // Already signalled or finished — owned, but nothing new to cancel.
            Err(Error::JobNotFound(_)) => Ok(JobCancelResponse { ok: false }),
            Err(e) => Err(e),
        }
    }

    /// Cancel all of a session's still-running jobs.
    ///
    /// Intended to be called by the session-close path BEFORE
    /// `SessionStore::close` removes the session.
    ///
    /// Returns the number of jobs signalled. Jobs already finished are skipped.
    /// This deliberately does not call `SessionStore::close` itself — wiring that
    /// here would couple the engine to session lifecycle and risk a circular
    /// dependency; the close handler is responsible for ordering.
    pub fn cancel_for_session(&self, session_id: &SessionId) -> usize {
        let mut n = 0;
        for job_id in self.jobs.list_for_session(session_id) {
            if self.kill_job(&job_id).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Cancel all of a session's still-running jobs and await their completion
    /// (including per-tree egress proxy shutdown and audit summary emission).
    pub async fn cancel_for_session_and_wait(&self, session_id: &SessionId) -> usize {
        let job_ids = self.jobs.list_for_session(session_id);
        let rxs: Vec<tokio::sync::watch::Receiver<bool>> = {
            let tasks = self.active_tasks.lock().unwrap_or_else(|p| p.into_inner());
            job_ids
                .iter()
                .filter_map(|id| tasks.get(id).map(tokio::sync::watch::Sender::subscribe))
                .collect()
        };
        let mut n = 0;
        for job_id in &job_ids {
            if self.kill_job(job_id).is_ok() {
                n += 1;
            }
        }
        for mut rx in rxs {
            let _ = rx.wait_for(|&done| done).await;
        }
        n
    }

    /// Cancel all still-running jobs across all sessions.
    ///
    /// Intended for graceful server shutdown. Collects active job ids under a
    /// short lock, drops the lock guard before signalling each job, and returns
    /// the number of jobs signalled.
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

    /// Kill every running job because the host shuts down. On a durable host
    /// the jobs end as `interrupted`: their outcome is unknown, as after a crash.
    pub fn shutdown_all(&self) -> usize {
        if self.sessions.is_durable() {
            self.shutting_down.store(true, Ordering::SeqCst);
        }
        self.cancel_all()
    }

    pub fn cancel_all(&self) -> usize {
        let job_ids: Vec<JobId> = {
            let cancels = self.cancels();
            cancels.keys().cloned().collect()
        };
        let mut n = 0;
        for id in job_ids {
            if self.kill_job(&id).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Look up a job and verify it belongs to `session_id`.
    ///
    /// Returns [`Error::JobNotFound`] for both an unknown job AND a job owned by a
    /// different session — we deliberately do not reveal a job's existence to the
    /// wrong session.
    fn lookup_owned(&self, session_id: &SessionId, job_id: &JobId) -> Result<Arc<RwLock<Job>>> {
        let handle = self
            .jobs
            .get(job_id)
            .ok_or_else(|| Error::JobNotFound(job_id.clone()))?;
        let owned = {
            let j = handle.read().unwrap_or_else(|p| p.into_inner());
            j.session_id == *session_id
        };
        if owned {
            Ok(handle)
        } else {
            Err(Error::JobNotFound(job_id.clone()))
        }
    }

    /// Return the current status and buffered-event count for a job the caller owns.
    ///
    /// # Errors
    ///
    /// [`Error::JobNotFound`] if the job is unknown or owned by another session.
    pub fn status(
        &self,
        req: &axp_proto::JobStatusRequest,
    ) -> Result<axp_proto::JobStatusResponse> {
        let reattach_enabled = !self.reattach_window().is_zero();
        let handle = self.lookup_owned(&req.session_id, &req.job_id)?;
        let j = handle.read().unwrap_or_else(|p| p.into_inner());
        Ok(axp_proto::JobStatusResponse {
            job_id: req.job_id.clone(),
            status: j.status.clone().into(),
            seq: j
                .replay_log
                .next_seq()
                .max(j.next_event_seq.saturating_sub(1)),
            reattachable: reattach_enabled.then_some(j.reattachable),
        })
    }

    /// Wait up to `wait_ms` (clamped to 30,000 ms) for `job_id` to reach a terminal state
    /// or pause on [`JobStatus::AwaitingApproval`].
    ///
    /// Retains the job handle across the wait so terminal eviction cannot lose the result.
    /// Returns inline status, latest `Result` fields, and `ArtifactRef` entries when the job
    /// completes or pauses for approval before the deadline, or a pending response on timeout.
    pub async fn wait_for_completion(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        wait_ms: u64,
    ) -> Result<JobStartResponse> {
        let handle = self.lookup_owned(session_id, job_id)?;
        let notify = {
            let j = handle.read().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&j.structured_notify)
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(30_000));

        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let completed = {
                let job = handle.read().unwrap_or_else(|p| p.into_inner());
                if job.status.is_terminal()
                    || matches!(job.status, JobStatus::AwaitingApproval { .. })
                {
                    let mut result = None;
                    let mut revision = None;
                    let mut undo_token = None;
                    let mut artifacts = Vec::new();
                    for frame in &job.structured_events {
                        match frame {
                            JobEventFrame::Result {
                                value,
                                revision: rev,
                                undo_token: undo,
                                ..
                            } => {
                                result = Some(value.clone());
                                revision = rev.clone();
                                undo_token = undo.clone();
                            }
                            JobEventFrame::Artifact {
                                artifact_id,
                                media_type,
                                byte_len,
                                ..
                            } => {
                                artifacts.push(ArtifactRef {
                                    artifact_id: artifact_id.clone(),
                                    media_type: media_type.clone(),
                                    byte_len: *byte_len,
                                    filename: None,
                                });
                            }
                            _ => {}
                        }
                    }
                    Some(JobStartResponse {
                        job_id: job_id.clone(),
                        status: Some(job.status.clone().into()),
                        result,
                        revision,
                        undo_token,
                        artifacts,
                    })
                } else {
                    None
                }
            };

            if let Some(resp) = completed {
                return Ok(resp);
            }

            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Ok(JobStartResponse {
                    job_id: job_id.clone(),
                    status: None,
                    result: None,
                    revision: None,
                    undo_token: None,
                    artifacts: Vec::new(),
                });
            }
        }
    }

    /// Attach to a job's log stream from `from_offset`.
    ///
    /// The returned [`JobLogStream`] replays buffered events at/after the offset,
    /// then yields new events live until the job is terminal and fully drained.
    /// This call is synchronous — it only builds the stream; the awaiting happens
    /// in [`JobLogStream::next`].
    ///
    /// # Errors
    ///
    /// [`Error::JobNotFound`] if the job is unknown or owned by another session.
    pub fn attach(&self, req: &axp_proto::JobAttachRequest) -> Result<JobLogStream> {
        let handle = self.lookup_owned(&req.session_id, &req.job_id)?;
        let notify = {
            let j = handle.read().unwrap_or_else(|p| p.into_inner());
            if let Some(gap) = j.released_gap(req.from_offset, j.replay_log.next_seq()) {
                return Err(gap);
            }
            if req.from_offset > 0 {
                let next_seq = j.replay_log.next_seq();
                if next_seq == 0 {
                    return Err(Error::ReplayGap {
                        earliest_seq: 0,
                        latest_seq: 0,
                    });
                }
                let earliest_seq = j.replay_log.earliest_seq();
                let latest_seq = next_seq - 1;
                if req.from_offset < earliest_seq || req.from_offset > next_seq {
                    return Err(Error::ReplayGap {
                        earliest_seq,
                        latest_seq,
                    });
                }
            }
            j.replay_log.subscribe()
        };
        Ok(JobLogStream {
            job_id: req.job_id.clone(),
            handle,
            notify,
            cursor: req.from_offset,
            pending: VecDeque::new(),
            session_guard: Some((self.sessions.clone(), req.session_id.clone())),
        })
    }

    /// Attach to a job's structured event stream starting at `from_offset`.
    ///
    /// # Errors
    ///
    /// [`Error::JobNotFound`] if the job is unknown or owned by another session.
    pub fn attach_events(&self, req: &JobAttachRequest) -> Result<JobEventStream> {
        let handle = self.lookup_owned(&req.session_id, &req.job_id)?;
        let notify = {
            let j = handle.read().unwrap_or_else(|p| p.into_inner());
            // Event `seq` starts at 1, so offset 0 asks for every frame.
            if let Some(gap) = j.released_gap(req.from_offset.max(1), j.next_event_seq) {
                return Err(gap);
            }
            if req.from_offset > 0 {
                let latest_seq = j.next_event_seq.saturating_sub(1);
                let earliest_seq = j
                    .structured_events
                    .first()
                    .map_or(j.next_event_seq, |f| f.seq());
                if req.from_offset < earliest_seq || req.from_offset > latest_seq.saturating_add(1)
                {
                    return Err(Error::ReplayGap {
                        earliest_seq,
                        latest_seq,
                    });
                }
            }
            Arc::clone(&j.structured_notify)
        };
        Ok(JobEventStream {
            handle,
            notify,
            cursor: req.from_offset,
            pending: VecDeque::new(),
            session_guard: Some((self.sessions.clone(), req.session_id.clone())),
        })
    }

    /// Resolve a pending approval prompt for a job owned by `req.session_id`.
    ///
    /// # Errors
    ///
    /// - [`Error::JobNotFound`] if the job is unknown or owned by another session.
    /// - [`Error::ApprovalNotFound`] if no matching pending approval exists.
    pub fn respond(&self, req: &JobRespondRequest) -> Result<JobRespondResponse> {
        let handle = self.lookup_owned(&req.session_id, &req.job_id)?;
        let tx = {
            let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
            if job.status.is_terminal() {
                return Err(Error::ApprovalNotFound {
                    job_id: req.job_id.clone(),
                    approval_id: req.approval_id.clone(),
                });
            }
            let tx = {
                let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
                map.remove(&(req.job_id.clone(), req.approval_id.clone()))
            }
            .ok_or_else(|| Error::ApprovalNotFound {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
            })?;
            if tx.is_closed() {
                return Err(Error::ApprovalNotFound {
                    job_id: req.job_id.clone(),
                    approval_id: req.approval_id.clone(),
                });
            }
            if matches!(
                job.status,
                JobStatus::AwaitingApproval { ref approval_id, .. } if approval_id == &req.approval_id
            ) {
                job.status = JobStatus::Running;
            }
            tx
        };

        self.record_session_audit(
            &req.session_id,
            AuditEventKind::ApprovalResponded {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
                decision: req.decision,
            },
        );

        let response = ApprovalResponse {
            decision: req.decision,
            input: req.input.clone(),
        };
        if tx.send(response).is_err() {
            return Err(Error::ApprovalNotFound {
                job_id: req.job_id.clone(),
                approval_id: req.approval_id.clone(),
            });
        }

        Ok(JobRespondResponse { ok: true })
    }
}

/// Build a [`SandboxPolicy`](axp_sandbox::SandboxPolicy) from a job's enforcement
/// tier, its workspace, and the job's effective capabilities.
///
/// The workspace root is always readable. Verbs are orthogonal: `fs.read` grants
/// add read paths, `fs.write` grants add write paths. `proc.spawn`/`net.connect`
/// grants set the coarse spawn/network flags (domain-level egress filtering is a
/// later unit). `pty.open`/`tool` grants are not filesystem/sandbox concerns here.
pub(crate) fn build_sandbox_policy(
    tier: EnforcementTier,
    workspace: Option<&Workspace>,
    capabilities: &CapabilitySet,
    implicit_workspace_read: bool,
) -> SandboxPolicy {
    let mut fs_read = Vec::new();
    if implicit_workspace_read {
        if let Some(ws) = workspace {
            fs_read.push(ws.root().to_path_buf());
        }
    }
    let mut fs_write = Vec::new();
    let mut allow_proc_spawn = false;
    let mut egress_proxy = false;
    for cap in capabilities.grants() {
        match cap {
            RuntimeCapability::FsRead(p) => fs_read.push(p.clone()),
            RuntimeCapability::FsWrite(p) => fs_write.push(p.clone()),
            RuntimeCapability::FsReadWorkspace(rel) => {
                if let Some(ws) = workspace {
                    let resolved = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    fs_read.push(resolved);
                }
            }
            RuntimeCapability::FsWriteWorkspace(rel) => {
                if let Some(ws) = workspace {
                    let resolved = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    fs_write.push(resolved);
                }
            }
            RuntimeCapability::NetConnect(_) => egress_proxy = true,
            RuntimeCapability::ProcSpawn => allow_proc_spawn = true,
            RuntimeCapability::PtyOpen
            | RuntimeCapability::Tool(_)
            | RuntimeCapability::ArtifactRead(_)
            | RuntimeCapability::ChannelOpen { .. }
            | RuntimeCapability::ChannelControl { .. }
            | RuntimeCapability::ChannelObserve { .. }
            | RuntimeCapability::ChannelTakeover { .. }
            | RuntimeCapability::EnvironmentCreate(_)
            | RuntimeCapability::EnvironmentObserve(_)
            | RuntimeCapability::EnvironmentBind(_)
            | RuntimeCapability::EnvironmentRemove(_) => {}
        }
    }
    SandboxPolicy::from_parts(tier, fs_read, fs_write, allow_proc_spawn, egress_proxy)
}

/// Convert a runtime [`LogStream`] to its wire form.
fn stream_to_proto(s: LogStream) -> axp_proto::LogStreamProto {
    match s {
        LogStream::Stdout => axp_proto::LogStreamProto::Stdout,
        LogStream::Stderr => axp_proto::LogStreamProto::Stderr,
    }
}

/// Convert a buffered [`LogEvent`] into a wire [`axp_proto::LogEventFrame`].
fn event_to_frame(job_id: &JobId, ev: &LogEvent) -> axp_proto::LogEventFrame {
    let ts_millis = ev
        .timestamp
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    axp_proto::LogEventFrame {
        job_id: job_id.clone(),
        seq: ev.seq,
        stream: stream_to_proto(ev.stream),
        data: ev.data.to_vec(),
        ts_millis,
    }
}

/// Maximum number of log frames staged per lock acquisition in [`JobLogStream::next`].
const MAX_REPLAY_BATCH_FRAMES: usize = 256;

/// Maximum raw payload bytes staged per lock acquisition in [`JobLogStream::next`].
const MAX_REPLAY_BATCH_BYTES: usize = 1024 * 1024;

/// A reattachable, replay-then-live view over a single job's log stream.
///
/// Built by [`JobEngine::attach`]. It first replays all buffered events at or
/// after the attach offset, then blocks on the buffer's wake signal to deliver
/// new events as they are pushed, ending once the job is terminal and every
/// buffered event has been delivered.
pub struct JobLogStream {
    job_id: JobId,
    handle: Arc<RwLock<Job>>,
    notify: Arc<tokio::sync::Notify>,
    cursor: Seq,
    pending: VecDeque<axp_proto::LogEventFrame>,
    session_guard: Option<(SessionStore, SessionId)>,
}

impl JobLogStream {
    /// Yield the next log frame, or `None` once the job is terminal and all
    /// buffered output has been delivered.
    pub async fn next(&mut self) -> Option<axp_proto::LogEventFrame> {
        loop {
            if let Some(frame) = self.pending.pop_front() {
                return Some(frame);
            }

            // RACE-FREE WAIT: register interest BEFORE reading state, so a push
            // that happens between our drain and our await is not missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let terminal = {
                let job = self.handle.read().unwrap_or_else(|p| p.into_inner());
                let replay = job.replay_log.replay_from(self.cursor);
                let mut batch_bytes = 0usize;
                for ev in &replay {
                    let next_bytes = batch_bytes.saturating_add(ev.data.len());
                    if !self.pending.is_empty()
                        && (self.pending.len() >= MAX_REPLAY_BATCH_FRAMES
                            || next_bytes > MAX_REPLAY_BATCH_BYTES)
                    {
                        break;
                    }
                    self.pending.push_back(event_to_frame(&self.job_id, ev));
                    self.cursor = ev.seq.saturating_add(1);
                    batch_bytes = next_bytes;
                }
                job.status.is_terminal()
            }; // <-- lock dropped here, BEFORE any await

            if !self.pending.is_empty() {
                continue; // got new events; loop pops them
            }
            if terminal {
                return None; // terminal AND nothing buffered → end
            }

            let mut wait_budget: Option<std::time::Duration> = None;
            if let Some((sessions, sid)) = &self.session_guard {
                let status = sessions.get(sid).map(|handle| {
                    let s = handle.read().unwrap_or_else(|p| p.into_inner());
                    (!s.closing && !s.is_expired(), s.remaining_lifetime())
                });
                let Some((true, remaining)) = status else {
                    return None;
                };
                if let Some(rem) = remaining {
                    if rem.is_zero() {
                        return None;
                    }
                    wait_budget = Some(rem);
                }
            }
            match wait_budget {
                Some(rem) => {
                    let _ = tokio::time::timeout(rem, notified).await;
                }
                None => notified.await,
            }
        }
    }
}

/// A reattachable, replay-then-live view over a single job's structured event stream.
pub struct JobEventStream {
    handle: Arc<RwLock<Job>>,
    notify: Arc<tokio::sync::Notify>,
    cursor: u64,
    pending: VecDeque<JobEventFrame>,
    session_guard: Option<(SessionStore, SessionId)>,
}

impl JobEventStream {
    /// Yield the next structured frame, or `None` once the job is terminal and all
    /// buffered frames have been delivered.
    pub async fn next(&mut self) -> Option<JobEventFrame> {
        loop {
            if let Some(frame) = self.pending.pop_front() {
                return Some(frame);
            }

            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let terminal = {
                let job = self.handle.read().unwrap_or_else(|p| p.into_inner());
                let replay = job.structured_since(self.cursor);
                for frame in replay {
                    if self.pending.len() >= MAX_REPLAY_BATCH_FRAMES {
                        break;
                    }
                    self.pending.push_back(frame.clone());
                    self.cursor = frame.seq().saturating_add(1);
                }
                job.status.is_terminal()
            };

            if !self.pending.is_empty() {
                continue;
            }
            if terminal {
                return None;
            }

            let mut wait_budget: Option<std::time::Duration> = None;
            if let Some((sessions, sid)) = &self.session_guard {
                let status = sessions.get(sid).map(|handle| {
                    let s = handle.read().unwrap_or_else(|p| p.into_inner());
                    (!s.closing && !s.is_expired(), s.remaining_lifetime())
                });
                let Some((true, remaining)) = status else {
                    return None;
                };
                if let Some(rem) = remaining {
                    if rem.is_zero() {
                        return None;
                    }
                    wait_budget = Some(rem);
                }
            }
            match wait_budget {
                Some(rem) => {
                    let _ = tokio::time::timeout(rem, notified).await;
                }
                None => notified.await,
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
struct PreparedEgressProxy {
    listeners: Vec<tokio::net::TcpListener>,
    password: String,
    fd_guard: FdBudgetGuard,
    grants: Vec<NetConnectTarget>,
    policy: EgressPolicy,
}

/// Configure environment, stdio, and process-group isolation, apply `policy`, and spawn `cmd`.
#[cfg(not(target_os = "windows"))]
#[allow(clippy::too_many_arguments)]
fn spawn_sandboxed_command(
    mut cmd: tokio::process::Command,
    workspace: Option<&Workspace>,
    cwd: Option<&std::path::Path>,
    stderr: std::process::Stdio,
    policy: &SandboxPolicy,
    capabilities: &CapabilitySet,
    egress_policy: &EgressPolicy,
    egress_state: &EgressRuntimeState,
    spawn_log: Option<&axp_sandbox::SpawnLog>,
) -> Result<(
    tokio::process::Child,
    ProcessGroupGuard,
    Option<PreparedEgressProxy>,
)> {
    let use_egress = policy.egress_proxy && policy.tier != EnforcementTier::DevNone;
    let (fd_guard, password) = if use_egress {
        let fd_guard = egress_state
            .try_reserve_tree(3)
            .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?;
        let password = generate_proxy_password()?;
        (Some(fd_guard), Some(password))
    } else {
        (None, None)
    };

    sanitize_env(&mut cmd, workspace);
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(stderr);
    cmd.kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    // Before the sandbox hooks: the child records its group, then sandboxes.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(log) = spawn_log {
        log.install(cmd.as_std_mut());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = spawn_log;

    let first_net_grant = capabilities
        .grants()
        .iter()
        .find_map(|g| match g {
            RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
            _ => None,
        })
        .unwrap_or_else(|| "net.connect".to_owned());

    let handoff = policy.apply(&mut cmd).map_err(|e| match e {
        SandboxError::EgressSetup { .. } => {
            Error::grant_unenforced_with_cause(&first_net_grant, "egress_setup_failed")
        }
        SandboxError::Unavailable { .. } => Error::SandboxUnavailable { source: e },
        _ => Error::SandboxApply { source: e },
    })?;

    if use_egress {
        let Some(port) = handoff.proxy_port() else {
            return Err(Error::grant_unenforced_with_cause(
                &first_net_grant,
                "egress_setup_failed",
            ));
        };
        if let Some(pw) = &password {
            for (k, v) in proxy_env_vars(port, pw) {
                cmd.env(k, v);
            }
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        if use_egress && handoff.namespace_hook_failed() {
            Error::grant_unenforced_with_cause(&first_net_grant, "egress_setup_failed")
        } else {
            Error::JobSpawn {
                reason: e.to_string(),
            }
        }
    })?;
    let pg_guard = ProcessGroupGuard::new(child.id());
    let std_listeners = match handoff.finish() {
        Ok(listeners) => listeners,
        Err(e) => {
            kill_child_tree(&mut child, &pg_guard);
            if use_egress {
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            return Err(Error::SandboxApply { source: e });
        }
    };

    if use_egress {
        if std_listeners.is_empty() {
            kill_child_tree(&mut child, &pg_guard);
            return Err(Error::grant_unenforced_with_cause(
                &first_net_grant,
                "egress_setup_failed",
            ));
        }
        let mut listeners = Vec::with_capacity(std_listeners.len());
        for std_listener in std_listeners {
            if std_listener.set_nonblocking(true).is_err() {
                kill_child_tree(&mut child, &pg_guard);
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            match tokio::net::TcpListener::from_std(std_listener) {
                Ok(l) => listeners.push(l),
                Err(_) => {
                    kill_child_tree(&mut child, &pg_guard);
                    return Err(Error::grant_unenforced_with_cause(
                        &first_net_grant,
                        "egress_setup_failed",
                    ));
                }
            }
        }
        let grants = capabilities
            .grants()
            .iter()
            .filter_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        let prepared = PreparedEgressProxy {
            listeners,
            password: password.unwrap_or_default(),
            fd_guard: fd_guard
                .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?,
            grants,
            policy: egress_policy.clone(),
        };
        Ok((child, pg_guard, Some(prepared)))
    } else {
        Ok((child, pg_guard, None))
    }
}

#[cfg(not(target_os = "windows"))]
fn sanitized_path_os() -> std::ffi::OsString {
    std::env::var_os("PATH")
        .and_then(|raw| {
            let abs: Vec<std::path::PathBuf> = std::env::split_paths(&raw)
                .filter(|p| p.is_absolute())
                .collect();
            if abs.is_empty() {
                None
            } else {
                std::env::join_paths(abs).ok()
            }
        })
        .unwrap_or_else(|| std::ffi::OsString::from(DEFAULT_SAFE_PATH))
}

#[cfg(unix)]
fn sanitized_env_pairs(workspace: Option<&Workspace>) -> Vec<(String, String)> {
    let mut env = vec![
        (
            "PATH".to_owned(),
            sanitized_path_os().to_string_lossy().into_owned(),
        ),
        ("TERM".to_owned(), "dumb".to_owned()),
    ];
    if let Some(ws) = workspace {
        env.push(("HOME".to_owned(), ws.root().to_string_lossy().into_owned()));
    }
    env
}

/// Clear the child's environment and repopulate only sanitized `PATH`, `TERM`, and optional `HOME`.
#[cfg(not(target_os = "windows"))]
pub(crate) fn sanitize_env(cmd: &mut tokio::process::Command, workspace: Option<&Workspace>) {
    cmd.env_clear();
    cmd.env("PATH", sanitized_path_os()).env("TERM", "dumb");
    if let Some(ws) = workspace {
        cmd.env("HOME", ws.root());
    }
}

/// Drop guard that kills a spawned child's process group unless disarmed after reaping.
#[cfg(not(target_os = "windows"))]
struct ProcessGroupGuard(Option<u32>);

#[cfg(not(target_os = "windows"))]
impl ProcessGroupGuard {
    fn new(pgid: Option<u32>) -> Self {
        Self(pgid)
    }

    fn kill_now(&self) {
        if let Some(pgid) = self.0 {
            let _ = axp_sandbox::kill_process_group(pgid);
        }
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

#[cfg(not(target_os = "windows"))]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Kill the child's entire process group and signal the direct child handle as a fallback.
#[cfg(not(target_os = "windows"))]
fn kill_child_tree(child: &mut tokio::process::Child, guard: &ProcessGroupGuard) {
    guard.kill_now();
    let _ = child.start_kill();
}

/// Kill the child process group, wait up to [`WAIT_TIMEOUT`] to reap it, and disarm the guard.
#[cfg(not(target_os = "windows"))]
async fn abort_child_tree(child: &mut tokio::process::Child, pg_guard: &mut ProcessGroupGuard) {
    kill_child_tree(child, pg_guard);
    let _ = tokio::time::timeout(WAIT_TIMEOUT, child.wait()).await;
    pg_guard.disarm();
}

/// Poll an optional pinned sleep future, or remain pending when `None`.
async fn sleep_or_pending(sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>) {
    match sleep {
        Some(s) => s.as_mut().await,
        None => std::future::pending().await,
    }
}

/// Read from an optional pipe into `buf`.
///
/// Returns `Ok(0)` if the pipe is `None` (so the caller treats it as EOF);
/// otherwise reads from the underlying stream.  This keeps the `select!` arms
/// uniform without ever polling a `None` pipe (the `if !*_done` guard plus the
/// up-front "None is done" marking ensure that arm is disabled when the pipe is
/// absent).
async fn read_into<R>(s: &mut Option<R>, buf: &mut [u8]) -> std::io::Result<usize>
where
    R: AsyncReadExt + Unpin,
{
    match s {
        Some(r) => r.read(buf).await,
        None => Ok(0),
    }
}

#[cfg(feature = "codemode")]
fn decode_code_payload(code: &str, lang: Option<&str>) -> Result<Vec<u8>> {
    match lang {
        Some(lang) if lang != "wasm-component" => {
            return Err(Error::InvalidCodePayload {
                reason: format!("unsupported language `{lang}`"),
            });
        }
        Some(_) | None => {}
    }

    let max_encoded_len = DEFAULT_MAX_COMPONENT_BYTES.div_ceil(3) * 4;
    if code.len() > max_encoded_len {
        return Err(Error::InvalidCodePayload {
            reason: format!(
                "encoded payload size {} exceeds limit of {max_encoded_len} bytes",
                code.len()
            ),
        });
    }

    let bytes = general_purpose::STANDARD
        .decode(code)
        .map_err(|e| Error::InvalidCodePayload {
            reason: format!("invalid base64: {e}"),
        })?;

    if bytes.len() > DEFAULT_MAX_COMPONENT_BYTES {
        return Err(Error::InvalidCodePayload {
            reason: format!(
                "component payload size {} exceeds limit of {DEFAULT_MAX_COMPONENT_BYTES} bytes",
                bytes.len()
            ),
        });
    }

    Ok(bytes)
}

#[cfg(feature = "codemode")]
fn cancel_code_signals(
    interrupt: &CodeModeInterruptHandle,
    host_cancel: &HostCapabilityCancelState,
    cancel_token: &CancellationToken,
) {
    interrupt.interrupt();
    host_cancel.cancel();
    cancel_token.cancel();
}

struct SubprocessCapMeta<'a> {
    provider_id: &'a str,
    local_name: &'a str,
    exposed_name: &'a str,
}

fn resolve_validated_capability(
    registry: &Arc<RwLock<ProviderRegistry>>,
    capabilities: &CapabilitySet,
    name: &str,
    params: &serde_json::Value,
) -> Result<(Arc<dyn Provider>, String)> {
    let tool_grant = RuntimeCapability::Tool(name.to_owned());
    if !capabilities.permits(&tool_grant) {
        return Err(Error::CapabilityDenied {
            required: format!("tool:{name}"),
        });
    }
    let (provider, local_name) = {
        let reg = registry.read().unwrap_or_else(|p| p.into_inner());
        reg.lookup_provider(name)?
    };
    let detail = provider.describe(&local_name)?;
    validate_schema(&detail.schema, params)?;
    Ok((provider, local_name))
}

#[allow(clippy::too_many_arguments)]
fn prepare_subprocess_capability(
    provider: &dyn Provider,
    meta: SubprocessCapMeta<'_>,
    capabilities: &CapabilitySet,
    workspace: Option<&Workspace>,
    tier: EnforcementTier,
    cwd: Option<&std::path::Path>,
    params: &serde_json::Value,
    implicit_workspace_read: bool,
) -> Result<(ResolvedCommand, SandboxPolicy)> {
    let mut resolved = provider.resolve(meta.local_name, params)?;
    if meta.provider_id == "native" && meta.local_name == "read_file" {
        let raw_path = params
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::CapabilityParse {
                raw: "path".to_owned(),
                reason: "missing or non-string capability param".to_owned(),
            })?;
        let validated = match (workspace, cwd) {
            (Some(ws), Some(cwd_path)) => validate_read_file_path(
                raw_path,
                ws,
                cwd_path,
                capabilities,
                implicit_workspace_read,
            )?,
            _ => {
                let requested = std::path::Path::new(raw_path);
                if !requested.is_absolute() {
                    return Err(Error::WorkspaceRequired);
                }
                let canonical =
                    std::fs::canonicalize(requested).map_err(|e| Error::InvalidParams {
                        reason: format!("invalid read_file path `{raw_path}`: {e}"),
                    })?;
                if !capabilities.permits(&RuntimeCapability::FsRead(canonical.clone())) {
                    return Err(Error::CapabilityDenied {
                        required: format!("fs.read({raw_path})"),
                    });
                }
                canonical
            }
        };
        let validated_str = validated
            .to_str()
            .ok_or_else(|| Error::WorkspaceViolation {
                path: std::path::PathBuf::from(raw_path),
            })?;
        if let Some(arg) = resolved.args.get_mut(1) {
            *arg = validated_str.to_owned();
        } else {
            return Err(Error::CapabilityParse {
                raw: meta.exposed_name.to_owned(),
                reason: "resolved read_file command missing path argument".to_owned(),
            });
        }
    }

    // Running a named tool spawns its single resolved program; `tool:<name>`
    // authorizes that spawn even without the broad `proc.spawn` grant.
    let mut policy = build_sandbox_policy(tier, workspace, capabilities, implicit_workspace_read);
    policy.allow_proc_spawn = true;
    Ok((resolved, policy))
}

enum InProcessGuardOutcome {
    Completed(Result<InProcessOutput>),
    Panicked(String),
    Cancelled(Option<Result<InProcessOutput>>),
    TimedOut(Option<Result<InProcessOutput>>),
    SemaphoreClosed,
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_owned()
    }
}

fn join_error_to_reason(join_err: tokio::task::JoinError) -> String {
    if join_err.is_panic() {
        match join_err.try_into_panic() {
            Ok(payload) => format!(
                "in-process handler panicked: {}",
                panic_message(payload.as_ref())
            ),
            Err(err) => err.to_string(),
        }
    } else {
        join_err.to_string()
    }
}

async fn wait_for_cancel(
    cancel_rx: &mut Option<oneshot::Receiver<()>>,
    cancel_token: &CancellationToken,
) {
    match cancel_rx {
        Some(rx) => {
            tokio::select! {
                _ = rx => {}
                _ = cancel_token.cancelled() => {}
            }
        }
        None => cancel_token.cancelled().await,
    }
}

async fn drain_in_process(
    run: &mut tokio::task::JoinHandle<Result<InProcessOutput>>,
) -> Option<Result<InProcessOutput>> {
    match tokio::time::timeout(DRAIN_GRACE_TIMEOUT, &mut *run).await {
        Ok(Ok(res)) => Some(res),
        Ok(Err(_)) => None,
        Err(_) => {
            run.abort();
            let _ = run.await;
            None
        }
    }
}

async fn execute_in_process_guarded(
    provider: Arc<dyn Provider>,
    local_name: String,
    params: serde_json::Value,
    ctx: InvocationContext,
    semaphore: Arc<tokio::sync::Semaphore>,
    mut cancel_rx: Option<oneshot::Receiver<()>>,
) -> InProcessGuardOutcome {
    let cancel_token = ctx.cancel_token.clone();
    let mut timeout_sleep: Option<Pin<Box<tokio::time::Sleep>>> = ctx
        .deadline
        .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));

    let permit = {
        let permit_fut = semaphore.acquire_owned();
        tokio::pin!(permit_fut);
        tokio::select! {
            biased;

            _ = wait_for_cancel(&mut cancel_rx, &cancel_token) => {
                cancel_token.cancel();
                return InProcessGuardOutcome::Cancelled(None);
            }

            _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
                cancel_token.cancel();
                return InProcessGuardOutcome::TimedOut(None);
            }

            acquired = &mut permit_fut => {
                match acquired {
                    Ok(permit) => permit,
                    Err(_) => return InProcessGuardOutcome::SemaphoreClosed,
                }
            }
        }
    };

    let mut run =
        tokio::spawn(async move { provider.invoke_in_process(&local_name, &params, ctx).await });

    let outcome = tokio::select! {
        biased;

        _ = wait_for_cancel(&mut cancel_rx, &cancel_token) => {
            cancel_token.cancel();
            let drained = drain_in_process(&mut run).await;
            InProcessGuardOutcome::Cancelled(drained)
        }

        _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
            cancel_token.cancel();
            let drained = drain_in_process(&mut run).await;
            InProcessGuardOutcome::TimedOut(drained)
        }

        joined = &mut run => {
            match joined {
                Ok(res) => InProcessGuardOutcome::Completed(res),
                Err(join_err) => InProcessGuardOutcome::Panicked(join_error_to_reason(join_err)),
            }
        }
    };

    drop(permit);
    outcome
}

#[cfg(feature = "codemode")]
fn invoke_code_capability(
    context: &CodeCapabilityContext,
    name: &str,
    params_json: &str,
) -> Result<String> {
    let params: serde_json::Value =
        serde_json::from_str(params_json).map_err(|e| Error::CapabilityParse {
            raw: name.to_owned(),
            reason: format!("invalid params JSON: {e}"),
        })?;

    let (provider, local_name) =
        resolve_validated_capability(&context.registry, &context.capabilities, name, &params)?;

    match provider.trust() {
        ExecutionTrust::SandboxedSubprocess => {
            let (resolved, policy) = prepare_subprocess_capability(
                &*provider,
                SubprocessCapMeta {
                    provider_id: provider.id(),
                    local_name: &local_name,
                    exposed_name: name,
                },
                &context.capabilities,
                Some(&context.workspace),
                context.tier,
                Some(&context.cwd),
                &params,
                context.implicit_workspace_read,
            )?;

            let job_id = context
                .job_id
                .get()
                .cloned()
                .unwrap_or_else(|| JobId("j_unknown".to_owned()));
            #[cfg(target_os = "windows")]
            {
                context.runtime_handle.block_on(run_windows_capability_tree(
                    context, &job_id, resolved, policy,
                ))
            }
            #[cfg(not(target_os = "windows"))]
            {
                let egress_policy = context
                    .egress_policy
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                run_resolved_command_sync(
                    &context.runtime_handle,
                    resolved,
                    &context.workspace,
                    &context.cwd,
                    context.stdout_byte_cap,
                    policy,
                    &context.capabilities,
                    &context.session_id,
                    &job_id,
                    &context.sessions,
                    egress_policy,
                    &context.egress_state,
                    &context.cancel,
                )
            }
        }
        ExecutionTrust::TrustedInProcess => {
            if !context.allow_in_process_providers {
                return Err(Error::CapabilityDenied {
                    required: format!("in_process:{name}"),
                });
            }

            let ctx = InvocationContext {
                workspace: Some(context.workspace.clone()),
                cwd: Some(context.cwd.clone()),
                effective_capabilities: context.capabilities.clone(),
                cancel_token: context.cancel_token.clone(),
                byte_cap: context.stdout_byte_cap,
                deadline: context.deadline,
                emitter: None,
                dry_run: false,
            };

            context
                .runtime_handle
                .block_on(run_in_process_code_capability(
                    provider,
                    local_name,
                    params,
                    ctx,
                    context.in_process_semaphore.clone(),
                ))
        }
    }
}

/// Run a code-mode capability command on Windows as its own process tree under a
/// Job Object (RFC 0007 §3), so cancel and exit end every process of the tree.
#[cfg(all(feature = "codemode", target_os = "windows"))]
async fn run_windows_capability_tree(
    context: &CodeCapabilityContext,
    job_id: &JobId,
    resolved: ResolvedCommand,
    policy: SandboxPolicy,
) -> Result<String> {
    if context.cancel.is_cancelled() {
        return Err(Error::JobSpawn {
            reason: "capability command cancelled".into(),
        });
    }
    let system_root = axp_sandbox::windows::process::windows_system_root()
        .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
    let path_env = axp_sandbox::windows::process::build_windows_system_path(
        &system_root,
        std::env::var("PATH").ok().as_deref(),
    );
    let program = axp_sandbox::windows::process::resolve_windows_program(
        &resolved.program,
        &context.cwd,
        &path_env,
    )
    .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
    let command_line = axp_sandbox::windows::process::build_windows_argv_line(
        &program.to_string_lossy(),
        &resolved.args,
    );
    let mut tree = context
        .engine
        .spawn_windows_tree(
            &context.session_id,
            job_id,
            &context.cwd,
            program,
            command_line,
            &policy,
            context.tier,
            Some(context.workspace.root()),
        )
        .await?;

    let result =
        drive_windows_capability_tree(&mut tree, context.stdout_byte_cap, &context.cancel).await;

    // Every tree ends with no process left (RFC 0007 §3), including processes the
    // command left running after it exited. A tree that stays alive after the
    // first drain is killed again in the background until it is empty.
    let WindowsTree {
        child,
        job,
        profile,
        dev_none_tmp,
    } = tree;
    let drained = job
        .terminate_and_drain_async(STUCK_TREE_RETRY)
        .await
        .unwrap_or(false);
    drop(child);
    if drained {
        if let Some(p) = profile {
            p.release().await;
        }
        drop(dev_none_tmp);
    } else {
        context.runtime_handle.spawn(async move {
            drain_job_until_empty(&job, "code-mode capability").await;
            if let Some(p) = profile {
                p.release().await;
            }
            drop(dev_none_tmp);
        });
    }
    result
}

/// Read a Windows capability tree's stdout up to `stdout_byte_cap` until the
/// command exits, ending the tree through its Job Object on cancel or overflow.
#[cfg(all(feature = "codemode", target_os = "windows"))]
async fn drive_windows_capability_tree(
    tree: &mut WindowsTree,
    stdout_byte_cap: usize,
    cancel: &HostCapabilityCancelState,
) -> Result<String> {
    let mut out = tree.child.stdout.take();
    let mut err = tree.child.stderr.take();
    // The command reads no input: closing stdin gives it end of file.
    drop(tree.child.stdin.take());
    let mut out_done = out.is_none();
    // Stderr is drained and dropped, as the Unix path sends it to the null device.
    let mut err_done = err.is_none();
    let mut bytes = Vec::new();
    let mut buf_out = [0u8; DRAIN_BUF_SIZE];
    let mut buf_err = [0u8; DRAIN_BUF_SIZE];
    let mut killed = false;
    let mut exit = None;
    let mut drain_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut poll_cancel = tokio::time::interval(Duration::from_millis(10));
    let job = std::sync::Arc::clone(&tree.job);
    let wait_fut = tree.child.wait();
    tokio::pin!(wait_fut);

    loop {
        tokio::select! {
            biased;

            _ = poll_cancel.tick(), if !killed => {
                if cancel.is_cancelled() {
                    killed = true;
                    let _ = job.terminate(1);
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }
            }

            _ = sleep_or_pending(&mut drain_sleep), if drain_sleep.is_some() => {
                out_done = true;
                err_done = true;
                drain_sleep = None;
            }

            res = &mut wait_fut, if exit.is_none() => {
                exit = Some(res);
                // The tree ends when its first process exits (RFC 0007 §3). A
                // background process that inherited the pipe would keep it open, so
                // the runtime ends the job now and reads what the pipe still holds.
                let _ = job.terminate(1);
                if drain_sleep.is_none() {
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }
            }

            n = read_windows_pipe(&mut out, &mut buf_out), if !out_done => {
                match n {
                    Ok(0) | Err(_) => out_done = true,
                    Ok(n) => {
                        if bytes.len().saturating_add(n) > stdout_byte_cap {
                            let _ = job.terminate(1);
                            return Err(Error::LogBufferOverflow {
                                cap: stdout_byte_cap,
                            });
                        }
                        bytes.extend_from_slice(&buf_out[..n]);
                    }
                }
            }

            n = read_windows_pipe(&mut err, &mut buf_err), if !err_done => {
                if matches!(n, Ok(0) | Err(_)) {
                    err_done = true;
                }
            }
        }

        if out_done && err_done && (exit.is_some() || killed) {
            break;
        }
    }

    if killed || cancel.is_cancelled() {
        return Err(Error::JobSpawn {
            reason: "capability command cancelled".into(),
        });
    }
    match exit {
        Some(Ok(axp_sandbox::windows::WindowsJobExit::Exited(0))) => {}
        Some(Ok(axp_sandbox::windows::WindowsJobExit::Exited(code))) => {
            return Err(Error::JobSpawn {
                reason: format!("capability command exited with exit code: {code}"),
            });
        }
        Some(Ok(axp_sandbox::windows::WindowsJobExit::CpuTimeLimit)) => {
            return Err(Error::JobSpawn {
                reason: "capability command exceeded its cpu time limit".into(),
            });
        }
        Some(Err(e)) => {
            return Err(Error::JobSpawn {
                reason: e.to_string(),
            });
        }
        None => {
            return Err(Error::JobSpawn {
                reason: "capability command status was not available".into(),
            });
        }
    }

    String::from_utf8(bytes).map_err(|e| Error::JobSpawn {
        reason: format!("capability stdout was not valid UTF-8: {e}"),
    })
}

#[cfg(feature = "codemode")]
async fn run_in_process_code_capability(
    provider: Arc<dyn Provider>,
    local_name: String,
    params: serde_json::Value,
    ctx: InvocationContext,
    semaphore: Arc<tokio::sync::Semaphore>,
) -> Result<String> {
    let stdout_byte_cap = ctx.byte_cap;
    let outcome =
        execute_in_process_guarded(provider, local_name, params, ctx, semaphore, None).await;

    let output = match outcome {
        InProcessGuardOutcome::Completed(res) => res?,
        InProcessGuardOutcome::Panicked(reason) => return Err(Error::ExecutionFailed { reason }),
        InProcessGuardOutcome::Cancelled(_) => {
            return Err(Error::ExecutionFailed {
                reason: "in-process capability cancelled".into(),
            });
        }
        InProcessGuardOutcome::TimedOut(_) => {
            return Err(Error::ExecutionFailed {
                reason: "in-process capability timed out".into(),
            });
        }
        InProcessGuardOutcome::SemaphoreClosed => {
            return Err(Error::ExecutionFailed {
                reason: "in-process concurrency semaphore closed".into(),
            });
        }
    };

    if output.stdout.is_empty() {
        let Some(result) = output.result else {
            return Ok(String::new());
        };
        let json_str = serde_json::to_string(&result).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to serialize in-process capability result: {e}"),
        })?;
        if json_str.len() > stdout_byte_cap {
            return Err(Error::LogBufferOverflow {
                cap: stdout_byte_cap,
            });
        }
        return Ok(json_str);
    }

    if output.stdout.len() > stdout_byte_cap {
        return Err(Error::LogBufferOverflow {
            cap: stdout_byte_cap,
        });
    }

    String::from_utf8(output.stdout.to_vec()).map_err(|e| Error::ExecutionFailed {
        reason: format!("in-process capability stdout was not valid UTF-8: {e}"),
    })
}

#[cfg(all(feature = "codemode", not(target_os = "windows")))]
#[allow(clippy::too_many_arguments)]
fn run_resolved_command_sync(
    runtime_handle: &tokio::runtime::Handle,
    resolved: ResolvedCommand,
    workspace: &Workspace,
    cwd: &std::path::Path,
    stdout_byte_cap: usize,
    policy: SandboxPolicy,
    capabilities: &CapabilitySet,
    session_id: &SessionId,
    job_id: &JobId,
    sessions: &SessionStore,
    egress_policy: EgressPolicy,
    egress_state: &EgressRuntimeState,
    cancel: &HostCapabilityCancelState,
) -> Result<String> {
    runtime_handle.block_on(run_resolved_command(
        resolved,
        workspace,
        cwd,
        stdout_byte_cap,
        policy,
        capabilities,
        session_id,
        job_id,
        sessions,
        egress_policy,
        egress_state,
        cancel,
    ))
}

#[cfg(all(feature = "codemode", not(target_os = "windows")))]
#[allow(clippy::too_many_arguments)]
async fn run_resolved_command(
    resolved: ResolvedCommand,
    workspace: &Workspace,
    cwd: &std::path::Path,
    stdout_byte_cap: usize,
    policy: SandboxPolicy,
    capabilities: &CapabilitySet,
    session_id: &SessionId,
    job_id: &JobId,
    sessions: &SessionStore,
    egress_policy: EgressPolicy,
    egress_state: &EgressRuntimeState,
    cancel: &HostCapabilityCancelState,
) -> Result<String> {
    if cancel.is_cancelled() {
        return Err(Error::JobSpawn {
            reason: "capability command cancelled".into(),
        });
    }

    let mut cmd = tokio::process::Command::new(&resolved.program);
    cmd.args(&resolved.args);
    let spawn_log = match sessions.durable_for(session_id) {
        Some(store) => store.spawn_log(job_id.as_str())?,
        None => None,
    };
    let (mut child, mut pg_guard, prepared_proxy) = spawn_sandboxed_command(
        cmd,
        Some(workspace),
        Some(cwd),
        std::process::Stdio::null(),
        &policy,
        capabilities,
        &egress_policy,
        egress_state,
        spawn_log.as_ref(),
    )?;
    let egress_proxy = prepared_proxy.map(|prep| {
        let resolver = egress_state.resolver();
        EgressProxyHandle::spawn(
            prep.listeners,
            EgressOwner::Job(job_id.clone()),
            session_id.clone(),
            sessions.clone(),
            prep.grants,
            prep.password,
            prep.policy,
            egress_state.clone(),
            resolver,
            Some(prep.fd_guard),
        )
    });

    let result = drive_resolved_command(&mut child, &mut pg_guard, stdout_byte_cap, cancel).await;
    if let Some(proxy) = egress_proxy {
        proxy.shutdown().await;
    }
    result
}

#[cfg(all(feature = "codemode", not(target_os = "windows")))]
async fn drive_resolved_command(
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
    stdout_byte_cap: usize,
    cancel: &HostCapabilityCancelState,
) -> Result<String> {
    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            abort_child_tree(child, pg_guard).await;
            return Err(Error::JobSpawn {
                reason: "capability stdout pipe was not available".into(),
            });
        }
    };

    let mut bytes = Vec::new();
    let mut buf = [0u8; DRAIN_BUF_SIZE];
    let mut stdout_done = false;
    let mut killed = false;
    let mut status = None;
    let mut drain_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut poll_cancel = tokio::time::interval(Duration::from_millis(10));

    loop {
        tokio::select! {
            biased;

            _ = poll_cancel.tick() => {
                if !killed && cancel.is_cancelled() {
                    killed = true;
                    kill_child_tree(child, pg_guard);
                    drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                }

                match child.try_wait() {
                    Ok(Some(es)) => status = Some(es),
                    Ok(None) => {}
                    Err(e) => {
                        abort_child_tree(child, pg_guard).await;
                        return Err(Error::JobSpawn {
                            reason: e.to_string(),
                        });
                    }
                }
            }

            _ = sleep_or_pending(&mut drain_sleep), if drain_sleep.is_some() => {
                stdout_done = true;
                drain_sleep = None;
            }

            n = stdout.read(&mut buf), if !stdout_done => {
                match n {
                    Ok(0) => stdout_done = true,
                    Ok(n) => {
                        if bytes.len().saturating_add(n) > stdout_byte_cap {
                            abort_child_tree(child, pg_guard).await;
                            return Err(Error::LogBufferOverflow {
                                cap: stdout_byte_cap,
                            });
                        }
                        bytes.extend_from_slice(&buf[..n]);
                    }
                    Err(e) => {
                        abort_child_tree(child, pg_guard).await;
                        return Err(Error::JobSpawn {
                            reason: e.to_string(),
                        });
                    }
                }
            }
        }

        if (status.is_some() || killed) && stdout_done {
            break;
        }
    }

    if killed || cancel.is_cancelled() {
        if status.is_none() {
            if !killed {
                kill_child_tree(child, pg_guard);
            }
            let _ = tokio::time::timeout(WAIT_TIMEOUT, child.wait()).await;
        }
        pg_guard.disarm();
        return Err(Error::JobSpawn {
            reason: "capability command cancelled".into(),
        });
    }
    pg_guard.disarm();

    let status = status.ok_or_else(|| Error::JobSpawn {
        reason: "capability command status was not available".into(),
    })?;
    if !status.success() {
        return Err(Error::JobSpawn {
            reason: format!("capability command exited with {status}"),
        });
    }

    String::from_utf8(bytes).map_err(|e| Error::JobSpawn {
        reason: format!("capability stdout was not valid UTF-8: {e}"),
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[allow(dead_code)]
pub(crate) fn cpu_time_limit_error_detail() -> axp_proto::ErrorDetail {
    axp_proto::ErrorDetail {
        kind: axp_proto::ErrorKind::Timeout,
        retryable: false,
        retry_after_ms: None,
        field_path: None,
        details: Some(serde_json::json!({ "reason": "cpu_time_limit" })),
    }
}

/// A process tree that [`JobEngine::spawn_windows_tree`] started. The tree owns
/// its Job Object, its profile when it runs in an AppContainer, and the session's
/// temp directory while it runs.
#[cfg(target_os = "windows")]
pub(crate) struct WindowsTree {
    child: axp_sandbox::windows::process::WindowsChild,
    job: std::sync::Arc<axp_sandbox::windows::WindowsJobObject>,
    profile: Option<std::sync::Arc<windows_profile::SharedProfile>>,
    dev_none_tmp: Option<std::sync::Arc<windows_profile::DevNoneTmp>>,
}

/// Read from an optional Windows pipe. A missing pipe never completes.
#[cfg(target_os = "windows")]
async fn read_windows_pipe(
    pipe: &mut Option<axp_sandbox::windows::process::WindowsPipeReader>,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(p) => p.read(buf).await,
        None => std::future::pending().await,
    }
}

/// Interval between kill attempts on a tree that does not reach zero processes.
#[cfg(target_os = "windows")]
const STUCK_TREE_RETRY: Duration = Duration::from_secs(30);

/// Kill the tree and wait until it holds no process (RFC 0007 §3).
///
/// The first drain waits up to 30 s. A tree that still holds a process is
/// killed again every 30 s, with one log line each time, until it is empty.
#[cfg(target_os = "windows")]
async fn drain_job_until_empty(job: &axp_sandbox::windows::WindowsJobObject, what: &str) {
    loop {
        match job.terminate_and_drain_async(STUCK_TREE_RETRY).await {
            Ok(true) => return,
            Ok(false) => axp_sandbox::windows::log_line(&format!(
                "{what}: processes remain after a kill, the runtime kills again"
            )),
            Err(err) => {
                axp_sandbox::windows::log_line(&format!("{what}: cannot kill the tree: {err}"));
                tokio::time::sleep(STUCK_TREE_RETRY).await;
            }
        }
    }
}

#[cfg(target_os = "windows")]
impl JobEngine {
    fn windows_lpac() -> bool {
        axp_sandbox::windows_probe_mode() == axp_sandbox::WindowsProbeMode::Lpac
    }

    fn audit_windows_partials(
        &self,
        session_id: &SessionId,
        profile: &windows_profile::SharedProfile,
    ) {
        for (idx, partial) in profile.partial_counts.iter().enumerate() {
            if !(partial.skipped_hard_links > 0
                || partial.skipped_reparse_points > 0
                || partial.labelled > 0)
            {
                continue;
            }
            let grant_label = profile
                .grants
                .get(idx)
                .map(|g| match g.access {
                    axp_sandbox::windows::acl::GrantAccess::Read => {
                        format!("fs.read({})", g.path.display())
                    }
                    axp_sandbox::windows::acl::GrantAccess::Write => {
                        format!("fs.write({})", g.path.display())
                    }
                })
                .unwrap_or_else(|| "fs.read".to_owned());
            self.record_session_audit(
                session_id,
                AuditEventKind::GrantAclPartial {
                    grant: grant_label,
                    skipped_hard_links: partial.skipped_hard_links,
                    skipped_reparse_points: partial.skipped_reparse_points,
                    labelled: partial.labelled,
                },
            );
        }
    }

    /// Create the sandbox of a session at `session.open` or `session.delegate`
    /// (RFC 0007 §§2, 5).
    ///
    /// A `process-token` session gets its AppContainer profile and ACL grants.
    /// A `dev-none` session gets its temp directory. Other tiers need nothing.
    /// `ephemeral_workspace` names a directory that the profile removes at
    /// teardown step 4. The function returns `true` when the profile took that
    /// directory. `parent` is the delegating session.
    ///
    /// # Errors
    ///
    /// - [`Error::SessionNotFound`] if the session is unknown or closed.
    /// - `grant_unenforced`, `path_reserved` or a spawn error from the ACL grant.
    pub async fn prepare_windows_session(
        &self,
        session_id: &SessionId,
        ephemeral_workspace: Option<PathBuf>,
        parent: Option<&SessionId>,
    ) -> Result<bool> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| Error::SessionNotFound(session_id.clone()))?;
        let (workspace, caps, tier, is_v0_2) = {
            let s = session.read().unwrap_or_else(|p| p.into_inner());
            (
                s.workspace.clone(),
                s.capabilities.clone(),
                s.tier,
                s.is_v0_2(),
            )
        };
        let mut sandbox = windows_profile::SessionSandbox::default();
        let mut owns_ephemeral = false;
        match tier {
            EnforcementTier::ProcessToken => {
                let policy = build_sandbox_policy(tier, workspace.as_ref(), &caps, !is_v0_2);
                let parent_profile = parent.and_then(|p| {
                    self.sandboxes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(p)
                        .and_then(|s| s.profile.clone())
                });
                owns_ephemeral = ephemeral_workspace.is_some();
                let profile = windows_profile::create_profile(
                    &policy.fs_read,
                    &policy.fs_write,
                    session_id.as_str(),
                    None,
                    ephemeral_workspace,
                    parent_profile,
                    Self::windows_lpac(),
                )
                .await?;
                if self.sessions.durable_for(session_id).is_some() {
                    profile.set_keep_on_drop(true);
                }
                self.audit_windows_partials(session_id, &profile);
                sandbox.profile = Some(profile);
            }
            EnforcementTier::DevNone => {
                let id = session_id.clone();
                let tmp =
                    tokio::task::spawn_blocking(move || windows_profile::DevNoneTmp::create(&id))
                        .await
                        .map_err(|e| Error::JobSpawn {
                            reason: format!("temp directory task error: {e}"),
                        })??;
                sandbox.tmp = Some(Arc::new(tmp));
            }
            _ => return Ok(false),
        }
        if !self.is_session_open(session_id) {
            if let Some(profile) = sandbox.profile.take() {
                profile.release().await;
            }
            return Err(Error::SessionNotFound(session_id.clone()));
        }
        self.sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.clone(), sandbox);
        Ok(owns_ephemeral)
    }

    /// The per-session sandbox table that terminals share.
    pub(crate) fn windows_sandboxes(&self) -> super::windows_profile::SessionSandboxes {
        Arc::clone(&self.sandboxes)
    }

    /// Drop the sandbox of a closed session. Trees that still run keep the
    /// profile alive, and the last one to end tears it down.
    pub fn release_windows_session(&self, session_id: &SessionId) {
        let removed = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
        let Some(sandbox) = removed else {
            return;
        };
        if let Some(profile) = sandbox.profile {
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(profile.release());
                }
                Err(_) => {
                    profile.set_keep_on_drop(false);
                    drop(profile);
                }
            }
        }
    }

    /// Start `program` as a new process tree under its own Job Object (RFC 0007 §3).
    ///
    /// A `process-token` tree runs in the session's AppContainer profile, or in a
    /// profile of its own when its fs set differs from the session's. A `dev-none`
    /// tree runs with the session's temp directory. Every tier gets the Job Object,
    /// so cancel and exit can end every process of the tree.
    ///
    /// # Errors
    ///
    /// A Job Object, profile or spawn error, mapped to the `proc.spawn` grant.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn spawn_windows_tree(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        cwd: &std::path::Path,
        program: PathBuf,
        command_line: String,
        policy: &SandboxPolicy,
        tier: EnforcementTier,
        workspace_root: Option<&std::path::Path>,
    ) -> Result<WindowsTree> {
        let limits = axp_sandbox::windows::WindowsJobLimits::from_policy(policy);
        let job_obj = std::sync::Arc::new(
            axp_sandbox::windows::WindowsJobObject::create(&limits)
                .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?,
        );

        // The session holds the sandbox. A session opened without
        // `prepare_windows_session` gets it here.
        let mut sandbox = self.windows_sandbox_of(session_id)?;
        if sandbox.is_none()
            && matches!(
                tier,
                EnforcementTier::ProcessToken | EnforcementTier::DevNone
            )
        {
            self.prepare_windows_session(session_id, None, None).await?;
            sandbox = self.windows_sandbox_of(session_id)?;
        }
        let (session_profile, dev_none_tmp) = sandbox.unwrap_or((None, None));

        // A tree whose fs set differs from the session's gets a profile of its own.
        let mut profile: Option<std::sync::Arc<windows_profile::SharedProfile>> = None;
        if tier == EnforcementTier::ProcessToken {
            let session_profile = session_profile.ok_or_else(|| Error::JobSpawn {
                reason: "the session has no AppContainer profile".to_owned(),
            })?;
            let key = windows_profile::FsKey::new(&policy.fs_read, &policy.fs_write);
            if key == session_profile.fs_key {
                profile = Some(session_profile);
            } else {
                let job_profile = windows_profile::create_profile(
                    &policy.fs_read,
                    &policy.fs_write,
                    session_id.as_str(),
                    Some(job_id.0.as_str()),
                    None,
                    Some(session_profile),
                    Self::windows_lpac(),
                )
                .await?;
                self.audit_windows_partials(session_id, &job_profile);
                profile = Some(job_profile);
            }
        }

        let system_root = axp_sandbox::windows::process::windows_system_root()
            .map_err(|e| map_windows_sandbox_error("proc.spawn", e))?;
        let system_path = axp_sandbox::windows::process::build_windows_system_path(
            &system_root,
            std::env::var("PATH").ok().as_deref(),
        );
        let temp_dir = match (&profile, &dev_none_tmp) {
            (Some(p), _) => p.temp_dir.clone(),
            (None, Some(t)) => t.path().to_string_lossy().into_owned(),
            (None, None) => std::env::temp_dir().to_string_lossy().into_owned(),
        };
        let home = workspace_root.map(|root| {
            axp_sandbox::windows::process::strip_verbatim_drive_prefix(root)
                .to_string_lossy()
                .into_owned()
        });
        let env = axp_sandbox::windows::process::with_windows_tree_defaults(
            Vec::new(),
            home.as_deref(),
            &axp_sandbox::windows::process::host_windows_env_values(),
            "dumb",
        );
        let env_block = axp_sandbox::windows::process::build_windows_env_block(
            &env,
            &system_root,
            &temp_dir,
            &system_path,
        );
        let spec = axp_sandbox::windows::process::WindowsCommandSpec {
            application_name: program,
            command_line,
            current_dir: Some(cwd.to_path_buf()),
            env_block,
            job: std::sync::Arc::clone(&job_obj),
            app_container: profile.as_ref().map(|p| p.launch.clone()),
            allow_proc_spawn: limits.allow_proc_spawn,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        };
        match axp_sandbox::windows::process::spawn_windows_process(spec) {
            Ok(child) => Ok(WindowsTree {
                child,
                job: job_obj,
                profile,
                dev_none_tmp,
            }),
            Err(err) => {
                if let Some(p) = profile {
                    p.release().await;
                }
                Err(map_windows_sandbox_error("proc.spawn", err))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_windows_process_job(
        &self,
        req: &JobStartRequest,
        cwd: PathBuf,
        program: PathBuf,
        command_line: String,
        policy: SandboxPolicy,
        tier: EnforcementTier,
        workspace_root: Option<PathBuf>,
    ) -> Result<JobId> {
        let session_id = req.session_id.clone();
        let admission = self.admit(req, &cwd, None)?;
        let job_id = admission.id.clone();
        let WindowsTree {
            child: mut spawned,
            job: job_obj,
            profile,
            dev_none_tmp,
        } = self
            .spawn_windows_tree(
                &session_id,
                &job_id,
                &cwd,
                program,
                command_line,
                &policy,
                tier,
                workspace_root.as_deref(),
            )
            .await?;

        let (task, cancel_rx) = match self.register_running_job(&admission, req, cwd, None) {
            Ok(registered) => registered,
            Err(err) => {
                let _ = job_obj.terminate(1);
                if let Some(p) = profile {
                    let job = std::sync::Arc::clone(&job_obj);
                    tokio::spawn(async move {
                        drain_job_until_empty(&job, "job that failed to register").await;
                        p.release().await;
                    });
                }
                return Err(err);
            }
        };
        admission.keep();
        let id = task.job_id.clone();
        let job_id_for_finish = task.job_id.clone();
        let job_handle = task.handle;
        let engine = self.clone();
        let job_timeout = self.job_timeout;

        let stdout = spawned.stdout.take();
        let stderr = spawned.stderr.take();
        // The tree reads no input: closing stdin gives it end of file.
        drop(spawned.stdin.take());

        tokio::spawn(async move {
            let mut out = stdout;
            let mut err = stderr;
            let mut out_done = out.is_none();
            let mut err_done = err.is_none();
            let mut cancelled = false;
            let mut timed_out = false;
            let mut overflowed = false;
            let mut exit: Option<
                std::result::Result<
                    axp_sandbox::windows::WindowsJobExit,
                    axp_sandbox::WindowsSandboxError,
                >,
            > = None;
            let mut drain_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut timeout_sleep: Option<Pin<Box<tokio::time::Sleep>>> =
                job_timeout.map(|d| Box::pin(tokio::time::sleep(d)));
            let mut cancel_rx = cancel_rx;
            let mut buf_out = [0u8; DRAIN_BUF_SIZE];
            let mut buf_err = [0u8; DRAIN_BUF_SIZE];
            {
                let wait_fut = spawned.wait();
                tokio::pin!(wait_fut);
                loop {
                    tokio::select! {
                        biased;

                        _ = (&mut cancel_rx), if !cancelled => {
                            cancelled = true;
                            timeout_sleep = None;
                            let _ = job_obj.terminate(1);
                            drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                        }

                        _ = sleep_or_pending(&mut timeout_sleep), if timeout_sleep.is_some() => {
                            timed_out = true;
                            timeout_sleep = None;
                            let _ = job_obj.terminate(1);
                            drain_sleep = Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                        }

                        _ = sleep_or_pending(&mut drain_sleep), if drain_sleep.is_some() => {
                            out_done = true;
                            err_done = true;
                            drain_sleep = None;
                        }

                        res = &mut wait_fut, if exit.is_none() => {
                            exit = Some(res);
                            timeout_sleep = None;
                            // The tree ends when its first process exits (RFC 0007 §3).
                            // A background process that inherited a pipe would keep
                            // it open, so the runtime ends the job now and reads what
                            // the pipes still hold for the grace period.
                            let _ = job_obj.terminate(1);
                            if drain_sleep.is_none() {
                                drain_sleep =
                                    Some(Box::pin(tokio::time::sleep(DRAIN_GRACE_TIMEOUT)));
                            }
                        }

                        n = read_windows_pipe(&mut out, &mut buf_out), if !out_done => {
                            match n {
                                Ok(0) | Err(_) => out_done = true,
                                Ok(n) => {
                                    if engine
                                        .push_log(
                                            &job_handle,
                                            LogStream::Stdout,
                                            Bytes::copy_from_slice(&buf_out[..n]),
                                        )
                                        .is_err()
                                    {
                                        overflowed = true;
                                        let _ = job_obj.terminate(1);
                                        out_done = true;
                                        err_done = true;
                                        drain_sleep = None;
                                        timeout_sleep = None;
                                    }
                                }
                            }
                        }

                        n = read_windows_pipe(&mut err, &mut buf_err), if !err_done => {
                            match n {
                                Ok(0) | Err(_) => err_done = true,
                                Ok(n) => {
                                    if engine
                                        .push_log(
                                            &job_handle,
                                            LogStream::Stderr,
                                            Bytes::copy_from_slice(&buf_err[..n]),
                                        )
                                        .is_err()
                                    {
                                        overflowed = true;
                                        let _ = job_obj.terminate(1);
                                        out_done = true;
                                        err_done = true;
                                        drain_sleep = None;
                                        timeout_sleep = None;
                                    }
                                }
                            }
                        }
                    }
                    if out_done && err_done && exit.is_some() {
                        break;
                    }
                }
            }
            drop(out);
            drop(err);

            // Record memory-limit events from the Job Object in the job log.
            for event in job_obj.memory_events() {
                let _ = engine.push_log(
                    &job_handle,
                    LogStream::Stderr,
                    Bytes::from(format!("axp: {event}\n")),
                );
            }

            // Every tree ends with no process left (RFC 0007 §3). A first drain
            // sets the status. A tree that stays alive is killed again below.
            let drained = job_obj
                .terminate_and_drain_async(STUCK_TREE_RETRY)
                .await
                .unwrap_or(false);

            let final_status = if overflowed {
                JobStatus::Failed {
                    reason: "log buffer overflow".to_owned(),
                    detail: None,
                }
            } else if timed_out {
                JobStatus::Failed {
                    reason: "job timed out".to_owned(),
                    detail: Some(axp_proto::ErrorDetail {
                        kind: axp_proto::ErrorKind::Timeout,
                        retryable: true,
                        retry_after_ms: None,
                        field_path: None,
                        details: None,
                    }),
                }
            } else if cancelled {
                JobStatus::Killed
            } else if job_obj.cpu_limit_hit() {
                JobStatus::Failed {
                    reason: "cpu time limit exceeded".to_owned(),
                    detail: Some(cpu_time_limit_error_detail()),
                }
            } else {
                match exit {
                    Some(Ok(axp_sandbox::windows::WindowsJobExit::CpuTimeLimit)) => {
                        JobStatus::Failed {
                            reason: "cpu time limit exceeded".to_owned(),
                            detail: Some(cpu_time_limit_error_detail()),
                        }
                    }
                    Some(Ok(axp_sandbox::windows::WindowsJobExit::Exited(code))) => {
                        JobStatus::Exited { code }
                    }
                    Some(Err(err)) => JobStatus::Failed {
                        reason: err.to_string(),
                        detail: Some(axp_proto::ErrorDetail {
                            kind: axp_proto::ErrorKind::Internal,
                            retryable: false,
                            retry_after_ms: None,
                            field_path: None,
                            details: None,
                        }),
                    },
                    None => JobStatus::Failed {
                        reason: "the process status was not available".to_owned(),
                        detail: None,
                    },
                }
            };
            drop(spawned);
            engine.finish_job(job_id_for_finish, session_id, job_handle, final_status);

            if !drained {
                drain_job_until_empty(&job_obj, "job").await;
            }
            if let Some(p) = profile {
                p.release().await;
            }
            drop(dev_none_tmp);
        });

        Ok(id)
    }

    fn windows_sandbox_of(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<windows_profile::HeldSandbox>> {
        windows_profile::held_sandbox(&self.sandboxes, session_id)
    }

    /// Take over the session profiles that the startup sweep kept for
    /// restored durable sessions (RFC 0007 §5). A parent's profile is taken
    /// over before its children's, which hold it. A profile that fails its
    /// checks fails every later tree of its session.
    pub(crate) async fn adopt_restored_windows_sessions(
        &self,
        restored: Vec<axp_sandbox::windows::RestoredSessionProfile>,
    ) {
        let depth = |sid: &SessionId| {
            let mut depth = 0usize;
            let mut current = sid.clone();
            while let Some(parent) = self.sessions.get(&current).and_then(|s| {
                s.read()
                    .unwrap_or_else(|p| p.into_inner())
                    .parent_session_id
                    .clone()
            }) {
                depth += 1;
                current = parent;
            }
            depth
        };
        let mut restored: Vec<_> = restored
            .into_iter()
            .map(|r| (depth(&SessionId(r.session_id.clone())), r))
            .collect();
        restored.sort_by_key(|(d, _)| *d);

        for (_, profile) in restored {
            let session_id = SessionId(profile.session_id.clone());
            let journal = match windows_profile::shared_journal() {
                Ok(j) => j,
                Err(err) => {
                    axp_sandbox::windows::log_line(&format!(
                        "cannot take over the profile of session `{}`: {err}",
                        session_id.as_str()
                    ));
                    continue;
                }
            };
            let handle = tokio::task::spawn_blocking(move || {
                axp_sandbox::windows::WindowsProfileHandle::restore(journal, profile)
            })
            .await;
            let handle = match handle {
                Ok(Ok(handle)) => handle,
                Ok(Err(err)) => {
                    axp_sandbox::windows::log_line(&format!(
                        "the restored profile of session `{}` failed its checks: {err}",
                        session_id.as_str()
                    ));
                    self.sandboxes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(
                            session_id,
                            windows_profile::SessionSandbox {
                                restore_failure: Some(windows_profile::RestoreFailure::new(&err)),
                                ..windows_profile::SessionSandbox::default()
                            },
                        );
                    continue;
                }
                Err(err) => {
                    axp_sandbox::windows::log_line(&format!(
                        "cannot take over the profile of session `{}`: {err}",
                        session_id.as_str()
                    ));
                    continue;
                }
            };
            let Some(session) = self.sessions.get(&session_id) else {
                // The session ended meanwhile: its profile goes too.
                windows_profile::SharedProfile::restored(handle, &[], &[], None, false)
                    .release()
                    .await;
                continue;
            };
            let (workspace, caps, tier, is_v0_2, parent) = {
                let s = session.read().unwrap_or_else(|p| p.into_inner());
                (
                    s.workspace.clone(),
                    s.capabilities.clone(),
                    s.tier,
                    s.is_v0_2(),
                    s.parent_session_id.clone(),
                )
            };
            let policy = build_sandbox_policy(tier, workspace.as_ref(), &caps, !is_v0_2);
            let parent_profile = parent.and_then(|p| {
                self.sandboxes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&p)
                    .and_then(|s| s.profile.clone())
            });
            let shared = windows_profile::SharedProfile::restored(
                handle,
                &policy.fs_read,
                &policy.fs_write,
                parent_profile,
                Self::windows_lpac(),
            );
            self.sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    session_id,
                    windows_profile::SessionSandbox {
                        profile: Some(shared),
                        ..windows_profile::SessionSandbox::default()
                    },
                );
        }
    }
}

/// Map a [`axp_sandbox::WindowsSandboxError`] to the corresponding AXP [`Error`].
#[allow(dead_code)]
pub(crate) fn map_windows_sandbox_error(
    grant: &str,
    err: axp_sandbox::WindowsSandboxError,
) -> Error {
    match err {
        axp_sandbox::WindowsSandboxError::GrantUnenforced {
            cause,
            path,
            message,
        } => Error::GrantUnenforced {
            grant: grant.to_owned(),
            cause: Some(cause.to_string()),
            path: path.map(|p| p.display().to_string()),
            message,
        },
        axp_sandbox::WindowsSandboxError::PathReserved { path } => Error::PathReserved {
            path: path.display().to_string(),
        },
        axp_sandbox::WindowsSandboxError::BatchProgram { program } => {
            Error::BatchProgram { program }
        }
        axp_sandbox::WindowsSandboxError::CommandMultiline => Error::CommandMultiline,
        axp_sandbox::WindowsSandboxError::CommandTooLong { len, max } => {
            Error::CommandTooLong { len, max }
        }
        axp_sandbox::WindowsSandboxError::ProgramNotFound { program } => {
            Error::ProgramNotFound { program }
        }
        axp_sandbox::WindowsSandboxError::Unavailable { tier, reason } => {
            Error::SandboxUnavailable {
                source: axp_sandbox::SandboxError::Unavailable { tier, reason },
            }
        }
        axp_sandbox::WindowsSandboxError::InvalidPolicy { reason } => Error::JobSpawn { reason },
        axp_sandbox::WindowsSandboxError::Apply { reason } => Error::JobSpawn { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use axp_proto::{Capability, EnforcementTier, SessionId};

    use crate::{capability::CapabilitySet, session::SessionStore, workspace::Workspace};

    /// A test harness bundling the stores, an engine, and the workspace tempdir
    /// (kept alive for the test's duration).
    struct Harness {
        engine: JobEngine,
        session_id: SessionId,
        _dir: tempfile::TempDir,
    }

    fn fresh_token() -> crate::CapToken {
        crate::CapToken::generate().expect("entropy")
    }

    /// Build a harness: a session over a fresh tempdir workspace with the given
    /// capabilities, plus a job store and engine.
    fn harness_with(caps: CapabilitySet) -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_test".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
            )
            .expect("open session");
        let jobs = JobStore::new();
        let engine = JobEngine::new(
            sessions,
            jobs,
            std::sync::Arc::new(std::sync::RwLock::new(crate::ProviderRegistry::new())),
        );
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    /// A harness whose session holds the `proc.spawn` capability.
    fn harness() -> Harness {
        harness_with(CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]))
    }

    fn command_req(session_id: &SessionId, command: &str) -> JobStartRequest {
        JobStartRequest {
            session_id: session_id.clone(),
            // The engine never reads `cap_token` (authentication is enforced at
            // the transport layer); a placeholder keeps these unit tests focused
            // on engine behavior.
            cap_token: "ct_test".into(),
            payload: JobPayload::Command {
                command: command.into(),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        }
    }

    #[cfg(feature = "codemode")]
    const NOOP_COMPONENT: &str = r#"
        (component
          (core module $m
            (func (export "run")))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    #[cfg(feature = "codemode")]
    const LOOP_COMPONENT: &str = r#"
        (component
          (core module $m
            (func $run (export "run")
              (loop $again
                br $again)))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    #[cfg(feature = "codemode")]
    fn wat_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                _ => out.push(ch),
            }
        }
        out
    }

    #[cfg(feature = "codemode")]
    fn capability_invoke_component(name: &str, params_json: &str) -> String {
        let escaped_name = wat_escape(name);
        let escaped_params = wat_escape(params_json);
        format!(
            r#"
        (component
          (import "axp:capability/invoke"
            (func $invoke (param "name" string) (param "params-json" string) (result string)))
          (core module $memory
            (memory (export "memory") 1)
            (global $next (mut i32) (i32.const 512))
            (data (i32.const 32) "{escaped_name}")
            (data (i32.const 64) "{escaped_params}")
            (func (export "cabi_realloc")
              (param i32 i32 i32 i32)
              (result i32)
              (local $ptr i32)
              global.get $next
              local.set $ptr
              global.get $next
              local.get 3
              i32.add
              global.set $next
              local.get $ptr))
          (core instance $memory-instance (instantiate $memory))
          (alias core export $memory-instance "memory" (core memory $memory-export))
          (alias core export $memory-instance "cabi_realloc" (core func $realloc))
          (core func $invoke-lowered
            (canon lower
              (func $invoke)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8))
          (core instance $imports
            (export "axp:capability/invoke" (func $invoke-lowered)))
          (core instance $env
            (export "memory" (memory $memory-export)))
          (core module $m
            (import "" "axp:capability/invoke"
              (func $invoke-core (param i32 i32 i32 i32 i32)))
            (import "env" "memory" (memory 1))
            (func (export "run") (result i32)
              i32.const 32
              i32.const {name_len}
              i32.const 64
              i32.const {params_len}
              i32.const 0
              call $invoke-core
              i32.const 0))
          (core instance $i
            (instantiate $m
              (with "" (instance $imports))
              (with "env" (instance $env))))
          (alias core export $i "run" (core func $run))
          (func (export "run")
            (result string)
            (canon lift
              (core func $run)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8)))
    "#,
            name_len = name.len(),
            params_len = params_json.len(),
        )
    }

    fn code_req(session_id: &SessionId, code: String, lang: Option<String>) -> JobStartRequest {
        JobStartRequest {
            session_id: session_id.clone(),
            cap_token: "ct_test".into(),
            payload: JobPayload::Code { code, lang },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        }
    }

    /// Poll a job's status until it reaches a terminal state, with a bounded
    /// timeout so a hung test fails rather than wedging.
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

    /// Concatenate all log bytes for a given stream of a job.
    fn collected_bytes(engine: &JobEngine, id: &JobId, stream: LogStream) -> Vec<u8> {
        let handle = engine.jobs().get(id).expect("job present");
        let job = handle.read().unwrap();
        let mut out = Vec::new();
        let replay = job.replay_log.replay_from(0);
        for ev in &replay {
            if ev.stream == stream {
                out.extend_from_slice(&ev.data);
            }
        }
        out
    }

    #[tokio::test]
    async fn command_echo_captures_stdout() {
        let h = harness();
        let req = command_req(&h.session_id, "echo hello");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        assert!(
            out.windows(5).any(|w| w == b"hello"),
            "stdout must contain `hello`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn command_writes_stderr() {
        let h = harness();
        let req = command_req(&h.session_id, "echo oops 1>&2");
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;
        let err = collected_bytes(&h.engine, &id, LogStream::Stderr);
        assert!(
            err.windows(4).any(|w| w == b"oops"),
            "stderr must contain `oops`, got {:?}",
            String::from_utf8_lossy(&err)
        );
    }

    #[tokio::test]
    async fn command_nonzero_exit() {
        let h = harness();
        let req = command_req(&h.session_id, "exit 3");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 3 });
    }

    #[tokio::test]
    async fn command_denied_without_proc_spawn() {
        let h = harness_with(CapabilitySet::default());
        let req = command_req(&h.session_id, "echo nope");
        let result = h.engine.start(&req).await;
        match result {
            Err(Error::CapabilityDenied { required }) => {
                assert_eq!(required, "proc.spawn");
            }
            other => panic!("expected CapabilityDenied, got {other:?}"),
        }
        // No job must have been created.
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job should exist after a denied start"
        );
    }

    #[tokio::test]
    async fn command_cwd_outside_workspace() {
        let h = harness();
        let mut req = command_req(&h.session_id, "echo hi");
        req.cwd = Some("/etc".into());
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::WorkspaceViolation { .. })),
            "expected WorkspaceViolation, got {result:?}"
        );
    }

    #[cfg(not(feature = "codemode"))]
    #[tokio::test]
    async fn code_payload_returns_not_implemented_without_codemode_feature() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(&h.session_id, "unused".into(), None);
        let result = h.engine.start(&req).await;
        assert!(
            matches!(
                result,
                Err(Error::NotImplemented(
                    "code mode requires the `codemode` feature"
                ))
            ),
            "expected NotImplemented, got {result:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job should exist when codemode is disabled"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_runs_without_proc_spawn() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode(wat::parse_str(NOOP_COMPONENT).expect("valid wat")),
            None,
        );
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_invalid_base64_is_rejected_without_job() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(&h.session_id, "not base64!".into(), None);
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::InvalidCodePayload { .. })),
            "expected InvalidCodePayload, got {result:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job should exist after invalid code payload"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_exceeding_max_component_bytes_rejected_without_job() {
        let h = harness_with(CapabilitySet::default());
        let oversized = vec![0u8; DEFAULT_MAX_COMPONENT_BYTES + 1];
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode(oversized),
            None,
        );
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::InvalidCodePayload { .. })),
            "expected InvalidCodePayload for oversized decoded payload, got {result:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job should exist after oversized decoded code payload"
        );

        let max_encoded_len = DEFAULT_MAX_COMPONENT_BYTES.div_ceil(3) * 4;
        let req_encoded = code_req(&h.session_id, "A".repeat(max_encoded_len + 1), None);
        let result_encoded = h.engine.start(&req_encoded).await;
        assert!(
            matches!(result_encoded, Err(Error::InvalidCodePayload { .. })),
            "expected InvalidCodePayload for oversized base64 payload, got {result_encoded:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job should exist after oversized base64 code payload"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_unknown_lang_is_rejected() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode(wat::parse_str(NOOP_COMPONENT).expect("valid wat")),
            Some("python".into()),
        );
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::InvalidCodePayload { .. })),
            "expected InvalidCodePayload, got {result:?}"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_runner_failure_marks_failed() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode("not a component"),
            Some("wasm-component".into()),
        );
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { .. }),
            "expected Failed, got {status:?}"
        );
        let err = collected_bytes(&h.engine, &id, LogStream::Stderr);
        assert!(!err.is_empty(), "stderr should contain the runner error");
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_cancel_loop_marks_killed() {
        let h = harness_with(CapabilitySet::default());
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode(wat::parse_str(LOOP_COMPONENT).expect("valid wat")),
            Some("wasm-component".into()),
        );
        let id = h.engine.start(&req).await.expect("start");
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };

        let resp = h.engine.cancel(&cancel_req).expect("cancel");
        assert!(
            resp.ok,
            "cancel should return ok=true for a running code job"
        );
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Killed);
    }

    // ── capability invocation ────────────────────────────────────────────────

    /// Build a harness whose registry contains a single host-independent
    /// capability `say_hi` (program `echo`, fixed literal arg `hi`), and whose
    /// session is opened with `caps` over a fresh tempdir at the `DevNone` tier.
    fn capability_harness(caps: CapabilitySet) -> Harness {
        use crate::{CapabilityArg, CapabilityDescriptor, ExecutionSpec, NativeProvider};

        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_cap".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
            )
            .expect("open session");

        let provider = NativeProvider::new(
            "test",
            vec![CapabilityDescriptor {
                name: "say_hi".into(),
                desc: "Print a fixed greeting line for tests".into(),
                signature: "say_hi(): string".into(),
                schema: serde_json::json!({}),
                exec: ExecutionSpec {
                    program: "echo".into(),
                    args_template: vec![CapabilityArg::Literal("hi".into())],
                },
            }],
        )
        .expect("native provider");
        let mut registry = crate::ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");

        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            std::sync::Arc::new(std::sync::RwLock::new(registry)),
        );
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    #[cfg(feature = "codemode")]
    fn sleepy_capability_harness(caps: CapabilitySet) -> Harness {
        use crate::{CapabilityArg, CapabilityDescriptor, ExecutionSpec, NativeProvider};

        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_sleepy_cap".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
            )
            .expect("open session");

        let provider = NativeProvider::new(
            "test",
            vec![CapabilityDescriptor {
                name: "sleepy".into(),
                desc: "Sleep long enough for cancellation tests".into(),
                signature: "sleepy(): string".into(),
                schema: serde_json::json!({}),
                exec: ExecutionSpec {
                    program: "sleep".into(),
                    args_template: vec![CapabilityArg::Literal("30".into())],
                },
            }],
        )
        .expect("native provider");
        let mut registry = crate::ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");

        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            std::sync::Arc::new(std::sync::RwLock::new(registry)),
        );
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    fn capability_req(session_id: &SessionId, name: &str) -> JobStartRequest {
        JobStartRequest {
            session_id: session_id.clone(),
            cap_token: "ct_test".into(),
            payload: JobPayload::Capability {
                name: name.into(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        }
    }

    #[cfg(feature = "codemode")]
    fn capability_code_req(
        session_id: &SessionId,
        name: &str,
        params_json: &str,
    ) -> JobStartRequest {
        let bytes =
            wat::parse_str(capability_invoke_component(name, params_json)).expect("valid wat");
        code_req(
            session_id,
            general_purpose::STANDARD.encode(bytes),
            Some("wasm-component".into()),
        )
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_invokes_registered_capability_with_tool_grant() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "say_hi".into(),
        )]));
        let req = capability_code_req(&h.session_id, "say_hi", "{}");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        assert!(
            out.windows(2).any(|w| w == b"hi"),
            "stdout must contain `hi`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_cancel_inside_host_capability_marks_killed() {
        let h = sleepy_capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "sleepy".into(),
        )]));
        let req = capability_code_req(&h.session_id, "sleepy", "{}");
        let id = h.engine.start(&req).await.expect("start");
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };

        let resp = h.engine.cancel(&cancel_req).expect("cancel");
        assert!(
            resp.ok,
            "cancel should return ok=true for a running code job"
        );
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Killed);
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_capability_missing_grant_fails_job() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "other".into(),
        )]));
        let req = capability_code_req(&h.session_id, "say_hi", "{}");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { .. }),
            "expected Failed without the tool grant, got {status:?}"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_capability_malformed_params_json_fails_job() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "say_hi".into(),
        )]));
        let req = capability_code_req(&h.session_id, "say_hi", "{");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { .. }),
            "expected Failed for malformed params JSON, got {status:?}"
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_capability_unknown_name_fails_job() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "ghost".into(),
        )]));
        let req = capability_code_req(&h.session_id, "ghost", "{}");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { .. }),
            "expected Failed for unknown capability, got {status:?}"
        );
    }

    #[tokio::test]
    async fn capability_invocation_runs_and_captures_stdout() {
        // The `tool:say_hi` grant ALONE (no proc.spawn) must authorize the tool.
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "say_hi".into(),
        )]));
        let req = capability_req(&h.session_id, "say_hi");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        assert!(
            out.windows(2).any(|w| w == b"hi"),
            "stdout must contain `hi`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn capability_without_grant_is_denied() {
        // Session holds only an unrelated tool grant — not `tool:say_hi`.
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "other".into(),
        )]));
        let req = capability_req(&h.session_id, "say_hi");
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::CapabilityDenied { .. })),
            "expected CapabilityDenied without the tool grant, got {result:?}"
        );
    }

    #[tokio::test]
    async fn capability_unknown_name_is_not_found() {
        // Grant passes (`tool:ghost`), but the registry has no such capability.
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "ghost".into(),
        )]));
        let req = capability_req(&h.session_id, "ghost");
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::CapabilityNotFound { .. })),
            "expected CapabilityNotFound for unknown capability, got {result:?}"
        );
    }

    #[tokio::test]
    async fn cancel_running_job_marks_killed() {
        let h = harness();
        let req = command_req(&h.session_id, "sleep 30");
        let id = h.engine.start(&req).await.expect("start");
        // Cancel immediately so the test stays fast.
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };
        let resp = h.engine.cancel(&cancel_req).expect("cancel");
        assert!(resp.ok, "cancel should return ok=true for a running job");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Killed);
    }

    #[tokio::test]
    async fn cancel_kills_grandchild_holding_stdout() {
        let h = harness();
        let req = command_req(&h.session_id, "sleep 30 & wait");
        let id = h.engine.start(&req).await.expect("start");
        // Allow the shell time to spawn the background grandchild holding stdout.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };
        let resp = h.engine.cancel(&cancel_req).expect("cancel");
        assert!(resp.ok, "cancel should return ok=true for a running job");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Killed);
    }

    #[tokio::test]
    async fn command_env_is_sanitized() {
        let h = harness();
        let req = command_req(&h.session_id, "env");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });

        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        let text = String::from_utf8_lossy(&out);
        let lines: Vec<&str> = text.lines().collect();
        let expected_home = format!(
            "HOME={}",
            std::fs::canonicalize(h._dir.path())
                .expect("canonicalize")
                .display()
        );
        assert!(
            lines.contains(&expected_home.as_str()),
            "expected {expected_home} in env:\n{text}"
        );
        assert!(
            lines.contains(&"TERM=dumb"),
            "expected TERM=dumb in env:\n{text}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("CARGO_MANIFEST_DIR=")),
            "CARGO_MANIFEST_DIR leaked into job env:\n{text}"
        );
    }

    #[tokio::test]
    async fn unknown_session_returns_not_found() {
        let h = harness();
        let req = command_req(&SessionId("s_ghost".into()), "echo hi");
        let result = h.engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::SessionNotFound(_))),
            "expected SessionNotFound, got {result:?}"
        );
    }

    #[tokio::test]
    async fn job_level_capability_attenuation_denied() {
        // Session has proc.spawn but NOT the requested fs.read capability.
        let h = harness();
        let mut req = command_req(&h.session_id, "echo hi");
        req.capabilities = vec![Capability("fs.read(/proj)".into())];
        let result = h.engine.start(&req).await;
        match result {
            Err(Error::CapabilityDenied { required }) => {
                assert_eq!(required, "fs.read(/proj)");
            }
            other => panic!("expected CapabilityDenied for job-level cap, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn job_level_attenuation_narrows_command_and_capability_execution() {
        let h = capability_harness(CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::Tool("say_hi".into()),
        ]));

        // Narrowing to only `tool:say_hi` denies `Command` (requires `proc.spawn`).
        let mut cmd_req = command_req(&h.session_id, "echo hi");
        cmd_req.capabilities = vec![Capability("tool:say_hi".into())];
        assert!(matches!(
            h.engine.start(&cmd_req).await,
            Err(Error::CapabilityDenied { ref required }) if required == "proc.spawn"
        ));

        // Narrowing to only `proc.spawn` denies `Capability` (`say_hi` requires `tool:say_hi`).
        let mut cap_req = capability_req(&h.session_id, "say_hi");
        cap_req.capabilities = vec![Capability("proc.spawn".into())];
        assert!(matches!(
            h.engine.start(&cap_req).await,
            Err(Error::CapabilityDenied { ref required }) if required == "tool:say_hi"
        ));
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn job_level_attenuation_narrows_code_capability_context() {
        let h = capability_harness(CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::Tool("say_hi".into()),
        ]));

        // Narrowing to `proc.spawn` strips `tool:say_hi` from `CodeCapabilityContext`.
        let mut denied_req = capability_code_req(&h.session_id, "say_hi", "{}");
        denied_req.capabilities = vec![Capability("proc.spawn".into())];
        let denied_id = h.engine.start(&denied_req).await.expect("start");
        let denied_status = poll_terminal(&h.engine, &denied_id).await;
        assert!(
            matches!(denied_status, JobStatus::Failed { ref reason, .. } if reason.contains("tool:say_hi")),
            "expected Failed(capability denied: requires `tool:say_hi`), got {denied_status:?}"
        );

        // Narrowing to `tool:say_hi` keeps the required tool grant.
        let mut ok_req = capability_code_req(&h.session_id, "say_hi", "{}");
        ok_req.capabilities = vec![Capability("tool:say_hi".into())];
        let ok_id = h.engine.start(&ok_req).await.expect("start");
        let ok_status = poll_terminal(&h.engine, &ok_id).await;
        assert_eq!(ok_status, JobStatus::Exited { code: 0 });
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn capability_with_proc_spawn_only_is_denied_in_start_and_code_mode() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]));

        let cap_req = capability_req(&h.session_id, "say_hi");
        assert!(matches!(
            h.engine.start(&cap_req).await,
            Err(Error::CapabilityDenied { ref required }) if required == "tool:say_hi"
        ));

        let code_req = capability_code_req(&h.session_id, "say_hi", "{}");
        let id = h.engine.start(&code_req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { ref reason, .. } if reason.contains("tool:say_hi")),
            "expected Failed(capability denied: requires `tool:say_hi`), got {status:?}"
        );
    }

    #[test]
    fn job_level_attenuation_narrows_sandbox_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_caps = CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::parse_str("net.connect(example.com)").unwrap(),
            RuntimeCapability::FsRead(std::path::PathBuf::from("/outside/a")),
            RuntimeCapability::FsRead(std::path::PathBuf::from("/outside/b")),
            RuntimeCapability::Tool("read_file".into()),
        ]);
        let session_id = SessionId("s_attenuate".into());
        sessions
            .open(
                session_id,
                Some(ws.clone()),
                EnforcementTier::DevNone,
                session_caps.clone(),
                fresh_token(),
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );

        let effective = engine
            .validate_job_capabilities(
                &[
                    Capability("tool:read_file".into()),
                    Capability("fs.read(/outside/a/sub)".into()),
                ],
                &session_caps,
                Some(&ws),
            )
            .expect("attenuated caps");
        let policy = build_sandbox_policy(EnforcementTier::KernelLsm, Some(&ws), &effective, true);

        assert_eq!(
            policy.fs_read,
            vec![
                ws.root().to_path_buf(),
                std::path::PathBuf::from("/outside/a/sub"),
            ]
        );
        assert!(!policy.allow_proc_spawn);
        assert!(!policy.egress_proxy);
    }

    fn builtin_harness(caps: CapabilitySet) -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_builtin".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::builtin_registry())),
        );
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn read_file_rejects_outside_workspace_without_fs_read_and_allows_with_grant() {
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "top-secret").expect("write secret");
        let secret_canon = std::fs::canonicalize(&secret).expect("canonicalize secret");
        let outside_canon = std::fs::canonicalize(outside.path()).expect("canonicalize outside");

        let h = builtin_harness(CapabilitySet::new(vec![
            RuntimeCapability::Tool("read_file".into()),
            RuntimeCapability::FsRead(outside_canon),
        ]));

        // Attenuate job to `tool:read_file` only -> outside path must be denied.
        let mut denied_req = JobStartRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            payload: JobPayload::Capability {
                name: "read_file".into(),
                params: serde_json::json!({ "path": secret_canon.to_string_lossy() }),
            },
            cwd: None,
            capabilities: vec![Capability("tool:read_file".into())],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        assert!(matches!(
            h.engine.start(&denied_req).await,
            Err(Error::CapabilityDenied { ref required }) if required.starts_with("fs.read(")
        ));

        // Without attenuation (retaining `fs.read`), outside path is permitted.
        denied_req.capabilities.clear();
        let id = h.engine.start(&denied_req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        assert!(
            out.windows(10).any(|w| w == b"top-secret"),
            "stdout must contain `top-secret`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn read_file_injects_double_dash_and_reads_hyphen_prefixed_filename() {
        let h = builtin_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "read_file".into(),
        )]));
        let hyphen_file = h._dir.path().join("-n");
        std::fs::write(&hyphen_file, "hyphen-ok\n").expect("write -n");
        let expected_canon = std::fs::canonicalize(&hyphen_file).expect("canonicalize -n");

        let ws = Workspace::new(h._dir.path()).expect("workspace");
        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("read_file".into())]);
        let params = serde_json::json!({ "path": "-n" });
        let (provider, local_name) =
            resolve_validated_capability(&h.engine.registry, &caps, "read_file", &params)
                .expect("resolve read_file");
        let (resolved, policy) = prepare_subprocess_capability(
            &*provider,
            SubprocessCapMeta {
                provider_id: provider.id(),
                local_name: &local_name,
                exposed_name: "read_file",
            },
            &caps,
            Some(&ws),
            EnforcementTier::DevNone,
            Some(ws.root()),
            &params,
            true,
        )
        .expect("prepare read_file");
        assert_eq!(resolved.program, "cat");
        assert_eq!(
            resolved.args,
            vec![
                "--".to_owned(),
                expected_canon.to_string_lossy().into_owned()
            ]
        );
        assert!(policy.allow_proc_spawn);

        let req = JobStartRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            payload: JobPayload::Capability {
                name: "read_file".into(),
                params: serde_json::json!({ "path": "-n" }),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
        assert_eq!(String::from_utf8_lossy(&out), "hyphen-ok\n");
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_mode_read_file_rejects_outside_workspace_without_fs_read() {
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "top-secret").expect("write secret");
        let secret_canon = std::fs::canonicalize(&secret).expect("canonicalize secret");

        let h = builtin_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "read_file".into(),
        )]));
        let params_json = serde_json::json!({ "path": secret_canon.to_string_lossy() }).to_string();
        let req = capability_code_req(&h.session_id, "read_file", &params_json);
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { ref reason, .. } if reason.contains("fs.read(")),
            "expected Failed(capability denied: requires fs.read), got {status:?}"
        );
    }

    #[tokio::test]
    async fn output_exceeding_log_cap_kills_job_and_marks_failed() {
        // A tiny log cap forces the very first output chunk to overflow.
        let mut h = harness();
        h.engine = h.engine.with_log_byte_cap(8);
        let req = command_req(&h.session_id, "echo this output exceeds eight bytes");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert!(
            matches!(status, JobStatus::Failed { ref reason, .. } if reason.contains("overflow")),
            "expected Failed(log buffer overflow), got {status:?}"
        );
    }

    // ── attach / status ───────────────────────────────────────────────────────

    use axp_proto::{JobAttachRequest, JobStatusProto, JobStatusRequest, LogStreamProto};

    fn attach_req(session_id: &SessionId, job_id: &JobId, from_offset: u64) -> JobAttachRequest {
        JobAttachRequest {
            session_id: session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: job_id.clone(),
            from_offset,
        }
    }

    fn status_req(session_id: &SessionId, job_id: &JobId) -> JobStatusRequest {
        JobStatusRequest {
            session_id: session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: job_id.clone(),
        }
    }

    /// Concatenate the stdout bytes across a slice of collected frames.
    fn stdout_of(frames: &[axp_proto::LogEventFrame]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in frames {
            if f.stream == LogStreamProto::Stdout {
                out.extend_from_slice(&f.data);
            }
        }
        out
    }

    #[tokio::test]
    async fn attach_from_zero_replays_all_after_completion() {
        let h = harness();
        let req = command_req(&h.session_id, "echo alpha");
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;

        let mut stream = h
            .engine
            .attach(&attach_req(&h.session_id, &id, 0))
            .expect("attach");
        let mut frames = Vec::new();
        while let Some(frame) = stream.next().await {
            frames.push(frame);
        }

        // Stream ended (the while loop above only exits on None).
        assert!(!frames.is_empty(), "expected at least one frame");
        // Seqs are contiguous from 0.
        for (i, f) in frames.iter().enumerate() {
            assert_eq!(f.seq, i as u64, "seqs must be contiguous from 0");
        }
        let out = stdout_of(&frames);
        assert!(
            out.windows(5).any(|w| w == b"alpha"),
            "stdout must contain `alpha`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn attach_with_offset_skips_prior() {
        let h = harness();
        // The engine captures RAW chunks, not lines — so to produce several distinct
        // log events we space the writes with brief sleeps, forcing separate reads.
        let req = command_req(
            &h.session_id,
            "echo a; sleep 0.1; echo b; sleep 0.1; echo c",
        );
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;

        // There must be at least 2 events to make offset 1 meaningful.
        let st = h
            .engine
            .status(&status_req(&h.session_id, &id))
            .expect("status");
        assert!(st.seq >= 1, "expected buffered events, got seq={}", st.seq);

        let mut stream = h
            .engine
            .attach(&attach_req(&h.session_id, &id, 1))
            .expect("attach");
        let mut frames = Vec::new();
        while let Some(frame) = stream.next().await {
            frames.push(frame);
        }
        assert!(!frames.is_empty(), "expected frames from offset 1");
        assert_eq!(frames[0].seq, 1, "first delivered frame must have seq == 1");
        assert!(
            frames.iter().all(|f| f.seq >= 1),
            "no frame with seq 0 should be delivered"
        );
    }

    #[tokio::test]
    async fn attach_live_receives_later_output() {
        let h = harness();
        let req = command_req(&h.session_id, "echo one; sleep 0.2; echo two");
        let id = h.engine.start(&req).await.expect("start");

        // Attach immediately (the job is still running) from offset 0.
        let mut stream = h
            .engine
            .attach(&attach_req(&h.session_id, &id, 0))
            .expect("attach");

        // Guard the whole collection: a hang fails the test rather than wedging.
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while let Some(frame) = stream.next().await {
                frames.push(frame);
            }
            frames
        })
        .await
        .expect("collecting live frames must not time out");

        let out = stdout_of(&frames);
        assert!(
            out.windows(3).any(|w| w == b"one"),
            "stdout must contain `one`, got {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            out.windows(3).any(|w| w == b"two"),
            "stdout must contain `two`, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn status_after_exit_reports_exited() {
        let h = harness();
        let req = command_req(&h.session_id, "echo hi");
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;

        let st = h
            .engine
            .status(&status_req(&h.session_id, &id))
            .expect("status");
        assert_eq!(st.status, JobStatusProto::Exited { code: 0 });
        assert!(st.seq >= 1, "expected at least one buffered event");
    }

    #[tokio::test]
    async fn attach_wrong_session_returns_not_found() {
        let h = harness();
        let req = command_req(&h.session_id, "echo hi");
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;

        let other = SessionId("s_other".into());
        let attach = h.engine.attach(&attach_req(&other, &id, 0));
        assert!(
            matches!(attach.as_ref().err(), Some(Error::JobNotFound(_))),
            "expected JobNotFound for wrong-session attach, got {:?}",
            attach.map(|_| "ok")
        );
        let status = h.engine.status(&status_req(&other, &id));
        assert!(
            matches!(status.as_ref().err(), Some(Error::JobNotFound(_))),
            "expected JobNotFound for wrong-session status, got {:?}",
            status.map(|_| "ok")
        );
    }

    #[tokio::test]
    async fn status_unknown_job_returns_not_found() {
        let h = harness();
        let unknown = JobId("j_unknown".into());
        let status = h.engine.status(&status_req(&h.session_id, &unknown));
        assert!(
            matches!(status.as_ref().err(), Some(Error::JobNotFound(_))),
            "expected JobNotFound for unknown job, got {:?}",
            status.map(|_| "ok")
        );
    }

    // ── cancel ownership / session-close / audit ─────────────────────────────

    #[tokio::test]
    async fn cancel_wrong_session_returns_not_found() {
        let h = harness();
        let req = command_req(&h.session_id, "sleep 30");
        let id = h.engine.start(&req).await.expect("start");

        // Use a completely different session id — ownership check must reject it.
        let wrong = SessionId("s_wrong".into());
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: wrong,
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };
        let result = h.engine.cancel(&cancel_req);
        assert!(
            matches!(result, Err(Error::JobNotFound(_))),
            "expected JobNotFound for wrong-session cancel, got {result:?}"
        );

        // Clean up: cancel the real job so the tokio task doesn't linger.
        let real_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };
        let _ = h.engine.cancel(&real_req);
        poll_terminal(&h.engine, &id).await;
    }

    #[tokio::test]
    async fn cancel_finished_job_returns_ok_false() {
        let h = harness();
        let req = command_req(&h.session_id, "echo hi");
        let id = h.engine.start(&req).await.expect("start");
        poll_terminal(&h.engine, &id).await;

        // Job is finished — cancel should return ok=false (owned but already done).
        let cancel_req = axp_proto::JobCancelRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            job_id: id.clone(),
        };
        let resp = h
            .engine
            .cancel(&cancel_req)
            .expect("cancel of finished job");
        assert!(!resp.ok, "cancel of a finished job should return ok=false");
    }

    #[tokio::test]
    async fn cancel_for_session_kills_all_running() {
        let h = harness();
        // Start 3 long-running jobs.
        let id1 = h
            .engine
            .start(&command_req(&h.session_id, "sleep 30"))
            .await
            .expect("start 1");
        let id2 = h
            .engine
            .start(&command_req(&h.session_id, "sleep 30"))
            .await
            .expect("start 2");
        let id3 = h
            .engine
            .start(&command_req(&h.session_id, "sleep 30"))
            .await
            .expect("start 3");

        let n = h.engine.cancel_for_session(&h.session_id);
        assert_eq!(n, 3, "cancel_for_session must signal all 3 running jobs");

        // All three must reach a terminal Killed state.
        let s1 = poll_terminal(&h.engine, &id1).await;
        let s2 = poll_terminal(&h.engine, &id2).await;
        let s3 = poll_terminal(&h.engine, &id3).await;
        assert_eq!(s1, JobStatus::Killed, "job 1 should be Killed");
        assert_eq!(s2, JobStatus::Killed, "job 2 should be Killed");
        assert_eq!(s3, JobStatus::Killed, "job 3 should be Killed");
    }

    #[tokio::test]
    async fn cancel_all_kills_running_jobs_across_sessions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let s1 = SessionId("s_all_1".into());
        let s2 = SessionId("s_all_2".into());
        let caps = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);
        sessions
            .open(
                s1.clone(),
                Some(ws.clone()),
                EnforcementTier::DevNone,
                caps.clone(),
                fresh_token(),
            )
            .expect("open s1");
        sessions
            .open(
                s2.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
            )
            .expect("open s2");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            std::sync::Arc::new(std::sync::RwLock::new(crate::ProviderRegistry::new())),
        );

        let j1 = engine
            .start(&command_req(&s1, "sleep 30"))
            .await
            .expect("start s1 job");
        let j2 = engine
            .start(&command_req(&s2, "sleep 30"))
            .await
            .expect("start s2 job");

        let cancelled = engine.cancel_all();
        assert_eq!(cancelled, 2, "cancel_all must signal both running jobs");
        assert_eq!(engine.cancel_all(), 0, "second cancel_all must be a no-op");

        assert_eq!(poll_terminal(&engine, &j1).await, JobStatus::Killed);
        assert_eq!(poll_terminal(&engine, &j2).await, JobStatus::Killed);
    }

    #[tokio::test]
    async fn audit_records_job_started_and_finished() {
        use crate::session::AuditEventKind;

        // Build the stores and engine manually so we retain a SessionStore handle
        // to read audit events after the run (the Harness helper doesn't expose it).
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_audit".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open session");
        let jobs = JobStore::new();
        let engine = JobEngine::new(
            sessions.clone(),
            jobs,
            std::sync::Arc::new(std::sync::RwLock::new(crate::ProviderRegistry::new())),
        );

        let req = command_req(&session_id, "echo hi");
        let id = engine.start(&req).await.expect("start");
        poll_terminal(&engine, &id).await;

        // Read the session's audit log via the SessionStore we retained.
        let session_arc = sessions.get(&session_id).expect("session must exist");
        let session = session_arc.read().unwrap_or_else(|p| p.into_inner());
        let events = session.audit_events();

        // There must be a JobStarted event for this job id.
        let started = events
            .iter()
            .any(|e| matches!(&e.kind, AuditEventKind::JobStarted { job_id } if job_id == &id));
        assert!(started, "expected a JobStarted audit event for {id:?}");

        // There must be a JobFinished event for this job id with Exited { code: 0 }.
        let finished = events.iter().any(|e| {
            matches!(&e.kind, AuditEventKind::JobFinished { job_id, status }
                if job_id == &id && *status == JobStatusProto::Exited { code: 0 })
        });
        assert!(
            finished,
            "expected a JobFinished(Exited{{code:0}}) audit event for {id:?}"
        );
    }

    // ── sandbox wiring ────────────────────────────────────────────────────────

    /// E2E confinement test: a `KernelLsm` job cannot read a file that lives
    /// outside the workspace tempdir.  A file in a SEPARATE tempdir is the
    /// secret — `/etc` is in the sandbox baseline read-allowlist so is NOT a
    /// reliable oracle.  Only runs on Linux with Landlock available.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kernel_lsm_confines_job_to_workspace() {
        if !axp_sandbox::landlock_available() {
            eprintln!("skipping: Landlock unavailable");
            return;
        }
        let dir = tempfile::tempdir().expect("workspace tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "TOPSECRET").expect("write secret");

        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_lsm".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::KernelLsm,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            std::sync::Arc::new(std::sync::RwLock::new(crate::ProviderRegistry::new())),
        );

        // Negative: secret outside the workspace must NOT be readable.
        let req = command_req(&session_id, &format!("cat {}", secret.display()));
        let id = engine.start(&req).await.expect("start under KernelLsm");
        poll_terminal(&engine, &id).await;

        let out = collected_bytes(&engine, &id, LogStream::Stdout);
        assert!(
            !out.windows(b"TOPSECRET".len()).any(|w| w == b"TOPSECRET"),
            "secret outside the workspace leaked under KernelLsm: {:?}",
            String::from_utf8_lossy(&out)
        );

        // Positive: a file inside the workspace IS readable (workspace-root-always-readable).
        let ok_file = dir.path().join("ok.txt");
        std::fs::write(&ok_file, "OK").expect("write ok file");
        let req2 = command_req(&session_id, &format!("cat {}", ok_file.display()));
        let id2 = engine.start(&req2).await.expect("start workspace read");
        poll_terminal(&engine, &id2).await;

        let out2 = collected_bytes(&engine, &id2, LogStream::Stdout);
        assert!(
            out2.windows(b"OK".len()).any(|w| w == b"OK"),
            "expected to read workspace file under KernelLsm, got {:?}",
            String::from_utf8_lossy(&out2)
        );
        let handle2 = engine.jobs().get(&id2).expect("job2 present");
        let status2 = handle2.read().unwrap().status.clone();
        assert_eq!(
            status2,
            JobStatus::Exited { code: 0 },
            "workspace cat should exit 0 under KernelLsm"
        );
    }

    /// On non-Linux hosts, `KernelLsm` must FAIL job start with
    /// `SandboxUnavailable` — never run unconfined.
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn kernel_lsm_on_non_linux_fails_job_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_lsm_nl".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::KernelLsm,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            std::sync::Arc::new(std::sync::RwLock::new(crate::ProviderRegistry::new())),
        );
        let req = command_req(&session_id, "echo hi");
        let result = engine.start(&req).await;
        assert!(
            matches!(result, Err(Error::SandboxUnavailable { .. })),
            "expected SandboxUnavailable on non-Linux, got {result:?}"
        );
    }

    #[tokio::test]
    async fn start_rejects_closing_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_closing".into());
        sessions
            .open(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open session");
        sessions.mark_closing(&session_id).expect("mark closing");

        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );
        let result = engine.start(&command_req(&session_id, "echo hi")).await;
        assert!(
            matches!(result, Err(Error::SessionNotFound(ref id)) if id == &session_id),
            "expected SessionNotFound for closing session, got {result:?}"
        );
    }

    #[tokio::test]
    async fn start_rejects_expired_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let parent_id = SessionId("s_parent".into());
        sessions
            .open(
                parent_id.clone(),
                Some(ws.clone()),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
            )
            .expect("open parent");
        let child_id = SessionId("s_expired".into());
        sessions
            .open_delegated(
                child_id.clone(),
                parent_id,
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
                crate::SessionOptions::default(),
                Some(SystemTime::now() - Duration::from_secs(1)),
            )
            .expect("open expired child");

        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );
        let result = engine.start(&command_req(&child_id, "echo hi")).await;
        assert!(
            matches!(result, Err(Error::SessionNotFound(ref id)) if id == &child_id),
            "expected SessionNotFound for expired session, got {result:?}"
        );
    }

    #[tokio::test]
    async fn command_job_times_out() {
        let mut h = harness();
        h.engine = h.engine.with_job_timeout(Some(Duration::from_millis(80)));
        let req = command_req(&h.session_id, "sleep 30");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(
            status,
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
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_mode_job_times_out() {
        let mut h = harness_with(CapabilitySet::default());
        h.engine = h.engine.with_job_timeout(Some(Duration::from_millis(1)));
        let req = code_req(
            &h.session_id,
            general_purpose::STANDARD.encode(wat::parse_str(LOOP_COMPONENT).expect("valid wat")),
            Some("wasm-component".into()),
        );
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(
            status,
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
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_mode_host_capability_times_out() {
        let mut h = sleepy_capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "sleepy".into(),
        )]));
        h.engine = h.engine.with_job_timeout(Some(Duration::from_millis(80)));
        let req = capability_code_req(&h.session_id, "sleepy", "{}");
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(
            status,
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
        );
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_payload_capability_malformed_params_json_redacts_secret() {
        let h = capability_harness(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "say_hi".into(),
        )]));
        let secret = "SUPER_SECRET_TOKEN_XYZ";
        let malformed = format!("{{\"token\":\"{secret}\"");
        let req = capability_code_req(&h.session_id, "say_hi", &malformed);
        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        match status {
            JobStatus::Failed { reason, .. } => {
                assert!(
                    !reason.contains(secret),
                    "error reason leaked secret params: {reason}"
                );
            }
            other => panic!("expected Failed for malformed params JSON, got {other:?}"),
        }
        let stderr = collected_bytes(&h.engine, &id, LogStream::Stderr);
        let stderr_str = String::from_utf8_lossy(&stderr);
        assert!(
            !stderr_str.contains(secret),
            "stderr leaked secret params: {stderr_str}"
        );
    }

    #[tokio::test]
    async fn finish_job_evicts_oldest_terminal_jobs_when_over_cap() {
        let mut h = harness();
        h.engine = h.engine.with_max_retained_jobs_per_session(2);

        let id1 = h
            .engine
            .start(&command_req(&h.session_id, "echo one"))
            .await
            .expect("start 1");
        poll_terminal(&h.engine, &id1).await;

        let id2 = h
            .engine
            .start(&command_req(&h.session_id, "echo two"))
            .await
            .expect("start 2");
        poll_terminal(&h.engine, &id2).await;

        let id3 = h
            .engine
            .start(&command_req(&h.session_id, "echo three"))
            .await
            .expect("start 3");
        poll_terminal(&h.engine, &id3).await;

        assert!(h.engine.jobs().get(&id1).is_none());
        assert!(h.engine.jobs().get(&id2).is_some());
        assert!(h.engine.jobs().get(&id3).is_some());
    }

    #[tokio::test]
    async fn retention_keeps_a_keyed_job_and_releases_only_its_output() {
        let mut h = harness();
        h.engine = h.engine.with_max_retained_jobs_per_session(2);

        let mut keyed_req = command_req(&h.session_id, "echo keyed");
        keyed_req.idempotency_key = Some("k1".into());
        let keyed = h.engine.start(&keyed_req).await.expect("start keyed");
        poll_terminal(&h.engine, &keyed).await;
        let mut unkeyed = Vec::new();
        for n in 0..3 {
            let id = h
                .engine
                .start(&command_req(&h.session_id, &format!("echo {n}")))
                .await
                .expect("start");
            poll_terminal(&h.engine, &id).await;
            unkeyed.push(id);
        }

        let job = h.engine.jobs().get(&keyed).expect("the keyed job stays");
        {
            let j = job.read().expect("job");
            assert!(j.released, "its output went");
            assert!(j.status.is_terminal());
            assert!(
                j.structured_events
                    .iter()
                    .any(|f| matches!(f, JobEventFrame::Terminal { .. })),
                "its outcome stays"
            );
        }
        let status = h
            .engine
            .status(&axp_proto::JobStatusRequest {
                session_id: h.session_id.clone(),
                cap_token: "ct_test".into(),
                job_id: keyed.clone(),
            })
            .expect("status");
        assert!(
            matches!(status.status, JobStatusProto::Exited { code: 0 }),
            "{status:?}"
        );
        assert!(matches!(
            h.engine.attach(&attach_req(&h.session_id, &keyed, 0)),
            Err(Error::ReplayGap { .. })
        ));
        assert!(matches!(
            h.engine
                .attach_events(&attach_req(&h.session_id, &keyed, 0)),
            Err(Error::ReplayGap { .. })
        ));

        // Released output does not count: two unkeyed jobs keep theirs.
        assert!(h.engine.jobs().get(&unkeyed[0]).is_none());
        assert!(h.engine.jobs().get(&unkeyed[1]).is_some());
        assert!(h.engine.jobs().get(&unkeyed[2]).is_some());

        // At the session's end, the keyed job goes as well.
        h.engine.jobs().evict_terminal_for_session(&h.session_id, 0);
        assert!(h.engine.jobs().get(&keyed).is_none());
    }

    fn insert_synthetic_terminal_job(h: &Harness, job_id: &str, chunks: Vec<Bytes>) -> JobId {
        use crate::job::JobReplayLog as _;

        let mut log = InMemoryJobReplayLog::with_cap(16 * 1024 * 1024);
        for data in chunks {
            log.append(AppendLogEvent {
                stream: LogStream::Stdout,
                data,
                timestamp: SystemTime::now(),
            })
            .expect("append chunk");
        }
        let jid = JobId(job_id.to_owned());
        let mut job = Job::new(
            jid.clone(),
            h.session_id.clone(),
            JobPayload::Command {
                command: "synthetic".into(),
            },
            h._dir.path().to_path_buf(),
            Box::new(log),
        );
        job.status = JobStatus::Exited { code: 0 };
        job.finished_at = Some(SystemTime::now());
        h.engine.jobs().insert(job);
        jid
    }

    #[tokio::test]
    async fn attach_batches_replay_by_frame_count() {
        let h = harness();
        let chunks = (0..300)
            .map(|i| Bytes::from(format!("line-{i}\n")))
            .collect();
        let jid = insert_synthetic_terminal_job(&h, "j_batch_frames", chunks);
        let mut stream = h
            .engine
            .attach(&attach_req(&h.session_id, &jid, 0))
            .expect("attach");

        let first = stream.next().await.expect("first frame");
        assert_eq!(first.seq, 0);
        assert_eq!(stream.cursor, MAX_REPLAY_BATCH_FRAMES as u64);
        assert_eq!(stream.pending.len(), MAX_REPLAY_BATCH_FRAMES - 1);

        let mut seqs = vec![first.seq];
        while let Some(frame) = stream.next().await {
            seqs.push(frame.seq);
        }
        assert_eq!(seqs.len(), 300);
        assert_eq!(seqs, (0..300).collect::<Vec<u64>>());
    }

    #[tokio::test]
    async fn attach_batches_replay_by_byte_cap_and_advances_large_frame() {
        let h = harness();
        let large = Bytes::from(vec![b'x'; MAX_REPLAY_BATCH_BYTES + 128]);
        let tail = Bytes::from_static(b"tail\n");
        let jid_large = insert_synthetic_terminal_job(&h, "j_batch_large", vec![large, tail]);
        let mut large_stream = h
            .engine
            .attach(&attach_req(&h.session_id, &jid_large, 0))
            .expect("attach large");

        let first = large_stream.next().await.expect("oversized frame");
        assert_eq!(first.seq, 0);
        assert_eq!(first.data.len(), MAX_REPLAY_BATCH_BYTES + 128);
        assert_eq!(large_stream.cursor, 1);
        assert!(large_stream.pending.is_empty());

        let second = large_stream.next().await.expect("trailing frame");
        assert_eq!(second.seq, 1);
        assert_eq!(second.data, b"tail\n");
        assert!(large_stream.next().await.is_none());

        let medium = Bytes::from(vec![b'y'; 600 * 1024]);
        let jid_medium = insert_synthetic_terminal_job(
            &h,
            "j_batch_bytes",
            vec![medium.clone(), medium.clone(), medium],
        );
        let mut byte_stream = h
            .engine
            .attach(&attach_req(&h.session_id, &jid_medium, 0))
            .expect("attach medium");

        let m0 = byte_stream.next().await.expect("first medium frame");
        assert_eq!(m0.seq, 0);
        assert_eq!(byte_stream.cursor, 1);
        assert!(byte_stream.pending.is_empty());
        let m1 = byte_stream.next().await.expect("second medium frame");
        let m2 = byte_stream.next().await.expect("third medium frame");
        assert_eq!((m1.seq, m2.seq), (1, 2));
        assert!(byte_stream.next().await.is_none());
    }

    // ── in-process provider execution ────────────────────────────────────────

    fn in_process_harness(
        caps: CapabilitySet,
        allow_in_process: bool,
        provider: crate::InProcessProvider,
    ) -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let session_id = SessionId("s_inproc".into());
        sessions
            .open_with_options(
                session_id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                caps,
                fresh_token(),
                crate::SessionOptions {
                    allow_in_process_providers: allow_in_process,
                    ..crate::SessionOptions::default()
                },
            )
            .expect("open session");

        let mut registry = crate::ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");
        let engine = JobEngine::new(sessions, JobStore::new(), Arc::new(RwLock::new(registry)));
        Harness {
            engine,
            session_id,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn in_process_denied_when_session_not_opted_in() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "solve",
                "Run simulation solver in process",
                "solve(): string",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("ok")) }),
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("solve".into())]),
            false,
            provider,
        );
        let result = h
            .engine
            .start(&capability_req(&h.session_id, "solve"))
            .await;
        assert!(
            matches!(result, Err(Error::CapabilityDenied { ref required }) if required == "in_process:solve"),
            "expected CapabilityDenied for in_process:solve, got {result:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job must be created when in-process execution is denied"
        );
    }

    #[tokio::test]
    async fn in_process_succeeds_with_attenuated_context_and_streams_output() {
        let observed = Arc::new(std::sync::Mutex::new(
            None::<(std::path::PathBuf, std::path::PathBuf, bool, bool)>,
        ));
        let observed_capture = Arc::clone(&observed);

        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "inspect",
                "Inspect invocation context and emit stdout/stderr",
                "inspect(): string",
                serde_json::json!({"type": "object", "additionalProperties": false}),
                move |_params, ctx| {
                    let observed_capture = Arc::clone(&observed_capture);
                    Box::pin(async move {
                        let has_sub_read =
                            ctx.effective_capabilities
                                .permits(&RuntimeCapability::FsRead(std::path::PathBuf::from(
                                    "/proj/sub",
                                )));
                        let has_proc_spawn = ctx
                            .effective_capabilities
                            .permits(&RuntimeCapability::ProcSpawn);
                        *observed_capture.lock().unwrap_or_else(|p| p.into_inner()) = Some((
                            ctx.workspace
                                .as_ref()
                                .expect("workspace")
                                .root()
                                .to_path_buf(),
                            ctx.cwd.clone().expect("cwd"),
                            has_sub_read,
                            has_proc_spawn,
                        ));
                        Ok(InProcessOutput {
                            stdout: Bytes::from_static(b"out-ok\n"),
                            stderr: Bytes::from_static(b"err-ok\n"),
                            ..InProcessOutput::default()
                        })
                    })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("inspect".into()),
                RuntimeCapability::FsRead(std::path::PathBuf::from("/proj")),
                RuntimeCapability::ProcSpawn,
            ]),
            true,
            provider,
        );
        let sub_dir = h._dir.path().join("sub");
        std::fs::create_dir(&sub_dir).expect("create sub dir");

        let mut req = capability_req(&h.session_id, "inspect");
        req.cwd = Some("sub".into());
        req.capabilities = vec![
            Capability("tool:inspect".into()),
            Capability("fs.read(/proj/sub)".into()),
        ];

        let id = h.engine.start(&req).await.expect("start");
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Exited { code: 0 });
        assert_eq!(
            collected_bytes(&h.engine, &id, LogStream::Stdout),
            b"out-ok\n"
        );
        assert_eq!(
            collected_bytes(&h.engine, &id, LogStream::Stderr),
            b"err-ok\n"
        );

        let got = observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .expect("handler ran");
        assert_eq!(got.0, std::fs::canonicalize(h._dir.path()).unwrap());
        assert_eq!(got.1, std::fs::canonicalize(&sub_dir).unwrap());
        assert!(got.2, "attenuated fs.read(/proj/sub) should be present");
        assert!(!got.3, "unrequested proc.spawn should be stripped");
    }

    #[tokio::test]
    async fn capability_schema_validation_rejects_bad_params_before_spawning_job() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "mesh_solve",
                "Validate nested mesh element inputs before execution",
                "mesh_solve(mesh: object): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "mesh": {
                            "type": "object",
                            "properties": {
                                "elements": {
                                    "type": "array",
                                    "items": { "type": "integer", "minimum": 1 }
                                }
                            },
                            "required": ["elements"]
                        }
                    },
                    "required": ["mesh"],
                    "additionalProperties": false
                }),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("ok")) }),
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("mesh_solve".into())]),
            true,
            provider,
        );
        let req = JobStartRequest {
            session_id: h.session_id.clone(),
            cap_token: "ct_test".into(),
            payload: JobPayload::Capability {
                name: "mesh_solve".into(),
                params: serde_json::json!({ "mesh": { "elements": [1, 0] } }),
            },
            cwd: None,
            capabilities: vec![],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        };
        let err = h.engine.start(&req).await.unwrap_err();
        assert!(
            matches!(err, Error::SchemaValidation { ref field_path, .. } if field_path == "/mesh/elements/1"),
            "expected SchemaValidation at /mesh/elements/1, got {err:?}"
        );
        assert!(
            h.engine.jobs().get(&JobId("j_1".into())).is_none(),
            "no job must be created when schema validation fails"
        );
    }

    #[tokio::test]
    async fn in_process_panic_is_isolated_and_marks_job_failed() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "boom",
                "Panic inside in-process handler for isolation testing",
                "boom(): string",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| {
                    Box::pin(async move {
                        panic!("solver exploded");
                    })
                },
            )
            .capability(
                "healthy",
                "Healthy in-process handler that succeeds after panic",
                "healthy(): string",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("still-alive")) }),
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("boom".into()),
                RuntimeCapability::Tool("healthy".into()),
            ]),
            true,
            provider,
        );

        let boom_id = h
            .engine
            .start(&capability_req(&h.session_id, "boom"))
            .await
            .expect("boom job starts");
        let boom_status = poll_terminal(&h.engine, &boom_id).await;
        assert!(
            matches!(boom_status, JobStatus::Failed { ref reason, .. } if reason.contains("solver exploded")),
            "expected Failed containing panic message, got {boom_status:?}"
        );

        let ok_id = h
            .engine
            .start(&capability_req(&h.session_id, "healthy"))
            .await
            .expect("healthy job starts after panic");
        let ok_status = poll_terminal(&h.engine, &ok_id).await;
        assert_eq!(ok_status, JobStatus::Exited { code: 0 });
        assert_eq!(
            collected_bytes(&h.engine, &ok_id, LogStream::Stdout),
            b"still-alive"
        );
    }

    #[tokio::test]
    async fn in_process_cooperative_cancellation_and_timeout() {
        let started = Arc::new(tokio::sync::Notify::new());
        let saw_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started_wait = Arc::clone(&started);
        let saw_cancel_inner = Arc::clone(&saw_cancel);

        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "wait_cancel",
                "Await cooperative cancellation token in process",
                "wait_cancel(): string",
                serde_json::json!({"type": "object"}),
                move |_params, ctx| {
                    let started_wait = Arc::clone(&started_wait);
                    let saw_cancel_inner = Arc::clone(&saw_cancel_inner);
                    Box::pin(async move {
                        started_wait.notify_one();
                        ctx.cancel_token.cancelled().await;
                        saw_cancel_inner.store(ctx.cancel_token.is_cancelled(), Ordering::Release);
                        Ok(InProcessOutput::default())
                    })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("wait_cancel".into())]),
            true,
            provider,
        );

        let id = h
            .engine
            .start(&capability_req(&h.session_id, "wait_cancel"))
            .await
            .expect("start");
        started.notified().await;

        let cancel_resp = h
            .engine
            .cancel(&JobCancelRequest {
                session_id: h.session_id.clone(),
                cap_token: "ct_test".into(),
                job_id: id.clone(),
            })
            .expect("cancel");
        assert!(cancel_resp.ok);
        let status = poll_terminal(&h.engine, &id).await;
        assert_eq!(status, JobStatus::Killed);
        assert!(saw_cancel.load(Ordering::Acquire));

        let timeout_provider = crate::InProcessProvider::builder("sim")
            .capability(
                "slow",
                "Wait until job timeout cancels in-process handler",
                "slow(): string",
                serde_json::json!({"type": "object"}),
                |_params, ctx| {
                    Box::pin(async move {
                        ctx.cancel_token.cancelled().await;
                        Ok(InProcessOutput::default())
                    })
                },
            )
            .build()
            .expect("valid provider");

        let mut h_timeout = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("slow".into())]),
            true,
            timeout_provider,
        );
        h_timeout.engine = h_timeout
            .engine
            .with_job_timeout(Some(Duration::from_millis(60)));
        let timeout_id = h_timeout
            .engine
            .start(&capability_req(&h_timeout.session_id, "slow"))
            .await
            .expect("start slow");
        let timeout_status = poll_terminal(&h_timeout.engine, &timeout_id).await;
        assert_eq!(
            timeout_status,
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
        );
    }

    #[tokio::test]
    async fn in_process_concurrency_semaphore_serializes_handlers() {
        use std::sync::atomic::AtomicUsize;

        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let active_inner = Arc::clone(&active);
        let max_inner = Arc::clone(&max_seen);

        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "work",
                "Track maximum concurrent in-process execution count",
                "work(): string",
                serde_json::json!({"type": "object"}),
                move |_params, _ctx| {
                    let active_inner = Arc::clone(&active_inner);
                    let max_inner = Arc::clone(&max_inner);
                    Box::pin(async move {
                        let current = active_inner.fetch_add(1, Ordering::SeqCst) + 1;
                        max_inner.fetch_max(current, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        active_inner.fetch_sub(1, Ordering::SeqCst);
                        Ok(InProcessOutput::text("done"))
                    })
                },
            )
            .build()
            .expect("valid provider");

        let mut h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("work".into())]),
            true,
            provider,
        );
        h.engine = h.engine.with_in_process_concurrency(1);

        let id1 = h
            .engine
            .start(&capability_req(&h.session_id, "work"))
            .await
            .expect("start 1");
        let id2 = h
            .engine
            .start(&capability_req(&h.session_id, "work"))
            .await
            .expect("start 2");

        assert_eq!(
            poll_terminal(&h.engine, &id1).await,
            JobStatus::Exited { code: 0 }
        );
        assert_eq!(
            poll_terminal(&h.engine, &id2).await,
            JobStatus::Exited { code: 0 }
        );
        assert_eq!(max_seen.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_mode_invokes_in_process_capability_when_opted_in_and_denies_otherwise() {
        let make_provider = || {
            crate::InProcessProvider::builder("sim")
                .capability(
                    "in_proc_echo",
                    "Echo message from in-process capability for code mode",
                    "in_proc_echo(msg: string): string",
                    serde_json::json!({
                        "type": "object",
                        "properties": { "msg": { "type": "string" } },
                        "required": ["msg"],
                        "additionalProperties": false
                    }),
                    |params, _ctx| {
                        Box::pin(async move {
                            let msg = params
                                .get("msg")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            Ok(InProcessOutput::text(format!("inproc:{msg}")))
                        })
                    },
                )
                .build()
                .expect("valid provider")
        };

        let h_denied = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("in_proc_echo".into())]),
            false,
            make_provider(),
        );
        let denied_req =
            capability_code_req(&h_denied.session_id, "in_proc_echo", r#"{"msg":"hi"}"#);
        let denied_id = h_denied
            .engine
            .start(&denied_req)
            .await
            .expect("start denied");
        let denied_status = poll_terminal(&h_denied.engine, &denied_id).await;
        assert!(
            matches!(denied_status, JobStatus::Failed { ref reason, .. } if reason.contains("in_process:in_proc_echo")),
            "expected Failed mentioning in_process:in_proc_echo, got {denied_status:?}"
        );

        let h_allowed = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("in_proc_echo".into())]),
            true,
            make_provider(),
        );
        let ok_req = capability_code_req(&h_allowed.session_id, "in_proc_echo", r#"{"msg":"hi"}"#);
        let ok_id = h_allowed
            .engine
            .start(&ok_req)
            .await
            .expect("start allowed");
        let ok_status = poll_terminal(&h_allowed.engine, &ok_id).await;
        assert_eq!(ok_status, JobStatus::Exited { code: 0 });
        let stdout = collected_bytes(&h_allowed.engine, &ok_id, LogStream::Stdout);
        assert!(
            stdout
                .windows(b"inproc:hi".len())
                .any(|w| w == b"inproc:hi"),
            "expected inproc:hi in stdout, got {:?}",
            String::from_utf8_lossy(&stdout)
        );
    }

    #[tokio::test]
    async fn wait_for_completion_returns_inline_results_and_handles_timeout() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "fast_json",
                "Emit artifact and JSON result quickly",
                "fast_json(): object",
                serde_json::json!({"type": "object"}),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter");
                        emitter
                            .emit_artifact("text/csv", Bytes::from_static(b"a,b\n1,2\n"))
                            .expect("emit artifact");
                        Ok(InProcessOutput::json(&serde_json::json!({"rows": 1}))?
                            .with_revision("rev_fast")
                            .with_undo_token("undo_fast"))
                    })
                },
            )
            .capability(
                "slow_wait",
                "Sleep briefly then finish after short wait deadline",
                "slow_wait(): object",
                serde_json::json!({"type": "object"}),
                |_params, ctx| {
                    Box::pin(async move {
                        tokio::select! {
                            _ = ctx.cancel_token.cancelled() => Err(Error::JobCancelled),
                            _ = tokio::time::sleep(Duration::from_millis(120)) => {
                                InProcessOutput::json(&serde_json::json!({"done": true}))
                            }
                        }
                    })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("fast_json".into()),
                RuntimeCapability::Tool("slow_wait".into()),
            ]),
            true,
            provider,
        );

        let fast_id = h
            .engine
            .start(&capability_req(&h.session_id, "fast_json"))
            .await
            .expect("start fast");
        let fast_resp = h
            .engine
            .wait_for_completion(&h.session_id, &fast_id, 2_000)
            .await
            .expect("wait fast");
        assert_eq!(fast_resp.job_id, fast_id);
        assert_eq!(fast_resp.status, Some(JobStatusProto::Exited { code: 0 }));
        assert_eq!(fast_resp.result, Some(serde_json::json!({"rows": 1})));
        assert_eq!(fast_resp.revision.as_deref(), Some("rev_fast"));
        assert_eq!(fast_resp.undo_token.as_deref(), Some("undo_fast"));
        assert_eq!(fast_resp.artifacts.len(), 1);
        assert_eq!(fast_resp.artifacts[0].media_type, "text/csv");
        assert_eq!(fast_resp.artifacts[0].byte_len, 8);

        let slow_id = h
            .engine
            .start(&capability_req(&h.session_id, "slow_wait"))
            .await
            .expect("start slow");
        let pending_resp = h
            .engine
            .wait_for_completion(&h.session_id, &slow_id, 10)
            .await
            .expect("wait timeout");
        assert_eq!(pending_resp.job_id, slow_id);
        assert_eq!(pending_resp.status, None);
        assert_eq!(pending_resp.result, None);
        assert_eq!(pending_resp.revision, None);
        assert_eq!(pending_resp.undo_token, None);
        assert!(pending_resp.artifacts.is_empty());
        assert_eq!(
            poll_terminal(&h.engine, &slow_id).await,
            JobStatus::Exited { code: 0 }
        );
    }

    #[tokio::test]
    async fn status_reports_nonzero_seq_for_structured_only_jobs_without_log_duplication() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "structured_only",
                "Return JSON result without writing to stdout",
                "structured_only(): object",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| {
                    Box::pin(async move { InProcessOutput::json(&serde_json::json!({"ok": true})) })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("structured_only".into())]),
            true,
            provider,
        );
        let id = h
            .engine
            .start(&capability_req(&h.session_id, "structured_only"))
            .await
            .expect("start");
        assert_eq!(
            poll_terminal(&h.engine, &id).await,
            JobStatus::Exited { code: 0 }
        );

        let st = h
            .engine
            .status(&status_req(&h.session_id, &id))
            .expect("status");
        assert!(st.seq >= 2, "expected non-zero seq >= 2, got {}", st.seq);
        assert!(collected_bytes(&h.engine, &id, LogStream::Stdout).is_empty());

        let mut events = h
            .engine
            .attach_events(&attach_req(&h.session_id, &id, 0))
            .expect("attach_events");
        let mut frames = Vec::new();
        while let Some(frame) = events.next().await {
            frames.push(frame);
        }
        assert!(
            !frames
                .iter()
                .any(|f| matches!(f, JobEventFrame::Log { .. })),
            "InProcessOutput::json must not emit duplicate Log frame: {frames:?}"
        );
        assert!(matches!(
            &frames[0],
            JobEventFrame::Result { value, .. } if *value == serde_json::json!({"ok": true})
        ));
    }

    #[cfg(feature = "codemode")]
    #[tokio::test]
    async fn code_mode_receives_json_for_in_process_json_output() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "json_cap",
                "Return structured JSON output to code mode caller",
                "json_cap(msg: string): object",
                serde_json::json!({
                    "type": "object",
                    "properties": { "msg": { "type": "string" } },
                    "required": ["msg"],
                    "additionalProperties": false
                }),
                |params, _ctx| {
                    Box::pin(async move {
                        let msg = params
                            .get("msg")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        InProcessOutput::json(&serde_json::json!({ "echo": msg }))
                    })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("json_cap".into())]),
            true,
            provider,
        );
        let req = capability_code_req(&h.session_id, "json_cap", r#"{"msg":"ping"}"#);
        let id = h.engine.start(&req).await.expect("start");
        assert_eq!(
            poll_terminal(&h.engine, &id).await,
            JobStatus::Exited { code: 0 }
        );
        let stdout = collected_bytes(&h.engine, &id, LogStream::Stdout);
        let text = String::from_utf8_lossy(&stdout);
        assert!(
            text.contains(r#"{"echo":"ping"}"#),
            "expected serialized JSON in code-mode output, got {text:?}"
        );
    }

    #[tokio::test]
    async fn in_process_dry_run_passes_flag_and_does_not_mutate_revision() {
        let provider = crate::InProcessProvider::builder("sim")
            .capability(
                "mutate_state",
                "Return projected revision in dry-run mode or mutate live",
                "mutate_state(): object",
                serde_json::json!({"type": "object"}),
                |_params, ctx| {
                    Box::pin(async move {
                        if ctx.dry_run {
                            Ok(
                                InProcessOutput::json(&serde_json::json!({ "preview": true }))?
                                    .with_revision("rev_projected"),
                            )
                        } else {
                            Ok(
                                InProcessOutput::json(&serde_json::json!({ "applied": true }))?
                                    .with_revision("rev_live"),
                            )
                        }
                    })
                },
            )
            .build()
            .expect("valid provider");

        let h = in_process_harness(
            CapabilitySet::new(vec![RuntimeCapability::Tool("mutate_state".into())]),
            true,
            provider,
        );
        let mut dry_req = capability_req(&h.session_id, "mutate_state");
        dry_req.dry_run = true;
        let dry_id = h.engine.start(&dry_req).await.expect("start dry_run");
        let dry_resp = h
            .engine
            .wait_for_completion(&h.session_id, &dry_id, 2_000)
            .await
            .expect("wait dry_run");
        assert_eq!(
            dry_resp.result,
            Some(serde_json::json!({ "preview": true }))
        );
        assert_eq!(dry_resp.revision.as_deref(), Some("rev_projected"));

        let session_rev_after_dry = h
            .engine
            .sessions
            .get(&h.session_id)
            .expect("session")
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .current_revision
            .clone();
        assert_eq!(session_rev_after_dry, None);

        let live_id = h
            .engine
            .start(&capability_req(&h.session_id, "mutate_state"))
            .await
            .expect("start live");
        let live_resp = h
            .engine
            .wait_for_completion(&h.session_id, &live_id, 2_000)
            .await
            .expect("wait live");
        assert_eq!(live_resp.revision.as_deref(), Some("rev_live"));

        let session_rev_after_live = h
            .engine
            .sessions
            .get(&h.session_id)
            .expect("session")
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .current_revision
            .clone();
        assert_eq!(session_rev_after_live.as_deref(), Some("rev_live"));
    }

    #[tokio::test]
    async fn command_without_workspace_fails_with_workspace_required() {
        let sessions = SessionStore::new();
        let session_id = SessionId("s_no_ws_cmd".into());
        sessions
            .open_with_options(
                session_id.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                fresh_token(),
                crate::SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    ..crate::SessionOptions::default()
                },
            )
            .expect("open session");
        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );
        let err = engine
            .start(&command_req(&session_id, "echo hi"))
            .await
            .expect_err("command without workspace must fail");
        assert!(matches!(err, Error::WorkspaceRequired));
    }

    #[tokio::test]
    async fn capability_without_workspace_succeeds_with_none_context() {
        let observed = Arc::new(std::sync::Mutex::new(None::<(bool, bool)>));
        let observed_capture = Arc::clone(&observed);
        let provider = crate::InProcessProvider::builder("cad")
            .capability(
                "ping",
                "Run capability without workspace",
                "ping(): string",
                serde_json::json!({ "type": "object" }),
                move |_params, ctx| {
                    let observed_capture = Arc::clone(&observed_capture);
                    Box::pin(async move {
                        *observed_capture.lock().unwrap_or_else(|p| p.into_inner()) =
                            Some((ctx.workspace.is_none(), ctx.cwd.is_none()));
                        Ok(InProcessOutput::text("pong"))
                    })
                },
            )
            .build()
            .expect("valid provider");

        let sessions = SessionStore::new();
        let session_id = SessionId("s_no_ws_cap".into());
        sessions
            .open_with_options(
                session_id.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::Tool("ping".into())]),
                fresh_token(),
                crate::SessionOptions {
                    allow_in_process_providers: true,
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    ..crate::SessionOptions::default()
                },
            )
            .expect("open session");
        let mut registry = crate::ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");
        let engine = JobEngine::new(sessions, JobStore::new(), Arc::new(RwLock::new(registry)));

        let mut bad_cwd_req = capability_req(&session_id, "ping");
        bad_cwd_req.cwd = Some("sub".into());
        let bad_err = engine
            .start(&bad_cwd_req)
            .await
            .expect_err("cwd without workspace must fail");
        assert!(matches!(bad_err, Error::WorkspaceRequired));

        let id = engine
            .start(&capability_req(&session_id, "ping"))
            .await
            .expect("capability without workspace succeeds");
        assert_eq!(
            poll_terminal(&engine, &id).await,
            JobStatus::Exited { code: 0 }
        );
        assert_eq!(
            *observed.lock().unwrap_or_else(|p| p.into_inner()),
            Some((true, true))
        );
    }

    #[tokio::test]
    async fn start_fails_with_resource_unavailable_when_workspace_replaced() {
        let parent_dir = tempfile::tempdir().expect("parent tempdir");
        let ws_path = parent_dir.path().join("ws");
        std::fs::create_dir(&ws_path).expect("create ws");
        let ws = Workspace::new(&ws_path).expect("workspace");

        let sessions = SessionStore::new();
        let session_id = SessionId("s_replaced_ws".into());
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

        std::fs::remove_dir(&ws_path).expect("remove original ws");
        std::fs::create_dir(&ws_path).expect("recreate ws at same path");

        let err = engine
            .start(&command_req(&session_id, "echo hi"))
            .await
            .expect_err("replaced workspace must fail closed");
        assert!(matches!(err, Error::ResourceUnavailable { .. }));
    }

    #[test]
    fn v0_2_build_sandbox_policy_omits_implicit_workspace_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let caps = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);

        let v01_policy = build_sandbox_policy(EnforcementTier::KernelLsm, Some(&ws), &caps, true);
        assert_eq!(v01_policy.fs_read, vec![ws.root().to_path_buf()]);

        let v02_policy = build_sandbox_policy(EnforcementTier::KernelLsm, Some(&ws), &caps, false);
        assert!(v02_policy.fs_read.is_empty());
    }

    #[tokio::test]
    async fn v0_2_read_file_requires_explicit_fs_read_grant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("hello.txt");
        std::fs::write(&file_path, "world").expect("write file");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sessions = SessionStore::new();
        let jobs = JobStore::new();
        let registry = Arc::new(RwLock::new(crate::builtins::builtin_registry()));
        let engine = JobEngine::new(sessions.clone(), jobs, registry);

        let sid_denied = SessionId("v02-no-fs-read".to_owned());
        sessions
            .open_with_options(
                sid_denied.clone(),
                Some(ws.clone()),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![
                    RuntimeCapability::parse_str("tool:read_file").expect("cap"),
                ]),
                crate::CapToken::generate().expect("token"),
                crate::session::SessionOptions {
                    protocol_version: "0.2.0".to_owned(),
                    ..Default::default()
                },
            )
            .expect("open denied session");

        let req_denied = JobStartRequest {
            session_id: sid_denied,
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "read_file".to_owned(),
                params: serde_json::json!({ "path": "hello.txt" }),
            },
            cwd: None,
            capabilities: Vec::new(),
            dry_run: false,
            wait_ms: None,
            idempotency_key: None,
            expected_revision: None,
        };
        let err = engine
            .start(&req_denied)
            .await
            .expect_err("0.2.0 read_file without fs.read must fail");
        assert!(matches!(err, Error::CapabilityDenied { .. }));

        let sid_allowed = SessionId("v02-with-fs-read".to_owned());
        sessions
            .open_with_options(
                sid_allowed.clone(),
                Some(ws.clone()),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![
                    RuntimeCapability::parse_str("tool:read_file").expect("cap"),
                    RuntimeCapability::parse_str(&format!("fs.read({})", ws.root().display()))
                        .expect("fs.read cap"),
                ]),
                crate::CapToken::generate().expect("token"),
                crate::session::SessionOptions {
                    protocol_version: "0.2.0".to_owned(),
                    ..Default::default()
                },
            )
            .expect("open allowed session");

        let req_allowed = JobStartRequest {
            session_id: sid_allowed,
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "read_file".to_owned(),
                params: serde_json::json!({ "path": "hello.txt" }),
            },
            cwd: None,
            capabilities: Vec::new(),
            dry_run: false,
            wait_ms: None,
            idempotency_key: None,
            expected_revision: None,
        };
        engine
            .start(&req_allowed)
            .await
            .expect("0.2.0 read_file with fs.read($workspace) must succeed");
    }

    #[tokio::test]
    async fn opaque_workspace_cwd_error_does_not_leak_host_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let host_path = ws.root().display().to_string();
        let sessions = SessionStore::new();
        let jobs = JobStore::new();
        let registry = Arc::new(RwLock::new(crate::ProviderRegistry::new()));
        let engine = JobEngine::new(sessions.clone(), jobs, registry);

        let sid = SessionId("opaque-cwd".to_owned());
        sessions
            .open_with_options(
                sid.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![
                    RuntimeCapability::parse_str("proc.spawn").expect("cap"),
                ]),
                crate::CapToken::generate().expect("token"),
                crate::session::SessionOptions {
                    opaque_workspace: true,
                    ..Default::default()
                },
            )
            .expect("open opaque session");

        let mut req = command_req(&sid, "echo hi");
        req.cwd = Some("../../etc".to_owned());
        let err = engine
            .start(&req)
            .await
            .expect_err("escaping cwd must fail");
        let msg = err.to_string();
        assert!(
            !msg.contains(&host_path),
            "opaque workspace cwd error leaked host path `{host_path}` in `{msg}`"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxied_command_job_misspelled_program_returns_job_spawn_not_egress_setup_failed() {
        if !axp_sandbox::probe_egress(EnforcementTier::KernelLsm).await {
            eprintln!("SKIP proxied_command_job_misspelled_program: KernelLsm egress unavailable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::parse_str(&format!("fs.read({})", ws.root().display()))
                .expect("cap"),
            RuntimeCapability::parse_str("proc.spawn").expect("cap"),
            RuntimeCapability::parse_str("net.connect(example.com:443)").expect("cap"),
        ]);
        let policy = build_sandbox_policy(EnforcementTier::KernelLsm, Some(&ws), &caps, false);
        assert!(policy.egress_proxy);
        let egress_policy = EgressPolicy::default();
        let egress_state = EgressRuntimeState::new(&egress_policy);

        let cmd = tokio::process::Command::new("/nonexistent-axp-binary-rfc0005");
        let res = spawn_sandboxed_command(
            cmd,
            Some(&ws),
            Some(ws.root()),
            std::process::Stdio::piped(),
            &policy,
            &caps,
            &egress_policy,
            &egress_state,
            None,
        );
        match res {
            Err(Error::JobSpawn { reason }) => {
                assert!(
                    reason.contains("No such file") || reason.contains("os error 2"),
                    "expected ENOENT spawn reason, got `{reason}`"
                );
            }
            Err(other) => panic!("expected Error::JobSpawn, got {other:?}"),
            Ok(_) => panic!("expected spawn failure for nonexistent binary"),
        }
    }

    #[test]
    fn cpu_time_limit_error_detail_has_timeout_kind_and_reason() {
        let detail = cpu_time_limit_error_detail();
        assert_eq!(detail.kind, axp_proto::ErrorKind::Timeout);
        assert!(!detail.retryable);
        assert_eq!(detail.retry_after_ms, None);
        assert_eq!(detail.field_path, None);
        assert_eq!(
            detail.details,
            Some(serde_json::json!({ "reason": "cpu_time_limit" }))
        );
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
            .cancel(&axp_proto::JobCancelRequest {
                session_id: session_id.clone(),
                cap_token: "ct_test".into(),
                job_id: id3.clone(),
            })
            .expect("cancel");
        assert!(cancel_resp.ok);
        assert_eq!(poll_terminal(&engine, &id3).await, JobStatus::Killed);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn session_deadline_snapshot_keeps_expiry_and_idle_independent() {
        let sessions = SessionStore::new();
        let sid_both = SessionId("s_dl_both".to_owned());
        let handle = sessions
            .open_with_options(
                sid_both.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                fresh_token(),
                crate::SessionOptions {
                    idle_timeout: Some(Duration::from_secs(120)),
                    ..crate::SessionOptions::default()
                },
            )
            .expect("open session");
        let exp = SystemTime::now() + Duration::from_secs(5);
        handle.write().unwrap().expires_at = Some(exp);

        let sid_exp_only = SessionId("s_dl_exp".to_owned());
        let handle_exp = sessions
            .open(
                sid_exp_only.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                fresh_token(),
            )
            .expect("open exp-only session");
        handle_exp.write().unwrap().expires_at = Some(exp);

        let engine = JobEngine::new(
            sessions,
            JobStore::new(),
            Arc::new(RwLock::new(crate::ProviderRegistry::new())),
        );

        let (exp_ms, idle_ms) = engine.session_deadline_snapshot(&sid_both);
        let exp_ms = exp_ms.expect("expires_at_ms");
        let idle_ms = idle_ms.expect("idle_deadline_ms");
        // Idle deadline (~150s ahead) must stay independent of shorter expires_at (~5s ahead).
        assert!(
            idle_ms >= exp_ms + 90_000,
            "idle_ms={idle_ms} collapsed toward exp_ms={exp_ms}"
        );

        let (exp2, idle2) = engine.session_deadline_snapshot(&sid_exp_only);
        assert!(exp2.is_some());
        assert_eq!(idle2, None);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn should_send_deadlines_rate_limits_idle_extensions_only() {
        let now = tokio::time::Instant::now();
        let last = (Some(10_000), Some(20_000));

        assert!(!JobEngine::should_send_deadlines(last, last, now));
        assert!(!JobEngine::should_send_deadlines(
            last,
            (Some(10_000), Some(25_000)),
            now,
        ));

        if let Some(twenty_nine_secs_ago) = now.checked_sub(Duration::from_secs(29)) {
            assert!(!JobEngine::should_send_deadlines(
                last,
                (Some(10_000), Some(25_000)),
                twenty_nine_secs_ago,
            ));
        }

        // Expiry changes are sent immediately even within the 30s window.
        assert!(JobEngine::should_send_deadlines(
            last,
            (Some(12_000), Some(25_000)),
            now,
        ));

        if let Some(thirty_secs_ago) = now.checked_sub(Duration::from_secs(30)) {
            assert!(JobEngine::should_send_deadlines(
                last,
                (Some(10_000), Some(25_000)),
                thirty_secs_ago,
            ));
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn finalize_reattached_job_respects_prefer_exit_record() {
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
        h.engine.finalize_reattached_job(
            t1,
            &kref1,
            Some(&key1),
            &lp1,
            None,
            JobStatus::Killed,
            false,
            slot1,
        );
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
        h.engine.finalize_reattached_job(
            t2,
            &kref2,
            Some(&key2),
            &lp2,
            None,
            JobStatus::Killed,
            true,
            slot2,
        );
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

    #[test]
    fn map_windows_sandbox_error_maps_all_variants() {
        use axp_sandbox::{WindowsGrantCause, WindowsSandboxError};

        let e = map_windows_sandbox_error(
            "fs.read",
            WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclTooManyObjects,
                path: Some(PathBuf::from(r"C:\ws")),
                message: Some("too many objects".to_owned()),
            },
        );
        assert!(matches!(
            &e,
            Error::GrantUnenforced {
                grant,
                cause: Some(c),
                path: Some(p),
                message: Some(m),
            } if grant == "fs.read" && c == "acl_too_many_objects" && p == r"C:\ws" && m == "too many objects"
        ));

        assert!(matches!(
            map_windows_sandbox_error(
                "fs.write",
                WindowsSandboxError::PathReserved {
                    path: PathBuf::from(r"C:\Windows")
                }
            ),
            Error::PathReserved { .. }
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::BatchProgram {
                    program: "run.bat".to_owned()
                }
            ),
            Error::BatchProgram { .. }
        ));
        assert!(matches!(
            map_windows_sandbox_error("proc.spawn", WindowsSandboxError::CommandMultiline),
            Error::CommandMultiline
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::CommandTooLong {
                    len: 9000,
                    max: 8191
                }
            ),
            Error::CommandTooLong {
                len: 9000,
                max: 8191
            }
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::ProgramNotFound {
                    program: "missing.exe".to_owned()
                }
            ),
            Error::ProgramNotFound { .. }
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    reason: "unsupported".to_owned()
                }
            ),
            Error::SandboxUnavailable { .. }
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::InvalidPolicy {
                    reason: "bad".to_owned()
                }
            ),
            Error::JobSpawn { .. }
        ));
        assert!(matches!(
            map_windows_sandbox_error(
                "proc.spawn",
                WindowsSandboxError::Apply {
                    reason: "failed".to_owned()
                }
            ),
            Error::JobSpawn { .. }
        ));
    }

    /// Code-mode capability commands on Windows run as a tree under a Job Object
    /// (RFC 0007 §3). A grandchild holds `held.txt` open for writing, so Windows
    /// refuses to remove the file while the grandchild lives.
    #[cfg(all(feature = "codemode", target_os = "windows"))]
    mod windows_tree_teardown {
        use super::*;
        use crate::{CapabilityArg, CapabilityDescriptor, ExecutionSpec, NativeProvider};

        /// Runs `ping` for about two minutes with `held.txt` open for writing.
        const HOLDER: &str = "@echo off\r\nping -n 120 127.0.0.1 > \"%~dp0held.txt\"\r\n";

        struct TreeHarness {
            harness: Harness,
            held: std::path::PathBuf,
        }

        /// A `dev-none` session whose `tree` capability runs `outer.cmd`, which
        /// starts `holder.cmd` in the background and then runs `outer_rest`.
        fn tree_harness(outer_rest: &str) -> TreeHarness {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(dir.path().join("holder.cmd"), HOLDER).expect("write holder.cmd");
            let outer = format!(
                "@echo off\r\nstart \"\" /b cmd /d /c \"%~dp0holder.cmd\" > nul 2> nul\r\n{outer_rest}"
            );
            let outer_path = dir.path().join("outer.cmd");
            std::fs::write(&outer_path, outer).expect("write outer.cmd");
            let held = dir.path().join("held.txt");

            let ws = Workspace::new(dir.path()).expect("workspace");
            let sessions = SessionStore::new();
            let session_id = SessionId("s_win_tree".into());
            sessions
                .open(
                    session_id.clone(),
                    Some(ws),
                    EnforcementTier::DevNone,
                    CapabilitySet::new(vec![RuntimeCapability::Tool("tree".into())]),
                    fresh_token(),
                )
                .expect("open session");
            let provider = NativeProvider::new(
                "test",
                vec![CapabilityDescriptor {
                    name: "tree".into(),
                    desc: "Start a background grandchild that holds a file open".into(),
                    signature: "tree(): string".into(),
                    schema: serde_json::json!({}),
                    exec: ExecutionSpec {
                        program: "cmd.exe".into(),
                        args_template: vec![
                            CapabilityArg::Literal("/d".into()),
                            CapabilityArg::Literal("/c".into()),
                            CapabilityArg::Literal(outer_path.to_string_lossy().into_owned()),
                        ],
                    },
                }],
            )
            .expect("native provider");
            let mut registry = crate::ProviderRegistry::new();
            registry.register(Arc::new(provider)).expect("register");
            let engine = JobEngine::new(
                sessions,
                JobStore::new(),
                std::sync::Arc::new(std::sync::RwLock::new(registry)),
            );
            TreeHarness {
                harness: Harness {
                    engine,
                    session_id,
                    _dir: dir,
                },
                held,
            }
        }

        /// Waits until a live process holds `held`: the file exists and cannot be removed.
        async fn wait_until_held(held: &std::path::Path) {
            for _ in 0..300 {
                if held.exists() && std::fs::remove_file(held).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("no process held `{}` within 30 s", held.display());
        }

        /// Waits until no process holds `held`, which means the grandchild ended.
        async fn wait_until_released(held: &std::path::Path) {
            for _ in 0..300 {
                if std::fs::remove_file(held).is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!(
                "a process of the capability tree still holds `{}` after 30 s",
                held.display()
            );
        }

        #[tokio::test]
        async fn cancel_ends_every_process_of_the_capability_tree() {
            let t = tree_harness("ping -n 120 127.0.0.1 > nul\r\n");
            let h = &t.harness;
            let id = h
                .engine
                .start(&capability_code_req(&h.session_id, "tree", "{}"))
                .await
                .expect("start");
            wait_until_held(&t.held).await;

            let resp = h
                .engine
                .cancel(&axp_proto::JobCancelRequest {
                    session_id: h.session_id.clone(),
                    cap_token: "ct_test".into(),
                    job_id: id.clone(),
                })
                .expect("cancel");
            assert!(resp.ok, "cancel must return ok=true for a running code job");
            assert_eq!(poll_terminal(&h.engine, &id).await, JobStatus::Killed);
            wait_until_released(&t.held).await;
        }

        #[tokio::test]
        async fn exit_ends_processes_the_command_left_running() {
            // `outer.cmd` waits for the holder to start, prints a line and exits,
            // while the holder keeps running in the background.
            let t = tree_harness(
                ":wait\r\nif not exist \"%~dp0held.txt\" (ping -n 2 127.0.0.1 > nul & goto wait)\r\necho started\r\n",
            );
            let h = &t.harness;
            let id = h
                .engine
                .start(&capability_code_req(&h.session_id, "tree", "{}"))
                .await
                .expect("start");
            assert_eq!(
                poll_terminal_within(&h.engine, &id, Duration::from_secs(60)).await,
                JobStatus::Exited { code: 0 }
            );
            let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
            assert!(
                String::from_utf8_lossy(&out).contains("started"),
                "stdout must carry the capability result, got {:?}",
                String::from_utf8_lossy(&out)
            );
            wait_until_released(&t.held).await;
        }

        #[tokio::test]
        async fn job_start_exit_ends_processes_the_command_left_running() {
            // The same tree as a plain capability job: the job ends when `outer.cmd`
            // exits, although the holder inherited its stdout pipe.
            let t = tree_harness(
                ":wait\r\nif not exist \"%~dp0held.txt\" (ping -n 2 127.0.0.1 > nul & goto wait)\r\necho started\r\n",
            );
            let h = &t.harness;
            let id = h
                .engine
                .start(&capability_req(&h.session_id, "tree"))
                .await
                .expect("start");
            assert_eq!(
                poll_terminal_within(&h.engine, &id, Duration::from_secs(60)).await,
                JobStatus::Exited { code: 0 }
            );
            let out = collected_bytes(&h.engine, &id, LogStream::Stdout);
            assert!(
                String::from_utf8_lossy(&out).contains("started"),
                "the job log must keep output written before the exit, got {:?}",
                String::from_utf8_lossy(&out)
            );
            wait_until_released(&t.held).await;
        }

        /// Like `poll_terminal`, with a caller-chosen bound for slower trees.
        async fn poll_terminal_within(
            engine: &JobEngine,
            id: &JobId,
            bound: Duration,
        ) -> JobStatus {
            let deadline = std::time::Instant::now() + bound;
            loop {
                if let Some(handle) = engine.jobs().get(id) {
                    let status = handle.read().unwrap().status.clone();
                    if status.is_terminal() {
                        return status;
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "job {id:?} did not end within {bound:?}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}
