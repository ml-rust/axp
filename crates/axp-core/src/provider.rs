//! Provider trait and built-in `NativeProvider` for the runtime discovery layer.
//!
//! # Contract
//!
//! - [`Provider::index`] **must be cheap**: it returns only name + one-line description and
//!   must not perform any I/O, schema work, or blocking operations.
//! - [`Provider::describe`] **may be heavier/lazy**: it is called on-demand for a single
//!   capability and is allowed to do additional work (e.g. remote fetches in other
//!   implementations), but must never panic.
//! - [`Provider::resolve`] converts a capability invocation (local name + JSON params) into
//!   a [`ResolvedCommand`] (program + argv). Params are bound positionally — never shell
//!   interpolated — so invocation is free of shell injection.
//! - No method may panic; all return [`crate::Result`].

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use axp_proto::{ApprovalDecision, JobEventFrame, JobId, SessionId};

use crate::{
    ArtifactMeta, ArtifactStore, AuditEventKind, CapabilitySet, Error, Job, JobStatus, Result,
    SessionStore, Workspace,
};

/// Trust boundary under which a provider executes its capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionTrust {
    /// Execute a resolved command inside an OS-sandboxed subprocess.
    #[default]
    SandboxedSubprocess,
    /// Execute an async Rust handler directly inside the host process.
    TrustedInProcess,
}

#[derive(Debug, Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

/// Cooperative cancellation signal passed to in-process capability handlers.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    inner: Arc<CancelInner>,
}

impl CancellationToken {
    /// Create a new uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trip cancellation and wake all tasks waiting on [`Self::cancelled`].
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    /// Returns `true` if [`Self::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Wait until this token is cancelled.
    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Response returned by [`JobEmitter::request_approval`] once resolved via `job.respond`.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalResponse {
    /// Decision recorded by the caller (`approve` or `reject`).
    pub decision: ApprovalDecision,
    /// Optional structured input matching the prompt's schema.
    pub input: Option<serde_json::Value>,
}

pub(crate) type PendingApprovalMap =
    HashMap<(JobId, String), tokio::sync::oneshot::Sender<ApprovalResponse>>;
pub(crate) type SharedApprovals = Arc<Mutex<PendingApprovalMap>>;

pub(crate) struct JobEmitterParts {
    pub(crate) job_id: JobId,
    pub(crate) session_id: SessionId,
    pub(crate) job: Arc<RwLock<Job>>,
    pub(crate) artifacts: ArtifactStore,
    pub(crate) sessions: SessionStore,
    pub(crate) approvals: SharedApprovals,
    pub(crate) cancel_token: CancellationToken,
    pub(crate) next_approval_seq: Arc<AtomicU64>,
}

struct ApprovalWaitGuard<'a> {
    approvals: &'a SharedApprovals,
    key: (JobId, String),
    armed: bool,
}

impl Drop for ApprovalWaitGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&self.key);
    }
}

/// Structured progress, artifact, and approval emitter supplied to in-process handlers.
#[derive(Debug, Clone)]
pub struct JobEmitter {
    job_id: JobId,
    session_id: SessionId,
    job: Arc<RwLock<Job>>,
    artifacts: ArtifactStore,
    sessions: SessionStore,
    approvals: SharedApprovals,
    cancel_token: CancellationToken,
    next_approval_seq: Arc<AtomicU64>,
}

impl JobEmitter {
    pub(crate) fn new(parts: JobEmitterParts) -> Self {
        Self {
            job_id: parts.job_id,
            session_id: parts.session_id,
            job: parts.job,
            artifacts: parts.artifacts,
            sessions: parts.sessions,
            approvals: parts.approvals,
            cancel_token: parts.cancel_token,
            next_approval_seq: parts.next_approval_seq,
        }
    }

    /// The session owning this job.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// The identifier of this job.
    pub fn job_id(&self) -> &JobId {
        &self.job_id
    }

    /// Emit a progress update frame bounded to `0.0..=100.0`.
    pub fn emit_progress(
        &self,
        percent: f32,
        message: impl Into<String>,
        metrics: Option<serde_json::Value>,
    ) {
        let clamped = if percent.is_nan() {
            0.0
        } else {
            percent.clamp(0.0, 100.0)
        };
        let message = message.into();
        let mut job = self.job.write().unwrap_or_else(|p| p.into_inner());
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Progress {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            percent: clamped,
            message,
            metrics,
        });
    }

    /// Store `data` in the shared [`ArtifactStore`] and emit an `Artifact` frame.
    pub fn emit_artifact(
        &self,
        media_type: impl Into<String>,
        data: bytes::Bytes,
    ) -> Result<ArtifactMeta> {
        let meta = self.artifacts.put(media_type, data)?;
        let frame_meta = meta.clone();
        {
            let mut job = self.job.write().unwrap_or_else(|p| p.into_inner());
            job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Artifact {
                job_id: job_id.clone(),
                seq,
                ts_millis,
                artifact_id: frame_meta.id,
                media_type: frame_meta.media_type,
                byte_len: frame_meta.byte_len,
                inline_base64: None,
            });
        }
        Ok(meta)
    }

    /// Pause execution until a caller resolves the prompt via `job.respond` or cancels the job.
    pub async fn request_approval(
        &self,
        summary: impl Into<String>,
        impact: impl Into<String>,
        input_schema: Option<serde_json::Value>,
    ) -> Result<ApprovalResponse> {
        if self.cancel_token.is_cancelled() {
            return Err(Error::JobCancelled);
        }

        let summary = summary.into();
        let impact = impact.into();
        let approval_num = self.next_approval_seq.fetch_add(1, Ordering::Relaxed);
        let approval_id = format!("apr_{approval_num}");
        let key = (self.job_id.clone(), approval_id.clone());
        let (tx, rx) = tokio::sync::oneshot::channel();

        let mut guard = ApprovalWaitGuard {
            approvals: &self.approvals,
            key: key.clone(),
            armed: false,
        };

        let is_aborted = {
            let mut job = self.job.write().unwrap_or_else(|p| p.into_inner());
            if job.status.is_terminal() || self.cancel_token.is_cancelled() {
                true
            } else {
                {
                    let mut map = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
                    map.insert(key, tx);
                }
                guard.armed = true;
                job.status = JobStatus::AwaitingApproval {
                    approval_id: approval_id.clone(),
                    summary: summary.clone(),
                };
                job.push_structured_event(|job_id, seq, ts_millis| {
                    JobEventFrame::AwaitingApproval {
                        job_id: job_id.clone(),
                        seq,
                        ts_millis,
                        approval_id: approval_id.clone(),
                        summary: summary.clone(),
                        impact,
                        input_schema,
                    }
                });
                false
            }
        };
        if is_aborted {
            return Err(Error::JobCancelled);
        }

        if let Some(session) = self.sessions.get(&self.session_id) {
            session
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .record_audit(AuditEventKind::ApprovalRequested {
                    job_id: self.job_id.clone(),
                    approval_id,
                    summary,
                });
        }

        if self.cancel_token.is_cancelled() {
            return Err(Error::JobCancelled);
        }

        tokio::select! {
            biased;
            _ = self.cancel_token.cancelled() => {
                drop(guard);
                Err(Error::JobCancelled)
            }
            res = rx => {
                guard.armed = false;
                match res {
                    Ok(response) => {
                        let mut job = self.job.write().unwrap_or_else(|p| p.into_inner());
                        if matches!(job.status, JobStatus::AwaitingApproval { .. }) {
                            job.status = JobStatus::Running;
                        }
                        Ok(response)
                    }
                    Err(_) => Err(Error::JobCancelled),
                }
            }
        }
    }
}

/// Runtime context supplied to [`Provider::invoke_in_process`].
#[derive(Debug, Clone)]
pub struct InvocationContext {
    /// Session that owns the invoking job.
    pub session_id: SessionId,
    /// Identifier of the invoking job.
    pub job_id: JobId,
    /// Bounded top-level `x-*` extension fields carried from `session.open`.
    pub session_extensions: Arc<BTreeMap<String, serde_json::Value>>,
    /// Canonical session workspace root, if the session binds a workspace.
    pub workspace: Option<Workspace>,
    /// Resolved working directory within `workspace`, if applicable.
    pub cwd: Option<PathBuf>,
    /// Attenuated capability grants effective for this job.
    pub effective_capabilities: CapabilitySet,
    /// Cooperative cancellation token tripped on cancel or timeout.
    pub cancel_token: CancellationToken,
    /// Maximum replay-log byte cap enforced for the invoking job.
    pub byte_cap: usize,
    /// Optional absolute deadline matching the job timeout.
    pub deadline: Option<std::time::Instant>,
    /// Optional structured progress, artifact, and approval emitter.
    pub emitter: Option<JobEmitter>,
    /// When true, the handler returns a projected preview without mutating state.
    pub dry_run: bool,
}

/// Output produced by an in-process capability invocation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InProcessOutput {
    /// Standard output bytes emitted by the capability.
    pub stdout: bytes::Bytes,
    /// Standard error bytes emitted by the capability.
    pub stderr: bytes::Bytes,
    /// Optional structured JSON result emitted as a `Result` frame.
    pub result: Option<serde_json::Value>,
    /// Optional post-mutation workspace/project revision identifier.
    pub revision: Option<String>,
    /// Optional undo handle for reversing mutations.
    pub undo_token: Option<String>,
}

impl InProcessOutput {
    /// Create output with raw `stdout` bytes and empty `stderr`.
    pub fn stdout(stdout: impl Into<bytes::Bytes>) -> Self {
        Self {
            stdout: stdout.into(),
            ..Self::default()
        }
    }

    /// Create output with UTF-8 `text` on `stdout` and empty `stderr`.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            stdout: bytes::Bytes::from(text.into()),
            ..Self::default()
        }
    }

    /// Populate `result` with serialized JSON without duplicating bytes onto `stdout`.
    pub fn json<T: serde::Serialize>(value: &T) -> Result<Self> {
        let json_value = serde_json::to_value(value).map_err(|err| Error::ExecutionFailed {
            reason: format!("failed to serialize in-process JSON output: {err}"),
        })?;
        Ok(Self {
            stdout: bytes::Bytes::new(),
            result: Some(json_value),
            ..Self::default()
        })
    }

    /// Attach a typed JSON result payload.
    pub fn with_result(mut self, result: serde_json::Value) -> Self {
        self.result = Some(result);
        self
    }

    /// Attach a post-mutation revision identifier.
    pub fn with_revision(mut self, revision: impl Into<String>) -> Self {
        self.revision = Some(revision.into());
        self
    }

    /// Attach an undo token for reversing mutations.
    pub fn with_undo_token(mut self, undo_token: impl Into<String>) -> Self {
        self.undo_token = Some(undo_token.into());
        self
    }
}

/// Boxed future returned by [`Provider::invoke_in_process`].
pub type InProcessFuture<'a> = Pin<Box<dyn Future<Output = Result<InProcessOutput>> + Send + 'a>>;

/// How a [`NativeProvider`] capability is executed: a program plus an argument template.
///
/// Params are bound into argv slots by [`NativeProvider::resolve`] — NEVER interpolated
/// into a shell string — so capability invocation is free of shell injection.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionSpec {
    /// Executable name/path, passed to `Command::new` (not via `sh -c`).
    pub program: String,
    /// Argument template; each slot is a literal string or a named param reference.
    pub args_template: Vec<CapabilityArg>,
}

/// One slot in an [`ExecutionSpec`] argument template.
#[derive(Debug, Clone, PartialEq)]
pub enum CapabilityArg {
    /// A fixed argument string.
    Literal(String),
    /// A reference to a named field in the invocation's JSON params object. The field
    /// **must be a JSON string value** (`"like_this"`); non-string types (numbers,
    /// booleans, objects, arrays, null) are rejected with [`Error::CapabilityParse`]
    /// at resolve time — no coercion or stringification is performed.
    Param(String),
}

/// A fully-resolved command: program + concrete argv, ready for `Command::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommand {
    /// Executable name/path.
    pub program: String,
    /// Concrete argument vector (all params already bound in).
    pub args: Vec<String>,
}

/// A cheap catalog entry returned by [`Provider::index`]: local name + one-line description.
///
/// The name is **local** to the provider; the [`crate::ProviderRegistry`] applies namespacing
/// when a collision is detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityListing {
    /// Local capability name within this provider (e.g. `"git_diff"`).
    pub name: String,
    /// One-line human-readable description (no newlines).
    pub desc: String,
}

/// Full provider-side descriptor used to construct a [`NativeProvider`].
///
/// This is **not** returned by [`Provider::index`] (that remains cheap).  Only
/// [`Provider::describe`] exposes the schema, via [`axp_proto::CapabilityDetail`].
/// [`Provider::resolve`] uses `exec` to build a concrete argv without shell expansion.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityDescriptor {
    /// Local capability name within this provider.
    pub name: String,
    /// One-line human-readable description.
    pub desc: String,
    /// TypeScript-style signature string, e.g. `git_diff(): string`.
    pub signature: String,
    /// JSON Schema 2020-12 for the capability's parameters.
    pub schema: serde_json::Value,
    /// Execution spec: program + argument template used by [`Provider::resolve`].
    pub exec: ExecutionSpec,
}

/// A runtime capability provider.
///
/// Implementors must be `Send + Sync + 'static` so they can be stored in the
/// [`crate::ProviderRegistry`] and shared across threads.
///
/// # Contract
///
/// - [`Provider::index`] is **cheap**: no I/O, no schema work.
/// - [`Provider::describe`] may be heavier or lazy but must never panic.
/// - Both methods return [`Result`]; neither panics.
pub trait Provider: Send + Sync + 'static {
    /// Stable unique identifier for this provider, used as a namespace (e.g. `"native"`).
    fn id(&self) -> &str;

    /// Returns a cheap catalog of all capabilities: local name + one-line description only.
    ///
    /// No schema computation or I/O should occur here.
    fn index(&self) -> Result<Vec<CapabilityListing>>;

    /// Returns full detail for the capability identified by its **local** name (no provider prefix).
    ///
    /// Returns [`Error::CapabilityNotFound`] if `local_name` is not known to this provider.
    /// May perform heavier work (e.g. lazy resolution) but must never panic.
    fn describe(&self, local_name: &str) -> Result<axp_proto::CapabilityDetail>;

    /// Resolve a capability invocation to a concrete argv command.
    ///
    /// `params` is the invocation's JSON params object. Returns
    /// [`Error::CapabilityNotFound`] if the local name is unknown, or
    /// [`Error::CapabilityParse`] if a referenced param is missing or not a string.
    /// Every referenced param is validated before `Ok` is returned — no partial binding.
    fn resolve(&self, local_name: &str, params: &serde_json::Value) -> Result<ResolvedCommand>;

    /// Execution trust boundary required by this provider.
    fn trust(&self) -> ExecutionTrust {
        ExecutionTrust::SandboxedSubprocess
    }

    /// Execute a capability directly in-process when [`Self::trust`] is
    /// [`ExecutionTrust::TrustedInProcess`].
    fn invoke_in_process<'a>(
        &'a self,
        _local_name: &'a str,
        _params: &'a serde_json::Value,
        _ctx: InvocationContext,
    ) -> InProcessFuture<'a> {
        Box::pin(async move { Err(Error::NotImplemented("Provider::invoke_in_process")) })
    }
}

/// A synchronous, in-memory [`Provider`] backed by a pre-built map of [`CapabilityDescriptor`]s.
///
/// `NativeProvider` holds descriptors in a `HashMap` keyed by local name for O(1) `describe`
/// lookups.  `index` projects each stored descriptor to a [`CapabilityListing`] (name + desc
/// only; signature and schema are omitted).
pub struct NativeProvider {
    /// Stable identifier for this provider instance.
    id: String,
    /// Descriptors keyed by local name for O(1) lookup.
    descriptors: HashMap<String, CapabilityDescriptor>,
    /// Optional wire annotations keyed by local name.
    annotations: HashMap<String, axp_proto::CapabilityAnnotations>,
}

impl NativeProvider {
    /// Creates a new `NativeProvider` with the given `id` and capability `descriptors`.
    ///
    /// Returns [`Error::DuplicateCapability`] if two descriptors share a local name: a
    /// duplicate is rejected at construction rather than silently dropped, so a typo can
    /// never make a capability vanish unnoticed.
    pub fn new(id: impl Into<String>, descriptors: Vec<CapabilityDescriptor>) -> Result<Self> {
        let id = id.into();
        let mut map: HashMap<String, CapabilityDescriptor> =
            HashMap::with_capacity(descriptors.len());
        for descriptor in descriptors {
            if map.contains_key(&descriptor.name) {
                return Err(Error::DuplicateCapability {
                    provider: id,
                    name: descriptor.name,
                });
            }
            map.insert(descriptor.name.clone(), descriptor);
        }
        Ok(Self {
            id,
            descriptors: map,
            annotations: HashMap::new(),
        })
    }

    /// Attach [`CapabilityAnnotations`] (such as `requires_approval` or
    /// `destructive`) to a capability in this provider.
    #[must_use]
    pub fn with_annotations(
        mut self,
        local_name: impl Into<String>,
        annotations: axp_proto::CapabilityAnnotations,
    ) -> Self {
        self.annotations.insert(local_name.into(), annotations);
        self
    }
}

impl Provider for NativeProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn index(&self) -> Result<Vec<CapabilityListing>> {
        Ok(self
            .descriptors
            .values()
            .map(|d| CapabilityListing {
                name: d.name.clone(),
                desc: d.desc.clone(),
            })
            .collect())
    }

    fn describe(&self, local_name: &str) -> Result<axp_proto::CapabilityDetail> {
        self.descriptors
            .get(local_name)
            .map(|d| {
                let mut detail =
                    axp_proto::CapabilityDetail::new(d.signature.clone(), d.schema.clone());
                if let Some(ann) = self.annotations.get(local_name) {
                    detail = detail.with_annotations(*ann);
                }
                detail
            })
            .ok_or_else(|| Error::CapabilityNotFound {
                name: local_name.to_owned(),
            })
    }

    fn resolve(&self, local_name: &str, params: &serde_json::Value) -> Result<ResolvedCommand> {
        let descriptor =
            self.descriptors
                .get(local_name)
                .ok_or_else(|| Error::CapabilityNotFound {
                    name: local_name.to_owned(),
                })?;

        let mut args = Vec::with_capacity(descriptor.exec.args_template.len());
        for slot in &descriptor.exec.args_template {
            match slot {
                CapabilityArg::Literal(s) => args.push(s.clone()),
                CapabilityArg::Param(field) => {
                    let value = params.get(field).and_then(|v| v.as_str()).ok_or_else(|| {
                        Error::CapabilityParse {
                            raw: field.clone(),
                            reason: "missing or non-string capability param".into(),
                        }
                    })?;
                    args.push(value.to_owned());
                }
            }
        }

        Ok(ResolvedCommand {
            program: descriptor.exec.program.clone(),
            args,
        })
    }
}

type InProcessHandler = Arc<
    dyn for<'a> Fn(&'a serde_json::Value, InvocationContext) -> InProcessFuture<'a> + Send + Sync,
>;

struct InProcessCapability {
    name: String,
    desc: String,
    signature: String,
    schema: serde_json::Value,
    output_schema: Option<serde_json::Value>,
    annotations: Option<axp_proto::CapabilityAnnotations>,
    handler: InProcessHandler,
}

/// An async in-process [`Provider`] backed by registered Rust capability handlers.
pub struct InProcessProvider {
    id: String,
    capabilities: HashMap<String, InProcessCapability>,
}

impl std::fmt::Debug for InProcessProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcessProvider")
            .field("id", &self.id)
            .field("capability_count", &self.capabilities.len())
            .finish_non_exhaustive()
    }
}

/// Fluent builder for constructing an [`InProcessProvider`].
pub struct InProcessProviderBuilder {
    id: String,
    capabilities: Vec<InProcessCapability>,
}

impl std::fmt::Debug for InProcessProviderBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcessProviderBuilder")
            .field("id", &self.id)
            .field("capability_count", &self.capabilities.len())
            .finish_non_exhaustive()
    }
}

impl InProcessProvider {
    /// Start building a new [`InProcessProvider`] with the given provider `id`.
    pub fn builder(id: impl Into<String>) -> InProcessProviderBuilder {
        InProcessProviderBuilder {
            id: id.into(),
            capabilities: Vec::new(),
        }
    }
}

impl InProcessProviderBuilder {
    /// Register an async capability handler with metadata and parameter schema.
    pub fn capability<F>(
        self,
        name: impl Into<String>,
        desc: impl Into<String>,
        signature: impl Into<String>,
        schema: serde_json::Value,
        handler: F,
    ) -> Self
    where
        F: for<'a> Fn(&'a serde_json::Value, InvocationContext) -> InProcessFuture<'a>
            + Send
            + Sync
            + 'static,
    {
        self.capability_with_meta(name, desc, signature, schema, None, None, handler)
    }

    /// Register an async capability handler with optional output schema and annotations.
    #[allow(clippy::too_many_arguments)]
    pub fn capability_with_meta<F>(
        mut self,
        name: impl Into<String>,
        desc: impl Into<String>,
        signature: impl Into<String>,
        schema: serde_json::Value,
        output_schema: Option<serde_json::Value>,
        annotations: Option<axp_proto::CapabilityAnnotations>,
        handler: F,
    ) -> Self
    where
        F: for<'a> Fn(&'a serde_json::Value, InvocationContext) -> InProcessFuture<'a>
            + Send
            + Sync
            + 'static,
    {
        self.capabilities.push(InProcessCapability {
            name: name.into(),
            desc: desc.into(),
            signature: signature.into(),
            schema,
            output_schema,
            annotations,
            handler: Arc::new(handler),
        });
        self
    }

    /// Build the [`InProcessProvider`], rejecting duplicate local capability names.
    pub fn build(self) -> Result<InProcessProvider> {
        let mut map = HashMap::with_capacity(self.capabilities.len());
        for cap in self.capabilities {
            if map.contains_key(&cap.name) {
                return Err(Error::DuplicateCapability {
                    provider: self.id,
                    name: cap.name,
                });
            }
            map.insert(cap.name.clone(), cap);
        }
        Ok(InProcessProvider {
            id: self.id,
            capabilities: map,
        })
    }
}

impl Provider for InProcessProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn index(&self) -> Result<Vec<CapabilityListing>> {
        Ok(self
            .capabilities
            .values()
            .map(|cap| CapabilityListing {
                name: cap.name.clone(),
                desc: cap.desc.clone(),
            })
            .collect())
    }

    fn describe(&self, local_name: &str) -> Result<axp_proto::CapabilityDetail> {
        self.capabilities
            .get(local_name)
            .map(|cap| {
                let mut detail =
                    axp_proto::CapabilityDetail::new(cap.signature.clone(), cap.schema.clone());
                detail.output_schema = cap.output_schema.clone();
                detail.annotations = cap.annotations;
                detail
            })
            .ok_or_else(|| Error::CapabilityNotFound {
                name: local_name.to_owned(),
            })
    }

    fn resolve(&self, _local_name: &str, _params: &serde_json::Value) -> Result<ResolvedCommand> {
        Err(Error::NotImplemented("InProcessProvider::resolve"))
    }

    fn trust(&self) -> ExecutionTrust {
        ExecutionTrust::TrustedInProcess
    }

    fn invoke_in_process<'a>(
        &'a self,
        local_name: &'a str,
        params: &'a serde_json::Value,
        ctx: InvocationContext,
    ) -> InProcessFuture<'a> {
        match self.capabilities.get(local_name) {
            Some(cap) => (cap.handler)(params, ctx),
            None => {
                let name = local_name.to_owned();
                Box::pin(async move { Err(Error::CapabilityNotFound { name }) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_provider(id: &str, caps: &[(&str, &str, &str)]) -> NativeProvider {
        let descriptors = caps
            .iter()
            .map(|(name, desc, sig)| CapabilityDescriptor {
                name: name.to_string(),
                desc: desc.to_string(),
                signature: sig.to_string(),
                schema: serde_json::json!({"type": "object", "properties": {}}),
                exec: ExecutionSpec {
                    program: "true".into(),
                    args_template: vec![],
                },
            })
            .collect();
        NativeProvider::new(id, descriptors).expect("test descriptors have unique names")
    }

    #[test]
    fn index_lists_all_capabilities() {
        let provider = make_provider(
            "native",
            &[
                (
                    "git_diff",
                    "Show uncommitted changes as a patch",
                    "git_diff(): string",
                ),
                (
                    "git_log",
                    "Show recent commit history for a repo",
                    "git_log(): string",
                ),
            ],
        );

        let mut listings = provider.index().unwrap();
        listings.sort_by(|a, b| a.name.cmp(&b.name));

        assert_eq!(listings.len(), 2);
        assert_eq!(listings[0].name, "git_diff");
        assert_eq!(listings[0].desc, "Show uncommitted changes as a patch");
        assert_eq!(listings[1].name, "git_log");
        assert_eq!(listings[1].desc, "Show recent commit history for a repo");
    }

    #[test]
    fn index_does_not_include_signature_or_schema() {
        let provider = make_provider(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch",
                "git_diff(): string",
            )],
        );
        let listings = provider.index().unwrap();
        // CapabilityListing only has name and desc fields — no signature/schema
        assert_eq!(listings.len(), 1);
        assert_eq!(listings[0].name, "git_diff");
    }

    #[test]
    fn describe_known_capability_returns_correct_detail() {
        let provider = NativeProvider::new(
            "native",
            vec![CapabilityDescriptor {
                name: "git_diff".to_string(),
                desc: "Show uncommitted changes as a patch".to_string(),
                signature: "git_diff(): string".to_string(),
                schema: serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
                exec: ExecutionSpec {
                    program: "git".into(),
                    args_template: vec![CapabilityArg::Literal("diff".into())],
                },
            }],
        )
        .expect("unique descriptor");

        let detail = provider.describe("git_diff").unwrap();
        assert_eq!(detail.signature, "git_diff(): string");
        assert_eq!(
            detail.schema,
            serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}})
        );
    }

    #[test]
    fn describe_unknown_capability_returns_capability_not_found() {
        let provider = make_provider(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch",
                "git_diff(): string",
            )],
        );

        let err = provider.describe("nonexistent").unwrap_err();
        assert!(
            matches!(err, crate::Error::CapabilityNotFound { ref name } if name == "nonexistent"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn provider_id_is_correct() {
        let provider = make_provider("my_provider", &[]);
        assert_eq!(provider.id(), "my_provider");
    }

    // ── resolve tests ─────────────────────────────────────────────────────────

    fn git_diff_provider() -> NativeProvider {
        NativeProvider::new(
            "native",
            vec![CapabilityDescriptor {
                name: "git_diff".to_string(),
                desc: "Show uncommitted changes as a patch".to_string(),
                signature: "git_diff(): string".to_string(),
                schema: serde_json::json!({"type": "object", "properties": {}}),
                exec: ExecutionSpec {
                    program: "git".into(),
                    args_template: vec![CapabilityArg::Literal("diff".into())],
                },
            }],
        )
        .expect("unique descriptor")
    }

    fn path_cat_provider() -> NativeProvider {
        NativeProvider::new(
            "native",
            vec![CapabilityDescriptor {
                name: "cat_file".to_string(),
                desc: "Print the contents of the named file".to_string(),
                signature: "cat_file(path: string): string".to_string(),
                schema: serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}),
                exec: ExecutionSpec {
                    program: "cat".into(),
                    args_template: vec![CapabilityArg::Param("path".into())],
                },
            }],
        )
        .expect("unique descriptor")
    }

    #[test]
    fn resolve_literal_only_returns_correct_program_and_args() {
        let provider = git_diff_provider();
        let cmd = provider
            .resolve("git_diff", &serde_json::json!({}))
            .expect("resolve must succeed");
        assert_eq!(cmd.program, "git");
        assert_eq!(cmd.args, vec!["diff"]);
    }

    #[test]
    fn resolve_param_binding_substitutes_string_field() {
        let provider = path_cat_provider();
        let cmd = provider
            .resolve("cat_file", &serde_json::json!({"path": "/tmp/foo.txt"}))
            .expect("resolve must succeed");
        assert_eq!(cmd.program, "cat");
        assert_eq!(cmd.args, vec!["/tmp/foo.txt"]);
    }

    #[test]
    fn resolve_missing_param_returns_capability_parse() {
        let provider = path_cat_provider();
        let err = provider
            .resolve("cat_file", &serde_json::json!({}))
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::CapabilityParse { ref raw, .. } if raw == "path"),
            "expected CapabilityParse for missing param, got: {err}"
        );
    }

    #[test]
    fn resolve_non_string_param_returns_capability_parse() {
        let provider = path_cat_provider();
        let err = provider
            .resolve("cat_file", &serde_json::json!({"path": 42}))
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::CapabilityParse { ref raw, .. } if raw == "path"),
            "expected CapabilityParse for non-string param, got: {err}"
        );
    }

    #[test]
    fn resolve_unknown_local_name_returns_capability_not_found() {
        let provider = git_diff_provider();
        let err = provider
            .resolve("nonexistent", &serde_json::json!({}))
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::CapabilityNotFound { ref name } if name == "nonexistent"),
            "expected CapabilityNotFound, got: {err}"
        );
    }

    #[tokio::test]
    async fn cancellation_token_cancel_already_cancelled_and_async_wait() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());

        let token_waiter = token.clone();
        let waiter = tokio::spawn(async move {
            token_waiter.cancelled().await;
        });

        tokio::task::yield_now().await;
        token.cancel();
        assert!(token.is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("waiter must wake after cancel")
            .expect("waiter join");

        // Already-cancelled token resolves immediately.
        tokio::time::timeout(std::time::Duration::from_millis(50), token.cancelled())
            .await
            .expect("already-cancelled token must resolve immediately");
    }

    #[tokio::test]
    async fn in_process_provider_builder_rejects_duplicates_and_invokes() {
        let dup_err = InProcessProvider::builder("sim")
            .capability(
                "solve",
                "Run simulation solver in process",
                "solve(): string",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("ok")) }),
            )
            .capability(
                "solve",
                "Duplicate simulation solver in process",
                "solve(): string",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("dup")) }),
            )
            .build()
            .unwrap_err();
        assert!(
            matches!(dup_err, Error::DuplicateCapability { ref provider, ref name } if provider == "sim" && name == "solve"),
            "unexpected error: {dup_err}"
        );

        let provider = InProcessProvider::builder("sim")
            .capability(
                "echo_json",
                "Echo input value as JSON in process",
                "echo_json(value: string): object",
                serde_json::json!({
                    "type": "object",
                    "properties": { "value": { "type": "string" } },
                    "required": ["value"]
                }),
                |params, _ctx| {
                    Box::pin(async move {
                        let val = params
                            .get("value")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        InProcessOutput::json(&serde_json::json!({ "echo": val }))
                    })
                },
            )
            .build()
            .expect("valid builder");

        assert_eq!(provider.trust(), ExecutionTrust::TrustedInProcess);
        assert!(matches!(
            provider.resolve("echo_json", &serde_json::json!({})),
            Err(Error::NotImplemented("InProcessProvider::resolve"))
        ));

        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let ctx = InvocationContext {
            session_id: SessionId("s_test".to_owned()),
            job_id: JobId("j_test".to_owned()),
            session_extensions: crate::session::empty_session_extensions(),
            cwd: Some(ws.root().to_path_buf()),
            workspace: Some(ws),
            effective_capabilities: CapabilitySet::default(),
            cancel_token: CancellationToken::new(),
            byte_cap: 1024,
            deadline: None,
            emitter: None,
            dry_run: false,
        };
        let out = provider
            .invoke_in_process(
                "echo_json",
                &serde_json::json!({ "value": "hi" }),
                ctx.clone(),
            )
            .await
            .expect("invoke succeeds");
        assert!(out.stdout.is_empty());
        assert_eq!(out.result, Some(serde_json::json!({ "echo": "hi" })));
        assert!(out.stderr.is_empty());

        let missing = provider
            .invoke_in_process("missing", &serde_json::json!({}), ctx)
            .await
            .unwrap_err();
        assert!(matches!(missing, Error::CapabilityNotFound { ref name } if name == "missing"));
    }

    #[test]
    fn in_process_provider_capability_with_meta_surfaces_output_schema_and_annotations() {
        let output_schema = serde_json::json!({
            "type": "object",
            "properties": { "converged": { "type": "boolean" } },
            "required": ["converged"],
            "additionalProperties": false
        });
        let annotations = axp_proto::CapabilityAnnotations::new()
            .with_destructive(true)
            .with_requires_approval(true);

        let provider = InProcessProvider::builder("sim")
            .capability(
                "plain",
                "Capability without metadata",
                "plain(): string",
                serde_json::json!({ "type": "object" }),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::text("ok")) }),
            )
            .capability_with_meta(
                "annotated",
                "Capability with output schema and annotations",
                "annotated(): object",
                serde_json::json!({ "type": "object" }),
                Some(output_schema.clone()),
                Some(annotations),
                |_params, _ctx| Box::pin(async move { Ok(InProcessOutput::default()) }),
            )
            .build()
            .expect("valid provider");

        let plain_detail = provider.describe("plain").expect("describe plain");
        assert_eq!(plain_detail.output_schema, None);
        assert_eq!(plain_detail.annotations, None);

        let annotated_detail = provider.describe("annotated").expect("describe annotated");
        assert_eq!(annotated_detail.signature, "annotated(): object");
        assert_eq!(annotated_detail.output_schema, Some(output_schema));
        assert_eq!(annotated_detail.annotations, Some(annotations));
    }
}
