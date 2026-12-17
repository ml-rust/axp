//! [`StudioHost`]: scoped sessions plus the six thin LLM meta-tools
//! (`find_tools`, `inspect_tools`, `read_state`, `run_tool`, `approve_job`,
//! `read_artifact`) over an in-process [`AxpRuntime`].

use std::path::Path;
use std::sync::Arc;

use axp_core::{AxpRuntime, CapToken, CapabilitySet, RuntimeCapability, SessionOptions, Workspace};
use axp_proto::{
    ApprovalDecision, Capability, DescribeBatchResponse, EnforcementTier, IndexResponse, JobId,
    JobPayload, JobRespondResponse, JobStartRequest, JobStartResponse, PROFILE_EXECUTION,
    PROTOCOL_VERSION, ResourceRef, SessionId, StateListResponse, StateReadBatchResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

/// Default bounded wait (ms) applied when a tool call omits `wait_ms`.
pub const DEFAULT_RUN_TOOL_WAIT_MS: u64 = 10_000;

/// Default lifetime in seconds of a delegated worker session.
pub const DEFAULT_WORKER_SESSION_TTL_SECS: u64 = 300;

/// Artifact metadata paired with a byte range of its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSlice {
    /// Content-addressed lowercase hex digest.
    pub artifact_id: String,
    /// Media type (for example `"image/png"`).
    pub media_type: String,
    /// Total byte length of the stored artifact.
    pub total_byte_len: u64,
    /// Inclusive start offset of this slice.
    pub start: u64,
    /// Exclusive end offset of this slice.
    pub end_exclusive: u64,
    /// Bytes in `[start, end_exclusive)`.
    pub bytes: Vec<u8>,
}

/// Arguments for [`StudioHost::run_tool`].
#[derive(Debug, Clone, PartialEq)]
pub struct RunTool {
    /// Registered capability name.
    pub name: String,
    /// Capability input parameters.
    pub params: Value,
    /// Preview without mutating state.
    pub dry_run: bool,
    /// Optimistic revision guard.
    pub expected_revision: Option<String>,
    /// Bounded synchronous wait in milliseconds.
    pub wait_ms: Option<u64>,
}

impl RunTool {
    /// Builds a committing call with [`DEFAULT_RUN_TOOL_WAIT_MS`].
    #[must_use]
    pub fn new(name: impl Into<String>, params: Value) -> Self {
        Self {
            name: name.into(),
            params,
            dry_run: false,
            expected_revision: None,
            wait_ms: Some(DEFAULT_RUN_TOOL_WAIT_MS),
        }
    }
}

/// Builds a [`CapabilitySet`] granting exactly `tool_names`.
#[must_use]
pub fn capability_set_for_tools(tool_names: &[&str]) -> CapabilitySet {
    CapabilitySet::new(
        tool_names
            .iter()
            .map(|name| RuntimeCapability::Tool((*name).to_owned()))
            .collect(),
    )
}

/// In-process AXP host shared by a studio's assistant, workers, and UI.
#[derive(Clone)]
pub struct StudioHost {
    runtime: Arc<AxpRuntime>,
}

impl std::fmt::Debug for StudioHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StudioHost").finish_non_exhaustive()
    }
}

impl StudioHost {
    /// Wraps a runtime whose studio providers are already registered.
    #[must_use]
    pub fn new(runtime: Arc<AxpRuntime>) -> Self {
        Self { runtime }
    }

    /// Borrows the runtime.
    #[must_use]
    pub fn runtime(&self) -> &Arc<AxpRuntime> {
        &self.runtime
    }

    /// Opens a session that may call in-process providers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the workspace or tier is rejected.
    pub fn open_session(
        &self,
        workspace: impl AsRef<Path>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
    ) -> Result<(SessionId, CapToken)> {
        let ws = Workspace::new(workspace)?;
        let resources = vec![
            ResourceRef::new("workspace", ws.root().to_string_lossy().into_owned())
                .with_host("local"),
        ];
        Ok(self.runtime.open_session(
            Some(ws),
            tier,
            capabilities,
            studio_session_options(resources),
        )?)
    }

    /// Opens an in-process session without a bound workspace resource.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the tier is rejected.
    pub fn open_session_without_workspace(
        &self,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
    ) -> Result<(SessionId, CapToken)> {
        Ok(self.runtime.open_session(
            None,
            tier,
            capabilities,
            studio_session_options(Vec::new()),
        )?)
    }

    /// Records `revision_tag` as the session's current revision for optimistic checks.
    pub fn set_session_revision(&self, session_id: &SessionId, revision_tag: String) {
        // An unknown session keeps no revision.
        let _ = self
            .runtime
            .sessions()
            .set_current_revision(session_id, Some(revision_tag));
    }

    /// Delegates an attenuated child session linked to `parent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the parent is gone or the grant would widen authority.
    pub fn delegate_session(
        &self,
        parent_id: &SessionId,
        capabilities: &[Capability],
        ttl_secs: Option<u64>,
        allow_in_process_providers: Option<bool>,
    ) -> Result<(SessionId, EnforcementTier, CapToken)> {
        Ok(self.runtime.delegate_session(
            parent_id,
            capabilities,
            ttl_secs,
            allow_in_process_providers,
        )?)
    }

    /// Delegates a child session granting exactly `tool_names`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::delegate_session`].
    pub fn delegate_tool_session(
        &self,
        parent_id: &SessionId,
        tool_names: &[&str],
        ttl_secs: Option<u64>,
    ) -> Result<(SessionId, EnforcementTier, CapToken)> {
        let caps: Vec<Capability> = tool_names
            .iter()
            .map(|name| Capability(format!("tool:{name}")))
            .collect();
        self.delegate_session(parent_id, &caps, ttl_secs, Some(true))
    }

    /// Closes a session and its delegated children, returning the cancelled job count.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the session does not exist.
    pub fn close_session(&self, session_id: &SessionId) -> Result<usize> {
        Ok(self.runtime.close_session(session_id)?)
    }

    /// Lists state URIs visible to the session, optionally filtered by `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the session is not active.
    pub fn list_state(
        &self,
        session_id: &SessionId,
        prefix: Option<&str>,
    ) -> Result<StateListResponse> {
        Ok(self.runtime.list_state(session_id, prefix)?)
    }

    /// Meta-tool `find_tools`: discovers session-visible capabilities.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the session is not active or the cursor is invalid.
    pub fn find_tools(
        &self,
        session_id: &SessionId,
        namespace: Option<&str>,
        query: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<IndexResponse> {
        Ok(self
            .runtime
            .index_filtered_with_query(session_id, namespace, query, cursor, limit)?)
    }

    /// Meta-tool `inspect_tools`: fetches signatures, schemas, and annotations.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when a name is unknown or not visible.
    pub fn inspect_tools(
        &self,
        session_id: &SessionId,
        names: &[String],
    ) -> Result<DescribeBatchResponse> {
        Ok(self.runtime.describe_batch(session_id, names)?)
    }

    /// Meta-tool `read_state`: reads live host state snapshots by URI.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the session is not active or the batch is too large.
    pub fn read_state(
        &self,
        session_id: &SessionId,
        uris: &[String],
    ) -> Result<StateReadBatchResponse> {
        Ok(self.runtime.read_state_batch(session_id, uris)?)
    }

    /// Meta-tool `run_tool`: invokes a capability with optional dry run,
    /// revision guard, and bounded wait.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the call is denied or cannot start.
    pub async fn run_tool(
        &self,
        session_id: &SessionId,
        call: RunTool,
    ) -> Result<JobStartResponse> {
        let mut req = JobStartRequest::new(
            session_id.clone(),
            "",
            JobPayload::Capability {
                name: call.name,
                params: call.params,
            },
        )
        .with_dry_run(call.dry_run);
        req.expected_revision = call.expected_revision;
        req.wait_ms = call.wait_ms;
        Ok(self.runtime.start_job_response(&req).await?)
    }

    /// Meta-tool `approve_job`: answers a pending approval on a paused job.
    ///
    /// Not exposed to the LLM; only a human-driven UI should call it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Axp`] when the job or approval is unknown.
    pub fn approve_job(
        &self,
        session_id: &SessionId,
        job_id: &JobId,
        approval_id: impl Into<String>,
        decision: ApprovalDecision,
        input: Option<Value>,
    ) -> Result<JobRespondResponse> {
        Ok(self
            .runtime
            .respond_approval(session_id, job_id, approval_id, decision, input)?)
    }

    /// Meta-tool `read_artifact`: reads an artifact or the byte range
    /// `[start, end_exclusive)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ArtifactNotFound`] for an unknown id or invalid range.
    pub fn read_artifact(
        &self,
        artifact_id: &str,
        start: Option<u64>,
        end_exclusive: Option<u64>,
    ) -> Result<ArtifactSlice> {
        let store = self.runtime.artifacts();
        let artifact = store
            .get(artifact_id)
            .ok_or_else(|| Error::ArtifactNotFound(format!("artifact `{artifact_id}`")))?;
        let total = artifact.meta.byte_len;
        let range_start = start.unwrap_or(0);
        let range_end = end_exclusive.unwrap_or(total);
        let slice = store
            .get_range(artifact_id, range_start, range_end)
            .ok_or_else(|| {
                Error::ArtifactNotFound(format!(
                    "invalid range [{range_start}, {range_end}) for artifact `{artifact_id}` (len {total})"
                ))
            })?;
        Ok(ArtifactSlice {
            artifact_id: artifact.meta.id,
            media_type: artifact.meta.media_type,
            total_byte_len: total,
            start: range_start,
            end_exclusive: range_end,
            bytes: slice.to_vec(),
        })
    }
}

/// Session options for a studio session: the current protocol version with its stable
/// profiles. `axp.execution` offers capability jobs only, never raw `command` jobs.
fn studio_session_options(resources: Vec<ResourceRef>) -> SessionOptions {
    let mut options = SessionOptions::for_protocol_version(PROTOCOL_VERSION);
    if let Some(execution) = options.negotiated_profiles.get_mut(PROFILE_EXECUTION) {
        execution.optional = vec!["capability".to_owned()];
    }
    options.allow_in_process_providers = true;
    options.resources = resources;
    options
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::PoisonError;

    #[test]
    fn studio_session_options_match_the_stable_profiles_with_capability_jobs_only() {
        let options = studio_session_options(Vec::new());
        assert_eq!(options.protocol_version, PROTOCOL_VERSION);
        assert!(options.allow_in_process_providers);
        let mut expected = axp_core::stable_session_profiles(PROTOCOL_VERSION);
        if let Some(execution) = expected.get_mut(PROFILE_EXECUTION) {
            execution.optional = vec!["capability".to_owned()];
        }
        assert_eq!(options.negotiated_profiles, expected);
    }

    #[test]
    fn open_session_binds_canonical_workspace_resource_and_execution_optional() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canonical = dir.path().canonicalize().expect("canonicalize");
        let host = StudioHost::new(Arc::new(AxpRuntime::new()));
        let (session_id, _) = host
            .open_session(
                dir.path(),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
            )
            .expect("open_session");

        let session = host.runtime().sessions().get(&session_id).expect("session");
        let guard = session.read().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            guard.resources,
            vec![
                ResourceRef::new("workspace", canonical.to_string_lossy().into_owned(),)
                    .with_host("local")
            ]
        );
        assert_eq!(
            guard
                .negotiated_profiles
                .get(PROFILE_EXECUTION)
                .map(|p| p.optional.clone()),
            Some(vec!["capability".to_owned()])
        );
    }

    #[test]
    fn open_session_without_workspace_binds_no_workspace_and_empty_resources() {
        let host = StudioHost::new(Arc::new(AxpRuntime::new()));
        let (session_id, _) = host
            .open_session_without_workspace(EnforcementTier::DevNone, CapabilitySet::default())
            .expect("open_session_without_workspace");

        let session = host.runtime().sessions().get(&session_id).expect("session");
        let guard = session.read().unwrap_or_else(PoisonError::into_inner);
        assert!(guard.workspace.is_none());
        assert!(guard.resources.is_empty());
    }
}
