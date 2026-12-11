//! JSON-RPC method handlers for the AXP transport layer.
//!
//! Each public function corresponds to one JSON-RPC method.  All handlers share
//! the same async signature `(state: &AppState, params: serde_json::Value) ->
//! Result<serde_json::Value, TransportError>` so that `dispatch` can call them
//! uniformly from a `match` arm.
//!
//! The two private helpers [`parse_params`] and [`to_value`] are used by every
//! handler to decode incoming parameters and encode outgoing results; do not
//! duplicate their logic inline.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_core::{ArtifactMeta, AuditEvent, AuditEventKind, CapabilitySet, Workspace};
use axp_proto::{
    DescribeBatchRequest, DescribeRequest, EnforcementTier, IndexRequest, JobCancelRequest,
    JobRespondRequest, JobStartRequest, JobStatusRequest, PROTOCOL_VERSION, SUPPORTED_FEATURES,
    SessionAuditEvent, SessionAuditEventKind, SessionAuditRequest, SessionAuditResponse,
    SessionCloseRequest, SessionCloseResponse, SessionDelegateRequest, SessionDelegateResponse,
    SessionId, SessionOpenRequest, SessionOpenResponse, StateListRequest, StateReadBatchRequest,
    StateReadRequest,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{TransportError, state::AppState};

// ── Private helpers ────────────────────────────────────────────────────────────

/// Decode JSON-RPC `params` into a typed request, mapping failure to
/// [`TransportError::InvalidParams`].
fn parse_params<T: DeserializeOwned>(params: serde_json::Value) -> Result<T, TransportError> {
    serde_json::from_value(params).map_err(|e| TransportError::InvalidParams(e.to_string()))
}

/// Serialize a typed response to a [`serde_json::Value`], mapping failure to
/// [`TransportError::Internal`].
fn to_value<T: Serialize>(v: &T) -> Result<serde_json::Value, TransportError> {
    serde_json::to_value(v).map_err(|e| TransportError::Internal(e.to_string()))
}

/// Unified authentication gate for every authenticated method.
///
/// Returns `Ok(())` only when `id` names a known session AND `presented` matches
/// that session's capability token. Both the unknown-session case and the
/// wrong-token case return the SAME [`TransportError::Unauthorized`] with the
/// same generic message, so an attacker cannot use the error to learn whether a
/// given session id exists (no existence oracle). The underlying
/// [`SessionStore::authorize`](axp_core::SessionStore::authorize) comparison is
/// constant-time.
fn require_authorized_session(
    state: &AppState,
    id: &SessionId,
    presented: &str,
) -> Result<(), TransportError> {
    if !state.sessions.authorize(id, presented) {
        return Err(TransportError::Unauthorized);
    }
    Ok(())
}

fn authenticated_session_capabilities(
    state: &AppState,
    id: &SessionId,
    presented: &str,
) -> Result<CapabilitySet, TransportError> {
    require_authorized_session(state, id, presented)?;
    let session = state.sessions.get(id).ok_or(TransportError::Unauthorized)?;
    let guard = session.read().unwrap_or_else(|p| p.into_inner());
    if guard.is_closing() || guard.is_expired() {
        return Err(TransportError::Unauthorized);
    }
    Ok(guard.capabilities.clone())
}

fn map_session_missing_to_unauthorized(err: axp_core::Error) -> TransportError {
    match err {
        axp_core::Error::SessionNotFound(_) => TransportError::Unauthorized,
        other => TransportError::Runtime(other),
    }
}

fn validate_protocol_version(version: &str) -> Result<(), TransportError> {
    let expected_major = PROTOCOL_VERSION.split('.').next().unwrap_or("0");
    let invalid = || TransportError::InvalidParams(format!("invalid protocol_version `{version}`"));
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = version.split('.');
    let major = parts.next().ok_or_else(invalid)?;
    let minor = parts.next().ok_or_else(invalid)?;
    let patch_valid = parts.next().is_none_or(is_digits);
    if !is_digits(major) || !is_digits(minor) || !patch_valid || parts.next().is_some() {
        return Err(invalid());
    }
    if major != expected_major {
        return Err(TransportError::InvalidParams(format!(
            "unsupported protocol_version `{version}`; expected major {expected_major}"
        )));
    }
    Ok(())
}

fn negotiate_features(requested: &[String]) -> Vec<String> {
    if requested.is_empty() {
        return SUPPORTED_FEATURES
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
    }
    SUPPORTED_FEATURES
        .iter()
        .filter(|feature| requested.iter().any(|req| req == *feature))
        .map(|feature| (*feature).to_owned())
        .collect()
}

fn system_time_to_millis(timestamp: SystemTime) -> u64 {
    let millis = timestamp
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn audit_event_to_wire(event: &AuditEvent) -> Result<SessionAuditEvent, TransportError> {
    let kind = match &event.kind {
        AuditEventKind::SessionOpened => SessionAuditEventKind::SessionOpened,
        AuditEventKind::SessionClosed => SessionAuditEventKind::SessionClosed,
        AuditEventKind::JobStarted { job_id } => SessionAuditEventKind::JobStarted {
            job_id: job_id.clone(),
        },
        AuditEventKind::JobFinished { job_id, status } => SessionAuditEventKind::JobFinished {
            job_id: job_id.clone(),
            status: status.clone(),
        },
        AuditEventKind::ApprovalRequested {
            job_id,
            approval_id,
            summary,
        } => SessionAuditEventKind::ApprovalRequested {
            job_id: job_id.clone(),
            approval_id: approval_id.clone(),
            summary: summary.clone(),
        },
        AuditEventKind::ApprovalResponded {
            job_id,
            approval_id,
            decision,
        } => SessionAuditEventKind::ApprovalResponded {
            job_id: job_id.clone(),
            approval_id: approval_id.clone(),
            decision: *decision,
        },
        other => {
            return Err(TransportError::Internal(format!(
                "unsupported session audit event kind: {other:?}"
            )));
        }
    };
    Ok(SessionAuditEvent {
        ts_millis: system_time_to_millis(event.timestamp),
        kind,
    })
}

// ── Method handlers ────────────────────────────────────────────────────────────

/// Handle `session.open`: open an isolated workspace session.
///
/// Parses the workspace path and capability grants from the request, mints a
/// new session id and a fresh sparse-capability [`CapToken`](axp_core::CapToken),
/// stores the token on the session, and returns a [`SessionOpenResponse`]
/// carrying the raw token, the assigned id, and the granted tier.
///
/// The `cap_token` is the unforgeable credential the client must present on
/// subsequent calls; the `session_id` remains a non-secret addressing handle.
/// Subsequent authenticated RPCs enforce the presented token and keep unknown
/// sessions indistinguishable from bad tokens.
pub(crate) async fn session_open(
    state: &AppState,
    params: serde_json::Value,
    bearer: Option<&str>,
) -> Result<serde_json::Value, TransportError> {
    if state
        .policy
        .bootstrap_token
        .as_ref()
        .is_some_and(|expected| !bearer.is_some_and(|token| expected.verify(token)))
    {
        return Err(TransportError::Unauthorized);
    }

    let normalized_params = if params.is_null() {
        serde_json::json!({})
    } else {
        params
    };
    let req = parse_params::<SessionOpenRequest>(normalized_params)?;
    let resp = open_session_with_policy(state, &req)?;
    to_value(&resp)
}

/// Shared fail-closed session opener enforcing `ServerPolicy` defaults, workspace root
/// containment, sandbox tier policy, capability ceilings, and per-session scratch dirs.
pub(crate) fn open_session_with_policy(
    state: &AppState,
    req: &SessionOpenRequest,
) -> Result<SessionOpenResponse, TransportError> {
    if let Some(version) = &req.protocol_version {
        validate_protocol_version(version)?;
    }

    let sandbox_tier = req
        .sandbox_tier
        .or(state.policy.default_sandbox_tier)
        .ok_or_else(|| TransportError::InvalidParams("missing sandbox_tier".into()))?;

    if sandbox_tier == EnforcementTier::DevNone && !state.policy.allow_dev_none {
        return Err(TransportError::PolicyDenied(
            "dev-none sandbox tier is disabled by server policy".into(),
        ));
    }

    // Validate capabilities and ceiling BEFORE creating any ephemeral directory on disk.
    let caps = match &req.capabilities {
        Some(wire_caps) => CapabilitySet::from_wire(wire_caps)?,
        None => state
            .policy
            .default_capabilities
            .clone()
            .unwrap_or_default(),
    };
    if let Some(max_caps) = &state.policy.max_capabilities {
        for grant in caps.grants() {
            if !max_caps.permits(grant) {
                return Err(TransportError::PolicyDenied(format!(
                    "capability `{grant}` exceeds server policy ceiling"
                )));
            }
        }
    }

    struct EphemeralDirGuard(Option<PathBuf>);
    impl Drop for EphemeralDirGuard {
        fn drop(&mut self) {
            if let Some(dir) = self.0.take() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    let (workspace, mut ephemeral_guard) = match &req.workspace {
        Some(raw) => (Workspace::new(raw)?, EphemeralDirGuard(None)),
        None => match &state.policy.default_workspace {
            Some(crate::DefaultWorkspace::Shared(root)) => {
                (Workspace::new(root)?, EphemeralDirGuard(None))
            }
            Some(crate::DefaultWorkspace::PerSessionSubdir(root)) => {
                let dir_path = create_ephemeral_session_dir(root)?;
                let guard = EphemeralDirGuard(Some(dir_path.clone()));
                let ws = Workspace::new(&dir_path)?;
                (ws, guard)
            }
            None => return Err(TransportError::InvalidParams("missing workspace".into())),
        },
    };

    if !state.policy.allowed_workspace_roots.is_empty()
        && !state
            .policy
            .allowed_workspace_roots
            .iter()
            .any(|root| workspace.root().starts_with(root))
    {
        return Err(axp_core::Error::WorkspaceViolation {
            path: workspace.root().to_path_buf(),
        }
        .into());
    }

    let negotiated_features = negotiate_features(&req.features);
    let id = state.next_session_id();
    let cap_token = axp_core::CapToken::generate()?;
    let resp = SessionOpenResponse {
        cap_token: cap_token.expose().to_owned(),
        session_id: id.clone(),
        granted_tier: sandbox_tier,
        protocol_version: Some(PROTOCOL_VERSION.to_owned()),
        features: negotiated_features,
    };
    state.sessions.open_with_options(
        id.clone(),
        workspace,
        sandbox_tier,
        caps,
        cap_token,
        axp_core::SessionOptions {
            allow_in_process_providers: state.policy.allow_in_process_providers,
        },
    )?;
    if let Some(dir) = ephemeral_guard.0.take() {
        state.register_ephemeral_workspace(id, dir);
    }
    Ok(resp)
}

fn create_ephemeral_session_dir(root: &std::path::Path) -> Result<PathBuf, TransportError> {
    let suffix = axp_core::CapToken::generate()?.expose().to_owned();
    let subdir = root.join(format!("sess_{suffix}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&subdir)
            .map_err(|e| TransportError::Internal(format!("create session workspace: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&subdir)
            .map_err(|e| TransportError::Internal(format!("create session workspace: {e}")))?;
    }
    Ok(subdir)
}

/// Handle `session.delegate`: mint an attenuated child session linked to a live parent session.
pub(crate) async fn session_delegate(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<SessionDelegateRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let (session_id, granted_tier, cap_token) = state.runtime.delegate_session(
        &req.session_id,
        &req.capabilities,
        req.ttl_secs,
        req.allow_in_process_providers,
    )?;
    to_value(&SessionDelegateResponse {
        session_id,
        granted_tier,
        cap_token: cap_token.expose().to_owned(),
    })
}

/// Handle `session.close`: close a live session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Marks the session as closing,
/// cancels all running jobs owned by the session, and removes the session from
/// the live store so subsequent authenticated calls fail authorization.
pub(crate) async fn session_close(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<SessionCloseRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    state
        .runtime
        .close_session(&req.session_id)
        .map_err(|_| TransportError::Unauthorized)?;
    state.cleanup_ephemeral_workspace(&req.session_id);
    to_value(&SessionCloseResponse { ok: true })
}

/// Handle `session.audit`: return audit events for a live session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Audit events are mapped to wire
/// values while holding the session read lock and serialized after the lock is
/// released.
pub(crate) async fn session_audit(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<SessionAuditRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let events = {
        let session = state
            .sessions
            .get(&req.session_id)
            .ok_or(TransportError::Unauthorized)?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        guard
            .audit_events()
            .iter()
            .map(audit_event_to_wire)
            .collect::<Result<Vec<_>, _>>()?
    };
    let resp = SessionAuditResponse { events };
    to_value(&resp)
}

/// Handle `axp.index`: return the capability catalog for a session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). The returned catalog is scoped
/// to the session grants and optional namespace, keyword query, and pagination.
pub(crate) async fn index(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<IndexRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state
        .runtime
        .index_filtered_with_query(
            &req.session_id,
            req.namespace.as_deref(),
            req.query.as_deref(),
            req.cursor.as_deref(),
            req.limit,
        )
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `state.list`: list read-only host state summaries, optionally filtered by URI prefix.
pub(crate) async fn state_list(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<StateListRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state
        .runtime
        .list_state(&req.session_id, req.prefix.as_deref())?;
    to_value(&resp)
}

/// Handle `state.read`: read one host state entry by URI.
pub(crate) async fn state_read(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<StateReadRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state.runtime.read_state(&req.session_id, &req.uri)?;
    to_value(&resp)
}

/// Handle `state.read_batch`: read multiple host state entries by URI.
pub(crate) async fn state_read_batch(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<StateReadBatchRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state
        .runtime
        .read_state_batch(&req.session_id, &req.uris)
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `axp.describe`: return full detail for one capability by name.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). The capability name is then
/// resolved within the session-scoped catalog (unknown or ungranted name →
/// `NOT_FOUND`).
pub(crate) async fn describe(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<DescribeRequest>(params)?;
    let capabilities = authenticated_session_capabilities(state, &req.session_id, &req.cap_token)?;
    let reg = state.registry.read().unwrap_or_else(|p| p.into_inner());
    let detail = reg.describe_for_capabilities(&req.name, &capabilities)?;
    to_value(&detail)
}

/// Handle `axp.describe_batch`: return full detail for multiple capabilities by name.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Every requested capability name
/// is validated within the session-scoped catalog (unknown or ungranted name →
/// `NOT_FOUND`).
pub(crate) async fn describe_batch(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<DescribeBatchRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state
        .runtime
        .describe_batch(&req.session_id, &req.names)
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `job.start`: start a new job in an existing session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// On success, delegates to [`JobEngine::start`]; the engine performs all
/// capability/cwd validation.
pub(crate) async fn job_start(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<JobStartRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let job_id = state
        .runtime
        .start_job_idempotent(&req, req.idempotency_key.as_deref())
        .await?;
    let resp = if let Some(wait_ms) = req.wait_ms {
        state
            .runtime
            .wait_job_response(&req.session_id, &job_id, wait_ms)
            .await?
    } else {
        axp_proto::JobStartResponse {
            job_id,
            status: None,
            result: None,
            revision: None,
            undo_token: None,
            artifacts: Vec::new(),
        }
    };
    to_value(&resp)
}

/// Handle `job.status`: return the current status of a job.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// Delegates to [`JobEngine::status`]; returns `NOT_FOUND` if the job is
/// unknown or not owned by the specified session.
pub(crate) async fn job_status(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<JobStatusRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state.engine.status(&req)?;
    to_value(&resp)
}

/// Handle `job.cancel`: cancel a running job.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// Delegates to [`JobEngine::cancel`]; returns `NOT_FOUND` if the job is
/// unknown or not owned by the specified session.  Returns `ok: false` (not an
/// error) when the job has already finished.
pub(crate) async fn job_cancel(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<JobCancelRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state.engine.cancel(&req)?;
    to_value(&resp)
}

/// Handle `job.respond`: resolve a pending approval prompt on a paused job.
pub(crate) async fn job_respond(
    state: &AppState,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let req = parse_params::<JobRespondRequest>(params)?;
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    let resp = state.engine.respond(&req)?;
    to_value(&resp)
}

// ── Artifact data plane handlers ───────────────────────────────────────────────

/// Build a JSON error response with an HTTP `status` and `{ error: { code, message, data? } }` body.
pub(crate) fn artifact_error_response(status: StatusCode, code: i64, message: &str) -> Response {
    artifact_error_response_with_detail(status, code, message, None)
}

/// Build a JSON error response with an HTTP `status` and optional structured [`axp_proto::ErrorDetail`].
pub(crate) fn artifact_error_response_with_detail(
    status: StatusCode,
    code: i64,
    message: &str,
    detail: Option<axp_proto::ErrorDetail>,
) -> Response {
    let error = match detail.and_then(|d| serde_json::to_value(d).ok()) {
        Some(data) => serde_json::json!({ "code": code, "message": message, "data": data }),
        None => serde_json::json!({ "code": code, "message": message }),
    };
    crate::codec::json_response(status, &serde_json::json!({ "error": error }))
}

/// Authenticate an HTTP request using `Authorization: Bearer <token>` and `x-axp-session-id`.
///
/// Rejects missing, duplicate, or invalid credentials and closing/expired sessions with
/// [`StatusCode::UNAUTHORIZED`].
pub(crate) fn require_header_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionId, StatusCode> {
    let Some(token) = crate::router::extract_bearer_token(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Some(sid_trimmed) = crate::router::extract_session_id_header(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let session_id = SessionId(sid_trimmed.to_owned());
    if !state.sessions.authorize(&session_id, token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Some(session) = state.sessions.get(&session_id) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let guard = session.read().unwrap_or_else(|p| p.into_inner());
    if guard.is_closing() || guard.is_expired() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(session_id)
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_byte_range(raw: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let trimmed = raw.trim();
    let (unit, spec) = trimmed.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let spec = spec.trim();
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    match (start_str.is_empty(), end_str.is_empty()) {
        (true, true) => None,
        (true, false) => {
            let suffix = parse_ascii_u64(end_str)?;
            if suffix == 0 {
                return None;
            }
            let end = total_len - 1;
            let start = total_len.saturating_sub(suffix);
            Some((start, end))
        }
        (false, true) => {
            let start = parse_ascii_u64(start_str)?;
            if start >= total_len {
                return None;
            }
            Some((start, total_len - 1))
        }
        (false, false) => {
            let start = parse_ascii_u64(start_str)?;
            let end = parse_ascii_u64(end_str)?;
            if start > end || start >= total_len {
                return None;
            }
            Some((start, end.min(total_len - 1)))
        }
    }
}

fn artifact_headers(meta: &ArtifactMeta) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let content_type = HeaderValue::from_str(&meta.media_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(etag_val) = HeaderValue::from_str(&format!("\"{}\"", meta.id)) {
        headers.insert(header::ETAG, etag_val);
    }
    if let Some(filename) = &meta.filename
        && let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
    {
        headers.insert(header::CONTENT_DISPOSITION, disp);
    }
    headers
}

fn range_not_satisfiable_response(total_len: u64) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
        headers.insert(header::CONTENT_RANGE, val);
    }
    (StatusCode::RANGE_NOT_SATISFIABLE, headers).into_response()
}

/// Handle `PUT /artifacts`: store raw artifact bytes and return `201 Created` JSON `ArtifactMeta`.
pub(crate) async fn put_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(status) = require_header_session(&state, &headers) {
        return artifact_error_response(status, crate::jsonrpc::UNAUTHORIZED, "unauthorized");
    }

    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();

    let filename = match headers.get("x-axp-filename") {
        Some(val) => match val.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => {
                return artifact_error_response(
                    StatusCode::BAD_REQUEST,
                    crate::jsonrpc::INVALID_PARAMS,
                    "x-axp-filename must be valid UTF-8",
                );
            }
        },
        None => None,
    };

    match state
        .runtime
        .artifacts()
        .put_with_filename(media_type, filename, body)
    {
        Ok(meta) => crate::codec::json_response(StatusCode::CREATED, &meta),
        Err(axp_core::Error::LogBufferOverflow { cap }) => artifact_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            crate::jsonrpc::INVALID_PARAMS,
            &format!("artifact exceeds maximum byte capacity of {cap}"),
        ),
        Err(axp_core::Error::InvalidParams { reason }) => artifact_error_response(
            StatusCode::BAD_REQUEST,
            crate::jsonrpc::INVALID_PARAMS,
            &reason,
        ),
        Err(err) => artifact_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::jsonrpc::INTERNAL_ERROR,
            &err.to_string(),
        ),
    }
}

/// Handle `GET /artifacts/{id}`: stream raw artifact bytes with `ETag`, `Content-Type`, and `Range`.
pub(crate) async fn get_artifact(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session_id = match require_header_session(&state, &headers) {
        Ok(sid) => sid,
        Err(status) => {
            return artifact_error_response(status, crate::jsonrpc::UNAUTHORIZED, "unauthorized");
        }
    };
    if !axp_core::is_valid_artifact_id(&id) {
        return artifact_error_response(
            StatusCode::NOT_FOUND,
            crate::jsonrpc::NOT_FOUND,
            &format!("artifact not found: {id}"),
        );
    }
    if state.policy.enforce_artifact_read_grant {
        let required = axp_core::RuntimeCapability::ArtifactRead(Some(id.clone()));
        let permitted = state.sessions.get(&session_id).is_some_and(|handle| {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            session.capabilities.permits(&required)
        });
        if !permitted {
            return artifact_error_response(
                StatusCode::FORBIDDEN,
                crate::jsonrpc::DENIED,
                &format!("capability denied: requires `artifact.read({id})`"),
            );
        }
    }

    let mut range_headers = headers.get_all(header::RANGE).iter();
    if let Some(first_range) = range_headers.next() {
        let Some(meta) = state.runtime.artifacts().meta(&id) else {
            return artifact_error_response(
                StatusCode::NOT_FOUND,
                crate::jsonrpc::NOT_FOUND,
                &format!("artifact not found: {id}"),
            );
        };
        let total_len = meta.byte_len;
        let valid_single = range_headers.next().is_none();
        let parsed = if valid_single {
            first_range
                .to_str()
                .ok()
                .and_then(|raw| parse_byte_range(raw, total_len))
        } else {
            None
        };

        let Some((start, end)) = parsed else {
            return range_not_satisfiable_response(total_len);
        };
        let Some(end_exclusive) = end.checked_add(1) else {
            return range_not_satisfiable_response(total_len);
        };
        let Some(slice) = state
            .runtime
            .artifacts()
            .get_range(&id, start, end_exclusive)
        else {
            if state.runtime.artifacts().meta(&id).is_none() {
                return artifact_error_response(
                    StatusCode::NOT_FOUND,
                    crate::jsonrpc::NOT_FOUND,
                    &format!("artifact not found: {id}"),
                );
            }
            return range_not_satisfiable_response(total_len);
        };

        let mut out_headers = artifact_headers(&meta);
        if let Ok(range_val) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_len}")) {
            out_headers.insert(header::CONTENT_RANGE, range_val);
        }
        if let Ok(len_val) = HeaderValue::from_str(&slice.len().to_string()) {
            out_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        return (StatusCode::PARTIAL_CONTENT, out_headers, Body::from(slice)).into_response();
    }

    let Some(artifact) = state.runtime.artifacts().get(&id) else {
        return artifact_error_response(
            StatusCode::NOT_FOUND,
            crate::jsonrpc::NOT_FOUND,
            &format!("artifact not found: {id}"),
        );
    };

    let mut out_headers = artifact_headers(&artifact.meta);
    if let Ok(len_val) = HeaderValue::from_str(&artifact.data.len().to_string()) {
        out_headers.insert(header::CONTENT_LENGTH, len_val);
    }
    (StatusCode::OK, out_headers, Body::from(artifact.data)).into_response()
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use axp_proto::SessionId;
    use serde_json::{Value, json};

    use crate::{
        AppState,
        jsonrpc::{
            INVALID_PARAMS, INVALID_REQUEST, JsonRpcRequest, JsonRpcResponse, METHOD_NOT_FOUND,
            NOT_FOUND, UNAUTHORIZED,
        },
        router::dispatch,
    };

    /// Call `dispatch` and return the JSON-serialized response as a `Value`.
    async fn call(state: &AppState, method: &str, params: Value) -> Value {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: method.into(),
            params,
        };
        let resp: JsonRpcResponse = dispatch(state, req).await;
        serde_json::to_value(&resp).expect("JsonRpcResponse must serialize")
    }

    /// Open a session over a real tempdir and return `(session_id, cap_token)`.
    /// Keep the caller's `dir` alive for the duration of the test so the path
    /// remains valid. The returned `cap_token` is the credential every
    /// authenticated call must present.
    async fn open_session(state: &AppState, dir: &tempfile::TempDir) -> (SessionId, String) {
        open_session_with_capabilities(state, dir, &["proc.spawn"]).await
    }

    async fn open_session_with_capabilities(
        state: &AppState,
        dir: &tempfile::TempDir,
        capabilities: &[&str],
    ) -> (SessionId, String) {
        let ws = dir.path().to_string_lossy().into_owned();
        let v = call(
            state,
            "session.open",
            json!({
                "workspace": ws,
                "sandbox_tier": "dev-none",
                "capabilities": capabilities
            }),
        )
        .await;
        let id_str = v["result"]["session_id"]
            .as_str()
            .expect("session_id must be a string")
            .to_owned();
        let token = v["result"]["cap_token"]
            .as_str()
            .expect("cap_token must be a string")
            .to_owned();
        (SessionId(id_str), token)
    }

    // ── session.open ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn session_open_returns_session_id_with_s_prefix() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let v = call(
            &state,
            "session.open",
            json!({
                "workspace": dir.path().to_string_lossy(),
                "sandbox_tier": "dev-none",
                "capabilities": ["proc.spawn"]
            }),
        )
        .await;
        let id = v["result"]["session_id"].as_str().expect("session_id");
        assert!(id.starts_with("s_"), "expected s_ prefix, got: {id}");
        let _dir = dir; // keep alive
    }

    // ── axp.index ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn session_close_invalidates_session() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED after close: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_close_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_close_cancels_running_jobs() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let started = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "sleep 30"
            }),
        )
        .await;
        let job_id = axp_proto::JobId(
            started["result"]["job_id"]
                .as_str()
                .expect("job_id must be string")
                .to_owned(),
        );
        let handle = state
            .engine
            .jobs()
            .get(&job_id)
            .expect("job must exist in store");

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let mut final_status = None;
        for _ in 0..200 {
            let status = handle.read().unwrap().status.clone();
            if status.is_terminal() {
                final_status = Some(status);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            final_status,
            Some(axp_core::JobStatus::Killed),
            "running job should be killed when session closes"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_audit_includes_open_and_job_events() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let started = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "printf audit"
            }),
        )
        .await;
        let job_id = started["result"]["job_id"]
            .as_str()
            .expect("job_id must be string")
            .to_owned();

        let mut terminal = false;
        for _ in 0..100 {
            let status = call(
                &state,
                "job.status",
                json!({ "session_id": sid.0, "cap_token": token, "job_id": job_id }),
            )
            .await;
            if matches!(
                status["result"]["status"]["status"].as_str(),
                Some("exited" | "killed" | "failed")
            ) {
                terminal = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(terminal, "job did not reach terminal state");

        let audit = call(
            &state,
            "session.audit",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let events = audit["result"]["events"]
            .as_array()
            .expect("events must be an array");
        let names: Vec<&str> = events
            .iter()
            .filter_map(|event| event["event"].as_str())
            .collect();
        assert!(names.contains(&"session_opened"), "events: {events:?}");
        assert!(names.contains(&"job_started"), "events: {events:?}");
        assert!(names.contains(&"job_finished"), "events: {events:?}");
        assert!(
            events
                .iter()
                .all(|event| event["ts_millis"].as_u64().is_some()),
            "expected timestamps on audit events: {events:?}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_audit_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "session.audit",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn index_valid_session_returns_builtin_entries() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) =
            open_session_with_capabilities(&state, &dir, &["tool:git_diff", "tool:git_log"]).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert!(
            names.contains(&"git_diff"),
            "expected git_diff in index: {names:?}"
        );
        assert!(
            names.contains(&"git_log"),
            "expected git_log in index: {names:?}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn index_proc_spawn_alone_returns_empty_entries() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        assert!(
            entries.is_empty(),
            "proc.spawn alone must return empty index, got: {entries:?}"
        );

        let desc = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            desc["error"]["code"], NOT_FOUND,
            "proc.spawn alone must not expose git_diff in describe: {desc}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn index_unknown_session_returns_unauthorized() {
        // Unknown session at an authenticated endpoint is deliberately
        // indistinguishable from a bad token: both yield UNAUTHORIZED (no
        // existence oracle).
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": "s_unknown", "cap_token": "ct_whatever" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for unknown session: {v}"
        );
    }

    #[tokio::test]
    async fn index_tool_grant_returns_only_matching_capability() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert_eq!(
            names,
            vec!["git_diff"],
            "unexpected index entries: {names:?}"
        );
        let _dir = dir; // keep alive
    }

    // ── axp.describe ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn describe_unknown_capability_returns_not_found() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "nonexistent_cap" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], NOT_FOUND,
            "expected NOT_FOUND for unknown capability: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong", "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_tool_grant_returns_matching_capability_detail() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            v["result"]["signature"], "git_diff(): string",
            "expected git_diff detail: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_tool_grant_hides_other_capabilities() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_log" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], NOT_FOUND,
            "expected NOT_FOUND for ungranted capability: {v}"
        );
        let _dir = dir; // keep alive
    }

    // ── job.start ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn job_start_returns_job_id() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "echo hi"
            }),
        )
        .await;
        let job_id = v["result"]["job_id"]
            .as_str()
            .expect("job_id must be string");
        assert!(
            job_id.starts_with("j_"),
            "expected j_ prefix, got: {job_id}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn job_start_malformed_params_returns_invalid_params() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(
            &state,
            "job.start",
            json!({ "session_id": "s_1" /* missing kind */ }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], INVALID_PARAMS,
            "expected INVALID_PARAMS for missing kind: {v}"
        );
    }

    // ── unknown / deferred methods ─────────────────────────────────────────────

    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(&state, "frobnicate", json!(null)).await;
        assert_eq!(
            v["error"]["code"], METHOD_NOT_FOUND,
            "expected METHOD_NOT_FOUND for unknown method: {v}"
        );
    }

    #[tokio::test]
    async fn job_attach_directs_to_streaming_endpoint() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(&state, "job.attach", json!(null)).await;
        assert_eq!(
            v["error"]["code"], INVALID_REQUEST,
            "expected INVALID_REQUEST for job.attach (served over GET /job/attach): {v}"
        );
    }

    #[tokio::test]
    async fn session_open_negotiates_version_and_features() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");

        let default_open = call(
            &state,
            "session.open",
            json!({
                "workspace": dir.path().to_string_lossy(),
                "sandbox_tier": "dev-none",
                "capabilities": []
            }),
        )
        .await;
        assert_eq!(default_open["result"]["protocol_version"], "0.1.0");
        assert_eq!(
            default_open["result"]["features"],
            json!(axp_proto::SUPPORTED_FEATURES)
        );

        let subset_open = call(
            &state,
            "session.open",
            json!({
                "workspace": dir.path().to_string_lossy(),
                "sandbox_tier": "dev-none",
                "capabilities": [],
                "protocol_version": "0.1.0",
                "features": ["state", "unknown-feature", "delegation", "state"]
            }),
        )
        .await;
        assert_eq!(subset_open["result"]["protocol_version"], "0.1.0");
        assert_eq!(
            subset_open["result"]["features"],
            json!(["delegation", "state"])
        );

        let bad_major = call(
            &state,
            "session.open",
            json!({
                "workspace": dir.path().to_string_lossy(),
                "sandbox_tier": "dev-none",
                "capabilities": [],
                "protocol_version": "1.0.0"
            }),
        )
        .await;
        assert_eq!(bad_major["error"]["code"], INVALID_PARAMS);
    }

    #[tokio::test]
    async fn index_supports_namespace_pagination_and_rejects_bad_cursor() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &["tool:git_diff", "tool:git_log", "tool:read_file"],
        )
        .await;

        let p1 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "namespace": "native",
                "limit": 2
            }),
        )
        .await;
        assert_eq!(
            p1["result"]["entries"],
            json!([
                {"name": "git_diff", "desc": p1["result"]["entries"][0]["desc"]},
                {"name": "git_log", "desc": p1["result"]["entries"][1]["desc"]},
            ])
        );
        let cursor = p1["result"]["next_cursor"]
            .as_str()
            .expect("next_cursor")
            .to_owned();

        let p2 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "namespace": "native",
                "limit": 2,
                "cursor": cursor
            }),
        )
        .await;
        assert_eq!(p2["result"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(p2["result"]["entries"][0]["name"], "read_file");
        assert!(p2["result"].get("next_cursor").is_none());

        let bad_limit = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "limit": 0
            }),
        )
        .await;
        assert_eq!(bad_limit["error"]["code"], INVALID_PARAMS);

        let bad_cursor = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "cursor": "bad"
            }),
        )
        .await;
        assert_eq!(bad_cursor["error"]["code"], INVALID_PARAMS);
    }

    #[tokio::test]
    async fn session_delegate_and_state_dispatch_end_to_end() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        state.runtime.state().set(
            "state://project/mesh",
            "application/json",
            json!({"elements": 128}),
        );
        state.runtime.state().set(
            "state://solver/tol",
            "application/json",
            json!({"tol": 1e-6}),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) =
            open_session_with_capabilities(&state, &dir, &["tool:git_diff", "tool:git_log"]).await;

        let delegated = call(
            &state,
            "session.delegate",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "capabilities": ["tool:git_diff"],
                "ttl_secs": 120
            }),
        )
        .await;
        assert!(
            delegated.get("error").is_none(),
            "delegate error: {delegated}"
        );
        let child_sid = delegated["result"]["session_id"]
            .as_str()
            .expect("child session_id")
            .to_owned();
        let child_tok = delegated["result"]["cap_token"]
            .as_str()
            .expect("child cap_token")
            .to_owned();

        let child_idx = call(
            &state,
            "axp.index",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
        assert_eq!(child_idx["result"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(child_idx["result"]["entries"][0]["name"], "git_diff");

        let listed = call(
            &state,
            "state.list",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "prefix": "state://project/"
            }),
        )
        .await;
        assert_eq!(
            listed["result"]["entries"],
            json!([{
                "uri": "state://project/mesh",
                "content_type": "application/json",
                "revision": 1
            }])
        );

        let read = call(
            &state,
            "state.read",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "uri": "state://project/mesh"
            }),
        )
        .await;
        assert_eq!(read["result"]["value"], json!({"elements": 128}));

        let missing = call(
            &state,
            "state.read",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "uri": "state://missing"
            }),
        )
        .await;
        assert_eq!(missing["error"]["code"], NOT_FOUND);

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let after_close = call(
            &state,
            "state.list",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
        assert_eq!(after_close["error"]["code"], UNAUTHORIZED);
    }

    #[tokio::test]
    async fn job_start_with_wait_ms_returns_inline_completion_or_pending_on_timeout() {
        use std::sync::Arc;

        let provider = axp_core::InProcessProvider::builder("sim")
            .capability(
                "fast_result",
                "Emit artifact and JSON result for synchronous fast-path",
                "fast_result(): object",
                json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter");
                        emitter
                            .emit_artifact(
                                "text/plain",
                                axum::body::Bytes::from_static(b"artifact-body"),
                            )
                            .expect("emit artifact");
                        Ok(axp_core::InProcessOutput::json(&json!({ "sum": 7 }))?
                            .with_revision("rev_sync")
                            .with_undo_token("undo_sync"))
                    })
                },
            )
            .capability(
                "slow_result",
                "Sleep past short wait_ms to exercise pending timeout path",
                "slow_result(): object",
                json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        tokio::select! {
                            _ = ctx.cancel_token.cancelled() => Err(axp_core::Error::JobCancelled),
                            _ = tokio::time::sleep(std::time::Duration::from_millis(120)) => {
                                axp_core::InProcessOutput::json(&json!({ "late": true }))
                            }
                        }
                    })
                },
            )
            .build()
            .expect("valid provider");

        let mut registry = axp_core::builtin_registry();
        registry
            .register(Arc::new(provider))
            .expect("register provider");
        let state = AppState::with_registry(registry)
            .with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = state
            .runtime
            .open_session(
                dir.path(),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::new(vec![
                    axp_core::RuntimeCapability::Tool("fast_result".into()),
                    axp_core::RuntimeCapability::Tool("slow_result".into()),
                ]),
                axp_core::SessionOptions {
                    allow_in_process_providers: true,
                },
            )
            .expect("open session");
        let token_str = token.expose().to_owned();

        let fast = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token_str,
                "kind": "capability",
                "name": "fast_result",
                "params": {},
                "wait_ms": 2000
            }),
        )
        .await;
        assert!(fast.get("error").is_none(), "fast job.start error: {fast}");
        assert_eq!(
            fast["result"]["status"],
            json!({ "status": "exited", "code": 0 })
        );
        assert_eq!(fast["result"]["result"], json!({ "sum": 7 }));
        assert_eq!(fast["result"]["revision"], "rev_sync");
        assert_eq!(fast["result"]["undo_token"], "undo_sync");
        assert_eq!(fast["result"]["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(fast["result"]["artifacts"][0]["media_type"], "text/plain");
        assert_eq!(fast["result"]["artifacts"][0]["byte_len"], 13);

        let slow = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token_str,
                "kind": "capability",
                "name": "slow_result",
                "params": {},
                "wait_ms": 10
            }),
        )
        .await;
        assert!(slow.get("error").is_none(), "slow job.start error: {slow}");
        let slow_obj = slow["result"].as_object().expect("result object");
        assert!(slow_obj.contains_key("job_id"));
        assert!(!slow_obj.contains_key("status"));
        assert!(!slow_obj.contains_key("result"));
        assert!(!slow_obj.contains_key("revision"));
        assert!(!slow_obj.contains_key("undo_token"));
        assert!(!slow_obj.contains_key("artifacts"));

        state.runtime.close_session(&sid).expect("close session");
    }

    fn discovery_test_state() -> AppState {
        use std::sync::Arc;

        let descriptor = |name: &str, desc: &str, sig: &str| axp_core::CapabilityDescriptor {
            name: name.to_owned(),
            desc: desc.to_owned(),
            signature: sig.to_owned(),
            schema: json!({
                "type": "object",
                "properties": { "target": { "type": "string" } },
                "additionalProperties": false
            }),
            exec: axp_core::ExecutionSpec {
                program: "true".into(),
                args_template: Vec::new(),
            },
        };
        let provider = axp_core::NativeProvider::new(
            "eng",
            vec![
                descriptor(
                    "fea_mesh",
                    "Generate finite element mesh from CAD geometry",
                    "fea_mesh(target: string): object",
                ),
                descriptor(
                    "fea_solve",
                    "Solve linear structural step on prepared mesh",
                    "fea_solve(target: string): object",
                ),
                descriptor(
                    "stress_eval",
                    "Evaluate stress tensor from FEA displacement field",
                    "stress_eval(target: string): object",
                ),
                descriptor(
                    "material_lookup",
                    "Look up isotropic material stiffness and density values",
                    "material_lookup(target: string): object",
                ),
                descriptor(
                    "thermal_step",
                    "Compute steady heat flux from MATERIAL properties",
                    "thermal_step(target: string): object",
                ),
                descriptor(
                    "hidden_fea",
                    "Hidden FEA tool that must stay invisible to session",
                    "hidden_fea(target: string): object",
                ),
            ],
        )
        .expect("valid provider");
        let mut registry = axp_core::builtin_registry();
        registry
            .register(Arc::new(provider))
            .expect("register provider");
        AppState::with_registry(registry)
            .with_policy(crate::ServerPolicy::default().with_allow_dev_none(true))
    }

    #[tokio::test]
    async fn index_supports_case_insensitive_query_with_pagination() {
        let state = discovery_test_state();
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &[
                "tool:fea_mesh",
                "tool:fea_solve",
                "tool:stress_eval",
                "tool:material_lookup",
                "tool:thermal_step",
            ],
        )
        .await;

        let p1 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "fea",
                "limit": 2
            }),
        )
        .await;
        let p1_names: Vec<&str> = p1["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(p1_names, vec!["fea_mesh", "fea_solve"]);
        let cursor = p1["result"]["next_cursor"]
            .as_str()
            .expect("next_cursor")
            .to_owned();

        let p2 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "fea",
                "limit": 2,
                "cursor": cursor
            }),
        )
        .await;
        let p2_names: Vec<&str> = p2["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(p2_names, vec!["stress_eval"]);
        assert!(p2["result"].get("next_cursor").is_none());

        let mat = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "MATERIAL"
            }),
        )
        .await;
        let mat_names: Vec<&str> = mat["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(mat_names, vec!["material_lookup", "thermal_step"]);
    }

    #[tokio::test]
    async fn describe_batch_returns_multiple_and_preserves_zero_existence_oracle() {
        let state = discovery_test_state();
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &["tool:fea_mesh", "tool:material_lookup"],
        )
        .await;

        let ok = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "material_lookup"]
            }),
        )
        .await;
        assert!(ok.get("error").is_none(), "unexpected error: {ok}");
        assert_eq!(
            ok["result"]["capabilities"]["fea_mesh"]["signature"],
            "fea_mesh(target: string): object"
        );
        assert_eq!(
            ok["result"]["capabilities"]["material_lookup"]["signature"],
            "material_lookup(target: string): object"
        );

        let bad_token = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": "ct_wrong",
                "names": ["fea_mesh"]
            }),
        )
        .await;
        assert_eq!(bad_token["error"]["code"], UNAUTHORIZED);

        let too_many_names = vec!["fea_mesh"; 51];
        let over_cap = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": too_many_names
            }),
        )
        .await;
        assert_eq!(over_cap["error"]["code"], INVALID_PARAMS);

        let ungranted = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "hidden_fea"]
            }),
        )
        .await;
        let unknown = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "missing_cap"]
            }),
        )
        .await;
        assert_eq!(ungranted["error"]["code"], NOT_FOUND);
        assert_eq!(unknown["error"]["code"], NOT_FOUND);
        assert_eq!(
            ungranted["error"]["message"]
                .as_str()
                .expect("message")
                .replace("hidden_fea", "<CAP>"),
            unknown["error"]["message"]
                .as_str()
                .expect("message")
                .replace("missing_cap", "<CAP>")
        );
    }

    #[tokio::test]
    async fn state_read_batch_returns_entries_and_rejects_missing_or_oversized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        state.runtime.state().set(
            "state://project/mesh",
            "application/json",
            json!({"elements": 5000}),
        );
        state.runtime.state().set(
            "state://solver/tol",
            "application/json",
            json!({"tol": 1e-6}),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let ok = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": ["state://project/mesh", "state://solver/tol"]
            }),
        )
        .await;
        assert!(ok.get("error").is_none(), "unexpected error: {ok}");
        assert_eq!(
            ok["result"]["entries"]["state://project/mesh"]["value"],
            json!({"elements": 5000})
        );
        assert_eq!(
            ok["result"]["entries"]["state://solver/tol"]["value"],
            json!({"tol": 1e-6})
        );

        let bad_token = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": "ct_wrong",
                "uris": ["state://project/mesh"]
            }),
        )
        .await;
        assert_eq!(bad_token["error"]["code"], UNAUTHORIZED);

        let too_many_uris = vec!["state://project/mesh"; 51];
        let over_cap = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": too_many_uris
            }),
        )
        .await;
        assert_eq!(over_cap["error"]["code"], INVALID_PARAMS);

        let missing = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": ["state://project/mesh", "state://missing"]
            }),
        )
        .await;
        assert_eq!(missing["error"]["code"], NOT_FOUND);
    }
}
