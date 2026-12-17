//! HTTP entry points of the hot methods: `axp.index`, `axp.describe`, `state.read`, `job.start`.
//!
//! Each function reads `params` from the request text with [`crate::raw_params`], authenticates
//! once, and calls the runtime with borrowed arguments, so the request builds no `Value` tree.
//! `None` sends the request to the general path. A `Some` answer is final. It equals the answer
//! of the general path for the same request, and it keeps the order of RFC 0010: authentication,
//! profile, job kind, fields, tier, grants. The reader accepts only a request with valid fields
//! and no repeated name, so the field step has nothing left to refuse here, and the tier and
//! grant steps run in the runtime as they do on the general path.

use std::borrow::Cow;

use axp_proto::{
    CapabilityDetail, IndexResponse, JobPayload, JobStartRequest, JobStartResponse, PROFILE_STATE,
    SessionId, StateReadResponse,
};
use serde_json::value::RawValue;

use crate::{
    TransportError,
    handlers::{
        authorize_session, authorize_session_with, job_start_facts, job_start_gate,
        map_session_missing_to_unauthorized,
    },
    raw_params::{Credentials, Params, read},
    state::AppState,
};

/// The session id and token of a request: its own members, else the headers.
fn credentials<'s>(
    params: &'s Params<'_>,
    bearer: Option<&'s str>,
    session_header: Option<&'s str>,
) -> Option<(&'s str, &'s str)> {
    let session_id = params.str("session_id").or(session_header)?;
    let cap_token = params.str("cap_token").or(bearer)?;
    Some((session_id, cap_token))
}

pub(crate) fn index(
    state: &AppState,
    raw: Option<&RawValue>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> Option<Result<IndexResponse, TransportError>> {
    let credentials_from = Credentials::from_headers(bearer, session_header);
    let params = read("axp.index", raw, credentials_from)?;
    let (session_id, cap_token) = credentials(&params, bearer, session_header)?;
    let limit = params.u64("limit").map(usize::try_from).transpose().ok()?;
    let session_id = SessionId(session_id.to_owned());
    if let Err(err) = authorize_session(state, &session_id, cap_token, None) {
        return Some(Err(err));
    }
    Some(
        state
            .runtime
            .index_filtered_with_query(
                &session_id,
                params.str("namespace"),
                params.str("query"),
                params.str("cursor"),
                limit,
            )
            .map_err(map_session_missing_to_unauthorized),
    )
}

pub(crate) fn describe(
    state: &AppState,
    raw: Option<&RawValue>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> Option<Result<CapabilityDetail, TransportError>> {
    let credentials_from = Credentials::from_headers(bearer, session_header);
    let params = read("axp.describe", raw, credentials_from)?;
    let (session_id, cap_token) = credentials(&params, bearer, session_header)?;
    let name = params.str("name")?;
    let session_id = SessionId(session_id.to_owned());
    let capabilities =
        match authorize_session_with(state, &session_id, cap_token, None, |session| {
            session.capabilities.clone()
        }) {
            Ok((_, capabilities)) => capabilities,
            Err(err) => return Some(Err(err)),
        };
    let registry = state.registry.read().unwrap_or_else(|p| p.into_inner());
    Some(
        registry
            .describe_for_capabilities(name, &capabilities)
            .map_err(TransportError::from),
    )
}

pub(crate) async fn state_read(
    state: &AppState,
    raw: Option<&RawValue>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> Option<Result<StateReadResponse, TransportError>> {
    let (session_id, uri) = match prepare_state_read(state, raw, bearer, session_header)? {
        Ok(ready) => ready,
        Err(err) => return Some(Err(err)),
    };
    Some(
        state
            .runtime
            .read_state_when_known(&session_id, &uri)
            .await
            .map_err(map_session_missing_to_unauthorized),
    )
}

/// Everything of `state.read` that needs the request text. It ends before the first `.await`,
/// so the future of the caller holds only the session id and the URI.
fn prepare_state_read<'a>(
    state: &AppState,
    raw: Option<&'a RawValue>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> Option<Result<(SessionId, Cow<'a, str>), TransportError>> {
    let credentials_from = Credentials::from_headers(bearer, session_header);
    let mut params = read("state.read", raw, credentials_from)?;
    let (session_id, cap_token) = credentials(&params, bearer, session_header)?;
    let session_id = SessionId(session_id.to_owned());
    if let Err(err) = authorize_session(state, &session_id, cap_token, Some(PROFILE_STATE)) {
        return Some(Err(err));
    }
    let uri = params.take_str("uri")?;
    Some(Ok((session_id, uri)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Command,
    Code,
    Capability,
}

/// Build the request of `job.start` after authentication, the profile and the job kind.
/// The caller starts the job with [`start_job`], inside `run_to_end`.
pub(crate) fn job_start(
    state: &AppState,
    raw: Option<&RawValue>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> Option<Result<JobStartRequest, TransportError>> {
    let credentials_from = Credentials::from_headers(bearer, session_header);
    let mut params = read("job.start", raw, credentials_from)?;
    let (kind, member) = match params.str("kind")? {
        "command" => (Kind::Command, "command"),
        "code" => (Kind::Code, "code"),
        "capability" => (Kind::Capability, "capability"),
        _ => return None,
    };
    let (session_id, cap_token) = credentials(&params, bearer, session_header)?;
    let session_id = SessionId(session_id.to_owned());
    let cap_token = cap_token.to_owned();
    let facts = authorize_session_with(state, &session_id, &cap_token, None, |session| {
        job_start_facts(session, member)
    });
    let (has_execution, supports_member) = match facts {
        Ok((_, facts)) => facts,
        Err(err) => return Some(Err(err)),
    };
    // A `code` job checks its kind before the profile. The other kinds check the profile first.
    if let Err(err) = job_start_gate(kind == Kind::Code, has_execution, supports_member) {
        return Some(Err(err));
    }
    let payload = match kind {
        Kind::Command => JobPayload::Command {
            command: params.take_string("command")?,
        },
        Kind::Code => JobPayload::Code {
            code: params.take_string("code")?,
            lang: params.take_string("lang"),
        },
        Kind::Capability => JobPayload::Capability {
            name: params.take_string("name")?,
            params: params.take_value("params")?,
        },
    };
    let mut request = JobStartRequest::new(session_id, cap_token, payload);
    request.cwd = params.take_string("cwd");
    request.capabilities = params.take_grants("capabilities");
    request.idempotency_key = params.take_string("idempotency_key");
    request.dry_run = params.bool("dry_run").unwrap_or(false);
    request.expected_revision = params.take_string("expected_revision");
    request.wait_ms = params.u64("wait_ms");
    Some(Ok(request))
}

/// Start the job of a request that [`job_start`] built.
pub(crate) async fn start_job(
    state: &AppState,
    request: JobStartRequest,
) -> Result<JobStartResponse, TransportError> {
    state
        .runtime
        .start_job_response(&request)
        .await
        .map_err(map_session_missing_to_unauthorized)
}
