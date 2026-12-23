//! Resumable Server-Sent-Events (SSE) handler for `job.attach`.
//!
//! The JSON-RPC `POST /` endpoint cannot stream, so attach is served over a
//! dedicated `GET /job/attach` route that emits the job's log frames as an SSE
//! event stream (`text/event-stream`).
//!
//! Resumption follows standard SSE semantics: each event's `id:` carries the
//! frame's monotonic sequence number, and a reconnecting client may send a
//! `Last-Event-ID` header (resuming from `id + 1`) or the inclusive
//! `from_offset` query param. `Last-Event-ID` takes precedence over
//! `from_offset`.

use axum::{
    body::Bytes,
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use serde::Deserialize;

use crate::{
    TransportError,
    jsonrpc::{CONFLICT, DENIED, INVALID_PARAMS, NOT_FOUND, NOT_IMPLEMENTED, UNAUTHORIZED},
    state::AppState,
};

// ── Send-safety assertion ──────────────────────────────────────────────────────

// Both streams are moved into SSE bodies and driven on axum's multi-thread
// runtime, so they MUST be `Send`. This compile-time check fails loudly if
// that invariant is ever broken upstream.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<axp_core::JobLogStream>();
    assert_send::<axp_core::JobEventStream>();
};

// ── Query params ────────────────────────────────────────────────────────────────

/// JSON body for `POST /job/attach`.
#[derive(Debug, Deserialize)]
pub(crate) struct AttachPostBody {
    job_id: axp_proto::JobId,
    #[serde(default)]
    from_offset: u64,
    #[serde(default)]
    format: Option<String>,
}

// ── Error type ──────────────────────────────────────────────────────────────────

/// Error wrapper for the SSE GET endpoint.
///
/// Unlike the JSON-RPC handlers (which return protocol errors in-body with HTTP
/// 200), an HTTP streaming endpoint should signal failure with a real HTTP
/// status. This wraps a [`TransportError`], maps its JSON-RPC code to an HTTP
/// status, and renders an `{ "error": { code, message } }` JSON body.
pub(crate) struct AttachError(TransportError);

impl From<axp_core::Error> for AttachError {
    fn from(e: axp_core::Error) -> Self {
        AttachError(TransportError::Runtime(e))
    }
}

impl From<TransportError> for AttachError {
    fn from(e: TransportError) -> Self {
        AttachError(e)
    }
}

impl From<crate::strict_validate::StrictValidationError> for AttachError {
    fn from(e: crate::strict_validate::StrictValidationError) -> Self {
        Self(e.into())
    }
}

impl axum::response::IntoResponse for AttachError {
    fn into_response(self) -> Response {
        let err = self.0.to_jsonrpc_error();
        let status = match err.code {
            NOT_FOUND => StatusCode::NOT_FOUND,
            DENIED => StatusCode::FORBIDDEN,
            UNAUTHORIZED => StatusCode::UNAUTHORIZED,
            INVALID_PARAMS => StatusCode::BAD_REQUEST,
            CONFLICT => StatusCode::CONFLICT,
            NOT_IMPLEMENTED => StatusCode::NOT_IMPLEMENTED,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        crate::codec::json_response(
            status,
            &serde_json::json!({
                "error": { "code": err.code, "message": err.message, "data": err.data }
            }),
        )
    }
}

// ── Handler ─────────────────────────────────────────────────────────────────────

fn sse_json_event<T: serde::Serialize>(seq: u64, frame: &T) -> Option<Event> {
    let data = crate::codec::to_string(frame).ok()?;
    Some(Event::default().id(seq.to_string()).data(data))
}

/// Axum handler for `GET /job/attach`.
///
/// Builds the [`axp_core::JobLogStream`] for the requested job and streams its
/// frames as SSE. The resume offset is `id + 1` when `Last-Event-ID` parses as
/// `u64`, otherwise `from_offset`.
///
/// Each SSE event sets `id:` to the frame's `seq` and `data:` to the frame's
/// JSON encoding. The stream ends naturally once the job is terminal and its log
/// buffer is fully drained, so attaching to an already-finished job replays the
/// buffer and then closes.
///
/// Returns [`AttachError`] (mapped to an HTTP status) when the job is unknown or
/// not owned by the session.
pub(crate) fn parse_raw_query(raw: &str) -> Result<Vec<(String, String)>, TransportError> {
    let mut pairs = Vec::new();
    if raw.is_empty() {
        return Ok(pairs);
    }
    for part in raw.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        pairs.push((percent_decode_query(k)?, percent_decode_query(v)?));
    }
    Ok(pairs)
}

fn percent_decode_query(input: &str) -> Result<String, TransportError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(TransportError::InvalidParams(
                        "invalid percent-encoding in query".into(),
                    ));
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or_else(|| {
                    TransportError::InvalidParams("invalid percent-encoding".into())
                })?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or_else(|| {
                    TransportError::InvalidParams("invalid percent-encoding".into())
                })?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| TransportError::InvalidParams("invalid UTF-8 in query".into()))
}

fn query_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

pub(crate) async fn attach_sse(
    State(state): State<AppState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, AttachError> {
    let pairs = parse_raw_query(raw_query.as_deref().unwrap_or(""))?;
    if query_get(&pairs, "cap_token").is_some() {
        return Err(AttachError::from(TransportError::Unauthorized));
    }

    let query_session_id = query_get(&pairs, "session_id").map(str::to_owned);
    let ticket = query_get(&pairs, "ticket").map(str::to_owned);
    let job_id_str = query_get(&pairs, "job_id").unwrap_or("");

    // A matching ticket is consumed only after every other check passes, so a refused
    // request leaves it usable. A mismatched ticket is consumed at once.
    let mut pending_ticket = None;
    let (session_id, cap_token) = if let Some(ticket) = ticket {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(AttachError::from(TransportError::Unauthorized));
        }
        let expected_session = match (
            query_session_id,
            crate::router::extract_session_id_header(&headers),
        ) {
            (Some(query_sid), _) => Some(axp_proto::SessionId(query_sid)),
            (None, Some(header_sid)) => Some(axp_proto::SessionId(header_sid.to_owned())),
            (None, None) if headers.contains_key("x-axp-session-id") => {
                return Err(AttachError::from(TransportError::Unauthorized));
            }
            (None, None) => None,
        };
        let target = axp_proto::AttachTicketTarget::Job {
            job_id: axp_proto::JobId(job_id_str.to_owned()),
        };
        let sid = state
            .check_attach_ticket_consuming_mismatch(&ticket, expected_session.as_ref(), &target)
            .ok_or_else(|| AttachError::from(TransportError::Unauthorized))?;
        pending_ticket = Some((ticket, expected_session, target));
        (sid, String::new())
    } else {
        let cap_token = match crate::router::extract_bearer_token(&headers) {
            Some(bearer) => bearer.to_owned(),
            None if headers.contains_key(header::AUTHORIZATION) => {
                return Err(AttachError::from(TransportError::Unauthorized));
            }
            None => {
                return Err(AttachError::from(TransportError::InvalidParams(
                    "missing cap_token".into(),
                )));
            }
        };

        let session_id = match (
            query_session_id,
            crate::router::extract_session_id_header(&headers),
        ) {
            (Some(query_sid), _) => query_sid,
            (None, Some(header_sid)) => header_sid.to_owned(),
            (None, None) if headers.contains_key("x-axp-session-id") => {
                return Err(AttachError::from(TransportError::Unauthorized));
            }
            (None, None) => {
                return Err(AttachError::from(TransportError::InvalidParams(
                    "missing session_id".into(),
                )));
            }
        };

        let sid = axp_proto::SessionId(session_id);
        (sid, cap_token)
    };

    let is_v1 = if pending_ticket.is_some() {
        let Some((active, has_execution_profile, is_v1)) =
            state.sessions.get(&session_id).map(|handle| {
                let guard = handle.read().unwrap_or_else(|p| p.into_inner());
                (
                    !guard.is_closing() && !guard.is_expired(),
                    guard.has_profile(axp_proto::PROFILE_EXECUTION),
                    guard.is_v1(),
                )
            })
        else {
            return Err(AttachError::from(TransportError::Unauthorized));
        };
        if !active {
            return Err(AttachError::from(TransportError::Unauthorized));
        }
        if !has_execution_profile {
            return Err(AttachError::from(axp_core::Error::NotImplemented(
                "profile not negotiated",
            )));
        }
        is_v1
    } else {
        let (is_v1, ()) = crate::handlers::authorize_session_with(
            &state,
            &session_id,
            &cap_token,
            Some(axp_proto::PROFILE_EXECUTION),
            |_| (),
        )?;
        is_v1
    };

    if is_v1 {
        crate::strict_validate::validate_job_attach_query_v1(&pairs)?;
    }

    let job_id = query_get(&pairs, "job_id")
        .map(str::to_owned)
        .ok_or_else(|| AttachError::from(TransportError::InvalidParams("missing job_id".into())))?;
    let query_from_offset = match query_get(&pairs, "from_offset") {
        Some(raw) => raw.parse::<u64>().map_err(|_| {
            AttachError::from(TransportError::InvalidParams("invalid from_offset".into()))
        })?,
        None => 0,
    };
    let format = query_get(&pairs, "format").map(str::to_owned);
    check_attach_format(format.as_deref(), is_v1)?;

    // `Last-Event-ID` identifies the last received frame, so resume from id + 1.
    let from_offset = match parse_last_event_id(&headers, is_v1)? {
        Some(next) => next,
        None => query_from_offset,
    };

    let session_id = match pending_ticket {
        Some((ticket, expected_session, target)) => state
            .redeem_attach_ticket(&ticket, expected_session.as_ref(), &target)
            .ok_or_else(|| AttachError::from(TransportError::Unauthorized))?,
        None => session_id,
    };
    let req = axp_proto::JobAttachRequest::new(session_id, cap_token, axp_proto::JobId(job_id))
        .with_from_offset(from_offset);

    stream_attach(&state, &req, format.as_deref(), is_v1)
}

/// Axum handler for `POST /job/attach`.
pub(crate) async fn attach_sse_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AttachError> {
    let val: serde_json::Value = crate::codec::from_slice(&body)
        .map_err(|e| AttachError::from(TransportError::InvalidParams(e)))?;

    let body_cap_token = val
        .get("cap_token")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let cap_token = match (
        crate::router::extract_bearer_token(&headers),
        body_cap_token,
    ) {
        (Some(bearer), _) => bearer.to_owned(),
        (None, Some(body_token)) => body_token,
        (None, None) if headers.contains_key(header::AUTHORIZATION) => {
            return Err(AttachError::from(TransportError::Unauthorized));
        }
        (None, None) => {
            return Err(AttachError::from(TransportError::InvalidParams(
                "missing cap_token".into(),
            )));
        }
    };

    let body_session_id = val
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(|s| axp_proto::SessionId(s.to_owned()));
    let session_id = match (
        crate::router::extract_session_id_header(&headers),
        body_session_id,
    ) {
        (Some(header_sid), _) => axp_proto::SessionId(header_sid.to_owned()),
        (None, Some(body_sid)) => body_sid,
        (None, None) if headers.contains_key("x-axp-session-id") => {
            return Err(AttachError::from(TransportError::Unauthorized));
        }
        (None, None) => {
            return Err(AttachError::from(TransportError::InvalidParams(
                "missing session_id".into(),
            )));
        }
    };

    let (is_v1, ()) = crate::handlers::authorize_session_with(
        &state,
        &session_id,
        &cap_token,
        Some(axp_proto::PROFILE_EXECUTION),
        |_| (),
    )?;

    if is_v1 {
        crate::strict_validate::validate_job_attach_body_v1(&val, Some(&body[..]))?;
    }

    let body: AttachPostBody = serde_json::from_value(val)
        .map_err(|e| AttachError::from(TransportError::InvalidParams(e.to_string())))?;

    let from_offset = match parse_last_event_id(&headers, is_v1)? {
        Some(next) => next,
        None => body.from_offset,
    };

    let req = axp_proto::JobAttachRequest::new(session_id, cap_token, body.job_id)
        .with_from_offset(from_offset);

    stream_attach(&state, &req, body.format.as_deref(), is_v1)
}

pub(crate) fn parse_last_event_id(
    headers: &HeaderMap,
    _is_v1: bool,
) -> Result<Option<u64>, TransportError> {
    // RFC 0010 §4: HTTP headers are not strictly rejected; a malformed `Last-Event-ID`
    // falls back to `from_offset` / `from_seq`, while a valid integer resumes at `id + 1`.
    Ok(headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|id| id.saturating_add(1)))
}

fn stream_attach(
    state: &AppState,
    req: &axp_proto::JobAttachRequest,
    format: Option<&str>,
    is_v1: bool,
) -> Result<Response, AttachError> {
    let effective_format = if is_v1 { Some("structured") } else { format };

    match effective_format {
        None | Some("log") => {
            let mut stream = state.engine.attach(req)?;
            let body = async_stream::stream! {
                while let Some(frame) = stream.next().await {
                    // A frame that fails to serialize is dropped rather than tearing down
                    // the stream; LogEventFrame is plain data, so this is effectively
                    // unreachable.
                    if let Some(event) = sse_json_event(frame.seq, &frame) {
                        yield Ok::<Event, std::convert::Infallible>(event);
                    }
                }
            };
            let mut resp = Sse::new(body)
                .keep_alive(KeepAlive::default())
                .into_response();
            resp.headers_mut()
                .insert("x-accel-buffering", HeaderValue::from_static("no"));
            Ok(resp)
        }
        Some("structured") => {
            let mut stream = state.engine.attach_events(req)?;
            let body = async_stream::stream! {
                while let Some(frame) = stream.next().await {
                    if let Some(event) = sse_json_event(frame.seq(), &frame) {
                        yield Ok::<Event, std::convert::Infallible>(event);
                    }
                }
            };
            let mut resp = Sse::new(body)
                .keep_alive(KeepAlive::default())
                .into_response();
            resp.headers_mut()
                .insert("x-accel-buffering", HeaderValue::from_static("no"));
            Ok(resp)
        }
        Some(other) => Err(unsupported_attach_format(other)),
    }
}

fn unsupported_attach_format(format: &str) -> AttachError {
    AttachError::from(TransportError::InvalidParams(format!(
        "unsupported attach format `{format}`"
    )))
}

/// Refuse an attach format that `stream_attach` cannot serve, before any ticket is consumed.
fn check_attach_format(format: Option<&str>, is_v1: bool) -> Result<(), AttachError> {
    match if is_v1 { Some("structured") } else { format } {
        None | Some("log" | "structured") => Ok(()),
        Some(other) => Err(unsupported_attach_format(other)),
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use axp_core::{
        AppendLogEvent, CapToken, CapabilitySet, Job, JobReplayLog, JobStatus, LogBuffer,
        LogStream, RuntimeCapability, Workspace,
    };
    use axp_proto::{EnforcementTier, JobId, JobPayload, JobStartRequest, SessionId};
    use axum::body::{Body, Bytes, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use axum::response::Response;
    use tower::ServiceExt;

    use crate::{router::build_router, state::AppState};

    /// Poll a job to a terminal state so the SSE stream is finite (bounded ~5s).
    async fn poll_terminal(state: &AppState, id: &JobId) {
        for _ in 0..500 {
            if let Some(handle) = state.engine.jobs().get(id) {
                let terminal = handle
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .status
                    .is_terminal();
                if terminal {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("job did not reach a terminal state within timeout");
    }

    /// Build a `dev-none` session with `proc.spawn` over a tempdir, start an
    /// `echo hello` job, poll it to terminal, and return
    /// `(state, sid, token, jid, dir)`. The `token` is the capability token the
    /// session was opened with — the same value every authenticated call (and
    /// the SSE attach endpoint) must present.
    async fn finished_job() -> (AppState, SessionId, String, JobId, tempfile::TempDir) {
        finished_job_on(axp_proto::PROTOCOL_VERSION).await
    }

    /// Both session shapes: `1.0.0` streams structured events, `0.2.0` streams log frames.
    const VERSIONS: [&str; 2] = [axp_proto::PROTOCOL_VERSION, axp_proto::PROTOCOL_VERSION_0_2];

    /// Like `finished_job`, on a session that negotiated `version`.
    async fn finished_job_on(
        version: &str,
    ) -> (AppState, SessionId, String, JobId, tempfile::TempDir) {
        let state = AppState::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sid = SessionId("s_attach".into());
        // Mint the token here and keep a copy of its exposed string BEFORE moving
        // the `CapToken` into `open()`, so the test can present the matching token.
        let cap_token = CapToken::generate().expect("entropy");
        let token = cap_token.expose().to_owned();
        state
            .sessions
            .open_with_options(
                sid.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                cap_token,
                axp_core::SessionOptions::for_protocol_version(version),
            )
            .expect("open session");
        let req = JobStartRequest::new(
            sid.clone(),
            token.clone(),
            JobPayload::Command {
                command: "echo hello".into(),
            },
        );
        let jid = state.engine.start(&req).await.expect("start");
        poll_terminal(&state, &jid).await;
        (state, sid, token, jid, dir)
    }

    /// One decoded log chunk of an attach stream.
    #[derive(Debug)]
    struct Chunk {
        seq: u64,
        data: Vec<u8>,
    }

    /// Decode every log chunk of an SSE body, in either wire shape. A `0.2.0` frame carries
    /// `data` as a JSON number array. A `1.x` event has `kind: "log"` and base64 `data`.
    /// Events of any other kind carry no log bytes and are skipped.
    fn collected_frames(body: &str) -> Vec<Chunk> {
        use base64::Engine as _;
        let mut chunks = Vec::new();
        for line in body.lines() {
            let Some(json) = line.strip_prefix("data:") else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(json.trim()) else {
                continue;
            };
            if value.get("kind").is_some_and(|k| k != "log") {
                continue;
            }
            let Some(seq) = value.get("seq").and_then(|v| v.as_u64()) else {
                continue;
            };
            let data = match value.get("data") {
                Some(serde_json::Value::String(text)) => {
                    base64::engine::general_purpose::STANDARD.decode(text).ok()
                }
                Some(array @ serde_json::Value::Array(_)) => {
                    serde_json::from_value::<Vec<u8>>(array.clone()).ok()
                }
                _ => None,
            };
            let Some(data) = data else {
                continue;
            };
            chunks.push(Chunk { seq, data });
        }
        chunks
    }

    /// Parse an SSE response body, decode each `data:` line and concatenate the raw log
    /// bytes. This checks the real wire contract of both shapes, not a text substring.
    fn collected_log_bytes(body: &str) -> Vec<u8> {
        collected_frames(body)
            .into_iter()
            .flat_map(|chunk| chunk.data)
            .collect()
    }

    fn assert_non_sse_response(resp: &Response) {
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            !ctype.contains("text/event-stream"),
            "expected a non-SSE response, got content-type: {ctype}"
        );
    }

    fn assert_bad_request_without_sse(resp: &Response, context: &str) {
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "{context} must return HTTP 400"
        );
        assert_non_sse_response(resp);
    }

    #[tokio::test]
    async fn attach_streams_terminal_job_as_sse() {
        for version in VERSIONS {
            attach_streams_terminal_job_as_sse_on(version).await;
        }
    }

    async fn attach_streams_terminal_job_as_sse_on(version: &str) {
        let (state, sid, token, jid, _dir) = finished_job_on(version).await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::OK);
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ctype.contains("text/event-stream"),
            "expected SSE content-type, got: {ctype}"
        );

        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains("id:"), "expected SSE id field: {body}");
        assert!(body.contains("data:"), "expected SSE data field: {body}");
        // Decode the frames and assert the real log payload round-trips. `echo
        // hello` produces "hello\n".
        let payload = collected_log_bytes(&body);
        assert!(
            payload.windows(5).any(|w| w == b"hello"),
            "expected decoded log payload to contain `hello`, got bytes {payload:?} from body: {body}"
        );
    }

    #[tokio::test]
    async fn attach_resume_past_last_seq_omits_earlier_frames() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        // First attach from 0 to discover the last sequence number.
        let full_uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=0",
            sid.0, jid.0
        );
        let full_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(full_uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(full_resp.status(), StatusCode::OK);
        let full_bytes = to_bytes(full_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let full_body = String::from_utf8_lossy(&full_bytes);
        let last_seq: u64 = full_body
            .lines()
            .filter_map(|l| l.strip_prefix("id:"))
            .filter_map(|v| v.trim().parse::<u64>().ok())
            .max()
            .expect("at least one SSE id");
        let next_seq = last_seq + 1;

        // Exact end-of-stream offset returns 200 OK with empty tail.
        let eos_uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset={next_seq}",
            sid.0, jid.0
        );
        let eos_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(eos_uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(eos_resp.status(), StatusCode::OK);
        let eos_bytes = to_bytes(eos_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let eos_body = String::from_utf8_lossy(&eos_bytes);
        assert!(
            collected_log_bytes(&eos_body).is_empty(),
            "resume at next_seq must not replay earlier frames: {eos_body}"
        );

        // Out-of-window offset returns 409 Conflict with replay_gap details.
        let gap_uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=1000000",
            sid.0, jid.0
        );
        let gap_resp = router
            .oneshot(
                Request::builder()
                    .uri(gap_uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(gap_resp.status(), StatusCode::CONFLICT);
        let gap_bytes = to_bytes(gap_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let gap_json: serde_json::Value = serde_json::from_slice(&gap_bytes).expect("gap json");
        assert_eq!(gap_json["error"]["data"]["details"]["reason"], "replay_gap");
        assert!(gap_json["error"]["data"]["details"]["earliest_seq"].is_u64());
        assert_eq!(gap_json["error"]["data"]["details"]["latest_seq"], last_seq);
    }

    #[tokio::test]
    async fn attach_last_event_id_header_overrides_from_offset() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        // Discover last_seq from offset 0.
        let uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=0",
            sid.0, jid.0
        );
        let full_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(full_resp.status(), StatusCode::OK);
        let full_bytes = to_bytes(full_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let full_body = String::from_utf8_lossy(&full_bytes);
        let last_seq: u64 = full_body
            .lines()
            .filter_map(|l| l.strip_prefix("id:"))
            .filter_map(|v| v.trim().parse::<u64>().ok())
            .max()
            .expect("at least one SSE id");
        // Last-Event-ID at last_seq overrides from_offset=0 and returns empty tail
        // (attach_sse resumes at Last-Event-ID + 1).
        let eos_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("last-event-id", last_seq.to_string())
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(eos_resp.status(), StatusCode::OK);
        let eos_bytes = to_bytes(eos_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let eos_body = String::from_utf8_lossy(&eos_bytes);
        assert!(
            collected_log_bytes(&eos_body).is_empty(),
            "Last-Event-ID must override from_offset and suppress replay: {eos_body}"
        );

        // Out-of-window Last-Event-ID returns 409 Conflict with replay_gap details.
        let gap_resp = router
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("last-event-id", "1000000")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(gap_resp.status(), StatusCode::CONFLICT);
        let gap_bytes = to_bytes(gap_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let gap_json: serde_json::Value = serde_json::from_slice(&gap_bytes).expect("gap json");
        assert_eq!(gap_json["error"]["data"]["details"]["reason"], "replay_gap");
        assert!(gap_json["error"]["data"]["details"]["earliest_seq"].is_u64());
        assert_eq!(gap_json["error"]["data"]["details"]["latest_seq"], last_seq);
    }

    #[tokio::test]
    async fn attach_malformed_last_event_id_falls_back_to_from_offset() {
        for version in VERSIONS {
            attach_malformed_last_event_id_falls_back_to_from_offset_on(version).await;
        }
    }

    async fn attach_malformed_last_event_id_falls_back_to_from_offset_on(version: &str) {
        let (state, sid, token, jid, _dir) = finished_job_on(version).await;
        let router = build_router(state);
        let uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=0",
            sid.0, jid.0
        );
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("last-event-id", "not-a-number")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let body = String::from_utf8_lossy(&bytes);
        let payload = collected_log_bytes(&body);
        assert!(
            payload.windows(5).any(|w| w == b"hello"),
            "malformed Last-Event-ID must fall back to from_offset and replay `hello`: {body}"
        );
    }

    #[tokio::test]
    async fn attach_unknown_job_returns_not_found() {
        let (state, sid, token, _jid, _dir) = finished_job().await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id=j_nope", sid.0);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn attach_missing_cap_token_returns_bad_request_without_sse() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_bad_request_without_sse(&resp, "missing cap_token");
    }

    #[tokio::test]
    async fn attach_malformed_from_offset_returns_bad_request_without_sse() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=not-a-number",
            sid.0, jid.0
        );
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_bad_request_without_sse(&resp, "malformed from_offset");
    }

    #[tokio::test]
    async fn attach_missing_required_query_fields_returns_bad_request_without_sse() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let cases = [
            (
                "missing session_id",
                format!("/job/attach?job_id={}", jid.0),
            ),
            (
                "missing job_id",
                format!("/job/attach?session_id={}", sid.0),
            ),
        ];

        for (case, uri) in cases {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "localhost")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");

            assert_bad_request_without_sse(&resp, case);
        }
    }

    #[tokio::test]
    async fn attach_bad_token_does_not_stream_logs() {
        // A valid session+job but a WRONG cap_token must be rejected before the
        // log stream is built: the response must not be a 200 SSE stream.
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, "Bearer ct_wrong_token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_ne!(
            resp.status(),
            StatusCode::OK,
            "bad token must not yield a 200 log stream"
        );
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "bad token must map to HTTP 401 Unauthorized"
        );
        assert_non_sse_response(&resp);
    }

    #[tokio::test]
    async fn attach_last_event_id_skips_the_seen_event_and_replays_the_next() {
        for version in VERSIONS {
            attach_last_event_id_skips_the_seen_event_and_replays_the_next_on(version).await;
        }
    }

    async fn attach_last_event_id_skips_the_seen_event_and_replays_the_next_on(version: &str) {
        use base64::Engine as _;

        // A `0.2.0` log counts from 0 and a `1.x` event stream from 1.
        let first_seq: u64 = if version == axp_proto::PROTOCOL_VERSION_0_2 {
            0
        } else {
            1
        };
        let state = AppState::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        let sid = SessionId("s_multi".into());
        let cap_token = CapToken::generate().expect("entropy");
        let token = cap_token.expose().to_owned();
        state
            .sessions
            .open_with_options(
                sid.clone(),
                Some(ws.clone()),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                cap_token,
                axp_core::SessionOptions::for_protocol_version(version),
            )
            .expect("open session");

        let mut log = LogBuffer::new();
        for chunk in [b"frame-zero\n".as_slice(), b"frame-one\n", b"frame-two\n"] {
            log.append(AppendLogEvent {
                stream: LogStream::Stdout,
                data: Bytes::copy_from_slice(chunk),
                timestamp: SystemTime::now(),
            })
            .expect("append frame");
        }
        let jid = JobId("j_multi".into());
        let mut job = Job::new(
            jid.clone(),
            sid.clone(),
            JobPayload::Command {
                command: "multi-frame".into(),
            },
            ws.root().to_path_buf(),
            Box::new(log),
        );
        // The engine writes both records for a real job. This job is built by hand, so fill the
        // event list that a `1.x` stream replays.
        for chunk in [b"frame-zero\n".as_slice(), b"frame-one\n", b"frame-two\n"] {
            job.push_structured_event(|job_id, seq, ts_millis| axp_proto::JobEventFrame::Log {
                job_id: job_id.clone(),
                seq,
                ts_millis,
                stream: axp_proto::LogStreamProto::Stdout,
                data: base64::engine::general_purpose::STANDARD.encode(chunk),
            });
        }
        job.status = JobStatus::Exited { code: 0 };
        job.finished_at = Some(SystemTime::now());
        state.engine.jobs().insert(job);

        let router = build_router(state);
        let uri = format!(
            "/job/attach?session_id={}&job_id={}&from_offset=0",
            sid.0, jid.0
        );
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("last-event-id", first_seq.to_string())
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let body = String::from_utf8_lossy(&bytes);
        let frames = collected_frames(&body);
        assert_eq!(
            frames.len(),
            2,
            "{version}: expected the last two only: {frames:?}"
        );
        assert_eq!(frames[0].seq, first_seq + 1);
        assert_eq!(frames[0].data, b"frame-one\n");
        assert_eq!(frames[1].seq, first_seq + 2);
        assert_eq!(frames[1].data, b"frame-two\n");
    }

    #[tokio::test]
    async fn attach_bearer_only_auth_streams_sse() {
        for version in VERSIONS {
            attach_bearer_only_auth_streams_sse_on(version).await;
        }
    }

    async fn attach_bearer_only_auth_streams_sse_on(version: &str) {
        let (state, sid, token, jid, _dir) = finished_job_on(version).await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::OK);
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ctype.contains("text/event-stream"),
            "expected SSE content-type, got: {ctype}"
        );
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let payload = collected_log_bytes(&String::from_utf8_lossy(&bytes));
        assert!(payload.windows(5).any(|w| w == b"hello"));
    }

    #[tokio::test]
    async fn attach_bearer_takes_precedence_over_query_cap_token() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        let valid_bearer = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(valid_bearer.status(), StatusCode::OK);

        let wrong_bearer = router
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, "Bearer ct_wrong")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong_bearer.status(), StatusCode::UNAUTHORIZED);
        assert_non_sse_response(&wrong_bearer);
    }

    #[tokio::test]
    async fn attach_wrong_bearer_token_returns_unauthorized_without_sse() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let uri = format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0);

        for auth_header in ["Bearer ct_wrong_token", "Basic dXNlcjpwYXNz", "Bearer "] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&uri)
                        .header(header::HOST, "localhost")
                        .header(header::AUTHORIZATION, auth_header)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");

            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "auth header {auth_header:?} must map to HTTP 401"
            );
            assert_non_sse_response(&resp);
        }
    }

    #[tokio::test]
    async fn attach_header_only_session_and_bearer_auth_streams_sse() {
        for version in VERSIONS {
            attach_header_only_session_and_bearer_auth_streams_sse_on(version).await;
        }
    }

    async fn attach_header_only_session_and_bearer_auth_streams_sse_on(version: &str) {
        let (state, sid, token, jid, _dir) = finished_job_on(version).await;
        let router = build_router(state);

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?job_id={}", jid.0))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", format!("  {}  ", sid.0))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let payload = collected_log_bytes(&String::from_utf8_lossy(&bytes));
        assert!(payload.windows(5).any(|w| w == b"hello"));

        // Query session_id takes precedence over header.
        let query_wins = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?session_id={}&job_id={}", sid.0, jid.0))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", "s_wrong")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(query_wins.status(), StatusCode::OK);

        // Malformed or duplicate x-axp-session-id without query session_id -> 401 Unauthorized.
        for bad_hdr in ["", "   "] {
            let bad = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/job/attach?job_id={}", jid.0))
                        .header(header::HOST, "localhost")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .header("x-axp-session-id", bad_hdr)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
            assert_non_sse_response(&bad);
        }

        let dup = router
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?job_id={}", jid.0))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(dup.status(), StatusCode::UNAUTHORIZED);
        assert_non_sse_response(&dup);
    }

    #[tokio::test]
    async fn query_cap_token_is_rejected_with_unauthorized_on_both_sse_endpoints() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        let attach_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/job/attach?session_id={}&cap_token={}&job_id={}",
                        sid.0, token, jid.0
                    ))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(attach_resp.status(), StatusCode::UNAUTHORIZED);
        assert_non_sse_response(&attach_resp);

        let sub_resp = router
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/state/subscribe?session_id={}&cap_token={}",
                        sid.0, token
                    ))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(sub_resp.status(), StatusCode::UNAUTHORIZED);
        assert_non_sse_response(&sub_resp);
    }

    #[tokio::test]
    async fn attach_ticket_single_use_and_target_scoped() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state.clone());

        // Mint job attach ticket via JSON-RPC.
        let rpc_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "job.attach_ticket",
                            "params": {
                                "session_id": sid.0,
                                "cap_token": token,
                                "kind": "job",
                                "job_id": jid.0
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        let rpc_bytes = to_bytes(rpc_resp.into_body(), usize::MAX)
            .await
            .expect("bytes");
        let rpc_json: serde_json::Value = serde_json::from_slice(&rpc_bytes).expect("json");
        let job_ticket = rpc_json["result"]["ticket"]
            .as_str()
            .expect("ticket string")
            .to_owned();

        // Cross-endpoint use (job ticket on state/subscribe) -> 401.
        let cross_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/state/subscribe?ticket={job_ticket}"))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(cross_resp.status(), StatusCode::UNAUTHORIZED);

        // Wrong job_id -> 401 (also consumes ticket; see `mismatched_ticket_is_consumed_and_gets_401`).
        let wrong_job_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/job/attach?job_id=j_wrong&ticket={job_ticket}"))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong_job_resp.status(), StatusCode::UNAUTHORIZED);

        // Mint a fresh job ticket and redeem it once -> 200 SSE, second use -> 401.
        let fresh_ticket = state
            .mint_attach_ticket(
                sid.clone(),
                axp_proto::AttachTicketTarget::Job {
                    job_id: jid.clone(),
                },
            )
            .expect("mint")
            .ticket;

        let ok_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/job/attach?job_id={}&ticket={fresh_ticket}",
                        jid.0
                    ))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let replay_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/job/attach?job_id={}&ticket={fresh_ticket}",
                        jid.0
                    ))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // StateSubscribe ticket: wrong prefix -> 401; closed session -> 401.
        let sub_ticket_wrong_prefix = state
            .mint_attach_ticket(
                sid.clone(),
                axp_proto::AttachTicketTarget::StateSubscribe {
                    prefix: Some("ui/".into()),
                },
            )
            .expect("mint")
            .ticket;
        let wrong_prefix_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/state/subscribe?prefix=other/&ticket={sub_ticket_wrong_prefix}"
                    ))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong_prefix_resp.status(), StatusCode::UNAUTHORIZED);

        let closed_ticket = state
            .mint_attach_ticket(
                sid.clone(),
                axp_proto::AttachTicketTarget::StateSubscribe { prefix: None },
            )
            .expect("mint")
            .ticket;
        let _ = state.runtime.close_session(&sid);
        state.purge_attach_tickets(&sid);
        let closed_resp = router
            .oneshot(
                Request::builder()
                    .uri(format!("/state/subscribe?ticket={closed_ticket}"))
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(closed_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn post_attach_and_state_subscribe_with_bearer_and_last_event_id() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        let post_attach = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/job/attach")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .header("last-event-id", "0")
                    .body(Body::from(
                        serde_json::json!({
                            "job_id": jid.0,
                            "from_offset": 0
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(post_attach.status(), StatusCode::OK);
        let ctype = post_attach
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ctype.contains("text/event-stream"), "got {ctype}");

        let post_sub = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/state/subscribe")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .header("last-event-id", "0")
                    .body(Body::from(
                        serde_json::json!({
                            "prefix": "ui/",
                            "from_seq": 0
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(post_sub.status(), StatusCode::OK);
        let sub_ctype = post_sub
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(sub_ctype.contains("text/event-stream"), "got {sub_ctype}");
    }

    async fn get_status(router: &axum::Router, uri: &str) -> StatusCode {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
            .status()
    }

    fn assert_refused_not_unauthorized(status: StatusCode, context: &str) {
        assert!(
            status.is_client_error() && status != StatusCode::UNAUTHORIZED,
            "{context}: expected a field error, got {status}"
        );
    }

    fn job_ticket(state: &AppState, sid: &SessionId, jid: &JobId) -> String {
        state
            .mint_attach_ticket(
                sid.clone(),
                axp_proto::AttachTicketTarget::Job {
                    job_id: jid.clone(),
                },
            )
            .expect("mint")
            .ticket
    }

    fn state_ticket(state: &AppState, sid: &SessionId) -> String {
        state
            .mint_attach_ticket(
                sid.clone(),
                axp_proto::AttachTicketTarget::StateSubscribe { prefix: None },
            )
            .expect("mint")
            .ticket
    }

    #[tokio::test]
    async fn refused_job_attach_keeps_the_ticket_usable() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state.clone());
        let ticket = job_ticket(&state, &sid, &jid);

        let unknown_field = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}&bogus=1", jid.0),
        )
        .await;
        assert_refused_not_unauthorized(unknown_field, "unknown query field");
        let bad_offset = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}&from_offset=x", jid.0),
        )
        .await;
        assert_refused_not_unauthorized(bad_offset, "bad from_offset");

        let ok = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}", jid.0),
        )
        .await;
        assert_eq!(
            ok,
            StatusCode::OK,
            "the ticket must survive refused requests"
        );
    }

    #[tokio::test]
    async fn refused_job_attach_format_on_0_2_keeps_the_ticket_usable() {
        let (state, sid, _token, jid, _dir) =
            finished_job_on(axp_proto::PROTOCOL_VERSION_0_2).await;
        let router = build_router(state.clone());
        let ticket = job_ticket(&state, &sid, &jid);

        let refused = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}&format=bogus", jid.0),
        )
        .await;
        assert_refused_not_unauthorized(refused, "unsupported format");
        let ok = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}", jid.0),
        )
        .await;
        assert_eq!(ok, StatusCode::OK);
    }

    #[tokio::test]
    async fn refused_state_subscribe_keeps_the_ticket_usable() {
        let (state, sid, _token, _jid, _dir) = finished_job().await;
        let router = build_router(state.clone());
        let ticket = state_ticket(&state, &sid);

        let unknown_field = get_status(
            &router,
            &format!("/state/subscribe?ticket={ticket}&bogus=1"),
        )
        .await;
        assert_refused_not_unauthorized(unknown_field, "unknown query field");
        let bad_seq = get_status(
            &router,
            &format!("/state/subscribe?ticket={ticket}&from_seq=x"),
        )
        .await;
        assert_refused_not_unauthorized(bad_seq, "bad from_seq");

        let ok = get_status(&router, &format!("/state/subscribe?ticket={ticket}")).await;
        assert_eq!(
            ok,
            StatusCode::OK,
            "the ticket must survive refused requests"
        );
    }

    /// Send `req`. A refusal comes back with its decoded body. A stream is not read.
    async fn refusal(router: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let resp = router.clone().oneshot(req).await.expect("response");
        let status = resp.status();
        if !status.is_client_error() {
            return (status, serde_json::Value::Null);
        }
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("bytes");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    fn get_request(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .expect("request")
    }

    fn post_request(uri: &str, token: &str, sid: &SessionId, body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-axp-session-id", &sid.0)
            .body(Body::from(body))
            .expect("request")
    }

    fn assert_repeat(refused: &(StatusCode, serde_json::Value), path: &str, context: &str) {
        let (status, body) = refused;
        assert_eq!(*status, StatusCode::BAD_REQUEST, "{context}: {body}");
        let data = &body["error"]["data"];
        assert_eq!(data["details"]["reason"], "duplicate_field", "{context}");
        assert_eq!(data["field_path"], path, "{context}");
    }

    #[tokio::test]
    async fn a_repeated_query_name_is_refused_on_1x_and_keeps_the_ticket() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state.clone());
        let ticket = job_ticket(&state, &sid, &jid);
        let job = &jid.0;

        for (query, path) in [
            (
                format!("job_id={job}&job_id={job}&ticket={ticket}"),
                "/job_id",
            ),
            (format!("job_id={job}&ticket={ticket}&x-a=1&x-a=2"), "/x-a"),
            (
                format!("job_id={job}&ticket={ticket}&from_offset=0&from_offset=1"),
                "/from_offset",
            ),
            // A repeat comes before an unknown name.
            (
                format!("job_id={job}&ticket={ticket}&bogus=1&bogus=2"),
                "/bogus",
            ),
        ] {
            let refused = refusal(&router, get_request(&format!("/job/attach?{query}"))).await;
            assert_repeat(&refused, path, &query);
        }
        let ok = get_status(
            &router,
            &format!("/job/attach?job_id={job}&ticket={ticket}"),
        )
        .await;
        assert_eq!(ok, StatusCode::OK, "a refused repeat must keep the ticket");

        let ticket = state_ticket(&state, &sid);
        for (query, path) in [
            (
                format!("ticket={ticket}&from_seq=0&from_seq=1"),
                "/from_seq",
            ),
            (format!("ticket={ticket}&x-a=1&x-a=1"), "/x-a"),
        ] {
            let refused = refusal(&router, get_request(&format!("/state/subscribe?{query}"))).await;
            assert_repeat(&refused, path, &query);
        }
        let ok = get_status(&router, &format!("/state/subscribe?ticket={ticket}")).await;
        assert_eq!(ok, StatusCode::OK, "a refused repeat must keep the ticket");
    }

    #[tokio::test]
    async fn a_0_2_session_keeps_the_last_value_of_a_repeated_query_name() {
        let (state, sid, _token, jid, _dir) =
            finished_job_on(axp_proto::PROTOCOL_VERSION_0_2).await;
        let router = build_router(state.clone());
        let job = &jid.0;
        let ticket = job_ticket(&state, &sid, &jid);
        let ok = get_status(
            &router,
            &format!("/job/attach?job_id=j_wrong&job_id={job}&ticket={ticket}&x-a=1&x-a=2"),
        )
        .await;
        assert_eq!(ok, StatusCode::OK);
        let ticket = state_ticket(&state, &sid);
        let ok = get_status(
            &router,
            &format!("/state/subscribe?ticket={ticket}&from_seq=0&from_seq=1"),
        )
        .await;
        assert_eq!(ok, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_repeated_body_name_is_refused_on_1x_only() {
        for version in VERSIONS {
            let (state, sid, token, jid, _dir) = finished_job_on(version).await;
            let router = build_router(state);
            let job = &jid.0;
            let is_v1 = version == axp_proto::PROTOCOL_VERSION;
            for (uri, body, path) in [
                (
                    "/job/attach",
                    format!(r#"{{"job_id":"{job}","job_id":"{job}"}}"#),
                    "/job_id",
                ),
                (
                    "/job/attach",
                    format!(r#"{{"job_id":"{job}","x-a":1,"x-a":2}}"#),
                    "/x-a",
                ),
                (
                    "/state/subscribe",
                    r#"{"prefix":"a","prefix":"b"}"#.to_owned(),
                    "/prefix",
                ),
            ] {
                let refused = refusal(&router, post_request(uri, &token, &sid, body.clone())).await;
                if is_v1 {
                    assert_repeat(&refused, path, &format!("{version} {uri} {body}"));
                } else {
                    assert_eq!(refused.0, StatusCode::OK, "{version} {uri} {body}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_repeated_body_name_comes_after_authentication_and_the_profile() {
        let (state, sid, token, jid, _dir) = finished_job().await;
        let router = build_router(state);
        let body = format!(r#"{{"job_id":"{0}","job_id":"{0}"}}"#, jid.0);
        for uri in ["/job/attach", "/state/subscribe"] {
            let wrong = post_request(uri, "ct_wrong", &sid, body.clone());
            let (status, answer) = refusal(&router, wrong).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {answer}");
            assert!(answer["error"]["data"]["field_path"].is_null(), "{answer}");
            assert!(
                answer["error"]["data"]["details"]["reason"].is_null(),
                "{answer}"
            );
        }
        // The session of this helper negotiated every stable profile, so the repeat is
        // the first refusal here.
        let right = post_request("/job/attach", &token, &sid, body);
        assert_repeat(&refusal(&router, right).await, "/job_id", "right token");
    }

    #[tokio::test]
    async fn mismatched_ticket_is_consumed_and_gets_401() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state.clone());

        // Wrong job id: 401, and the same ticket with the right job id then fails too.
        let ticket = job_ticket(&state, &sid, &jid);
        let wrong = get_status(
            &router,
            &format!("/job/attach?job_id=j_wrong&ticket={ticket}"),
        )
        .await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        let right = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}", jid.0),
        )
        .await;
        assert_eq!(
            right,
            StatusCode::UNAUTHORIZED,
            "a mismatch consumes the ticket"
        );

        // Wrong session: same.
        let ticket = job_ticket(&state, &sid, &jid);
        let wrong = get_status(
            &router,
            &format!(
                "/job/attach?job_id={}&session_id=s_other&ticket={ticket}",
                jid.0
            ),
        )
        .await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        let right = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket={ticket}", jid.0),
        )
        .await;
        assert_eq!(
            right,
            StatusCode::UNAUTHORIZED,
            "a mismatch consumes the ticket"
        );

        // Wrong prefix on state/subscribe: same.
        let ticket = state_ticket(&state, &sid);
        let wrong = get_status(
            &router,
            &format!("/state/subscribe?prefix=other/&ticket={ticket}"),
        )
        .await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        let right = get_status(&router, &format!("/state/subscribe?ticket={ticket}")).await;
        assert_eq!(
            right,
            StatusCode::UNAUTHORIZED,
            "a mismatch consumes the ticket"
        );

        // Wrong session on state/subscribe: same.
        let ticket = state_ticket(&state, &sid);
        let wrong = get_status(
            &router,
            &format!("/state/subscribe?session_id=s_other&ticket={ticket}"),
        )
        .await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        let right = get_status(&router, &format!("/state/subscribe?ticket={ticket}")).await;
        assert_eq!(
            right,
            StatusCode::UNAUTHORIZED,
            "a mismatch consumes the ticket"
        );
    }

    #[tokio::test]
    async fn invalid_ticket_gets_401_before_any_field_error() {
        let (state, _sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state);

        let job = get_status(
            &router,
            &format!("/job/attach?job_id={}&ticket=nope&bogus=1", jid.0),
        )
        .await;
        assert_eq!(job, StatusCode::UNAUTHORIZED);
        let sub = get_status(&router, "/state/subscribe?ticket=nope&bogus=1").await;
        assert_eq!(sub, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn parallel_uses_of_one_ticket_give_exactly_one_success() {
        let (state, sid, _token, jid, _dir) = finished_job().await;
        let router = build_router(state.clone());

        let ticket = job_ticket(&state, &sid, &jid);
        let uri = format!("/job/attach?job_id={}&ticket={ticket}", jid.0);
        let (a, b) = tokio::join!(get_status(&router, &uri), get_status(&router, &uri));
        let mut statuses = [a, b];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);

        let ticket = state_ticket(&state, &sid);
        let uri = format!("/state/subscribe?ticket={ticket}");
        let (a, b) = tokio::join!(get_status(&router, &uri), get_status(&router, &uri));
        let mut statuses = [a, b];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);

        let ticket = state_ticket(&state, &sid);
        let target = axp_proto::AttachTicketTarget::StateSubscribe { prefix: None };
        let wins = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| state.redeem_attach_ticket(&ticket, None, &target)))
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .count()
        });
        assert_eq!(wins, 1, "exactly one thread may consume the ticket");
    }
}
