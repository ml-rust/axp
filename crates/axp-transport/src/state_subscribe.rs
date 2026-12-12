//! Resumable Server-Sent-Events (SSE) handler for `state.subscribe`.
//!
//! Streams [`axp_proto::StateChangeEvent`] notifications over `GET <base>/state/subscribe`
//! (`text/event-stream`). Each event sets `id:` to the monotonic `seq` number; reconnecting
//! clients may send `Last-Event-ID` (resuming strictly at `id + 1`) or `from_seq`.

use axum::{
    extract::{Query, State},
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

#[derive(Debug, Deserialize)]
pub(crate) struct StateSubscribeParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cap_token: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    from_seq: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateSubscribePostBody {
    #[serde(default)]
    session_id: Option<axp_proto::SessionId>,
    #[serde(default)]
    cap_token: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    from_seq: u64,
}

pub(crate) struct SubscribeError(TransportError);

impl From<axp_core::Error> for SubscribeError {
    fn from(e: axp_core::Error) -> Self {
        Self(TransportError::Runtime(e))
    }
}

impl From<TransportError> for SubscribeError {
    fn from(e: TransportError) -> Self {
        Self(e)
    }
}

impl IntoResponse for SubscribeError {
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

/// Axum handler for `GET <base>/state/subscribe`.
pub(crate) async fn state_subscribe_sse(
    State(state): State<AppState>,
    Query(params): Query<StateSubscribeParams>,
    headers: HeaderMap,
) -> Result<Response, SubscribeError> {
    if params.cap_token.is_some() {
        return Err(SubscribeError::from(TransportError::Unauthorized));
    }

    let sid = if let Some(ticket) = params.ticket {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(SubscribeError::from(TransportError::Unauthorized));
        }
        let expected_session = match (
            params.session_id,
            crate::router::extract_session_id_header(&headers),
        ) {
            (Some(query_sid), _) => Some(axp_proto::SessionId(query_sid)),
            (None, Some(header_sid)) => Some(axp_proto::SessionId(header_sid.to_owned())),
            (None, None) if headers.contains_key("x-axp-session-id") => {
                return Err(SubscribeError::from(TransportError::Unauthorized));
            }
            (None, None) => None,
        };
        let target = axp_proto::AttachTicketTarget::StateSubscribe {
            prefix: params.prefix.clone(),
        };
        state
            .redeem_attach_ticket(&ticket, expected_session.as_ref(), &target)
            .ok_or_else(|| SubscribeError::from(TransportError::Unauthorized))?
    } else {
        let cap_token = match crate::router::extract_bearer_token(&headers) {
            Some(bearer) => bearer.to_owned(),
            None if headers.contains_key(header::AUTHORIZATION) => {
                return Err(SubscribeError::from(TransportError::Unauthorized));
            }
            None => {
                return Err(SubscribeError::from(TransportError::InvalidParams(
                    "missing cap_token".into(),
                )));
            }
        };

        let session_id = match (
            params.session_id,
            crate::router::extract_session_id_header(&headers),
        ) {
            (Some(query_sid), _) => query_sid,
            (None, Some(header_sid)) => header_sid.to_owned(),
            (None, None) if headers.contains_key("x-axp-session-id") => {
                return Err(SubscribeError::from(TransportError::Unauthorized));
            }
            (None, None) => {
                return Err(SubscribeError::from(TransportError::InvalidParams(
                    "missing session_id".into(),
                )));
            }
        };

        let sid = axp_proto::SessionId(session_id);
        if !state.sessions.authorize(&sid, &cap_token) {
            return Err(SubscribeError::from(TransportError::Unauthorized));
        }
        sid
    };

    let from_seq = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|id| id.saturating_add(1))
        .unwrap_or(params.from_seq);

    stream_state_subscribe(&state, sid, params.prefix, from_seq)
}

/// Axum handler for `POST <base>/state/subscribe`.
pub(crate) async fn state_subscribe_sse_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<StateSubscribePostBody>,
) -> Result<Response, SubscribeError> {
    let cap_token = match (
        crate::router::extract_bearer_token(&headers),
        body.cap_token,
    ) {
        (Some(bearer), _) => bearer.to_owned(),
        (None, Some(body_token)) => body_token,
        (None, None) if headers.contains_key(header::AUTHORIZATION) => {
            return Err(SubscribeError::from(TransportError::Unauthorized));
        }
        (None, None) => {
            return Err(SubscribeError::from(TransportError::InvalidParams(
                "missing cap_token".into(),
            )));
        }
    };

    let sid = match (
        crate::router::extract_session_id_header(&headers),
        body.session_id,
    ) {
        (Some(header_sid), _) => axp_proto::SessionId(header_sid.to_owned()),
        (None, Some(body_sid)) => body_sid,
        (None, None) if headers.contains_key("x-axp-session-id") => {
            return Err(SubscribeError::from(TransportError::Unauthorized));
        }
        (None, None) => {
            return Err(SubscribeError::from(TransportError::InvalidParams(
                "missing session_id".into(),
            )));
        }
    };

    if !state.sessions.authorize(&sid, &cap_token) {
        return Err(SubscribeError::from(TransportError::Unauthorized));
    }

    let from_seq = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|id| id.saturating_add(1))
        .unwrap_or(body.from_seq);

    stream_state_subscribe(&state, sid, body.prefix, from_seq)
}

fn stream_state_subscribe(
    state: &AppState,
    sid: axp_proto::SessionId,
    prefix: Option<String>,
    from_seq: u64,
) -> Result<Response, SubscribeError> {
    let has_state_profile = state.sessions.get(&sid).is_some_and(|handle| {
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        guard.has_profile(axp_proto::PROFILE_STATE)
    });
    if !has_state_profile {
        return Err(SubscribeError::from(axp_core::Error::NotImplemented(
            "profile not negotiated",
        )));
    }

    let mut stream = state
        .runtime
        .subscribe_state_for_session_checked(prefix, from_seq, sid)?;

    let body = async_stream::stream! {
        while let Some(evt) = stream.next().await {
            if let Ok(data) = crate::codec::to_string(&evt) {
                yield Ok::<Event, std::convert::Infallible>(
                    Event::default().id(evt.seq.to_string()).data(data)
                );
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
