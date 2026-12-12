//! WebSocket data-plane handler for `GET <base>/channel/attach` (RFC 0003 §6).
//!
//! All authentication, session-profile, reachability, capability, replay-window,
//! and controller-exclusivity checks run **before** upgrading the HTTP connection
//! to a WebSocket so failures return standard HTTP status codes and structured
//! [`axp_proto::ErrorDetail`] JSON bodies.

use std::collections::VecDeque;
use std::time::Duration;

use axp_core::{
    AttachmentCommand, ChannelAttachment, ChannelDetachReason, DownEvent, TerminalControl,
    UpApplyOutcome, UpEnqueueOutcome, UpFrameError,
};
use axp_proto::{
    AttachTicketTarget, BINARY_FRAME_HEADER_LEN, ChannelCloseReason, ChannelControlFrame,
    ChannelDirection, ChannelId, ChannelRole, ErrorDetail, ErrorKind, PROFILE_CHANNEL, SessionId,
    decode_binary_frame, encode_binary_frame,
};
use axum::{
    body::Bytes,
    extract::{
        FromRequestParts, Query, Request, State,
        ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    TransportError,
    jsonrpc::{CONFLICT, DENIED, INVALID_PARAMS, NOT_FOUND, NOT_IMPLEMENTED, UNAUTHORIZED},
    state::AppState,
};

// ── Send-safety assertion ──────────────────────────────────────────────────────

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<ChannelAttachment>();
};

// ── Query params & error responses ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ChannelAttachParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cap_token: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
    channel_id: String,
    role: ChannelRole,
    #[serde(default)]
    from_seq: Option<u64>,
    #[serde(default)]
    control_epoch: Option<u64>,
}

struct ChannelAttachError(TransportError);

impl From<axp_core::Error> for ChannelAttachError {
    fn from(e: axp_core::Error) -> Self {
        match e {
            axp_core::Error::SessionNotFound(_) => Self(TransportError::Unauthorized),
            other => Self(TransportError::Runtime(other)),
        }
    }
}

impl From<TransportError> for ChannelAttachError {
    fn from(e: TransportError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ChannelAttachError {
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

fn profile_unavailable_response(profile: &str) -> Response {
    let detail = ErrorDetail {
        kind: ErrorKind::InvalidParams,
        retryable: false,
        retry_after_ms: None,
        field_path: None,
        details: Some(serde_json::json!({
            "reason": "profile_unavailable",
            "missing": [profile],
        })),
    };
    crate::codec::json_response(
        StatusCode::NOT_IMPLEMENTED,
        &serde_json::json!({
            "error": {
                "code": NOT_IMPLEMENTED,
                "message": format!("profile not negotiated: {profile}"),
                "data": detail,
            }
        }),
    )
}

fn query_has_cap_token(query: Option<&str>) -> bool {
    let Some(raw) = query else {
        return false;
    };
    raw.split('&').any(|pair| {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        key == "cap_token"
    })
}

// ── Sliding-window per-attachment sequenced frame rate limiter ─────────────────

struct FrameRateLimiter {
    max_per_sec: usize,
    timestamps: VecDeque<tokio::time::Instant>,
}

impl FrameRateLimiter {
    fn new(max_frames_per_sec: u32) -> Self {
        let max_per_sec = usize::try_from(max_frames_per_sec).unwrap_or(usize::MAX);
        Self {
            max_per_sec,
            timestamps: VecDeque::with_capacity(max_per_sec.min(1024)),
        }
    }

    fn check_and_record(&mut self, now: tokio::time::Instant) -> bool {
        if self.max_per_sec == 0 {
            return false;
        }
        let window = Duration::from_secs(1);
        while let Some(&front) = self.timestamps.front() {
            if now.saturating_duration_since(front) >= window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= self.max_per_sec {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

// ── HTTP pre-upgrade handler ───────────────────────────────────────────────────

/// Axum handler for `GET <base>/channel/attach`.
///
/// Validates query parameters, authentication (single-use ticket or bearer
/// token), negotiated `axp.channel` profile, and channel attachment BEFORE
/// extracting [`WebSocketUpgrade`], so all errors return HTTP status codes
/// with structured [`ErrorDetail`] JSON bodies.
pub(crate) async fn channel_attach_ws(State(state): State<AppState>, req: Request) -> Response {
    let (mut parts, _body) = req.into_parts();

    // 1. Reject `cap_token` in query string unconditionally (401 Unauthorized).
    if query_has_cap_token(parts.uri.query()) {
        return ChannelAttachError::from(TransportError::Unauthorized).into_response();
    }

    // 2. Parse query parameters.
    let Query(params) = match Query::<ChannelAttachParams>::try_from_uri(&parts.uri) {
        Ok(q) => q,
        Err(err) => {
            return ChannelAttachError::from(TransportError::InvalidParams(err.to_string()))
                .into_response();
        }
    };
    if params.cap_token.is_some() {
        return ChannelAttachError::from(TransportError::Unauthorized).into_response();
    }

    let channel_id = ChannelId(params.channel_id);
    let role = params.role;

    // 3. Authenticate via single-use ticket OR `Authorization: Bearer` + `session_id`.
    let header_sid = crate::router::extract_session_id_header(&parts.headers);
    if parts.headers.contains_key("x-axp-session-id") && header_sid.is_none() {
        return ChannelAttachError::from(TransportError::Unauthorized).into_response();
    }

    let session_id = if let Some(ticket) = params.ticket {
        if parts.headers.contains_key(header::AUTHORIZATION) {
            return ChannelAttachError::from(TransportError::Unauthorized).into_response();
        }
        let expected_session = match (params.session_id, header_sid) {
            (Some(q), Some(h)) if q != h => {
                return ChannelAttachError::from(TransportError::Unauthorized).into_response();
            }
            (Some(q), _) => Some(SessionId(q)),
            (None, Some(h)) => Some(SessionId(h.to_owned())),
            (None, None) => None,
        };
        let target = AttachTicketTarget::Channel {
            channel_id: channel_id.clone(),
            role,
        };
        match state.redeem_attach_ticket(&ticket, expected_session.as_ref(), &target) {
            Some(sid) => sid,
            None => return ChannelAttachError::from(TransportError::Unauthorized).into_response(),
        }
    } else {
        let Some(cap_token) = crate::router::extract_bearer_token(&parts.headers) else {
            return ChannelAttachError::from(TransportError::Unauthorized).into_response();
        };
        let sid = match (params.session_id, header_sid) {
            (Some(q), Some(h)) if q != h => {
                return ChannelAttachError::from(TransportError::Unauthorized).into_response();
            }
            (Some(q), _) => SessionId(q),
            (None, Some(h)) => SessionId(h.to_owned()),
            (None, None) => {
                return ChannelAttachError::from(TransportError::Unauthorized).into_response();
            }
        };
        if !state.sessions.authorize(&sid, cap_token) {
            return ChannelAttachError::from(TransportError::Unauthorized).into_response();
        }
        sid
    };

    // 4. Verify session is live and negotiated `axp.channel`.
    let has_channel_profile = match state.sessions.get(&session_id) {
        Some(handle) => {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            if guard.is_closing() || guard.is_expired() {
                return ChannelAttachError::from(TransportError::Unauthorized).into_response();
            }
            guard.has_profile(PROFILE_CHANNEL)
        }
        None => return ChannelAttachError::from(TransportError::Unauthorized).into_response(),
    };
    if !has_channel_profile {
        return profile_unavailable_response(PROFILE_CHANNEL);
    }

    // 5. Attach to the channel pre-upgrade so domain errors return proper HTTP statuses.
    let attachment = match state.runtime.attach_channel_with_epoch(
        &session_id,
        &channel_id,
        role,
        params.from_seq,
        params.control_epoch,
    ) {
        Ok(att) => att,
        Err(err) => return ChannelAttachError::from(err).into_response(),
    };

    // 6. Upgrade to WebSocket (no mandatory `Sec-WebSocket-Protocol` requirement).
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => {
            attachment.detach();
            return rejection.into_response();
        }
    };

    let prior_control_epoch = params.control_epoch;
    let max_ws_bytes = usize::try_from(attachment.limits().max_frame_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(64);
    ws.max_message_size(max_ws_bytes)
        .max_frame_size(max_ws_bytes)
        .on_upgrade(move |socket| handle_channel_ws(socket, attachment, prior_control_epoch))
}

// ── WebSocket session loop ─────────────────────────────────────────────────────

async fn send_control_frame(socket: &mut WebSocket, frame: &ChannelControlFrame) -> bool {
    let Ok(text) = crate::codec::to_string(frame) else {
        return false;
    };
    socket.send(Message::Text(text.into())).await.is_ok()
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: Utf8Bytes::from_static(reason),
    };
    let _ = socket.send(Message::Close(Some(frame))).await;
}

async fn send_rate_limited_and_close(socket: &mut WebSocket) {
    let err_frame = ChannelControlFrame::Error(ErrorDetail {
        kind: ErrorKind::RateLimited,
        retryable: true,
        retry_after_ms: None,
        field_path: None,
        details: Some(serde_json::json!({
            "reason": "rate_limited",
            "message": "channel sequenced frame rate limit exceeded",
        })),
    });
    let _ = send_control_frame(socket, &err_frame).await;
    send_close(socket, 1008, "rate limited").await;
}

const MAX_TEXT_CONTROL_FRAME_BYTES: usize = 4096;

enum UpWorkResult {
    Ack(u64),
    SourceFailed { last_applied_seq: Option<u64> },
    Stop,
}

async fn send_up_window_full_and_close(socket: &mut WebSocket, up_next_seq: u64) {
    let err_frame = ChannelControlFrame::Error(ErrorDetail {
        kind: ErrorKind::Conflict,
        retryable: true,
        retry_after_ms: None,
        field_path: None,
        details: Some(serde_json::json!({
            "reason": "up_window_full",
            "up_next_seq": up_next_seq,
            "message": "channel input window full",
        })),
    });
    let _ = send_control_frame(socket, &err_frame).await;
    send_close(socket, 1013, "try again later").await;
}

async fn handle_up_enqueue(
    socket: &mut WebSocket,
    attachment: &ChannelAttachment,
    ack_tx: Option<&tokio::sync::mpsc::Sender<tokio::sync::oneshot::Receiver<UpApplyOutcome>>>,
    fenced: bool,
    last_sent_up_ack: &mut Option<u64>,
    outcome: Result<UpEnqueueOutcome, UpFrameError>,
) -> bool {
    match outcome {
        Ok(UpEnqueueOutcome::Queued(ack_rx)) => {
            let Some(tx) = ack_tx else {
                send_close(socket, 1008, "observer cannot send upstream frames").await;
                return false;
            };
            match tx.try_send(ack_rx) {
                Ok(()) => true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    send_up_window_full_and_close(socket, attachment.current_up_next_seq()).await;
                    false
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
            }
        }
        Ok(UpEnqueueOutcome::Duplicate { ack_seq }) => {
            if let Some(seq) = ack_seq
                && !fenced
            {
                let ok = send_control_frame(
                    socket,
                    &ChannelControlFrame::Ack {
                        dir: ChannelDirection::Up,
                        seq,
                    },
                )
                .await;
                if ok {
                    *last_sent_up_ack = Some(last_sent_up_ack.map_or(seq, |prev| prev.max(seq)));
                }
                ok
            } else {
                true
            }
        }
        Ok(UpEnqueueOutcome::Fenced) => true,
        Err(UpFrameError::UpWindowFull { up_next_seq }) => {
            send_up_window_full_and_close(socket, up_next_seq).await;
            false
        }
        Err(UpFrameError::Malformed { .. }) => {
            send_close(socket, 1002, "malformed upstream frame").await;
            false
        }
        Err(UpFrameError::TooLarge { .. }) => {
            send_close(socket, 1009, "frame too large").await;
            false
        }
        Err(UpFrameError::ReadOnly) => {
            send_close(socket, 1008, "observer cannot send upstream frames").await;
            false
        }
        Err(UpFrameError::ChannelClosed | UpFrameError::Detached) => false,
    }
}

async fn handle_up_control(
    socket: &mut WebSocket,
    attachment: &ChannelAttachment,
    ack_tx: Option<&tokio::sync::mpsc::Sender<tokio::sync::oneshot::Receiver<UpApplyOutcome>>>,
    fenced: bool,
    last_sent_up_ack: &mut Option<u64>,
    seq: u64,
    ctrl: TerminalControl,
) -> bool {
    let outcome = attachment.try_enqueue_up_control(seq, ctrl);
    handle_up_enqueue(
        socket,
        attachment,
        ack_tx,
        fenced,
        last_sent_up_ack,
        outcome,
    )
    .await
}

async fn handle_up_work_result(
    socket: &mut WebSocket,
    res: UpWorkResult,
    fenced: bool,
    last_sent_up_ack: &mut Option<u64>,
) -> bool {
    match res {
        UpWorkResult::Ack(seq) => {
            if fenced || last_sent_up_ack.is_some_and(|prev| seq <= prev) {
                return true;
            }
            let ok = send_control_frame(
                socket,
                &ChannelControlFrame::Ack {
                    dir: ChannelDirection::Up,
                    seq,
                },
            )
            .await;
            if ok {
                *last_sent_up_ack = Some(seq);
            }
            ok
        }
        UpWorkResult::SourceFailed { last_applied_seq } => {
            let end = ChannelControlFrame::End {
                close_reason: ChannelCloseReason::Error,
                detail: Some(serde_json::json!({
                    "last_applied_seq": last_applied_seq,
                })),
            };
            let _ = send_control_frame(socket, &end).await;
            send_close(socket, 1011, "source failed").await;
            false
        }
        UpWorkResult::Stop => false,
    }
}

async fn handle_channel_ws(
    mut socket: WebSocket,
    mut attachment: ChannelAttachment,
    prior_control_epoch: Option<u64>,
) {
    // 1. Send initial `hello` handshake frame at write-time.
    let hello_snap = attachment.build_and_mark_hello(prior_control_epoch);
    if !send_control_frame(&mut socket, &hello_snap.frame).await {
        attachment.detach();
        return;
    }

    let role_ack_timeout =
        Duration::from_millis(2_u64.saturating_mul(attachment.limits().ping_interval_ms.max(1)));
    let mut role_ack_deadline: Option<tokio::time::Instant> = if hello_snap.needs_role_ack {
        Some(tokio::time::Instant::now() + role_ack_timeout)
    } else {
        None
    };
    let mut last_sent_up_ack: Option<u64> = None;
    let mut cmd_rx = attachment.take_command_rx();

    let max_frame_bytes = attachment.limits().max_frame_bytes;
    let mut rate_limiter = FrameRateLimiter::new(attachment.limits().max_frames_per_sec);

    // 2. For controller or lease-aware attachments, forward apply acknowledgements
    //    from the channel-owned FIFO upstream writer back to this WebSocket loop so
    //    slow source writes never stall downstream reads, acks, or keepalive pings.
    let (up_ack_tx, mut up_res_rx) =
        if attachment.role() == ChannelRole::Control || attachment.is_lease_aware() {
            let up_ack_queue_cap = (attachment.limits().max_up_frames as usize).saturating_add(64);
            let (ack_tx, mut ack_rx) = tokio::sync::mpsc::channel::<
                tokio::sync::oneshot::Receiver<UpApplyOutcome>,
            >(up_ack_queue_cap);
            let (res_tx, res_rx) = tokio::sync::mpsc::channel::<UpWorkResult>(up_ack_queue_cap);
            tokio::spawn(async move {
                while let Some(oneshot_rx) = ack_rx.recv().await {
                    let mapped = match oneshot_rx.await {
                        Ok(UpApplyOutcome::Applied { seq })
                        | Ok(UpApplyOutcome::Duplicate { ack_seq: Some(seq) }) => {
                            UpWorkResult::Ack(seq)
                        }
                        Ok(UpApplyOutcome::Duplicate { ack_seq: None })
                        | Ok(UpApplyOutcome::Fenced)
                        | Ok(UpApplyOutcome::Discarded) => continue,
                        Ok(UpApplyOutcome::SourceFailed { last_applied_seq }) => {
                            UpWorkResult::SourceFailed { last_applied_seq }
                        }
                        Err(_) => UpWorkResult::Stop,
                    };
                    let is_terminal = !matches!(mapped, UpWorkResult::Ack(_));
                    if res_tx.send(mapped).await.is_err() || is_terminal {
                        break;
                    }
                }
            });
            (Some(ack_tx), Some(res_rx))
        } else {
            (None, None)
        };

    let ping_period = Duration::from_millis(attachment.limits().ping_interval_ms.max(1));
    let mut ping_timer =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_period, ping_period);
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut missed_pongs: u8 = 0;

    loop {
        tokio::select! {
            down = attachment.next_down_frame() => {
                match down {
                    DownEvent::Data(frame) => {
                        let encoded = encode_binary_frame(frame.seq, &frame.payload);
                        if socket.send(Message::Binary(encoded.into())).await.is_err() {
                            break;
                        }
                    }
                    DownEvent::End { close_reason, detail } => {
                        let _ = send_control_frame(
                            &mut socket,
                            &ChannelControlFrame::End { close_reason, detail },
                        )
                        .await;
                        send_close(&mut socket, 1000, "channel ended").await;
                        break;
                    }
                    DownEvent::Detached(reason) => {
                        match reason {
                            ChannelDetachReason::Revoked => {
                                send_close(&mut socket, 1008, "revoked").await;
                            }
                            ChannelDetachReason::SlowConsumer {
                                earliest_seq,
                                latest_seq,
                            } => {
                                let err_frame = ChannelControlFrame::Error(ErrorDetail {
                                    kind: ErrorKind::Conflict,
                                    retryable: true,
                                    retry_after_ms: None,
                                    field_path: None,
                                    details: Some(serde_json::json!({
                                        "reason": "slow_consumer",
                                        "earliest_seq": earliest_seq,
                                        "latest_seq": latest_seq,
                                    })),
                                });
                                let _ = send_control_frame(&mut socket, &err_frame).await;
                                send_close(&mut socket, 1013, "slow consumer").await;
                            }
                            ChannelDetachReason::ControllerStalled => {
                                let err_frame = ChannelControlFrame::Error(ErrorDetail {
                                    kind: ErrorKind::Conflict,
                                    retryable: true,
                                    retry_after_ms: None,
                                    field_path: None,
                                    details: Some(serde_json::json!({
                                        "reason": "slow_consumer",
                                    })),
                                });
                                let _ = send_control_frame(&mut socket, &err_frame).await;
                                send_close(&mut socket, 1013, "controller stalled").await;
                            }
                            ChannelDetachReason::ControlTaken {
                                control_epoch,
                                epoch_end_seq,
                            } => {
                                let err_frame = ChannelControlFrame::Error(ErrorDetail {
                                    kind: ErrorKind::Conflict,
                                    retryable: false,
                                    retry_after_ms: None,
                                    field_path: None,
                                    details: Some(serde_json::json!({
                                        "reason": "control_taken",
                                        "control_epoch": control_epoch,
                                        "epoch_end_seq": epoch_end_seq,
                                    })),
                                });
                                let _ = send_control_frame(&mut socket, &err_frame).await;
                                send_close(&mut socket, 1008, "control taken").await;
                            }
                            ChannelDetachReason::ObserverLimit => {
                                let err_frame = ChannelControlFrame::Error(ErrorDetail {
                                    kind: ErrorKind::InvalidParams,
                                    retryable: false,
                                    retry_after_ms: None,
                                    field_path: None,
                                    details: Some(serde_json::json!({
                                        "reason": "resource_limit",
                                        "limit": "max_observers",
                                    })),
                                });
                                let _ = send_control_frame(&mut socket, &err_frame).await;
                                send_close(&mut socket, 1008, "max_observers exceeded").await;
                            }
                            ChannelDetachReason::Closed => {
                                send_close(&mut socket, 1000, "channel closed").await;
                            }
                        }
                        break;
                    }
                }
            }
            _ = async {
                match role_ack_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                send_close(&mut socket, 1008, "role_ack timeout").await;
                break;
            }
            cmd = async {
                match cmd_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match cmd {
                    Some(AttachmentCommand::RoleChanged { frame, final_up_ack }) => {
                        if let Some(seq) = final_up_ack
                            && last_sent_up_ack.is_none_or(|prev| seq > prev)
                        {
                            if !send_control_frame(
                                &mut socket,
                                &ChannelControlFrame::Ack {
                                    dir: ChannelDirection::Up,
                                    seq,
                                },
                            )
                            .await
                            {
                                break;
                            }
                            last_sent_up_ack = Some(seq);
                        }
                        if !send_control_frame(&mut socket, &frame).await {
                            break;
                        }
                        role_ack_deadline = Some(tokio::time::Instant::now() + role_ack_timeout);
                    }
                    Some(AttachmentCommand::LeaseRequest(frame))
                    | Some(AttachmentCommand::LeaseGranted(frame)) => {
                        if !send_control_frame(&mut socket, &frame).await {
                            break;
                        }
                    }
                    Some(AttachmentCommand::ControlTaken {
                        control_epoch,
                        epoch_end_seq,
                    }) => {
                        let err_frame = ChannelControlFrame::Error(ErrorDetail {
                            kind: ErrorKind::Conflict,
                            retryable: false,
                            retry_after_ms: None,
                            field_path: None,
                            details: Some(serde_json::json!({
                                "reason": "control_taken",
                                "control_epoch": control_epoch,
                                "epoch_end_seq": epoch_end_seq,
                            })),
                        });
                        let _ = send_control_frame(&mut socket, &err_frame).await;
                        send_close(&mut socket, 1008, "control taken").await;
                        break;
                    }
                    Some(AttachmentCommand::EvictObserver) => {
                        let err_frame = ChannelControlFrame::Error(ErrorDetail {
                            kind: ErrorKind::InvalidParams,
                            retryable: false,
                            retry_after_ms: None,
                            field_path: None,
                            details: Some(serde_json::json!({
                                "reason": "resource_limit",
                                "limit": "max_observers",
                            })),
                        });
                        let _ = send_control_frame(&mut socket, &err_frame).await;
                        send_close(&mut socket, 1008, "max_observers exceeded").await;
                        break;
                    }
                    None => {
                        cmd_rx = None;
                    }
                }
            }
            Some(up_res) = async {
                match up_res_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if !handle_up_work_result(
                    &mut socket,
                    up_res,
                    role_ack_deadline.is_some(),
                    &mut last_sent_up_ack,
                )
                .await
                {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Binary(raw))) => {
                        let Some((seq, payload_slice)) = decode_binary_frame(&raw) else {
                            send_close(&mut socket, 1002, "binary frame shorter than 8 bytes")
                                .await;
                            break;
                        };
                        if (payload_slice.len() as u64) > max_frame_bytes {
                            send_close(&mut socket, 1009, "frame too large").await;
                            break;
                        }
                        if role_ack_deadline.is_none()
                            && !rate_limiter.check_and_record(tokio::time::Instant::now())
                        {
                            send_rate_limited_and_close(&mut socket).await;
                            break;
                        }
                        let payload = raw.slice(BINARY_FRAME_HEADER_LEN..);
                        let outcome = attachment.try_enqueue_up_data(seq, payload);
                        if !handle_up_enqueue(
                            &mut socket,
                            &attachment,
                            up_ack_tx.as_ref(),
                            role_ack_deadline.is_some(),
                            &mut last_sent_up_ack,
                            outcome,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > MAX_TEXT_CONTROL_FRAME_BYTES {
                            send_close(&mut socket, 1009, "message too big").await;
                            break;
                        }
                        if role_ack_deadline.is_none()
                            && !rate_limiter.check_and_record(tokio::time::Instant::now())
                        {
                            send_rate_limited_and_close(&mut socket).await;
                            break;
                        }
                        let Ok(frame) = serde_json::from_str::<ChannelControlFrame>(&text) else {
                            send_close(&mut socket, 1002, "invalid control frame JSON").await;
                            break;
                        };
                        match frame {
                            ChannelControlFrame::Ack {
                                dir: ChannelDirection::Down,
                                seq,
                            } => {
                                if attachment.ack_down(seq).is_err() {
                                    send_close(&mut socket, 1002, "invalid downstream ack").await;
                                    break;
                                }
                            }
                            ChannelControlFrame::RoleAck { control_epoch } => {
                                if attachment.is_lease_managed() && attachment.is_lease_aware() {
                                    if attachment.ack_role(control_epoch) {
                                        role_ack_deadline = None;
                                    }
                                } else if attachment.role() == ChannelRole::Observe {
                                    send_close(&mut socket, 1008, "observer cannot send role_ack")
                                        .await;
                                    break;
                                } else {
                                    send_close(
                                        &mut socket,
                                        1002,
                                        "unexpected client control frame",
                                    )
                                    .await;
                                    break;
                                }
                            }
                            ChannelControlFrame::Resize { seq, cols, rows } => {
                                if !handle_up_control(
                                    &mut socket,
                                    &attachment,
                                    up_ack_tx.as_ref(),
                                    role_ack_deadline.is_some(),
                                    &mut last_sent_up_ack,
                                    seq,
                                    TerminalControl::Resize { cols, rows },
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            ChannelControlFrame::Signal { seq, name } => {
                                if !handle_up_control(
                                    &mut socket,
                                    &attachment,
                                    up_ack_tx.as_ref(),
                                    role_ack_deadline.is_some(),
                                    &mut last_sent_up_ack,
                                    seq,
                                    TerminalControl::Signal(name),
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            ChannelControlFrame::Unknown => {}
                            ChannelControlFrame::Hello { .. }
                            | ChannelControlFrame::End { .. }
                            | ChannelControlFrame::Error(_)
                            | ChannelControlFrame::Role { .. }
                            | ChannelControlFrame::LeaseRequest { .. }
                            | ChannelControlFrame::LeaseGranted { .. }
                            | ChannelControlFrame::Ack {
                                dir: ChannelDirection::Up,
                                ..
                            } => {
                                send_close(&mut socket, 1002, "unexpected client control frame")
                                    .await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        missed_pongs = 0;
                        attachment.touch_activity();
                    }
                    Some(Ok(Message::Ping(_))) => {
                        attachment.touch_activity();
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                }
            }
            _ = ping_timer.tick() => {
                if missed_pongs >= 2 {
                    send_close(&mut socket, 1001, "ping timeout").await;
                    break;
                }
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
                missed_pongs = missed_pongs.saturating_add(1);
            }
        }
    }

    drop(up_ack_tx);
    attachment.detach();
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Method;
    use tower::ServiceExt;

    #[test]
    fn frame_rate_limiter_enforces_one_second_sliding_window() {
        let mut limiter = FrameRateLimiter::new(2);
        let t0 = tokio::time::Instant::now();
        assert!(limiter.check_and_record(t0));
        assert!(limiter.check_and_record(t0 + Duration::from_millis(200)));
        assert!(!limiter.check_and_record(t0 + Duration::from_millis(500)));
        // Once t0 slides past 1 second, another frame is permitted.
        assert!(limiter.check_and_record(t0 + Duration::from_secs(1)));
        assert!(!limiter.check_and_record(t0 + Duration::from_millis(1100)));
    }

    #[tokio::test]
    async fn channel_attach_pre_upgrade_rejects_cap_token_query_and_bad_auth_with_json_error() {
        let state = AppState::new();
        let router = crate::build_router(state);

        // 1. cap_token query param is rejected with 401 before parsing other params.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/channel/attach?cap_token=secret&channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.expect("bytes"))
                .expect("json");
        assert_eq!(body["error"]["code"], UNAUTHORIZED);
        assert_eq!(body["error"]["data"]["kind"], "unauthorized");

        // 2. Missing auth returns 401 Unauthorized.
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn channel_attach_pre_upgrade_checks_profile_and_not_found() {
        let state = AppState::new();
        let dir = tempfile::tempdir().expect("tempdir");

        // Session without axp.channel -> 501 profile_unavailable.
        let (sid_no_ch, tok_no_ch) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("ws")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    negotiated_profiles: std::collections::BTreeMap::from([(
                        axp_proto::PROFILE_CORE.to_owned(),
                        axp_proto::NegotiatedProfile {
                            version: "0.2".to_owned(),
                            optional: Vec::new(),
                        },
                    )]),
                    ..axp_core::SessionOptions::default()
                },
            )
            .expect("open session");

        let router = crate::build_router(state.clone());
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/channel/attach?session_id={}&channel_id=c_missing&role=observe",
                        sid_no_ch.0
                    ))
                    .header(header::HOST, "localhost")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", tok_no_ch.expose()),
                    )
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.expect("bytes"))
                .expect("json");
        assert_eq!(body["error"]["code"], NOT_IMPLEMENTED);
        assert_eq!(
            body["error"]["data"]["details"]["reason"],
            "profile_unavailable"
        );
        assert_eq!(
            body["error"]["data"]["details"]["missing"],
            serde_json::json!(["axp.channel"])
        );

        // Session with axp.channel attaching to nonexistent channel -> 404.
        let (sid_ch, tok_ch) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("ws")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    negotiated_profiles: std::collections::BTreeMap::from([
                        (
                            axp_proto::PROFILE_CORE.to_owned(),
                            axp_proto::NegotiatedProfile {
                                version: "0.2".to_owned(),
                                optional: Vec::new(),
                            },
                        ),
                        (
                            axp_proto::PROFILE_CHANNEL.to_owned(),
                            axp_proto::NegotiatedProfile {
                                version: "0.1".to_owned(),
                                optional: Vec::new(),
                            },
                        ),
                    ]),
                    ..axp_core::SessionOptions::default()
                },
            )
            .expect("open session");

        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/channel/attach?session_id={}&channel_id=c_missing&role=observe",
                        sid_ch.0
                    ))
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {}", tok_ch.expose()))
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.expect("bytes"))
                .expect("json");
        assert_eq!(body["error"]["code"], NOT_FOUND);
        assert_eq!(body["error"]["data"]["details"]["reason"], "not_found");
    }
}
