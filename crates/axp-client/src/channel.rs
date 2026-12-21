//! WebSocket data-plane client for AXP channels (RFC 0003 §6).

use std::path::Path;

use axp_proto::{
    BINARY_FRAME_HEADER_LEN, ChannelControlFrame, ChannelDirection, ChannelId, ChannelLimits,
    ChannelRole, LeaseId, PendingLeaseView, SessionId, TerminalSignal, decode_binary_frame,
    encode_binary_frame,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
#[cfg(feature = "tls")]
use tokio_tungstenite::MaybeTlsStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error as WsError, Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
    },
};

use crate::{Error, Result, rpc};

/// Initial handshake metadata sent by the server on channel attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelHello {
    /// The attached channel identifier.
    pub channel_id: ChannelId,
    /// The granted attachment role.
    pub role: ChannelRole,
    /// Next downstream sequence number the server will send.
    pub down_next_seq: u64,
    /// Next upstream sequence number the server expects.
    pub up_next_seq: u64,
    /// Negotiated flow-control and liveness limits.
    pub limits: ChannelLimits,
    /// Current control epoch, if `axp.lease` is active.
    pub control_epoch: Option<u64>,
    /// Final upstream sequence number of the prior control epoch, if known.
    pub prior_epoch_end_seq: Option<u64>,
    /// Whether the prior epoch's end sequence is unknown (`true` when lost from history).
    pub prior_epoch_unknown: Option<bool>,
    /// Active lease identifier for this attachment, if any.
    pub lease_id: Option<LeaseId>,
    /// Pending lease requests on this channel (for controller attachments).
    pub pending: Option<Vec<PendingLeaseView>>,
}

impl ChannelHello {
    /// Construct a [`ChannelHello`] from the required handshake fields.
    #[must_use]
    pub fn new(
        channel_id: ChannelId,
        role: ChannelRole,
        down_next_seq: u64,
        up_next_seq: u64,
        limits: ChannelLimits,
    ) -> Self {
        Self {
            channel_id,
            role,
            down_next_seq,
            up_next_seq,
            limits,
            control_epoch: None,
            prior_epoch_end_seq: None,
            prior_epoch_unknown: None,
            lease_id: None,
            pending: None,
        }
    }

    /// Settle an unacknowledged upstream sequence number from a prior control epoch
    /// using [`Self::prior_epoch_end_seq`] and [`Self::prior_epoch_unknown`] (RFC 0004 §4).
    pub fn settle_prior_up_seq(&self, seq: u64) -> Option<UpFrameSettlement> {
        settle_up_seq(
            seq,
            self.prior_epoch_end_seq,
            self.prior_epoch_unknown.unwrap_or(false),
        )
    }
}

/// Settlement outcome for an unacknowledged upstream frame from a prior control epoch (RFC 0004 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpFrameSettlement {
    /// The host applied this sequence number before the epoch ended.
    Applied,
    /// The host discarded this sequence number at or after the epoch boundary.
    Discarded,
    /// The prior epoch's end sequence is no longer retained by the host.
    Unknown,
}

/// Settle a single unacknowledged upstream sequence number against `epoch_end_seq` and
/// `prior_epoch_unknown` (RFC 0004 §4).
///
/// Returns `None` when neither `epoch_end_seq` nor `prior_epoch_unknown` is present
/// (the attachment is in the same epoch and standard RFC 0003 resend rules apply).
pub fn settle_up_seq(
    seq: u64,
    epoch_end_seq: Option<u64>,
    prior_epoch_unknown: bool,
) -> Option<UpFrameSettlement> {
    if prior_epoch_unknown {
        return Some(UpFrameSettlement::Unknown);
    }
    epoch_end_seq.map(|end_seq| {
        if seq < end_seq {
            UpFrameSettlement::Applied
        } else {
            UpFrameSettlement::Discarded
        }
    })
}

/// Partition unacknowledged upstream `(seq, item)` frames into `(applied, discarded, unknown)`
/// according to `epoch_end_seq` and `prior_epoch_unknown` (RFC 0004 §4).
///
/// Returns `None` when neither `epoch_end_seq` nor `prior_epoch_unknown` is present.
#[allow(clippy::type_complexity)]
pub fn settle_unacked_up_frames<T>(
    frames: impl IntoIterator<Item = (u64, T)>,
    epoch_end_seq: Option<u64>,
    prior_epoch_unknown: bool,
) -> Option<(Vec<(u64, T)>, Vec<(u64, T)>, Vec<(u64, T)>)> {
    if !prior_epoch_unknown && epoch_end_seq.is_none() {
        return None;
    }
    let mut applied = Vec::new();
    let mut discarded = Vec::new();
    let mut unknown = Vec::new();
    for (seq, item) in frames {
        match settle_up_seq(seq, epoch_end_seq, prior_epoch_unknown)? {
            UpFrameSettlement::Applied => applied.push((seq, item)),
            UpFrameSettlement::Discarded => discarded.push((seq, item)),
            UpFrameSettlement::Unknown => unknown.push((seq, item)),
        }
    }
    Some((applied, discarded, unknown))
}

/// A frame received from an attached channel data plane.
#[derive(Debug, Clone, PartialEq)]
pub enum ChannelFrame {
    /// Sequenced binary data frame (`seq` + raw payload bytes).
    Data {
        /// Monotonic downstream sequence number.
        seq: u64,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
    /// JSON control frame (e.g. `Ack`, `End`, `Error`).
    Control(ChannelControlFrame),
}

pub(crate) enum ChannelAttachAuth<'a> {
    Bearer {
        session_id: &'a SessionId,
        cap_token: &'a str,
    },
    Ticket {
        ticket: &'a str,
    },
}

#[derive(Debug)]
enum ChannelStream {
    Tcp(Box<WebSocketStream<TcpStream>>),
    #[cfg(feature = "tls")]
    Tls(Box<WebSocketStream<MaybeTlsStream<TcpStream>>>),
    #[cfg(unix)]
    Unix(Box<WebSocketStream<tokio::net::UnixStream>>),
}

impl ChannelStream {
    async fn next_message(&mut self) -> Option<std::result::Result<Message, WsError>> {
        match self {
            Self::Tcp(ws) => ws.as_mut().next().await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().next().await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.as_mut().next().await,
        }
    }

    async fn send_message(&mut self, msg: Message) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.as_mut().send(msg).await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().send(msg).await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.as_mut().send(msg).await,
        }
    }

    async fn flush(&mut self) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.as_mut().flush().await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().flush().await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.as_mut().flush().await,
        }
    }

    async fn close_ws(&mut self) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.as_mut().close(None).await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().close(None).await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.as_mut().close(None).await,
        }
    }
}

/// Active WebSocket connection attached to an AXP channel data plane.
#[derive(Debug)]
pub struct ChannelConnection {
    stream: ChannelStream,
    hello: ChannelHello,
    current_role: ChannelRole,
    control_epoch: Option<u64>,
}

impl ChannelConnection {
    async fn from_stream(mut stream: ChannelStream, requested_role: ChannelRole) -> Result<Self> {
        loop {
            match stream.next_message().await {
                Some(Ok(Message::Text(text))) => {
                    let frame: ChannelControlFrame = serde_json::from_str(text.as_str())?;
                    match frame {
                        ChannelControlFrame::Hello {
                            channel_id,
                            role,
                            down_next_seq,
                            up_next_seq,
                            limits,
                            control_epoch,
                            prior_epoch_end_seq,
                            prior_epoch_unknown,
                            lease_id,
                            pending,
                        } => {
                            let mut conn = Self {
                                stream,
                                hello: ChannelHello {
                                    channel_id,
                                    role,
                                    down_next_seq,
                                    up_next_seq,
                                    limits,
                                    control_epoch,
                                    prior_epoch_end_seq,
                                    prior_epoch_unknown,
                                    lease_id,
                                    pending,
                                },
                                current_role: role,
                                control_epoch,
                            };
                            if conn.hello.role != requested_role
                                && let Some(epoch) = conn.hello.control_epoch
                            {
                                conn.send_role_ack(epoch).await?;
                            }
                            return Ok(conn);
                        }
                        other => {
                            return Err(Error::InvalidRpcResponse(format!(
                                "expected channel hello frame, got {other:?}"
                            )));
                        }
                    }
                }
                Some(Ok(Message::Ping(_))) => {
                    stream.flush().await.map_err(map_ws_error)?;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Binary(_))) => {
                    return Err(Error::InvalidRpcResponse(
                        "expected channel hello text frame, got binary frame".to_owned(),
                    ));
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err(Error::InvalidRpcResponse(
                        "channel WebSocket closed before hello frame".to_owned(),
                    ));
                }
                Some(Err(err)) => return Err(map_ws_error(err)),
            }
        }
    }

    /// Return the initial server `hello` handshake metadata for this attachment.
    pub fn hello(&self) -> &ChannelHello {
        &self.hello
    }

    /// Return the attachment's current role, updated as `role` control frames arrive.
    pub fn role(&self) -> ChannelRole {
        self.current_role
    }

    /// Return the latest observed `control_epoch` for this attachment, if any.
    pub fn control_epoch(&self) -> Option<u64> {
        self.control_epoch
    }

    /// Send a `role_ack` control frame acknowledging a role transition for `control_epoch`.
    pub async fn send_role_ack(&mut self, control_epoch: u64) -> Result<()> {
        self.send_control(&ChannelControlFrame::RoleAck { control_epoch })
            .await
    }

    /// Receive the next data or control frame from the channel.
    ///
    /// When a [`ChannelControlFrame::Role`] frame arrives, this updates the connection's
    /// tracked role and control epoch and automatically sends `role_ack` before returning
    /// the frame. Returns `Ok(None)` when the WebSocket stream closes cleanly.
    pub async fn recv(&mut self) -> Result<Option<ChannelFrame>> {
        loop {
            match self.stream.next_message().await {
                Some(Ok(Message::Binary(raw))) => {
                    let Some((seq, payload)) = decode_binary_frame(&raw) else {
                        return Err(Error::InvalidRpcResponse(format!(
                            "channel binary frame shorter than {BINARY_FRAME_HEADER_LEN} bytes (got {})",
                            raw.len()
                        )));
                    };
                    return Ok(Some(ChannelFrame::Data {
                        seq,
                        payload: payload.to_vec(),
                    }));
                }
                Some(Ok(Message::Text(text))) => {
                    let frame: ChannelControlFrame = serde_json::from_str(text.as_str())?;
                    if let ChannelControlFrame::Role {
                        role,
                        control_epoch,
                        ref lease_id,
                        ..
                    } = frame
                    {
                        self.current_role = role;
                        self.hello.role = role;
                        self.control_epoch = Some(control_epoch);
                        self.hello.control_epoch = Some(control_epoch);
                        self.hello.lease_id = lease_id.clone();
                        self.send_role_ack(control_epoch).await?;
                    }
                    return Ok(Some(ChannelFrame::Control(frame)));
                }
                Some(Ok(Message::Ping(_))) => {
                    self.stream.flush().await.map_err(map_ws_error)?;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => return Err(map_ws_error(err)),
            }
        }
    }

    /// Send a sequenced binary upstream data frame (`seq` + `payload`).
    pub async fn send_data(&mut self, seq: u64, payload: &[u8]) -> Result<()> {
        let encoded = encode_binary_frame(seq, payload);
        self.stream
            .send_message(Message::binary(encoded))
            .await
            .map_err(map_ws_error)
    }

    /// Send a flow-control acknowledgement frame for `dir` up to `seq`.
    pub async fn send_ack(&mut self, dir: ChannelDirection, seq: u64) -> Result<()> {
        self.send_control(&ChannelControlFrame::Ack { dir, seq })
            .await
    }

    /// Send a sequenced terminal resize control frame (`cols` x `rows`).
    pub async fn send_resize(&mut self, seq: u64, cols: u16, rows: u16) -> Result<()> {
        self.send_control(&ChannelControlFrame::Resize { seq, cols, rows })
            .await
    }

    /// Send a sequenced POSIX signal control frame to a terminal channel.
    pub async fn send_signal(&mut self, seq: u64, name: TerminalSignal) -> Result<()> {
        self.send_control(&ChannelControlFrame::Signal { seq, name })
            .await
    }

    /// Gracefully close the channel WebSocket connection.
    pub async fn close(&mut self) -> Result<()> {
        match self.stream.close_ws().await {
            Ok(()) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => Ok(()),
            Err(WsError::Io(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                ) =>
            {
                Ok(())
            }
            Err(err) => Err(map_ws_error(err)),
        }
    }

    async fn send_control(&mut self, frame: &ChannelControlFrame) -> Result<()> {
        let text = serde_json::to_string(frame)?;
        self.stream
            .send_message(Message::text(text))
            .await
            .map_err(map_ws_error)
    }
}

pub(crate) fn build_ws_url(
    base_url: &reqwest::Url,
    channel_id: &ChannelId,
    role: ChannelRole,
    auth: &ChannelAttachAuth<'_>,
    from_seq: Option<u64>,
    control_epoch: Option<u64>,
) -> Result<reqwest::Url> {
    let mut url = base_url
        .join("channel/attach")
        .map_err(|e| Error::Url(e.to_string()))?;
    let ws_scheme = match url.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => {
            return Err(Error::InvalidBaseUrl(format!(
                "unsupported scheme for channel attach: {other}"
            )));
        }
    };
    url.set_scheme(ws_scheme)
        .map_err(|()| Error::InvalidBaseUrl(format!("failed to set scheme {ws_scheme}")))?;

    let role_str = match role {
        ChannelRole::Observe => "observe",
        ChannelRole::Control => "control",
    };
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("channel_id", channel_id.as_str());
        pairs.append_pair("role", role_str);
        match auth {
            ChannelAttachAuth::Bearer { session_id, .. } => {
                pairs.append_pair("session_id", session_id.as_str());
            }
            ChannelAttachAuth::Ticket { ticket } => {
                pairs.append_pair("ticket", ticket);
            }
        }
        if let Some(seq) = from_seq {
            pairs.append_pair("from_seq", &seq.to_string());
        }
        if let Some(epoch) = control_epoch {
            pairs.append_pair("control_epoch", &epoch.to_string());
        }
    }
    Ok(url)
}

pub(crate) async fn connect(
    base_url: &reqwest::Url,
    unix_socket: Option<&Path>,
    channel_id: &ChannelId,
    role: ChannelRole,
    auth: ChannelAttachAuth<'_>,
    from_seq: Option<u64>,
    control_epoch: Option<u64>,
) -> Result<ChannelConnection> {
    let ws_url = build_ws_url(base_url, channel_id, role, &auth, from_seq, control_epoch)?;
    let mut request = ws_url
        .as_str()
        .into_client_request()
        .map_err(map_ws_error)?;
    if let ChannelAttachAuth::Bearer { cap_token, .. } = auth {
        let value = HeaderValue::from_str(&format!("Bearer {cap_token}"))
            .map_err(|e| Error::InvalidBaseUrl(format!("invalid bearer token header: {e}")))?;
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }

    #[cfg(unix)]
    if let Some(socket_path) = unix_socket {
        let stream = tokio::net::UnixStream::connect(socket_path).await?;
        let (ws, _) = tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(map_ws_error)?;
        return ChannelConnection::from_stream(ChannelStream::Unix(Box::new(ws)), role).await;
    }

    #[cfg(not(unix))]
    if unix_socket.is_some() {
        return Err(Error::InvalidBaseUrl(
            "unix:// URLs are only supported on Unix platforms".to_owned(),
        ));
    }

    match ws_url.scheme() {
        "ws" => {
            let raw_host = ws_url
                .host_str()
                .ok_or_else(|| Error::InvalidBaseUrl("missing host".to_owned()))?;
            let host = raw_host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(raw_host);
            let port = ws_url
                .port_or_known_default()
                .ok_or_else(|| Error::InvalidBaseUrl("missing port".to_owned()))?;
            let stream = TcpStream::connect((host, port)).await?;
            let _ = stream.set_nodelay(true);
            let (ws, _) = tokio_tungstenite::client_async(request, stream)
                .await
                .map_err(map_ws_error)?;
            ChannelConnection::from_stream(ChannelStream::Tcp(Box::new(ws)), role).await
        }
        "wss" => {
            #[cfg(feature = "tls")]
            {
                let (ws, _) = tokio_tungstenite::connect_async(request)
                    .await
                    .map_err(map_ws_error)?;
                ChannelConnection::from_stream(ChannelStream::Tls(Box::new(ws)), role).await
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = request;
                Err(Error::InvalidBaseUrl(
                    "wss:// channel attach requires the `axp-client` `tls` feature".to_owned(),
                ))
            }
        }
        other => Err(Error::InvalidBaseUrl(format!(
            "unsupported WebSocket scheme {other}"
        ))),
    }
}

fn map_ws_error(err: WsError) -> Error {
    if let WsError::Http(response) = err {
        if let Some(rpc_err) = response
            .body()
            .as_deref()
            .filter(|b| b.len() <= crate::rpc::MAX_ERROR_BODY_BYTES)
            .and_then(rpc::decode_http_error)
        {
            return rpc_err.into();
        }
        return Error::HttpStatus(response.status().as_u16());
    }
    Error::from_tungstenite(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ws_url_maps_schemes_preserves_base_path_and_sets_query_params() {
        let base = reqwest::Url::parse("http://127.0.0.1:8080/axp/").expect("url");
        let sid = SessionId("s_1".to_owned());
        let ch = ChannelId("ch_42".to_owned());
        let url = build_ws_url(
            &base,
            &ch,
            ChannelRole::Control,
            &ChannelAttachAuth::Bearer {
                session_id: &sid,
                cap_token: "secret",
            },
            Some(12),
            None,
        )
        .expect("ws url");
        assert_eq!(
            url.as_str(),
            "ws://127.0.0.1:8080/axp/channel/attach?channel_id=ch_42&role=control&session_id=s_1&from_seq=12"
        );
        assert!(
            !url.as_str().contains("secret"),
            "cap_token must never appear in query string"
        );

        let epoch_url = build_ws_url(
            &base,
            &ch,
            ChannelRole::Control,
            &ChannelAttachAuth::Bearer {
                session_id: &sid,
                cap_token: "secret",
            },
            Some(12),
            Some(3),
        )
        .expect("ws url with epoch");
        assert_eq!(
            epoch_url.as_str(),
            "ws://127.0.0.1:8080/axp/channel/attach?channel_id=ch_42&role=control&session_id=s_1&from_seq=12&control_epoch=3"
        );

        let tls_base = reqwest::Url::parse("https://example.test/").expect("url");
        let ticket_url = build_ws_url(
            &tls_base,
            &ch,
            ChannelRole::Observe,
            &ChannelAttachAuth::Ticket { ticket: "tk_99" },
            None,
            Some(0),
        )
        .expect("wss url");
        assert_eq!(
            ticket_url.as_str(),
            "wss://example.test/channel/attach?channel_id=ch_42&role=observe&ticket=tk_99&control_epoch=0"
        );
    }

    #[test]
    fn settle_up_seq_and_partition_handle_all_rfc_0004_cases() {
        assert_eq!(settle_up_seq(10, None, false), None);
        assert_eq!(
            settle_up_seq(417, Some(418), false),
            Some(UpFrameSettlement::Applied)
        );
        assert_eq!(
            settle_up_seq(418, Some(418), false),
            Some(UpFrameSettlement::Discarded)
        );
        assert_eq!(
            settle_up_seq(425, Some(418), false),
            Some(UpFrameSettlement::Discarded)
        );
        assert_eq!(
            settle_up_seq(0, Some(0), false),
            Some(UpFrameSettlement::Discarded)
        );
        assert_eq!(
            settle_up_seq(417, None, true),
            Some(UpFrameSettlement::Unknown)
        );
        assert_eq!(
            settle_up_seq(417, Some(418), true),
            Some(UpFrameSettlement::Unknown)
        );

        assert_eq!(
            settle_unacked_up_frames(vec![(1, "a"), (2, "b")], None, false),
            None
        );
        assert_eq!(
            settle_unacked_up_frames(
                vec![(416, "a"), (417, "b"), (418, "c"), (419, "d")],
                Some(418),
                false,
            ),
            Some((
                vec![(416, "a"), (417, "b")],
                vec![(418, "c"), (419, "d")],
                vec![],
            ))
        );
        assert_eq!(
            settle_unacked_up_frames(vec![(416, "a"), (418, "b")], None, true),
            Some((vec![], vec![], vec![(416, "a"), (418, "b")]))
        );
        assert_eq!(
            settle_unacked_up_frames(Vec::<(u64, &str)>::new(), Some(418), false),
            Some((vec![], vec![], vec![]))
        );

        let hello = ChannelHello {
            channel_id: ChannelId("ch_1".to_owned()),
            role: ChannelRole::Observe,
            down_next_seq: 0,
            up_next_seq: 426,
            limits: ChannelLimits {
                max_frame_bytes: 65536,
                window_bytes: 262144,
                max_up_frames: 256,
                replay_bytes: 1048576,
                max_observers: 8,
                controller_stall_ms: 5000,
                ping_interval_ms: 15000,
                max_lease_ttl_ms: None,
                max_lease_depth: None,
                max_lease_requests: None,
                lease_request_timeout_ms: None,
                max_takeovers_per_minute: None,
            },
            control_epoch: Some(2),
            prior_epoch_end_seq: Some(418),
            prior_epoch_unknown: None,
            lease_id: None,
            pending: None,
        };
        assert_eq!(
            hello.settle_prior_up_seq(417),
            Some(UpFrameSettlement::Applied)
        );
        assert_eq!(
            hello.settle_prior_up_seq(418),
            Some(UpFrameSettlement::Discarded)
        );
    }

    #[cfg(not(feature = "tls"))]
    #[tokio::test]
    async fn wss_without_tls_feature_returns_invalid_base_url() {
        let base = reqwest::Url::parse("https://example.test/").expect("url");
        let err = connect(
            &base,
            None,
            &ChannelId("ch_1".to_owned()),
            ChannelRole::Observe,
            ChannelAttachAuth::Ticket { ticket: "tk_1" },
            None,
            None,
        )
        .await
        .expect_err("wss without tls feature must fail");
        assert!(
            matches!(&err, Error::InvalidBaseUrl(msg) if msg.contains("tls")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn map_ws_error_caps_oversized_error_body() {
        use tokio_tungstenite::tungstenite::http::{Response, StatusCode};

        let small_body = br#"{"error":{"code":-32001,"message":"denied"}}"#.to_vec();
        let small_resp = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some(small_body))
            .expect("http response");
        let small_err = map_ws_error(WsError::Http(Box::new(small_resp)));
        assert!(
            matches!(&small_err, Error::Rpc { code: -32001, message, .. } if message == "denied"),
            "expected decoded RPC error, got {small_err:?}"
        );

        let prefix = r#"{"error":{"code":-32001,"message":""#;
        let suffix = r#""}}"#;
        let pad_len = crate::rpc::MAX_ERROR_BODY_BYTES + 1 - prefix.len() - suffix.len();
        let oversized_body = format!("{prefix}{}{suffix}", "x".repeat(pad_len)).into_bytes();
        assert!(oversized_body.len() > crate::rpc::MAX_ERROR_BODY_BYTES);
        let oversized_resp = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some(oversized_body))
            .expect("http response");
        let oversized_err = map_ws_error(WsError::Http(Box::new(oversized_resp)));
        assert!(
            matches!(oversized_err, Error::HttpStatus(400)),
            "expected HttpStatus(400) fallback for oversized body, got {oversized_err:?}"
        );
    }
}
