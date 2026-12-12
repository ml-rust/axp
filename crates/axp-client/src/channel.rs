//! WebSocket data-plane client for AXP channels (RFC 0003 §6).

use std::path::Path;

use axp_proto::{
    BINARY_FRAME_HEADER_LEN, ChannelControlFrame, ChannelDirection, ChannelId, ChannelLimits,
    ChannelRole, SessionId, TerminalSignal, decode_binary_frame, encode_binary_frame,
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
    Tcp(WebSocketStream<TcpStream>),
    #[cfg(feature = "tls")]
    Tls(Box<WebSocketStream<MaybeTlsStream<TcpStream>>>),
    #[cfg(unix)]
    Unix(WebSocketStream<tokio::net::UnixStream>),
}

impl ChannelStream {
    async fn next_message(&mut self) -> Option<std::result::Result<Message, WsError>> {
        match self {
            Self::Tcp(ws) => ws.next().await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().next().await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.next().await,
        }
    }

    async fn send_message(&mut self, msg: Message) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.send(msg).await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().send(msg).await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.send(msg).await,
        }
    }

    async fn flush(&mut self) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.flush().await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().flush().await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.flush().await,
        }
    }

    async fn close_ws(&mut self) -> std::result::Result<(), WsError> {
        match self {
            Self::Tcp(ws) => ws.close(None).await,
            #[cfg(feature = "tls")]
            Self::Tls(ws) => ws.as_mut().close(None).await,
            #[cfg(unix)]
            Self::Unix(ws) => ws.close(None).await,
        }
    }
}

/// Active WebSocket connection attached to an AXP channel data plane.
#[derive(Debug)]
pub struct ChannelConnection {
    stream: ChannelStream,
    hello: ChannelHello,
}

impl ChannelConnection {
    async fn from_stream(mut stream: ChannelStream) -> Result<Self> {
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
                            ..
                        } => {
                            return Ok(Self {
                                stream,
                                hello: ChannelHello {
                                    channel_id,
                                    role,
                                    down_next_seq,
                                    up_next_seq,
                                    limits,
                                },
                            });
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

    /// Receive the next data or control frame from the channel.
    ///
    /// Returns `Ok(None)` when the WebSocket stream closes cleanly.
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
) -> Result<ChannelConnection> {
    let ws_url = build_ws_url(base_url, channel_id, role, &auth, from_seq)?;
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
        return ChannelConnection::from_stream(ChannelStream::Unix(ws)).await;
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
            ChannelConnection::from_stream(ChannelStream::Tcp(ws)).await
        }
        "wss" => {
            #[cfg(feature = "tls")]
            {
                let (ws, _) = tokio_tungstenite::connect_async(request)
                    .await
                    .map_err(map_ws_error)?;
                ChannelConnection::from_stream(ChannelStream::Tls(Box::new(ws))).await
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
        if let Some(rpc_err) = response.body().as_deref().and_then(rpc::decode_http_error) {
            return rpc_err.into();
        }
        return Error::HttpStatus(response.status().as_u16());
    }
    Error::WebSocket(Box::new(err))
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

        let tls_base = reqwest::Url::parse("https://example.test/").expect("url");
        let ticket_url = build_ws_url(
            &tls_base,
            &ch,
            ChannelRole::Observe,
            &ChannelAttachAuth::Ticket { ticket: "tk_99" },
            None,
        )
        .expect("wss url");
        assert_eq!(
            ticket_url.as_str(),
            "wss://example.test/channel/attach?channel_id=ch_42&role=observe&ticket=tk_99"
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
        )
        .await
        .expect_err("wss without tls feature must fail");
        assert!(
            matches!(&err, Error::InvalidBaseUrl(msg) if msg.contains("tls")),
            "unexpected error: {err:?}"
        );
    }
}
