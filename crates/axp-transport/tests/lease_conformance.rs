#![cfg(unix)]
#![allow(deprecated)]
//! Raw wire-level conformance suite for RFC 0004 (Control Leases and Takeover).
//!
//! Exercises all conformance rules in `rfcs/0004-control-leases.md` §Conformance
//! against a live TCP `axp-transport` server using raw JSON-RPC over HTTP and
//! raw `tokio-tungstenite` WebSocket binary/text frames (zero `axp-client` or
//! `axp-proto` channel wire types).

use std::time::{Duration, Instant};

use axp_core::{AxpRuntime, ChannelLimitsPolicy};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Response, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{
        Error as WsError, Message,
        client::IntoClientRequest,
        http::{HeaderName, HeaderValue},
    },
};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

// ── Raw binary frame codec (RFC 0003 §6) ───────────────────────────────────────

fn encode_bin_frame(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_bin_frame(raw: &[u8]) -> Option<(u64, &[u8])> {
    if raw.len() < 8 {
        return None;
    }
    let seq = u64::from_be_bytes(raw[..8].try_into().ok()?);
    Some((seq, &raw[8..]))
}

// ── Test server harness ────────────────────────────────────────────────────────

struct TestServer {
    base_http: String,
    base_ws: String,
    client: Client,
    state: AppState,
    shutdown_tx: Option<oneshot::Sender<()>>,
    workspace: tempfile::TempDir,
}

impl TestServer {
    async fn start(channel_policy: ChannelLimitsPolicy, server_policy: ServerPolicy) -> Self {
        let workspace = tempfile::tempdir().expect("create temp workspace");
        let runtime = AxpRuntime::new().with_channel_policy(channel_policy);
        let state = AppState::with_runtime(runtime).with_policy(server_policy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral TCP listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let serve_state = state.clone();
        tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, serve_state, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });
        Self {
            base_http: format!("http://{addr}"),
            base_ws: format!("ws://{addr}"),
            client: Client::new(),
            state,
            shutdown_tx: Some(shutdown_tx),
            workspace,
        }
    }

    async fn start_default() -> Self {
        Self::start(
            ChannelLimitsPolicy::default(),
            ServerPolicy::default().with_allow_dev_none(true),
        )
        .await
    }

    fn workspace_path(&self) -> String {
        self.workspace.path().to_string_lossy().into_owned()
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        self.client
            .post(format!("{}/", self.base_http))
            .timeout(Duration::from_secs(10))
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("rpc POST `{method}` failed: {e}"))
            .json::<Value>()
            .await
            .unwrap_or_else(|e| panic!("rpc JSON decode `{method}` failed: {e}"))
    }

    async fn open_session(
        &self,
        with_lease: bool,
        extra_caps: &[&str],
        with_state: bool,
    ) -> (String, String) {
        let mut caps: Vec<&str> = vec![
            "proc.spawn",
            "channel.open(terminal)",
            "channel.control(terminal)",
            "channel.observe(terminal)",
        ];
        caps.extend_from_slice(extra_caps);

        let mut profiles = serde_json::Map::new();
        profiles.insert("axp.channel".to_owned(), json!(["0.1"]));
        profiles.insert("axp.terminal".to_owned(), json!(["0.1"]));
        if with_lease {
            profiles.insert("axp.lease".to_owned(), json!(["0.1"]));
        }
        if with_state {
            profiles.insert("axp.state".to_owned(), json!(["0.2"]));
        }

        let resp = self
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "dev-none",
                    "resources": [{ "kind": "workspace", "id": self.workspace_path() }],
                    "capabilities": caps,
                    "profiles": Value::Object(profiles),
                }),
            )
            .await;
        assert!(resp.get("error").is_none(), "session.open failed: {resp}");
        let sid = resp["result"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();
        let tok = resp["result"]["cap_token"]
            .as_str()
            .expect("cap_token")
            .to_owned();
        (sid, tok)
    }

    async fn delegate_session(
        &self,
        parent_sid: &str,
        parent_tok: &str,
        caps: &[&str],
    ) -> (String, String) {
        let resp = self
            .rpc(
                "session.delegate",
                json!({
                    "session_id": parent_sid,
                    "cap_token": parent_tok,
                    "capabilities": caps,
                }),
            )
            .await;
        assert!(
            resp.get("error").is_none(),
            "session.delegate failed: {resp}"
        );
        let sid = resp["result"]["session_id"]
            .as_str()
            .expect("delegated session_id")
            .to_owned();
        let tok = resp["result"]["cap_token"]
            .as_str()
            .expect("delegated cap_token")
            .to_owned();
        (sid, tok)
    }

    async fn open_terminal_channel(&self, sid: &str, tok: &str, argv: &[&str]) -> String {
        let resp = self
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "kind": "terminal",
                    "params": { "argv": argv },
                }),
            )
            .await;
        assert!(resp.get("error").is_none(), "channel.open failed: {resp}");
        resp["result"]["channel_id"]
            .as_str()
            .expect("channel_id")
            .to_owned()
    }

    fn attach_url(
        &self,
        channel_id: &str,
        role: &str,
        sid: &str,
        from_seq: Option<u64>,
        control_epoch: Option<u64>,
    ) -> String {
        let mut url = format!(
            "{}/channel/attach?channel_id={channel_id}&role={role}&session_id={sid}",
            self.base_ws
        );
        if let Some(seq) = from_seq {
            url.push_str(&format!("&from_seq={seq}"));
        }
        if let Some(epoch) = control_epoch {
            url.push_str(&format!("&control_epoch={epoch}"));
        }
        url
    }

    async fn attach_ws(
        &self,
        channel_id: &str,
        role: &str,
        sid: &str,
        tok: &str,
        from_seq: Option<u64>,
    ) -> Result<RawChannelWs, (u16, Value)> {
        self.attach_ws_epoch(channel_id, role, sid, tok, from_seq, None)
            .await
    }

    async fn attach_ws_epoch(
        &self,
        channel_id: &str,
        role: &str,
        sid: &str,
        tok: &str,
        from_seq: Option<u64>,
        control_epoch: Option<u64>,
    ) -> Result<RawChannelWs, (u16, Value)> {
        let url = self.attach_url(channel_id, role, sid, from_seq, control_epoch);
        let auth = format!("Bearer {tok}");
        connect_ws_raw(&url, &[("authorization", &auth)]).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn lease_acquire(
        &self,
        sid: &str,
        tok: &str,
        channel_id: &str,
        mode: &str,
        ttl_ms: Option<u64>,
        actor: Option<&str>,
        note: Option<&str>,
    ) -> Value {
        let mut params = json!({
            "session_id": sid,
            "cap_token": tok,
            "channel_id": channel_id,
            "mode": mode,
        });
        if let Some(ttl) = ttl_ms {
            params["ttl_ms"] = json!(ttl);
        }
        if let Some(a) = actor {
            params["actor"] = json!(a);
        }
        if let Some(n) = note {
            params["note"] = json!(n);
        }
        self.rpc("lease.acquire", params).await
    }

    async fn lease_renew(
        &self,
        sid: &str,
        tok: &str,
        lease_id: &str,
        ttl_ms: Option<u64>,
    ) -> Value {
        let mut params = json!({
            "session_id": sid,
            "cap_token": tok,
            "lease_id": lease_id,
        });
        if let Some(ttl) = ttl_ms {
            params["ttl_ms"] = json!(ttl);
        }
        self.rpc("lease.renew", params).await
    }

    async fn lease_release(&self, sid: &str, tok: &str, lease_id: &str, restore: bool) -> Value {
        self.rpc(
            "lease.release",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "lease_id": lease_id,
                "restore": restore,
            }),
        )
        .await
    }

    async fn channel_status(&self, sid: &str, tok: &str, channel_id: &str) -> Value {
        self.rpc(
            "channel.status",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "channel_id": channel_id,
            }),
        )
        .await
    }

    async fn wait_up_seq(&self, sid: &str, tok: &str, channel_id: &str, expected: u64) {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let status = self.channel_status(sid, tok, channel_id).await;
            if status["result"]["up_seq"].as_u64() == Some(expected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for up_seq={expected}, last status={status}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn audit_events(&self, sid: &str, tok: &str) -> Vec<Value> {
        let resp = self
            .rpc(
                "session.audit",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                }),
            )
            .await;
        assert!(resp.get("error").is_none(), "session.audit failed: {resp}");
        resp["result"]["events"]
            .as_array()
            .expect("audit events array")
            .clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── Raw WebSocket client wrapper ───────────────────────────────────────────────

async fn connect_ws_raw(url: &str, headers: &[(&str, &str)]) -> Result<RawChannelWs, (u16, Value)> {
    let mut req = url.into_client_request().expect("build ws request");
    for (name, val) in headers {
        let h_name = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
        let h_val = HeaderValue::from_str(val).expect("valid header value");
        req.headers_mut().insert(h_name, h_val);
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _resp)) => Ok(RawChannelWs {
            ws,
            rx_buf: String::new(),
        }),
        Err(WsError::Http(resp)) => {
            let status = resp.status().as_u16();
            let body = resp
                .body()
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                .unwrap_or(Value::Null);
            Err((status, body))
        }
        Err(other) => panic!("unexpected WebSocket connect error for {url}: {other}"),
    }
}

struct RawChannelWs {
    ws: WsStream,
    rx_buf: String,
}

impl RawChannelWs {
    async fn recv_msg(&mut self, timeout: Duration) -> Option<Message> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(remaining, self.ws.next()).await {
                Ok(Some(Ok(Message::Ping(payload)))) => {
                    let _ = self.ws.send(Message::Pong(payload)).await;
                }
                Ok(Some(Ok(msg))) => return Some(msg),
                Ok(Some(Err(_))) | Ok(None) | Err(_) => return None,
            }
        }
    }

    async fn expect_hello(&mut self) -> Value {
        let msg = self
            .recv_msg(Duration::from_secs(5))
            .await
            .expect("expected initial hello frame");
        match msg {
            Message::Text(text) => {
                let val: Value = serde_json::from_str(&text).expect("valid JSON hello frame");
                assert_eq!(val["type"], "hello", "expected hello frame, got: {val}");
                val
            }
            other => panic!("expected Text hello frame, got: {other:?}"),
        }
    }

    async fn send_binary(&mut self, seq: u64, payload: &[u8]) {
        let encoded = encode_bin_frame(seq, payload);
        self.ws
            .send(Message::Binary(encoded.into()))
            .await
            .expect("send binary frame");
    }

    async fn send_json(&mut self, val: &Value) {
        let text = serde_json::to_string(val).expect("serialize JSON control frame");
        self.ws
            .send(Message::Text(text.into()))
            .await
            .expect("send JSON control frame");
    }

    async fn send_role_ack(&mut self, control_epoch: u64) {
        self.send_json(&json!({
            "type": "role_ack",
            "control_epoch": control_epoch,
        }))
        .await;
    }

    async fn try_send_ack_down(&mut self, seq: u64) -> bool {
        let text = serde_json::to_string(&json!({
            "type": "ack",
            "dir": "down",
            "seq": seq,
        }))
        .expect("serialize JSON control frame");
        self.ws.send(Message::Text(text.into())).await.is_ok()
    }

    async fn recv_until_close(&mut self, timeout: Duration) -> (Vec<Value>, Option<u16>) {
        let deadline = Instant::now() + timeout;
        let mut text_frames = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return (text_frames, None);
            }
            match self.recv_msg(remaining).await {
                Some(Message::Text(t)) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&t) {
                        text_frames.push(v);
                    }
                }
                Some(Message::Binary(raw)) => {
                    if let Some((_seq, payload)) = decode_bin_frame(&raw) {
                        self.rx_buf.push_str(&String::from_utf8_lossy(payload));
                    }
                }
                Some(Message::Pong(_)) | Some(Message::Ping(_)) | Some(Message::Frame(_)) => {}
                Some(Message::Close(frame)) => {
                    let code = frame.map(|f| u16::from(f.code));
                    return (text_frames, code);
                }
                None => return (text_frames, None),
            }
        }
    }

    async fn recv_data_containing(
        &mut self,
        needle: &str,
        auto_ack: bool,
        timeout: Duration,
    ) -> String {
        let deadline = Instant::now() + timeout;
        while !self.rx_buf.contains(needle) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for `{needle}`; collected so far: {:?}",
                self.rx_buf
            );
            let msg = self.recv_msg(remaining).await.unwrap_or_else(|| {
                panic!(
                    "stream ended before `{needle}`; collected so far: {:?}",
                    self.rx_buf
                )
            });
            match msg {
                Message::Binary(raw) => {
                    let (seq, payload) = decode_bin_frame(&raw).expect("valid binary frame");
                    self.rx_buf.push_str(&String::from_utf8_lossy(payload));
                    if auto_ack {
                        let _ = self.try_send_ack_down(seq).await;
                    }
                }
                Message::Text(_) | Message::Pong(_) | Message::Ping(_) | Message::Frame(_) => {}
                Message::Close(cf) => {
                    panic!(
                        "socket closed ({cf:?}) before `{needle}`; collected so far: {:?}",
                        self.rx_buf
                    );
                }
            }
        }
        self.rx_buf.clone()
    }

    async fn wait_up_ack(&mut self, expected_seq: u64, auto_ack_down: bool, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for up ack seq>={expected_seq}"
            );
            let msg = self
                .recv_msg(remaining)
                .await
                .unwrap_or_else(|| panic!("socket closed before up ack seq>={expected_seq}"));
            match msg {
                Message::Text(t) => {
                    let val: Value = serde_json::from_str(&t).expect("valid control frame JSON");
                    if val["type"] == "ack"
                        && val["dir"] == "up"
                        && val["seq"].as_u64().is_some_and(|s| s >= expected_seq)
                    {
                        return;
                    }
                }
                Message::Binary(raw) => {
                    if let Some((seq, payload)) = decode_bin_frame(&raw) {
                        self.rx_buf.push_str(&String::from_utf8_lossy(payload));
                        if auto_ack_down {
                            let _ = self.try_send_ack_down(seq).await;
                        }
                    }
                }
                Message::Close(cf) => {
                    panic!("socket closed ({cf:?}) while waiting for up ack seq>={expected_seq}");
                }
                Message::Pong(_) | Message::Ping(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn recv_text_matching<F>(
        &mut self,
        auto_ack_down: bool,
        timeout: Duration,
        mut pred: F,
    ) -> (Vec<Value>, Value)
    where
        F: FnMut(&Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for matching text frame; seen={seen:?}"
            );
            let msg = self.recv_msg(remaining).await.unwrap_or_else(|| {
                panic!("socket closed before matching text frame; seen={seen:?}")
            });
            match msg {
                Message::Text(t) => {
                    let val: Value = serde_json::from_str(&t).expect("valid control frame JSON");
                    let matched = pred(&val);
                    seen.push(val.clone());
                    if matched {
                        return (seen, val);
                    }
                }
                Message::Binary(raw) => {
                    if let Some((seq, payload)) = decode_bin_frame(&raw) {
                        self.rx_buf.push_str(&String::from_utf8_lossy(payload));
                        if auto_ack_down {
                            let _ = self.try_send_ack_down(seq).await;
                        }
                    }
                }
                Message::Close(cf) => {
                    panic!("socket closed ({cf:?}) before matching text frame; seen={seen:?}");
                }
                Message::Pong(_) | Message::Ping(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn collect_text_for(&mut self, duration: Duration, auto_ack_down: bool) -> Vec<Value> {
        let deadline = Instant::now() + duration;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return seen;
            }
            match self.recv_msg(remaining).await {
                Some(Message::Text(t)) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&t) {
                        seen.push(val);
                    }
                }
                Some(Message::Binary(raw)) => {
                    if let Some((seq, payload)) = decode_bin_frame(&raw) {
                        self.rx_buf.push_str(&String::from_utf8_lossy(payload));
                        if auto_ack_down {
                            let _ = self.try_send_ack_down(seq).await;
                        }
                    }
                }
                Some(Message::Close(_)) | None => return seen,
                Some(Message::Pong(_)) | Some(Message::Ping(_)) | Some(Message::Frame(_)) => {}
            }
        }
    }
}

async fn read_sse_until(resp: &mut Response, needle: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let mut buf = String::new();
    while !buf.contains(needle) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => buf.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return None,
        }
    }
    Some(buf)
}

// ── 1. RFC 0003 clients & Host policy ──────────────────────────────────────────

#[tokio::test]
async fn rfc0004_01_rfc0003_client_and_host_policy() {
    let server = TestServer::start_default().await;

    // Non-axp.lease child session opens a terminal -> lease-managed by default (`terminal`).
    let (human_sid, human_tok) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (legacy_sid, legacy_tok) = server
        .delegate_session(
            &human_sid,
            &human_tok,
            &[
                "proc.spawn",
                "channel.open(terminal)",
                "channel.control(terminal)",
                "channel.observe(terminal)",
            ],
        )
        .await;
    if let Some(handle) = server
        .state
        .runtime
        .sessions()
        .get(&axp_proto::SessionId(legacy_sid.clone()))
    {
        let mut guard = handle.write().unwrap_or_else(|p| p.into_inner());
        guard.negotiated_profiles.remove("axp.lease");
    }

    let cid = server
        .open_terminal_channel(&legacy_sid, &legacy_tok, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // Legacy client controls via implicit lease.
    let mut legacy_ws = server
        .attach_ws(&cid, "control", &legacy_sid, &legacy_tok, None)
        .await
        .expect("legacy control attach");
    let hello = legacy_ws.expect_hello().await;
    assert_eq!(hello["role"], "control");
    assert_eq!(hello["control_epoch"], 1);
    assert!(hello["lease_id"].as_str().is_some());

    // Takeover closes the non-lease-aware controller with `control_taken` + 1008.
    let acq = server
        .lease_acquire(
            &human_sid,
            &human_tok,
            &cid,
            "takeover",
            None,
            Some("human"),
            Some("intervening"),
        )
        .await;
    assert!(acq.get("error").is_none(), "takeover failed: {acq}");
    let human_lease_id = acq["result"]["lease_id"].as_str().expect("lease_id");
    assert_eq!(acq["result"]["control_epoch"], 2);

    let (frames, close_code) = legacy_ws.recv_until_close(Duration::from_secs(5)).await;
    assert_eq!(close_code, Some(1008));
    let err = frames
        .iter()
        .find(|f| f["type"] == "error")
        .unwrap_or_else(|| panic!("expected control_taken error frame: {frames:?}"));
    assert_eq!(err["details"]["reason"], "control_taken");
    assert_eq!(err["details"]["control_epoch"], 2);
    assert_eq!(err["details"]["epoch_end_seq"], 0);

    // Even if legacy client reattaches as observer, `restore: true` never upgrades it.
    let mut legacy_obs = server
        .attach_ws(&cid, "observe", &legacy_sid, &legacy_tok, None)
        .await
        .expect("legacy observe attach");
    legacy_obs.expect_hello().await;

    let rel = server
        .lease_release(&human_sid, &human_tok, human_lease_id, true)
        .await;
    assert!(rel.get("error").is_none(), "release failed: {rel}");
    assert_eq!(rel["result"]["control_epoch"], 3);

    let extra = legacy_obs
        .collect_text_for(Duration::from_millis(120), true)
        .await;
    assert!(
        !extra
            .iter()
            .any(|f| f["type"] == "role" || f["type"] == "lease_granted"),
        "RFC 0003 client must never be upgraded or receive lease_granted: {extra:?}"
    );
    let status = server.channel_status(&human_sid, &human_tok, &cid).await;
    assert_eq!(status["result"]["lease"]["status"], "free");
}

// ── 2. Busy, Foreign leases & Implicit-to-explicit ─────────────────────────────

#[tokio::test]
async fn rfc0004_02_busy_foreign_leases_and_implicit_to_explicit() {
    let server = TestServer::start_default().await;
    let (s1, t1) = server.open_session(true, &[], false).await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &["channel.control(terminal)", "channel.observe(terminal)"],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // Session 1 attaches implicitly as controller.
    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("s1 implicit control attach");
    let hello1 = ws1.expect_hello().await;
    let implicit_lease_id = hello1["lease_id"]
        .as_str()
        .expect("hello.lease_id")
        .to_owned();

    // Session 2 control attach -> HTTP 409 channel_controller_busy with details.lease.
    let (status_busy, body_busy) = server
        .attach_ws(&cid, "control", &s2, &t2, None)
        .await
        .err()
        .expect("s2 control attach must fail while s1 holds lease");
    assert_eq!(status_busy, 409);
    assert_eq!(
        body_busy["error"]["data"]["details"]["reason"],
        "channel_controller_busy"
    );
    assert_eq!(
        body_busy["error"]["data"]["details"]["lease"]["status"],
        "held"
    );
    assert_eq!(
        body_busy["error"]["data"]["details"]["lease"]["holder"],
        "other"
    );

    // Session 2 if_free -> -32005 channel_controller_busy with details.lease.
    let if_free_busy = server
        .lease_acquire(&s2, &t2, &cid, "if_free", None, None, None)
        .await;
    assert_eq!(if_free_busy["error"]["code"], -32005);
    assert_eq!(
        if_free_busy["error"]["data"]["details"]["reason"],
        "channel_controller_busy"
    );
    assert_eq!(
        if_free_busy["error"]["data"]["details"]["lease"]["status"],
        "held"
    );

    // Foreign lease.renew / lease.release -> not_found (-32001).
    let foreign_renew = server.lease_renew(&s2, &t2, &implicit_lease_id, None).await;
    assert_eq!(foreign_renew["error"]["code"], -32001);
    assert_eq!(
        foreign_renew["error"]["data"]["details"]["reason"],
        "not_found"
    );

    let foreign_rel = server
        .lease_release(&s2, &t2, &implicit_lease_id, false)
        .await;
    assert_eq!(foreign_rel["error"]["code"], -32001);
    assert_eq!(
        foreign_rel["error"]["data"]["details"]["reason"],
        "not_found"
    );

    // Implicit-to-explicit: s1 calls lease.acquire(if_free) -> keeps lease_id and outlives detach.
    let upgraded = server
        .lease_acquire(&s1, &t1, &cid, "if_free", Some(30_000), Some("agent"), None)
        .await;
    assert!(
        upgraded.get("error").is_none(),
        "implicit->explicit failed: {upgraded}"
    );
    assert_eq!(upgraded["result"]["lease_id"], implicit_lease_id);

    drop(ws1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Lease outlives detach: s2 still gets channel_controller_busy.
    let (status_after_drop, _) = server
        .attach_ws(&cid, "control", &s2, &t2, None)
        .await
        .err()
        .expect("explicit lease must outlive detach");
    assert_eq!(status_after_drop, 409);
}

// ── 3. Takeover, final ack before role, queued input discard, & seq walk ─────

#[tokio::test]
async fn rfc0004_03_takeover_final_ack_queued_discard_and_seq_walk() {
    let policy = ChannelLimitsPolicy {
        window_bytes: 256 * 1024,
        max_up_frames: 64,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (human_sid, human_tok) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (agent_sid, agent_tok) = server
        .delegate_session(
            &human_sid,
            &human_tok,
            &[
                "proc.spawn",
                "channel.open(terminal)",
                "channel.control(terminal)",
                "channel.observe(terminal)",
            ],
        )
        .await;

    let script = "stty -echo raw; echo READY_03; read _go; echo \"APPLIED:$_go\"; sleep 0.8; cat";
    let cid = server
        .open_terminal_channel(&agent_sid, &agent_tok, &["/bin/sh", "-c", script])
        .await;

    let mut agent_ws = server
        .attach_ws(&cid, "control", &agent_sid, &agent_tok, Some(0))
        .await
        .expect("agent attach");
    let agent_hello = agent_ws.expect_hello().await;
    assert_eq!(agent_hello["control_epoch"], 1);
    agent_ws
        .recv_data_containing("READY_03", true, Duration::from_secs(5))
        .await;

    // Send applied frame (seq 0) and confirm it applied.
    agent_ws.send_binary(0, b"FIRST\n").await;
    agent_ws.wait_up_ack(0, true, Duration::from_secs(5)).await;
    agent_ws
        .recv_data_containing("APPLIED:FIRST", true, Duration::from_secs(5))
        .await;

    // While child sleeps 0.4s, saturate PTY input buffer and leave trailing frames in up_queue.
    let mut fill = vec![b'F'; 4095];
    fill.push(b'\n');
    for seq in 1..=4u64 {
        agent_ws.send_binary(seq, &fill).await;
    }
    agent_ws.send_binary(5, b"QUEUED_DROP_A\n").await;
    agent_ws.send_binary(6, b"QUEUED_DROP_B\n").await;
    server.wait_up_seq(&agent_sid, &agent_tok, &cid, 7).await;

    // Human takes over.
    let take = server
        .lease_acquire(
            &human_sid,
            &human_tok,
            &cid,
            "takeover",
            None,
            Some("human"),
            None,
        )
        .await;
    assert!(take.get("error").is_none(), "takeover failed: {take}");
    let human_lease = take["result"]["lease_id"]
        .as_str()
        .expect("human lease_id")
        .to_owned();
    assert_eq!(take["result"]["control_epoch"], 2);

    // Agent receives final ack (if any) BEFORE `role` frame.
    let (seen_before_role, role_frame) = agent_ws
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(role_frame["role"], "observe");
    assert_eq!(role_frame["reason"], "takeover");
    assert_eq!(role_frame["control_epoch"], 2);
    let epoch_end_1 = role_frame["epoch_end_seq"].as_u64().expect("epoch_end_seq");
    let up_next_after_take = role_frame["up_next_seq"].as_u64().expect("up_next_seq");
    assert_eq!(up_next_after_take, 7);
    assert!(
        epoch_end_1 < up_next_after_take,
        "queued frames must be discarded: epoch_end_1={epoch_end_1}, up_next={up_next_after_take}"
    );
    if let Some(last_ack) = seen_before_role
        .iter()
        .rfind(|f| f["type"] == "ack" && f["dir"] == "up")
    {
        assert_eq!(last_ack["seq"].as_u64().unwrap() + 1, epoch_end_1);
    }

    // Fenced frames from old holder before `role_ack`: do not advance `up_next_seq`,
    // never trigger `1002` or `1013`.
    agent_ws
        .send_binary(up_next_after_take, b"FENCED_0\n")
        .await;
    agent_ws
        .send_binary(up_next_after_take + 1, b"FENCED_1\n")
        .await;
    let fenced_ack = agent_ws
        .collect_text_for(Duration::from_millis(80), true)
        .await;
    assert!(
        !fenced_ack
            .iter()
            .any(|f| f["type"] == "ack" && f["dir"] == "up"),
        "fenced frames must not be acknowledged: {fenced_ack:?}"
    );

    agent_ws.send_role_ack(2).await;

    // New holder attaches, sees same up_next_seq, sends those same seqs, and they apply.
    let mut human_ws = server
        .attach_ws(&cid, "control", &human_sid, &human_tok, None)
        .await
        .expect("human control attach");
    let human_hello = human_ws.expect_hello().await;
    assert_eq!(human_hello["control_epoch"], 2);
    assert_eq!(human_hello["up_next_seq"], up_next_after_take);

    human_ws
        .send_binary(up_next_after_take, b"\nHUMAN_APPLIED_1\n")
        .await;
    human_ws
        .send_binary(up_next_after_take + 1, b"HUMAN_APPLIED_2\n")
        .await;
    human_ws
        .wait_up_ack(up_next_after_take + 1, true, Duration::from_secs(5))
        .await;

    // Reattach observer with `control_epoch=1` reports `prior_epoch_end_seq == epoch_end_1`.
    let mut agent_reattach = server
        .attach_ws_epoch(&cid, "observe", &agent_sid, &agent_tok, None, Some(1))
        .await
        .expect("reattach with control_epoch=1");
    let reattach_hello = agent_reattach.expect_hello().await;
    assert_eq!(reattach_hello["prior_epoch_end_seq"], epoch_end_1);
    drop(agent_reattach);

    // Restore: agent resumes at channel's up_next_seq without 1002; ack scope covers only post-role_ack seqs.
    let rel = server
        .lease_release(&human_sid, &human_tok, &human_lease, true)
        .await;
    assert!(rel.get("error").is_none(), "restore failed: {rel}");
    assert_eq!(rel["result"]["control_epoch"], 3);

    let (_, restored_role) = agent_ws
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["control_epoch"] == 3
        })
        .await;
    assert_eq!(restored_role["role"], "control");
    assert_eq!(restored_role["reason"], "restored");
    let restored_up_next = restored_role["up_next_seq"].as_u64().expect("up_next_seq");
    assert_eq!(restored_up_next, up_next_after_take + 2);

    agent_ws.send_role_ack(3).await;
    let pre_send_acks = agent_ws
        .collect_text_for(Duration::from_millis(60), true)
        .await;
    assert!(
        !pre_send_acks
            .iter()
            .any(|f| f["type"] == "ack" && f["dir"] == "up"),
        "restored ack scope must not emit prior-epoch acks: {pre_send_acks:?}"
    );

    agent_ws
        .send_binary(restored_up_next, b"RESTORED_OK\n")
        .await;
    agent_ws
        .wait_up_ack(restored_up_next, true, Duration::from_secs(5))
        .await;

    let out = agent_ws
        .recv_data_containing("RESTORED_OK", true, Duration::from_secs(5))
        .await;
    assert!(out.contains("HUMAN_APPLIED_1"));
    assert!(out.contains("HUMAN_APPLIED_2"));
    assert!(!out.contains("QUEUED_DROP_A"));
    assert!(!out.contains("QUEUED_DROP_B"));
    assert!(!out.contains("FENCED_0"));
    assert!(!out.contains("FENCED_1"));
}

// ── 4. Two takeovers in a row, Lost history (>16 epochs) & Bad control_epoch ──

#[tokio::test]
async fn rfc0004_04_two_takeovers_lost_history_and_bad_control_epoch() {
    let policy = ChannelLimitsPolicy {
        max_takeovers_per_minute: 32,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;

    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "stty -echo; cat"])
        .await;

    // Epoch 1: s1 sends 1 frame (seq 0) -> applied.
    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("s1 control");
    ws1.expect_hello().await;
    ws1.send_binary(0, b"ONE\n").await;
    ws1.wait_up_ack(0, true, Duration::from_secs(5)).await;

    // Takeover 1 (s2): epoch 1 ends at 1. s2 sends nothing (idle epoch).
    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    let (_, r1) = ws1
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(r1["epoch_end_seq"], 1);
    ws1.send_role_ack(2).await;

    let mut ws2 = server
        .attach_ws(&cid, "control", &s2, &t2, None)
        .await
        .expect("s2 control");
    ws2.expect_hello().await;

    // Takeover 2 (s3): idle epoch 2 reports previous epoch_end_seq (1).
    let tk3 = server
        .lease_acquire(&s3, &t3, &cid, "takeover", None, None, None)
        .await;
    let l3 = tk3["result"]["lease_id"].as_str().unwrap().to_owned();
    let (_, r2) = ws2
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(r2["epoch_end_seq"], 1);
    ws2.send_role_ack(3).await;

    // Two restores pop stack in order: s3 -> s2 -> s1.
    server.lease_release(&s3, &t3, &l3, true).await;
    let (_, r_s2) = ws2
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(r_s2["role"], "control");
    assert_eq!(r_s2["reason"], "restored");
    assert_eq!(r_s2["control_epoch"], 4);
    ws2.send_role_ack(4).await;

    // s2's restored lease_id is in r_s2["lease_id"].
    let l2_restored = r_s2["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s2, &t2, &l2_restored, true).await;
    let (_, r_s1) = ws1
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(r_s1["role"], "control");
    assert_eq!(r_s1["reason"], "restored");
    assert_eq!(r_s1["control_epoch"], 5);
    ws1.send_role_ack(5).await;
    drop(ws1);
    drop(ws2);
    let _ = l2;

    // Push past 16 epoch transitions so epoch 1 is evicted from history.
    for i in 0..16 {
        let (sid, tok) = if i % 2 == 0 { (&s2, &t2) } else { (&s3, &t3) };
        let res = server
            .lease_acquire(sid, tok, &cid, "takeover", None, None, None)
            .await;
        assert!(res.get("error").is_none(), "takeover {i} failed: {res}");
    }

    // Reattach with old control_epoch=1 -> prior_epoch_unknown: true.
    let mut old_ws = server
        .attach_ws_epoch(&cid, "observe", &s1, &t1, None, Some(1))
        .await
        .expect("reattach with evicted control_epoch=1");
    let old_hello = old_ws.expect_hello().await;
    assert_eq!(old_hello["prior_epoch_unknown"], true);
    let current_epoch = old_hello["control_epoch"].as_u64().unwrap();

    // Bad control_epoch (> current) -> HTTP 400 invalid_params.
    let (status_hi, body_hi) = server
        .attach_ws_epoch(&cid, "observe", &s1, &t1, None, Some(current_epoch + 1))
        .await
        .err()
        .expect("future control_epoch must fail");
    assert_eq!(status_hi, 400);
    assert_eq!(body_hi["error"]["data"]["kind"], "invalid_params");

    // Non-integer control_epoch -> HTTP 400 invalid_params.
    let bad_url = format!(
        "{}/channel/attach?channel_id={cid}&role=observe&session_id={s1}&control_epoch=abc",
        server.base_ws
    );
    let auth = format!("Bearer {t1}");
    let (status_nonint, _) = connect_ws_raw(&bad_url, &[("authorization", &auth)])
        .await
        .err()
        .expect("non-integer control_epoch must fail");
    assert_eq!(status_nonint, 400);
}

// ── 5. Reattach after restore, Reconnect within TTL & Expiry ──────────────────

#[tokio::test]
async fn rfc0004_05_reattach_after_restore_reconnect_and_expiry() {
    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 40,
        max_lease_ttl_ms: 150,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // s1 acquires explicit lease, attaches, sends seq 0, then disconnects.
    let acq1 = server
        .lease_acquire(&s1, &t1, &cid, "if_free", Some(150), None, None)
        .await;
    assert!(acq1.get("error").is_none());
    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("s1 control");
    ws1.expect_hello().await;
    ws1.send_binary(0, b"hi\n").await;
    ws1.wait_up_ack(0, true, Duration::from_secs(5)).await;
    drop(ws1);

    // Explicit holder reconnects within TTL without losing slot.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let (busy_code, _) = server
        .attach_ws(&cid, "control", &s2, &t2, None)
        .await
        .err()
        .expect("s2 must be busy during s1 reconnect window");
    assert_eq!(busy_code, 409);

    let mut ws1_re = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("s1 reconnect within TTL");
    ws1_re.expect_hello().await;

    // Attached holder's lease never expires past TTL (150ms).
    tokio::time::sleep(Duration::from_millis(210)).await;
    let st_attached = server.channel_status(&s1, &t1, &cid).await;
    assert_eq!(st_attached["result"]["lease"]["status"], "held");
    drop(ws1_re);

    // Takeover by s2, then s2 releases with restore=true while s1 is disconnected.
    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", Some(150), None, None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap();
    server.lease_release(&s2, &t2, l2, true).await;

    // Restored holder s1 reattaches while disconnected with old control_epoch=1 ->
    // hello grants `control` + `prior_epoch_end_seq`.
    let mut ws1_restored = server
        .attach_ws_epoch(&cid, "control", &s1, &t1, None, Some(1))
        .await
        .expect("restored s1 reattach");
    let hello_restored = ws1_restored.expect_hello().await;
    assert_eq!(hello_restored["role"], "control");
    assert_eq!(hello_restored["control_epoch"], 3);
    assert_eq!(hello_restored["prior_epoch_end_seq"], 1);
    drop(ws1_restored);

    // Unattached explicit lease expires after TTL (150ms).
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = server.channel_status(&s1, &t1, &cid).await;
        if st["result"]["lease"]["status"] == "free" {
            break;
        }
        assert!(Instant::now() < deadline, "lease did not expire: {st}");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

// ── 6. Implicit drop (with & without pending request) & Release to free ────────

#[tokio::test]
async fn rfc0004_06_implicit_drop_and_release_to_free() {
    let policy = ChannelLimitsPolicy {
        window_bytes: 256 * 1024,
        max_up_frames: 64,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &["channel.control(terminal)", "channel.observe(terminal)"],
        )
        .await;

    // Part A: implicit holder drops with queued input and NO request -> queued input applies.
    let cid_a = server
        .open_terminal_channel(
            &s1,
            &t1,
            &["/bin/sh", "-c", "stty -echo; echo READY_A; sleep 0.25; cat"],
        )
        .await;
    let mut obs_a = server
        .attach_ws(&cid_a, "observe", &s2, &t2, Some(0))
        .await
        .expect("obs_a");
    obs_a.expect_hello().await;

    let mut ws_a = server
        .attach_ws(&cid_a, "control", &s1, &t1, Some(0))
        .await
        .expect("ws_a");
    ws_a.expect_hello().await;
    ws_a.recv_data_containing("READY_A", true, Duration::from_secs(5))
        .await;
    let fill = vec![b'A'; 4096];
    for seq in 0..3u64 {
        ws_a.send_binary(seq, &fill).await;
    }
    ws_a.send_binary(3, b"\nIMPLICIT_APPLIED\n").await;
    drop(ws_a);

    obs_a
        .recv_data_containing("IMPLICIT_APPLIED", true, Duration::from_secs(5))
        .await;

    // Part B: implicit holder drops with pending request -> queued input discarded,
    // stack cleared, request takes control.
    let cid_b = server
        .open_terminal_channel(
            &s1,
            &t1,
            &["/bin/sh", "-c", "stty -echo; echo READY_B; sleep 0.35; cat"],
        )
        .await;
    let mut ws_b1 = server
        .attach_ws(&cid_b, "control", &s1, &t1, Some(0))
        .await
        .expect("ws_b1");
    ws_b1.expect_hello().await;
    ws_b1
        .recv_data_containing("READY_B", true, Duration::from_secs(5))
        .await;

    // s2 takes over (stack=[s1]), then restores s1 (implicit) while s3 sits on stack?
    // Stack s3 -> s1 -> s2 -> restore s1: s1 is implicit holder with s3 on stack.
    let mut ws_b3 = server
        .attach_ws(&cid_b, "observe", &s3, &t3, None)
        .await
        .expect("ws_b3");
    ws_b3.expect_hello().await;

    let tk2 = server
        .lease_acquire(&s2, &t2, &cid_b, "takeover", None, None, None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap();
    ws_b1
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    ws_b1.send_role_ack(2).await;

    // Restore s1 (implicit).
    server.lease_release(&s2, &t2, l2, true).await;
    ws_b1
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["control_epoch"] == 3
        })
        .await;
    ws_b1.send_role_ack(3).await;

    // s3 requests lease while s1 holds implicit lease.
    let req3 = server
        .lease_acquire(&s3, &t3, &cid_b, "request", None, Some("agent"), None)
        .await;
    assert_eq!(req3["result"]["state"], "pending");

    // s1 queues input and drops.
    for seq in 0..3u64 {
        ws_b1.send_binary(seq, &fill).await;
    }
    ws_b1.send_binary(3, b"\nIMPLICIT_DISCARDED\n").await;
    drop(ws_b1);

    // s3 receives lease_granted and takes control.
    let (_, granted) = ws_b3
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "lease_granted"
        })
        .await;
    assert_eq!(granted["control_epoch"], 4);

    let out_b = ws_b3
        .recv_data_containing("", true, Duration::from_millis(450))
        .await;
    assert!(!out_b.contains("IMPLICIT_DISCARDED"));

    // Part C: explicit holder with queued input calls lease.release to free ->
    // queued input applies before epoch ends, `role(released)` carries `epoch_end_seq`.
    let cid_c = server
        .open_terminal_channel(
            &s1,
            &t1,
            &["/bin/sh", "-c", "stty -echo; echo READY_C; sleep 0.25; cat"],
        )
        .await;
    let acq_c = server
        .lease_acquire(&s1, &t1, &cid_c, "if_free", None, None, None)
        .await;
    let lc = acq_c["result"]["lease_id"].as_str().unwrap().to_owned();
    let mut ws_c = server
        .attach_ws(&cid_c, "control", &s1, &t1, Some(0))
        .await
        .expect("ws_c");
    ws_c.expect_hello().await;
    ws_c.recv_data_containing("READY_C", true, Duration::from_secs(5))
        .await;
    for seq in 0..3u64 {
        ws_c.send_binary(seq, &fill).await;
    }
    ws_c.send_binary(3, b"\nRELEASE_APPLIED\n").await;
    server.wait_up_seq(&s1, &t1, &cid_c, 4).await;

    let rel_c = server.lease_release(&s1, &t1, &lc, false).await;
    assert!(rel_c.get("error").is_none(), "release_c failed: {rel_c}");
    let (_, role_c) = ws_c
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    assert_eq!(role_c["reason"], "released");
    assert_eq!(role_c["epoch_end_seq"], 4);
    ws_c.send_role_ack(2).await;

    ws_c.recv_data_containing("RELEASE_APPLIED", true, Duration::from_secs(5))
        .await;
}

// ── 7. role_ack fence, post-role_ack 1008, & 2*ping_interval_ms timeout ────────

#[tokio::test]
async fn rfc0004_07_role_ack_fence_and_timeouts() {
    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 50,
        max_lease_ttl_ms: 500,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;

    // Zero PTY output (`sleep 60`).
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 60"])
        .await;

    // 7a. Demoted attachment: before role_ack input discarded & stays open;
    // after role_ack input closes 1008.
    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1");
    ws1.expect_hello().await;
    let tk = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2 = tk["result"]["lease_id"].as_str().unwrap().to_owned();
    ws1.recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;

    // Input before role_ack is discarded, socket stays open.
    ws1.send_binary(0, b"fenced").await;
    let frames = ws1.collect_text_for(Duration::from_millis(30), true).await;
    assert!(
        !frames
            .iter()
            .any(|f| f["type"] == "ack" && f["dir"] == "up")
    );

    // Send role_ack, then input -> closes 1008.
    ws1.send_role_ack(2).await;
    ws1.send_binary(1, b"after_role_ack").await;
    let (_, close_code) = ws1.recv_until_close(Duration::from_secs(5)).await;
    assert_eq!(close_code, Some(1008));

    // 7b. Demoted attachment without role_ack -> closes 1008 after 2 * ping_interval_ms (100ms).
    server.lease_release(&s2, &t2, &l2, false).await;
    let mut ws1_noack = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1_noack");
    ws1_noack.expect_hello().await;
    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2_b = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    ws1_noack
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    let (_, demote_timeout_code) = ws1_noack.recv_until_close(Duration::from_secs(2)).await;
    assert_eq!(demote_timeout_code, Some(1008));

    // 7c. Upgraded attachment without role_ack -> closes 1008 after 2 * ping_interval_ms.
    server.lease_release(&s2, &t2, &l2_b, false).await;
    let mut ws1_up = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1_up");
    ws1_up.expect_hello().await;
    let tk3 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2_c = tk3["result"]["lease_id"].as_str().unwrap().to_owned();
    let (_, r_demote) = ws1_up
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    ws1_up
        .send_role_ack(r_demote["control_epoch"].as_u64().unwrap())
        .await;

    server.lease_release(&s2, &t2, &l2_c, true).await;
    let (_, r_up) = ws1_up
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["role"] == "control"
        })
        .await;
    assert_eq!(r_up["reason"], "restored");
    // Send input before role_ack: must not apply before timeout closes 1008.
    ws1_up.send_binary(0, b"unacked_upgrade").await;
    let (up_frames, up_timeout_code) = ws1_up.recv_until_close(Duration::from_secs(2)).await;
    assert_eq!(up_timeout_code, Some(1008));
    assert!(
        !up_frames
            .iter()
            .any(|f| f["type"] == "ack" && f["dir"] == "up"),
        "upgraded attachment without role_ack must not ack input: {up_frames:?}"
    );

    // 7d. Restore in the window (takeover followed immediately by restore before role_ack):
    // no stale frame from first epoch applies or is acknowledged.
    let mut ws1_win = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1_win");
    ws1_win.expect_hello().await;
    let tk4 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2_d = tk4["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s2, &t2, &l2_d, true).await;

    // Send stale frame before reading role frames / sending role_ack.
    ws1_win.send_binary(0, b"stale_epoch_1").await;
    let (_, r_win_up) = ws1_win
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["role"] == "control"
        })
        .await;
    let ep_final = r_win_up["control_epoch"].as_u64().unwrap();
    ws1_win.send_role_ack(ep_final).await;
    let post = ws1_win
        .collect_text_for(Duration::from_millis(40), true)
        .await;
    assert!(
        !post.iter().any(|f| f["type"] == "ack" && f["dir"] == "up"),
        "stale frame in restore window must not be acknowledged: {post:?}"
    );
}

// ── 8. Changed hello & Restore before hello ────────────────────────────────────

#[tokio::test]
async fn rfc0004_08_changed_hello_and_restore_before_hello() {
    let server = TestServer::start_default().await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // 8a. Pre-hello takeover: attach as control, takeover lands before build_and_mark_hello.
    let sid1 = axp_proto::SessionId(s1.clone());
    let ch_id = axp_proto::ChannelId(cid.clone());
    let att1 = server
        .state
        .runtime
        .attach_channel_with_epoch(&sid1, &ch_id, axp_proto::ChannelRole::Control, None, None)
        .await
        .expect("pre-hello attach 1");

    let tk1 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    assert!(tk1.get("error").is_none(), "tk1 failed: {tk1}");
    let l2 = tk1["result"]["lease_id"].as_str().unwrap().to_owned();

    let hello_snap_1 = att1.build_and_mark_hello(None);
    let hello_json_1 = serde_json::to_value(&hello_snap_1.frame).expect("serialize hello 1");
    assert_eq!(hello_json_1["role"], "observe");
    assert_eq!(hello_json_1["control_epoch"], 2);
    assert!(
        hello_snap_1.needs_role_ack,
        "changed hello must require role_ack and be fenced"
    );
    assert!(att1.ack_role(2));
    att1.detach();
    server.lease_release(&s2, &t2, &l2, false).await;

    // 8b. Pre-hello takeover + restore: hello shows `control` with advanced epoch, no fence.
    let att2 = server
        .state
        .runtime
        .attach_channel_with_epoch(&sid1, &ch_id, axp_proto::ChannelRole::Control, None, None)
        .await
        .expect("pre-hello attach 2");
    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2_b = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s2, &t2, &l2_b, true).await;

    let hello_snap_2 = att2.build_and_mark_hello(None);
    let hello_json_2 = serde_json::to_value(&hello_snap_2.frame).expect("serialize hello 2");
    assert_eq!(hello_json_2["role"], "control");
    assert_eq!(hello_json_2["control_epoch"], 6);
    assert!(
        !hello_snap_2.needs_role_ack,
        "pre-hello takeover+restore must not fence or require role_ack"
    );
    att2.detach();
}

// ── 9. Grant gate & Delegation narrowing ───────────────────────────────────────

#[tokio::test]
async fn rfc0004_09_grant_gate_and_delegation_narrowing() {
    let server = TestServer::start_default().await;
    let (s2, t2) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s1, t1) = server
        .delegate_session(
            &s2,
            &t2,
            &[
                "proc.spawn",
                "channel.open(terminal)",
                "channel.control(terminal)",
                "channel.observe(terminal)",
            ],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // s1 lacks channel.takeover -> forbidden (-32002) with details.required.
    let no_grant = server
        .lease_acquire(&s1, &t1, &cid, "takeover", None, None, None)
        .await;
    assert_eq!(no_grant["error"]["code"], -32002);
    assert_eq!(no_grant["error"]["data"]["kind"], "forbidden");
    assert!(
        no_grant["error"]["data"]["details"]["required"]
            .as_str()
            .is_some_and(|s| s.contains("channel.takeover")),
        "missing details.required: {no_grant}"
    );

    // channel.control never delegates into channel.takeover -> delegation_widens.
    let widen_1 = server
        .rpc(
            "session.delegate",
            json!({
                "session_id": s1,
                "cap_token": t1,
                "capabilities": [format!("channel.takeover(terminal,{cid})")],
            }),
        )
        .await;
    assert_eq!(
        widen_1["error"]["data"]["details"]["reason"],
        "delegation_widens"
    );

    // channel.takeover narrows to channel.takeover(terminal,<cid>) only.
    let narrow_ok = server
        .rpc(
            "session.delegate",
            json!({
                "session_id": s2,
                "cap_token": t2,
                "capabilities": [
                    format!("channel.control(terminal,{cid})"),
                    format!("channel.takeover(terminal,{cid})"),
                ],
            }),
        )
        .await;
    assert!(
        narrow_ok.get("error").is_none(),
        "valid narrowing failed: {narrow_ok}"
    );
}

// ── 10. Restore semantics, Dead entries, Pending request, & No live attachment

#[tokio::test]
async fn rfc0004_10_restore_semantics_and_edge_cases() {
    let server = TestServer::start_default().await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // 10a. restore: true upgrades only recorded attachment; other observer stays observer.
    // Use an explicit lease for s1 so 10c can restore s1 after s1_ctrl disconnects.
    server
        .lease_acquire(&s1, &t1, &cid, "if_free", Some(30_000), None, None)
        .await;
    let mut s1_ctrl = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("s1_ctrl");
    s1_ctrl.expect_hello().await;
    let mut s1_obs = server
        .attach_ws(&cid, "observe", &s1, &t1, None)
        .await
        .expect("s1_obs");
    s1_obs.expect_hello().await;

    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    s1_ctrl
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    s1_ctrl.send_role_ack(2).await;

    // Stacked session s1 also holds a pending request -> restore cancels request and holds 1 lease.
    let req1 = server
        .lease_acquire(&s1, &t1, &cid, "request", None, None, None)
        .await;
    let req1_id = req1["result"]["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(req1["result"]["state"], "pending");

    server.lease_release(&s2, &t2, &l2, true).await;
    let (_, r_up) = s1_ctrl
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["role"] == "control"
        })
        .await;
    assert_eq!(r_up["reason"], "restored");
    s1_ctrl.send_role_ack(3).await;

    let obs_extra = s1_obs
        .collect_text_for(Duration::from_millis(80), true)
        .await;
    assert!(
        !obs_extra
            .iter()
            .any(|f| f["type"] == "role" || f["type"] == "lease_granted"),
        "secondary observer must stay observer on restore: {obs_extra:?}"
    );
    // Pending request was cancelled.
    let req1_renew = server.lease_renew(&s1, &t1, &req1_id, None).await;
    assert_eq!(req1_renew["error"]["code"], -32001);
    let st = server.channel_status(&s1, &t1, &cid).await;
    assert!(
        st["result"]["lease"]["pending"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 10b. Dead session skipped on restore: s1 -> s2 -> s3; close s2; s3 restore=true -> s1.
    server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    s1_ctrl
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    s1_ctrl.send_role_ack(4).await;
    let tk3 = server
        .lease_acquire(&s3, &t3, &cid, "takeover", None, None, None)
        .await;
    let l3 = tk3["result"]["lease_id"].as_str().unwrap().to_owned();

    // End s2's session.
    server
        .rpc(
            "session.close",
            json!({ "session_id": s2, "cap_token": t2 }),
        )
        .await;

    server.lease_release(&s3, &t3, &l3, true).await;
    let (_, r_skip) = s1_ctrl
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "role" && f["role"] == "control"
        })
        .await;
    assert_eq!(r_skip["reason"], "restored");
    s1_ctrl.send_role_ack(6).await;

    // 10c. Recorded attachment ended -> lease_granted sent to other observer attachments.
    let tk3_b = server
        .lease_acquire(&s3, &t3, &cid, "takeover", None, None, None)
        .await;
    let l3_b = tk3_b["result"]["lease_id"].as_str().unwrap().to_owned();
    s1_ctrl
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    drop(s1_ctrl);
    tokio::time::sleep(Duration::from_millis(30)).await;

    server.lease_release(&s3, &t3, &l3_b, true).await;
    let (_, granted) = s1_obs
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "lease_granted"
        })
        .await;
    assert_eq!(granted["control_epoch"], 8);

    // 10d. restore: false leaves observer.
    let l1_granted = granted["lease_id"].as_str().unwrap().to_owned();
    let tk3_c = server
        .lease_acquire(&s3, &t3, &cid, "takeover", None, None, None)
        .await;
    let l3_c = tk3_c["result"]["lease_id"].as_str().unwrap().to_owned();
    let _ = l1_granted;
    server.lease_release(&s3, &t3, &l3_c, false).await;
    let st_free = server.channel_status(&s1, &t1, &cid).await;
    assert_eq!(st_free["result"]["lease"]["status"], "free");
}

// ── 11. Explicit holder stalls & Observer bound (max_observers) ───────────────

#[tokio::test]
async fn rfc0004_11_stalled_explicit_holder_and_observer_bound() {
    let policy = ChannelLimitsPolicy {
        window_bytes: 128,
        replay_bytes: 4096,
        controller_stall_ms: 150,
        max_observers: 1,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &["channel.control(terminal)", "channel.observe(terminal)"],
        )
        .await;

    // Part A: explicit holder stalls past controller_stall_ms -> detaches 1013, keeps lease.
    let script = concat!(
        "stty -echo; read _go; ",
        "i=0; while [ $i -lt 40 ]; do ",
        "echo \"BURST_${i}_AAAAAAAAAAAAAAAAAAAAAAAAAAAA\"; ",
        "i=$((i+1)); done; sleep 10"
    );
    let cid_stall = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", script])
        .await;
    let acq = server
        .lease_acquire(&s1, &t1, &cid_stall, "if_free", Some(30_000), None, None)
        .await;
    assert!(acq.get("error").is_none());
    let mut ws1 = server
        .attach_ws(&cid_stall, "control", &s1, &t1, None)
        .await
        .expect("ws1");
    ws1.expect_hello().await;
    ws1.send_binary(0, b"go\n").await;
    let (_, close_code) = ws1.recv_until_close(Duration::from_secs(5)).await;
    assert_eq!(close_code, Some(1013));

    // Other session still gets channel_controller_busy.
    let (busy_status, _) = server
        .attach_ws(&cid_stall, "control", &s2, &t2, None)
        .await
        .err()
        .expect("s2 must be busy after explicit stall detach");
    assert_eq!(busy_status, 409);

    // Part B: max_observers = 1. Native observer + stacked demoted attachment stay open;
    // dropping stack entry closes oldest demoted attachment with resource_limit + 1008.
    let cid_obs = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;
    let mut native_obs = server
        .attach_ws(&cid_obs, "observe", &s3, &t3, None)
        .await
        .expect("native_obs");
    native_obs.expect_hello().await;

    let mut ctrl_s1 = server
        .attach_ws(&cid_obs, "control", &s1, &t1, None)
        .await
        .expect("ctrl_s1");
    ctrl_s1.expect_hello().await;

    let tk2 = server
        .lease_acquire(&s2, &t2, &cid_obs, "takeover", None, None, None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    ctrl_s1
        .recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;
    ctrl_s1.send_role_ack(2).await;

    // Release with restore=false -> stack entry drops -> ctrl_s1 counts against max_observers -> closed 1008.
    server.lease_release(&s2, &t2, &l2, false).await;
    let (demoted_frames, demoted_close) = ctrl_s1.recv_until_close(Duration::from_secs(5)).await;
    assert_eq!(demoted_close, Some(1008));
    let limit_err = demoted_frames
        .iter()
        .find(|f| f["type"] == "error")
        .unwrap_or_else(|| panic!("expected resource_limit error: {demoted_frames:?}"));
    assert_eq!(limit_err["details"]["reason"], "resource_limit");
    assert_eq!(limit_err["details"]["limit"], "max_observers");

    // Native observer stays open.
    let obs_extra = native_obs
        .collect_text_for(Duration::from_millis(60), true)
        .await;
    assert!(
        !obs_extra.iter().any(|f| f["type"] == "error"),
        "native observer must stay open: {obs_extra:?}"
    );
}

// ── 12. Depth bound & No duplicate session on stack ────────────────────────────

#[tokio::test]
async fn rfc0004_12_depth_bound_and_no_duplicate_on_stack() {
    let policy = ChannelLimitsPolicy {
        max_lease_depth: 3,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s4, t4) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    server
        .lease_acquire(&s1, &t1, &cid, "if_free", None, None, None)
        .await;
    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    assert_eq!(tk2["result"]["depth"], 2);
    let tk3 = server
        .lease_acquire(&s3, &t3, &cid, "takeover", None, None, None)
        .await;
    assert_eq!(tk3["result"]["depth"], 3);

    // Takeover at max_lease_depth (3) succeeds & drops oldest (s1).
    let tk4 = server
        .lease_acquire(&s4, &t4, &cid, "takeover", None, None, None)
        .await;
    assert!(
        tk4.get("error").is_none(),
        "takeover at depth failed: {tk4}"
    );
    assert_eq!(tk4["result"]["depth"], 3);

    // Same session s2 takes over twice -> appears once on stack: [s3, s2] -> s3 takes over -> [s2, s3]?
    // Stack before: [s2, s3], holder=s4.
    // s2 takes over -> s2 removed from stack ([s3]), s4 pushed -> stack=[s3, s4], holder=s2.
    let tk2_again = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    assert_eq!(tk2_again["result"]["depth"], 3);
    let l2 = tk2_again["result"]["lease_id"].as_str().unwrap().to_owned();

    // Release restore=true -> s4 restored, then s3 restored, then free (s1 was dropped, s2 not duplicated).
    server.lease_release(&s2, &t2, &l2, true).await;
    let acq_s4 = server
        .lease_acquire(&s4, &t4, &cid, "if_free", None, None, None)
        .await;
    assert_eq!(acq_s4["result"]["state"], "held");
    let l4 = acq_s4["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s4, &t4, &l4, true).await;

    let acq_s3 = server
        .lease_acquire(&s3, &t3, &cid, "if_free", None, None, None)
        .await;
    assert_eq!(acq_s3["result"]["state"], "held");
    let l3 = acq_s3["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s3, &t3, &l3, true).await;

    let st_free = server.channel_status(&s1, &t1, &cid).await;
    assert_eq!(st_free["result"]["lease"]["status"], "free");
}

// ── 13. Request queue, timeouts, cancel, notices, renew on pending, & limits ──

#[tokio::test]
async fn rfc0004_13_requests_notices_renew_and_limits() {
    let policy = ChannelLimitsPolicy {
        max_lease_requests: 2,
        lease_request_timeout_ms: 150,
        max_takeovers_per_minute: 2,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s3, t3) = server
        .delegate_session(
            &s1,
            &t1,
            &["channel.control(terminal)", "channel.observe(terminal)"],
        )
        .await;
    let (s4, t4) = server
        .delegate_session(
            &s1,
            &t1,
            &["channel.control(terminal)", "channel.observe(terminal)"],
        )
        .await;

    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    let acq1 = server
        .lease_acquire(&s1, &t1, &cid, "if_free", None, Some("agent"), None)
        .await;
    let _l1 = acq1["result"]["lease_id"].as_str().unwrap().to_owned();
    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1");
    ws1.expect_hello().await;

    // Request 1 (s2) -> holder receives `lease_request`.
    let mut obs2 = server
        .attach_ws(&cid, "observe", &s2, &t2, None)
        .await
        .expect("obs2");
    obs2.expect_hello().await;

    let req2 = server
        .lease_acquire(&s2, &t2, &cid, "request", None, Some("human"), Some("plz"))
        .await;
    assert_eq!(req2["result"]["state"], "pending");
    let req2_id = req2["result"]["lease_id"].as_str().unwrap().to_owned();

    let (_, notice) = ws1
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "lease_request"
        })
        .await;
    assert_eq!(notice["actor"], "human");
    assert_eq!(notice["note"], "plz");

    // lease.renew on pending -> lease_not_held (-32005).
    let renew_pending = server.lease_renew(&s2, &t2, &req2_id, None).await;
    assert_eq!(renew_pending["error"]["code"], -32005);
    assert_eq!(
        renew_pending["error"]["data"]["details"]["reason"],
        "lease_not_held"
    );

    // Request 2 (s3), then Request 3 (s4) -> full queue resource_limit(max_lease_requests).
    let req3 = server
        .lease_acquire(&s3, &t3, &cid, "request", None, None, None)
        .await;
    assert_eq!(req3["result"]["state"], "pending");
    let req3_id = req3["result"]["lease_id"].as_str().unwrap().to_owned();

    let req4_full = server
        .lease_acquire(&s4, &t4, &cid, "request", None, None, None)
        .await;
    assert_eq!(
        req4_full["error"]["data"]["details"]["reason"],
        "resource_limit"
    );
    assert_eq!(
        req4_full["error"]["data"]["details"]["limit"],
        "max_lease_requests"
    );

    // Cancel req3 via lease.release.
    let cancel3 = server.lease_release(&s3, &t3, &req3_id, false).await;
    assert_eq!(cancel3["result"]["ok"], true);

    // Full queue never blocks takeover; takeover hello lists pending queue.
    let req3_again = server
        .lease_acquire(&s3, &t3, &cid, "request", None, None, None)
        .await;
    assert_eq!(req3_again["result"]["state"], "pending");

    // Takeover #1 by s2 removes s2's pending request and puts s1 on stack.
    drop(ws1);
    let tk2_1 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    let l2_1 = tk2_1["result"]["lease_id"].as_str().unwrap().to_owned();
    let mut ws2 = server
        .attach_ws(&cid, "control", &s2, &t2, None)
        .await
        .expect("ws2");
    let hello2 = ws2.expect_hello().await;
    assert_eq!(hello2["pending"].as_array().unwrap().len(), 1);
    drop(ws2);

    // Wait for s3's pending request to expire (150ms) while s2 still holds the lease,
    // then release s2 so the channel becomes free.
    tokio::time::sleep(Duration::from_millis(200)).await;
    server.lease_release(&s2, &t2, &l2_1, false).await;
    let st_expired = server.channel_status(&s1, &t1, &cid).await;
    assert_eq!(st_expired["result"]["lease"]["status"], "free");

    // Takeover #2 by s2 succeeds, Takeover #3 exceeds max_takeovers_per_minute (2).
    server
        .lease_acquire(&s1, &t1, &cid, "if_free", None, None, None)
        .await;
    let tk2_2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    assert!(tk2_2.get("error").is_none());
    let l2_2 = tk2_2["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s2, &t2, &l2_2, false).await;
    let acq1_final = server
        .lease_acquire(&s1, &t1, &cid, "if_free", None, None, None)
        .await;
    let l1_final = acq1_final["result"]["lease_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let tk2_3 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    assert_eq!(
        tk2_3["error"]["data"]["details"]["reason"],
        "resource_limit"
    );
    assert_eq!(
        tk2_3["error"]["data"]["details"]["limit"],
        "max_takeovers_per_minute"
    );

    // FIFO grant: s1 releases -> s3 (oldest pending) gets lease_granted.
    let mut obs3 = server
        .attach_ws(&cid, "observe", &s3, &t3, None)
        .await
        .expect("obs3");
    obs3.expect_hello().await;
    server
        .lease_acquire(&s3, &t3, &cid, "request", None, None, None)
        .await;
    let rel_final = server.lease_release(&s1, &t1, &l1_final, false).await;
    assert!(
        rel_final.get("error").is_none(),
        "final release failed: {rel_final}"
    );
    let (_, granted3) = obs3
        .recv_text_matching(true, Duration::from_secs(5), |f| {
            f["type"] == "lease_granted"
        })
        .await;
    assert!(granted3["lease_id"].as_str().is_some());
}

// ── 14. Gated state, Audit events, Endings, & Unmanaged channels ──────────────

#[tokio::test]
async fn rfc0004_14_state_audit_endings_and_unmanaged() {
    let server = TestServer::start_default().await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], true)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;
    let (s_uninvolved, t_uninvolved) = server.open_session(true, &[], true).await;

    // Subscribe SSE for s1 and uninvolved session.
    let mut sse_s1 = server
        .client
        .get(format!("{}/state/subscribe", server.base_http))
        .header("authorization", format!("Bearer {t1}"))
        .header("x-axp-session-id", &s1)
        .send()
        .await
        .expect("s1 state.subscribe");
    assert_eq!(sse_s1.status(), StatusCode::OK);

    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 10"])
        .await;
    let lease_uri = format!("state://channel/{cid}/lease");

    // Gated state: uninvolved session cannot read or list.
    let uninv_read = server
        .rpc(
            "state.read",
            json!({ "session_id": s_uninvolved, "cap_token": t_uninvolved, "uri": lease_uri }),
        )
        .await;
    assert_eq!(
        uninv_read["error"]["data"]["details"]["reason"],
        "not_found"
    );
    let uninv_list = server
        .rpc(
            "state.list",
            json!({ "session_id": s_uninvolved, "cap_token": t_uninvolved }),
        )
        .await;
    assert!(
        !uninv_list["result"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["uri"] == lease_uri)
    );

    // s1 acquires, s2 requests (with secret note), s2 takes over, s2 releases(restore: true),
    // s1 ends via session.close -> exercises all 5 audit events + lease state projections.
    let acq1 = server
        .lease_acquire(
            &s1,
            &t1,
            &cid,
            "if_free",
            None,
            Some("agent"),
            Some("SECRET_NOTE_1"),
        )
        .await;
    let l1 = acq1["result"]["lease_id"].as_str().unwrap();

    assert!(
        read_sse_until(&mut sse_s1, &lease_uri, Duration::from_secs(5))
            .await
            .is_some()
    );

    // s2 (has channel.control(terminal) which covers cid) reads state://channel/<cid>/lease.
    let req2 = server
        .lease_acquire(
            &s2,
            &t2,
            &cid,
            "request",
            None,
            Some("human"),
            Some("SECRET_NOTE_2"),
        )
        .await;
    let l2_req = req2["result"]["lease_id"].as_str().unwrap();
    let s1_state = server
        .rpc(
            "state.read",
            json!({ "session_id": s1, "cap_token": t1, "uri": lease_uri }),
        )
        .await;
    let s1_val = &s1_state["result"]["value"];
    assert_eq!(s1_val["holder"], "self");
    assert_eq!(s1_val["pending"][0]["holder"], "other");
    let s1_str = s1_val.to_string();
    assert!(!s1_str.contains(&s1) && !s1_str.contains(&s2));
    assert!(!s1_str.contains(l1) && !s1_str.contains(l2_req) && !s1_str.contains("lease_id"));

    let s2_state = server
        .rpc(
            "state.read",
            json!({ "session_id": s2, "cap_token": t2, "uri": lease_uri }),
        )
        .await;
    let s2_val = &s2_state["result"]["value"];
    assert_eq!(s2_val["holder"], "other");
    assert_eq!(s2_val["pending"][0]["holder"], "self");

    let tk2 = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, Some("human"), None)
        .await;
    let l2 = tk2["result"]["lease_id"].as_str().unwrap().to_owned();
    server.lease_release(&s2, &t2, &l2, true).await;

    // Channel close ends remaining leases.
    server
        .rpc(
            "channel.close",
            json!({ "session_id": s1, "cap_token": t1, "channel_id": cid }),
        )
        .await;

    // Verify all 5 audit events in involved sessions and zero lease events in uninvolved session,
    // with no `note` text anywhere.
    let ev1 = server.audit_events(&s1, &t1).await;
    let ev2 = server.audit_events(&s2, &t2).await;
    let ev_uninv = server.audit_events(&s_uninvolved, &t_uninvolved).await;

    let has_event = |evs: &[Value], name: &str| evs.iter().any(|e| e["event"] == name);
    assert!(has_event(&ev1, "lease_acquired"));
    assert!(has_event(&ev1, "lease_requested"));
    assert!(has_event(&ev1, "lease_taken"));
    assert!(has_event(&ev1, "lease_passed"));
    assert!(has_event(&ev1, "lease_ended"));
    assert!(has_event(&ev2, "lease_requested"));
    assert!(has_event(&ev2, "lease_taken"));
    assert!(has_event(&ev2, "lease_passed"));
    assert!(has_event(&ev2, "lease_ended"));
    assert!(
        !ev_uninv
            .iter()
            .any(|e| e["event"].as_str().is_some_and(|n| n.starts_with("lease_"))),
        "uninvolved session must have no lease audit events: {ev_uninv:?}"
    );
    let audit_dump = format!("{ev1:?}{ev2:?}");
    assert!(!audit_dump.contains("SECRET_NOTE_1"));
    assert!(!audit_dump.contains("SECRET_NOTE_2"));

    // Unmanaged channel: lease_managed_kinds = [] with non-axp.lease owner.
    let unmanaged_server = TestServer::start(
        ChannelLimitsPolicy::default(),
        ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_lease_managed_kinds(vec![]),
    )
    .await;
    let (u2, ut2) = unmanaged_server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (u1, ut1) = unmanaged_server
        .delegate_session(
            &u2,
            &ut2,
            &[
                "proc.spawn",
                "channel.open(terminal)",
                "channel.control(terminal)",
                "channel.observe(terminal)",
            ],
        )
        .await;
    if let Some(handle) = unmanaged_server
        .state
        .runtime
        .sessions()
        .get(&axp_proto::SessionId(u1.clone()))
    {
        let mut guard = handle.write().unwrap_or_else(|p| p.into_inner());
        guard.negotiated_profiles.remove("axp.lease");
    }
    let ucid = unmanaged_server
        .open_terminal_channel(&u1, &ut1, &["/bin/sh", "-c", "sleep 10"])
        .await;

    let acq_unmanaged = unmanaged_server
        .lease_acquire(&u2, &ut2, &ucid, "takeover", None, None, None)
        .await;
    assert_eq!(
        acq_unmanaged["error"]["data"]["details"]["reason"],
        "lease_unsupported"
    );

    let mut u_ctrl = unmanaged_server
        .attach_ws(&ucid, "control", &u1, &ut1, None)
        .await
        .expect("unmanaged control attach");
    u_ctrl.expect_hello().await;
    let (u_busy_status, u_busy_body) = unmanaged_server
        .attach_ws(&ucid, "control", &u2, &ut2, None)
        .await
        .err()
        .expect("second control attach on unmanaged channel must fail");
    assert_eq!(u_busy_status, 409);
    assert_eq!(
        u_busy_body["error"]["data"]["details"]["reason"],
        "channel_controller_busy"
    );
    assert!(u_busy_body["error"]["data"]["details"]["lease"].is_null());

    // Lease-aware observer sending `role_ack` on an unmanaged channel must be closed with 1008.
    let mut u_obs = unmanaged_server
        .attach_ws(&ucid, "observe", &u2, &ut2, None)
        .await
        .expect("unmanaged observe attach");
    u_obs.expect_hello().await;
    u_obs
        .send_json(&json!({ "type": "role_ack", "control_epoch": 0 }))
        .await;
    let (_, close_code) = u_obs.recv_until_close(Duration::from_secs(2)).await;
    assert_eq!(close_code, Some(1008));
}

#[tokio::test]
async fn fenced_binary_flood_triggers_rate_limited_and_1008() {
    let policy = ChannelLimitsPolicy {
        max_frames_per_sec: 4,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (s1, t1) = server
        .open_session(true, &["channel.takeover(terminal)"], false)
        .await;
    let (s2, t2) = server
        .delegate_session(
            &s1,
            &t1,
            &[
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
        )
        .await;

    let cid = server
        .open_terminal_channel(&s1, &t1, &["/bin/sh", "-c", "sleep 60"])
        .await;

    let mut ws1 = server
        .attach_ws(&cid, "control", &s1, &t1, None)
        .await
        .expect("ws1");
    ws1.expect_hello().await;

    let _tk = server
        .lease_acquire(&s2, &t2, &cid, "takeover", None, None, None)
        .await;
    ws1.recv_text_matching(true, Duration::from_secs(5), |f| f["type"] == "role")
        .await;

    // Flood binary frames while fenced (without sending `role_ack`):
    // `max_frames_per_sec` must still be enforced and close with `rate_limited` + 1008.
    for seq in 0..8u64 {
        ws1.send_binary(seq, b"x").await;
    }

    let (frames, close_code) = ws1.recv_until_close(Duration::from_secs(2)).await;
    assert_eq!(close_code, Some(1008));
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["details"]["reason"] == "rate_limited"),
        "expected rate_limited error frame, got {frames:?}"
    );
}
