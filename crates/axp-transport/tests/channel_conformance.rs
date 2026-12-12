#![cfg(unix)]
#![allow(deprecated)]
//! Raw wire-level conformance suite for RFC 0003 (Channels and Terminal).
//!
//! Exercises all 16 rules in `rfcs/0003-channels-and-terminal.md` §Conformance
//! against a live TCP `axp-transport` server using raw JSON-RPC over HTTP and
//! raw `tokio-tungstenite` WebSocket binary/text frames (zero `axp-client` or
//! `axp-proto` channel wire types).

use std::path::PathBuf;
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
        tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, state, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });
        Self {
            base_http: format!("http://{addr}"),
            base_ws: format!("ws://{addr}"),
            client: Client::new(),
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

    fn workspace_file(&self, name: &str) -> PathBuf {
        self.workspace.path().join(name)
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

    async fn open_terminal_session(
        &self,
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

    fn attach_url(&self, channel_id: &str, role: &str, sid: &str, from_seq: Option<u64>) -> String {
        let mut url = format!(
            "{}/channel/attach?channel_id={channel_id}&role={role}&session_id={sid}",
            self.base_ws
        );
        if let Some(seq) = from_seq {
            url.push_str(&format!("&from_seq={seq}"));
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
        let url = self.attach_url(channel_id, role, sid, from_seq);
        let auth = format!("Bearer {tok}");
        connect_ws_raw(&url, &[("authorization", &auth)]).await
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

    async fn send_raw_binary(&mut self, bytes: Vec<u8>) {
        self.ws
            .send(Message::Binary(bytes.into()))
            .await
            .expect("send raw binary frame");
    }

    async fn send_json(&mut self, val: &Value) {
        let text = serde_json::to_string(val).expect("serialize JSON control frame");
        self.ws
            .send(Message::Text(text.into()))
            .await
            .expect("send JSON control frame");
    }

    async fn send_ack_down(&mut self, seq: u64) {
        self.send_json(&json!({
            "type": "ack",
            "dir": "down",
            "seq": seq,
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

    async fn send_resize(&mut self, seq: u64, cols: u16, rows: u16) {
        self.send_json(&json!({
            "type": "resize",
            "seq": seq,
            "cols": cols,
            "rows": rows,
        }))
        .await;
    }

    async fn send_signal(&mut self, seq: u64, name: &str) {
        self.send_json(&json!({
            "type": "signal",
            "seq": seq,
            "name": name,
        }))
        .await;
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
                Some(Message::Binary(_)) | Some(Message::Pong(_)) => {}
                Some(Message::Close(frame)) => {
                    let code = frame.map(|f| u16::from(f.code));
                    return (text_frames, code);
                }
                Some(Message::Ping(_)) | Some(Message::Frame(_)) => {}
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
                Message::Text(_) | Message::Pong(_) => {}
                Message::Close(cf) => {
                    panic!(
                        "socket closed ({cf:?}) before `{needle}`; collected so far: {:?}",
                        self.rx_buf
                    );
                }
                Message::Ping(_) | Message::Frame(_) => {}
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
}

// ── Process & SSE helpers ──────────────────────────────────────────────────────

fn is_pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn wait_pid_dead(pid: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("process {pid} still alive after {timeout:?}");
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

// ── 1. Slow observer ───────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_01_slow_observer() {
    let policy = ChannelLimitsPolicy {
        max_frame_bytes: 128,
        window_bytes: 512,
        replay_bytes: 1024,
        controller_stall_ms: 5_000,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let script = concat!(
        "read _go; ",
        "i=0; while [ $i -lt 80 ]; do ",
        "echo \"LINE_${i}_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\"; ",
        "i=$((i+1)); done; ",
        "echo SLOW_OBS_DONE; sleep 5"
    );
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl = server
        .attach_ws(&cid, "control", &sid, &tok, None)
        .await
        .expect("controller attach");
    ctrl.expect_hello().await;

    let mut obs = server
        .attach_ws(&cid, "observe", &sid, &tok, None)
        .await
        .expect("observer attach");
    obs.expect_hello().await;

    // Trigger burst of output well beyond replay_bytes (512).
    ctrl.send_binary(0, b"go\n").await;

    // Controller keeps acking and receives all output unimpeded; observer never acks.
    let (ctrl_out, (obs_frames, obs_close)) = tokio::join!(
        ctrl.recv_data_containing("SLOW_OBS_DONE", true, Duration::from_secs(5)),
        obs.recv_until_close(Duration::from_secs(5)),
    );

    assert!(
        ctrl_out.contains("SLOW_OBS_DONE"),
        "controller should receive full output unimpeded"
    );
    assert_eq!(
        obs_close,
        Some(1013),
        "slow observer must be closed with 1013; frames={obs_frames:?}"
    );
    let err_frame = obs_frames
        .iter()
        .find(|f| f["type"] == "error")
        .unwrap_or_else(|| panic!("expected error frame before 1013 close; got {obs_frames:?}"));
    assert_eq!(err_frame["details"]["reason"], "slow_consumer");
    let earliest = err_frame["details"]["earliest_seq"]
        .as_u64()
        .expect("earliest_seq");
    let latest = err_frame["details"]["latest_seq"]
        .as_u64()
        .expect("latest_seq");
    assert!(
        earliest <= latest,
        "expected earliest_seq ({earliest}) <= latest_seq ({latest})"
    );
}

// ── 2. Stalled controller ──────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_02_stalled_controller() {
    let policy = ChannelLimitsPolicy {
        window_bytes: 128,
        replay_bytes: 4096,
        controller_stall_ms: 200,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let script = concat!(
        "stty -echo; read _go; ",
        "i=0; while [ $i -lt 40 ]; do ",
        "echo \"BURST_${i}_AAAAAAAAAAAAAAAAAAAAAAAAAAAA\"; ",
        "i=$((i+1)); done; ",
        "read _after; echo \"RESUMED_${_after}\"; sleep 5"
    );
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl1 = server
        .attach_ws(&cid, "control", &sid, &tok, None)
        .await
        .expect("controller 1 attach");
    ctrl1.expect_hello().await;

    // Trigger burst and deliberately stop acknowledging.
    ctrl1.send_binary(0, b"go\n").await;
    let (frames, close_code) = ctrl1.recv_until_close(Duration::from_secs(5)).await;
    assert_eq!(
        close_code,
        Some(1013),
        "stalled controller must close with 1013; frames={frames:?}"
    );
    let err_frame = frames
        .iter()
        .find(|f| f["type"] == "error")
        .unwrap_or_else(|| panic!("expected slow_consumer error frame; got {frames:?}"));
    assert_eq!(err_frame["details"]["reason"], "slow_consumer");
    drop(ctrl1);

    // Control slot must now be free: a new controller can attach and resume draining.
    let mut ctrl2 = server
        .attach_ws(&cid, "control", &sid, &tok, None)
        .await
        .expect("controller 2 attach after stall detach");
    let hello2 = ctrl2.expect_hello().await;
    let up_next = hello2["up_next_seq"].as_u64().expect("up_next_seq");
    ctrl2.send_binary(up_next, b"ok\n").await;

    let out = ctrl2
        .recv_data_containing("RESUMED_ok", true, Duration::from_secs(5))
        .await;
    assert!(out.contains("RESUMED_ok"));
}

// ── 3. Reconnect without duplicates ────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_03_reconnect_without_duplicates() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let script = concat!(
        "stty -echo; echo READY_03; ",
        "while IFS= read -r line; do ",
        "printf \"ECHO[%s]\\n\" \"$line\"; ",
        "[ \"$line\" = \"QUIT\" ] && break; ",
        "done"
    );
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl1 = server
        .attach_ws(&cid, "control", &sid, &tok, Some(0))
        .await
        .expect("ctrl1 attach");
    ctrl1.expect_hello().await;
    ctrl1
        .recv_data_containing("READY_03", true, Duration::from_secs(5))
        .await;

    ctrl1.send_binary(0, b"ALPHA\n").await;
    ctrl1.wait_up_ack(0, true, Duration::from_secs(5)).await;
    ctrl1.send_binary(1, b"BETA\n").await;
    ctrl1.wait_up_ack(1, true, Duration::from_secs(5)).await;

    // Drop WebSocket mid-stream.
    drop(ctrl1);

    // Reattach from seq 0 downstream so we inspect the entire output stream.
    let mut ctrl2 = server
        .attach_ws(&cid, "control", &sid, &tok, Some(0))
        .await
        .expect("ctrl2 attach");
    let hello2 = ctrl2.expect_hello().await;
    assert_eq!(hello2["up_next_seq"].as_u64(), Some(2));

    // Resend already-applied seqs 0 and 1 (must be deduplicated, never re-delivered to PTY).
    ctrl2.send_binary(0, b"ALPHA\n").await;
    ctrl2.wait_up_ack(0, true, Duration::from_secs(5)).await;
    ctrl2.send_binary(1, b"BETA\n").await;
    ctrl2.wait_up_ack(1, true, Duration::from_secs(5)).await;

    // Continue from hello.up_next_seq (2).
    ctrl2.send_binary(2, b"GAMMA\n").await;
    ctrl2.wait_up_ack(2, true, Duration::from_secs(5)).await;
    ctrl2.send_binary(3, b"QUIT\n").await;
    ctrl2.wait_up_ack(3, true, Duration::from_secs(5)).await;

    let full_out = ctrl2
        .recv_data_containing("ECHO[QUIT]", true, Duration::from_secs(5))
        .await;

    for token in ["ECHO[ALPHA]", "ECHO[BETA]", "ECHO[GAMMA]", "ECHO[QUIT]"] {
        assert_eq!(
            full_out.matches(token).count(),
            1,
            "expected `{token}` exactly once in output: {full_out:?}"
        );
    }
}

#[tokio::test]
async fn rfc0003_03b_disconnect_with_unacked_input() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    // `sleep 1; cat` ensures the PTY is not reading while Controller 1 blasts
    // 160 KiB (> PTY kernel buffer) and disconnects without waiting for acks.
    let script = "stty -echo raw; echo READY_03B; sleep 1; cat";
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl1 = server
        .attach_ws(&cid, "control", &sid, &tok, Some(0))
        .await
        .expect("ctrl1 attach");
    ctrl1.expect_hello().await;
    ctrl1
        .recv_data_containing("READY_03B", true, Duration::from_secs(5))
        .await;

    // Send 40 frames of 4000 bytes (160 KiB) + 1 trailing marker frame without
    // awaiting any `ack(up)` frames, then close/drop immediately.
    let mut expected_payload = String::with_capacity(40 * 4000 + 32);
    for seq in 0..40u64 {
        let prefix = format!("F{seq:02}:");
        let mut chunk = String::with_capacity(4000);
        chunk.push_str(&prefix);
        while chunk.len() < 4000 {
            chunk.push('x');
        }
        expected_payload.push_str(&chunk);
        ctrl1.send_binary(seq, chunk.as_bytes()).await;
    }
    let before_marker = "\nBEFORE_DISCONNECT\n";
    expected_payload.push_str(before_marker);
    ctrl1.send_binary(40, before_marker.as_bytes()).await;

    // Give the server loop a brief moment to read the already-flushed WS frames
    // from the loopback socket before dropping the connection.
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(ctrl1);

    // Reattach Controller 2 (retrying briefly while Controller 1 finishes detaching).
    let mut ctrl2 = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match server.attach_ws(&cid, "control", &sid, &tok, Some(0)).await {
                Ok(ws) => break ws,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => panic!("ctrl2 attach failed: {err:?}"),
            }
        }
    };
    let hello2 = ctrl2.expect_hello().await;
    assert_eq!(
        hello2["up_next_seq"].as_u64(),
        Some(41),
        "hello2.up_next_seq must reflect all 41 frames received from ctrl1: {hello2}"
    );

    // Send trailing marker from Controller 2; it must enqueue strictly after
    // all 41 frames from Controller 1.
    ctrl2.send_binary(41, b"AFTER_RECONNECT\n").await;
    ctrl2.wait_up_ack(41, true, Duration::from_secs(10)).await;

    let full_out = ctrl2
        .recv_data_containing("AFTER_RECONNECT", true, Duration::from_secs(10))
        .await;

    let before_pos = full_out
        .find(&expected_payload)
        .expect("all 160 KiB + BEFORE_DISCONNECT from ctrl1 must arrive intact");
    let after_pos = full_out
        .find("AFTER_RECONNECT")
        .expect("AFTER_RECONNECT marker must arrive");
    assert!(
        before_pos + expected_payload.len() <= after_pos,
        "ctrl1 payload must arrive strictly before AFTER_RECONNECT"
    );
}

#[tokio::test]
async fn rfc0003_03c_full_input_queue_does_not_stall_output() {
    // Part 1: overflow `window_bytes`.
    {
        let policy = ChannelLimitsPolicy {
            window_bytes: 16 * 1024,
            max_frame_bytes: 4096,
            ..ChannelLimitsPolicy::default()
        };
        let server =
            TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
        let (sid, tok) = server.open_terminal_session(&[], false).await;

        // Script emits TICK0..TICK29 every 50ms without reading stdin.
        let script = "stty -echo; i=0; while [ $i -lt 30 ]; do echo \"TICK${i}\"; i=$((i+1)); sleep 0.05; done; sleep 5";
        let open_resp = server
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "kind": "terminal",
                    "params": { "argv": ["/bin/sh", "-c", script] },
                }),
            )
            .await;
        assert!(
            open_resp.get("error").is_none(),
            "channel.open failed: {open_resp}"
        );
        assert_eq!(
            open_resp["result"]["limits"]["max_up_frames"],
            json!(axp_core::DEFAULT_MAX_UP_FRAMES),
            "channel.open must report limits.max_up_frames"
        );
        let cid = open_resp["result"]["channel_id"]
            .as_str()
            .expect("channel_id")
            .to_owned();

        let mut ctrl = server
            .attach_ws(&cid, "control", &sid, &tok, Some(0))
            .await
            .expect("controller attach");
        let hello = ctrl.expect_hello().await;
        assert_eq!(
            hello["limits"]["max_up_frames"],
            json!(axp_core::DEFAULT_MAX_UP_FRAMES),
            "hello must report limits.max_up_frames"
        );

        // Verify initial TICK arrives.
        let initial = ctrl
            .recv_data_containing("TICK0", true, Duration::from_secs(5))
            .await;
        assert!(initial.contains("TICK0"));

        // Send 8 × 4 KiB frames (32 KiB > 16 KiB window_bytes), stopping on send
        // error so we don't trigger a TCP RST before reading the server's 1013 close.
        let chunk = vec![b'A'; 4096];
        for seq in 0..8u64 {
            if ctrl
                .ws
                .send(Message::Binary(encode_bin_frame(seq, &chunk).into()))
                .await
                .is_err()
            {
                break;
            }
        }

        // Host must NOT deadlock: it must promptly close the overloaded controller
        // with 1013 after sending an `up_window_full` error frame with `up_next_seq`.
        let (frames, close_code) = ctrl.recv_until_close(Duration::from_secs(5)).await;
        assert_eq!(
            close_code,
            Some(1013),
            "overloaded controller must close with 1013; frames={frames:?}"
        );
        let err_frame = frames
            .iter()
            .find(|f| f["type"] == "error")
            .unwrap_or_else(|| panic!("expected error frame before 1013 close; got {frames:?}"));
        assert_eq!(err_frame["kind"], "conflict");
        assert_eq!(err_frame["details"]["reason"], "up_window_full");
        assert!(
            err_frame["details"]["up_next_seq"].as_u64().is_some(),
            "up_window_full error must include details.up_next_seq; got {err_frame}"
        );
        drop(ctrl);

        // Output must continue flowing without stalling: attach an observer and
        // verify later TICK frames arrive.
        let mut obs = server
            .attach_ws(&cid, "observe", &sid, &tok, Some(0))
            .await
            .expect("observer attach");
        obs.expect_hello().await;
        let out = obs
            .recv_data_containing("TICK29", true, Duration::from_secs(5))
            .await;
        assert!(
            out.contains("TICK29"),
            "output must continue flowing after input-window overflow"
        );
    }

    // Part 2: overflow `max_up_frames` with tiny frames while `window_bytes` has ample room.
    {
        let policy = ChannelLimitsPolicy {
            window_bytes: 64 * 1024,
            max_up_frames: 4,
            max_frame_bytes: 4096,
            ..ChannelLimitsPolicy::default()
        };
        let server =
            TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
        let (sid, tok) = server.open_terminal_session(&[], false).await;

        let script = "stty -echo; i=0; while [ $i -lt 30 ]; do echo \"TINY${i}\"; i=$((i+1)); sleep 0.05; done; sleep 5";
        let open_resp = server
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "kind": "terminal",
                    "params": { "argv": ["/bin/sh", "-c", script] },
                }),
            )
            .await;
        assert!(
            open_resp.get("error").is_none(),
            "channel.open failed: {open_resp}"
        );
        assert_eq!(open_resp["result"]["limits"]["max_up_frames"], json!(4));
        let cid = open_resp["result"]["channel_id"]
            .as_str()
            .expect("channel_id")
            .to_owned();

        let mut ctrl = server
            .attach_ws(&cid, "control", &sid, &tok, Some(0))
            .await
            .expect("controller attach");
        let hello = ctrl.expect_hello().await;
        assert_eq!(hello["limits"]["max_up_frames"], json!(4));

        let initial = ctrl
            .recv_data_containing("TINY0", true, Duration::from_secs(5))
            .await;
        assert!(initial.contains("TINY0"));

        // Saturate the kernel PTY input buffer with two 4 KiB frames (8 KiB << 64 KiB window_bytes),
        // then send tiny 1-byte frames until `max_up_frames` (4) is exceeded.
        let fill = vec![b'B'; 4096];
        for seq in 0..2u64 {
            if ctrl
                .ws
                .send(Message::Binary(encode_bin_frame(seq, &fill).into()))
                .await
                .is_err()
            {
                break;
            }
        }
        for seq in 2..16u64 {
            if ctrl
                .ws
                .send(Message::Binary(encode_bin_frame(seq, b"x").into()))
                .await
                .is_err()
            {
                break;
            }
        }

        let (frames, close_code) = ctrl.recv_until_close(Duration::from_secs(5)).await;
        assert_eq!(
            close_code,
            Some(1013),
            "exceeding max_up_frames must close with 1013; frames={frames:?}"
        );
        let err_frame = frames
            .iter()
            .find(|f| f["type"] == "error")
            .unwrap_or_else(|| panic!("expected error frame before 1013 close; got {frames:?}"));
        assert_eq!(err_frame["kind"], "conflict");
        assert_eq!(err_frame["details"]["reason"], "up_window_full");
        let up_next_seq = err_frame["details"]["up_next_seq"]
            .as_u64()
            .expect("details.up_next_seq must be u64");
        assert!(
            up_next_seq >= 1,
            "at least one frame should have been accepted before overflow"
        );
        drop(ctrl);

        // Output must continue flowing without stalling.
        let mut obs = server
            .attach_ws(&cid, "observe", &sid, &tok, Some(0))
            .await
            .expect("observer attach");
        obs.expect_hello().await;
        let out = obs
            .recv_data_containing("TINY29", true, Duration::from_secs(5))
            .await;
        assert!(
            out.contains("TINY29"),
            "output must continue flowing after max_up_frames overflow"
        );
    }
}

// ── 4. Order across reconnect ──────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_04_order_across_reconnect() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let script = concat!(
        "stty -echo; ",
        "trap 'printf \"SIG_INT_OK\\n\"; exit 0' INT; ",
        "echo READY_04; ",
        "IFS= read -r l1; printf \"STEP1:%s\\n\" \"$l1\"; ",
        "IFS= read -r l2; printf \"STEP2:%s SIZE:%s\\n\" \"$l2\" \"$(stty size)\"; ",
        "while true; do sleep 1; done"
    );
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl1 = server
        .attach_ws(&cid, "control", &sid, &tok, Some(0))
        .await
        .expect("ctrl1 attach");
    ctrl1.expect_hello().await;
    ctrl1
        .recv_data_containing("READY_04", true, Duration::from_secs(5))
        .await;

    // seq 0: keystrokes, seq 1: resize -> disconnect before seq 2.
    ctrl1.send_binary(0, b"FIRST\n").await;
    ctrl1.wait_up_ack(0, true, Duration::from_secs(5)).await;
    ctrl1.send_resize(1, 111, 37).await;
    ctrl1.wait_up_ack(1, true, Duration::from_secs(5)).await;
    drop(ctrl1);

    // Reconnect and send seq 2 (keystrokes) then seq 3 (signal INT).
    let mut ctrl2 = server
        .attach_ws(&cid, "control", &sid, &tok, Some(0))
        .await
        .expect("ctrl2 attach");
    let hello2 = ctrl2.expect_hello().await;
    assert_eq!(hello2["up_next_seq"].as_u64(), Some(2));

    ctrl2.send_binary(2, b"SECOND\n").await;
    ctrl2.wait_up_ack(2, true, Duration::from_secs(5)).await;

    ctrl2
        .recv_data_containing("STEP2:SECOND SIZE:37 111", true, Duration::from_secs(5))
        .await;

    ctrl2.send_signal(3, "INT").await;
    ctrl2.wait_up_ack(3, true, Duration::from_secs(5)).await;

    let out = ctrl2
        .recv_data_containing("SIG_INT_OK", true, Duration::from_secs(5))
        .await;

    let p1 = out.find("STEP1:FIRST").expect("STEP1:FIRST");
    let p2 = out
        .find("STEP2:SECOND SIZE:37 111")
        .expect("STEP2:SECOND SIZE:37 111");
    let p3 = out.find("SIG_INT_OK").expect("SIG_INT_OK");
    assert!(
        p1 < p2 && p2 < p3,
        "expected strict ordering STEP1 < STEP2+SIZE < SIG_INT_OK in {out:?}"
    );
}

// ── 5. Idempotent open ─────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_05_idempotent_open() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let marker_file = server.workspace_file("idem_starts.log");
    let cmd = format!("printf X >> '{}'; sleep 5", marker_file.display());

    let open1 = server
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", cmd] },
                "idempotency_key": "idem-key-05",
            }),
        )
        .await;
    assert!(open1.get("error").is_none(), "open1 failed: {open1}");
    let cid1 = open1["result"]["channel_id"]
        .as_str()
        .expect("channel_id")
        .to_owned();

    // Repeat with identical key and fingerprint -> same channel_id, single process.
    let open2 = server
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", cmd] },
                "idempotency_key": "idem-key-05",
            }),
        )
        .await;
    assert!(open2.get("error").is_none(), "open2 failed: {open2}");
    assert_eq!(open2["result"]["channel_id"].as_str(), Some(cid1.as_str()));

    // Wait briefly for the spawned process to write its marker and confirm only 1 process ran.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !marker_file.exists() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let contents = std::fs::read_to_string(&marker_file).expect("read marker file");
    assert_eq!(
        contents, "X",
        "idempotent open must start exactly one process"
    );

    // Same key with changed params -> idempotency_conflict.
    let conflict = server
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", cmd], "cols": 100 },
                "idempotency_key": "idem-key-05",
            }),
        )
        .await;
    assert_eq!(
        conflict["error"]["data"]["details"]["reason"], "idempotency_conflict",
        "expected idempotency_conflict, got: {conflict}"
    );
}

// ── 6. Instance scope ──────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_06_instance_scope() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], true).await;

    let c1 = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "echo C1_READY; sleep 10"])
        .await;
    let c2 = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "echo C2_READY; sleep 10"])
        .await;

    let c1_screen = format!("state://channel/{c1}/screen");
    let c2_screen = format!("state://channel/{c2}/screen");

    // Wait until both screen snapshots exist for the owner.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let r1 = server
            .rpc(
                "state.read",
                json!({ "session_id": sid, "cap_token": tok, "uri": c1_screen }),
            )
            .await;
        let r2 = server
            .rpc(
                "state.read",
                json!({ "session_id": sid, "cap_token": tok, "uri": c2_screen }),
            )
            .await;
        if r1.get("error").is_none() && r2.get("error").is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for screen snapshots: r1={r1}, r2={r2}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Delegate child scoped strictly to channel.observe(terminal, c1).
    let del = server
        .rpc(
            "session.delegate",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "capabilities": [format!("channel.observe(terminal,{c1})")],
            }),
        )
        .await;
    assert!(del.get("error").is_none(), "session.delegate failed: {del}");
    let child_sid = del["result"]["session_id"].as_str().expect("child_sid");
    let child_tok = del["result"]["cap_token"].as_str().expect("child_tok");

    // Child can attach to c1.
    let mut ws1 = server
        .attach_ws(&c1, "observe", child_sid, child_tok, None)
        .await
        .expect("child should attach to c1");
    ws1.expect_hello().await;
    drop(ws1);

    // Child channel.list sees ONLY c1.
    let list = server
        .rpc(
            "channel.list",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
    assert!(list.get("error").is_none(), "child channel.list: {list}");
    let entries = list["result"]["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 1, "child must see only c1: {entries:?}");
    assert_eq!(entries[0]["channel_id"], c1);

    // Child can read c1 screen.
    let read_c1 = server
        .rpc(
            "state.read",
            json!({ "session_id": child_sid, "cap_token": child_tok, "uri": c1_screen }),
        )
        .await;
    assert!(
        read_c1.get("error").is_none(),
        "child should read c1 screen: {read_c1}"
    );

    // Child CANNOT attach to c2 (403 or 404).
    let err_attach = server
        .attach_ws(&c2, "observe", child_sid, child_tok, None)
        .await
        .err()
        .expect("child must not attach to c2");
    assert!(
        err_attach.0 == 403 || err_attach.0 == 404,
        "expected 403 or 404 attaching to c2, got: {err_attach:?}"
    );

    // Child CANNOT read c2 screen (not_found).
    let read_c2 = server
        .rpc(
            "state.read",
            json!({ "session_id": child_sid, "cap_token": child_tok, "uri": c2_screen }),
        )
        .await;
    assert_eq!(
        read_c2["error"]["data"]["details"]["reason"], "not_found",
        "expected not_found reading c2 screen: {read_c2}"
    );
}

// ── 7. Delegation widening ─────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_07_delegation_widening() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let c1 = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "sleep 10"])
        .await;
    let c2 = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "sleep 10"])
        .await;

    // Helper: delegate an intermediate session.
    let delegate = |parent_sid: String, parent_tok: String, caps: Vec<String>| {
        let server_ref = &server;
        async move {
            server_ref
                .rpc(
                    "session.delegate",
                    json!({
                        "session_id": parent_sid,
                        "cap_token": parent_tok,
                        "capabilities": caps,
                    }),
                )
                .await
        }
    };

    // 1. From channel.observe(terminal, c1):
    let obs_c1 = delegate(
        sid.clone(),
        tok.clone(),
        vec![format!("channel.observe(terminal,{c1})")],
    )
    .await;
    assert!(obs_c1.get("error").is_none(), "obs_c1: {obs_c1}");
    let obs_c1_sid = obs_c1["result"]["session_id"].as_str().unwrap().to_owned();
    let obs_c1_tok = obs_c1["result"]["cap_token"].as_str().unwrap().to_owned();

    // 1a. instance -> kind-wide
    let w1 = delegate(
        obs_c1_sid.clone(),
        obs_c1_tok.clone(),
        vec!["channel.observe(terminal)".to_owned()],
    )
    .await;
    assert_eq!(
        w1["error"]["data"]["details"]["reason"], "delegation_widens",
        "instance -> kind-wide must fail with delegation_widens: {w1}"
    );

    // 1b. instance A -> instance B
    let w2 = delegate(
        obs_c1_sid,
        obs_c1_tok,
        vec![format!("channel.observe(terminal,{c2})")],
    )
    .await;
    assert_eq!(
        w2["error"]["data"]["details"]["reason"], "delegation_widens",
        "instance A -> instance B must fail with delegation_widens: {w2}"
    );

    // 2. From channel.observe(terminal) -> channel.control(terminal)
    let obs_kind = delegate(
        sid.clone(),
        tok.clone(),
        vec!["channel.observe(terminal)".to_owned()],
    )
    .await;
    assert!(obs_kind.get("error").is_none(), "obs_kind: {obs_kind}");
    let obs_kind_sid = obs_kind["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let obs_kind_tok = obs_kind["result"]["cap_token"].as_str().unwrap().to_owned();

    let w3 = delegate(
        obs_kind_sid,
        obs_kind_tok,
        vec!["channel.control(terminal)".to_owned()],
    )
    .await;
    assert_eq!(
        w3["error"]["data"]["details"]["reason"], "delegation_widens",
        "observe -> control must fail with delegation_widens: {w3}"
    );

    // 3. From channel.control(terminal) -> channel.open(terminal)
    let ctrl_kind = delegate(sid, tok, vec!["channel.control(terminal)".to_owned()]).await;
    assert!(ctrl_kind.get("error").is_none(), "ctrl_kind: {ctrl_kind}");
    let ctrl_kind_sid = ctrl_kind["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ctrl_kind_tok = ctrl_kind["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let w4 = delegate(
        ctrl_kind_sid,
        ctrl_kind_tok,
        vec!["channel.open(terminal)".to_owned()],
    )
    .await;
    assert_eq!(
        w4["error"]["data"]["details"]["reason"], "delegation_widens",
        "control -> open must fail with delegation_widens: {w4}"
    );
}

// ── 8. Revocation closes live attachment ───────────────────────────────────────

#[tokio::test]
async fn rfc0003_08_revocation_closes_live_attachment() {
    let server = TestServer::start_default().await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "sleep 15"])
        .await;

    let del = server
        .rpc(
            "session.delegate",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "capabilities": [format!("channel.observe(terminal,{cid})")],
            }),
        )
        .await;
    assert!(del.get("error").is_none(), "delegate: {del}");
    let child_sid = del["result"]["session_id"].as_str().expect("child_sid");
    let child_tok = del["result"]["cap_token"].as_str().expect("child_tok");

    let mut obs = server
        .attach_ws(&cid, "observe", child_sid, child_tok, None)
        .await
        .expect("observer attach");
    obs.expect_hello().await;

    // Revoke delegated session via session.close.
    let closed = server
        .rpc(
            "session.close",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
    assert!(closed.get("error").is_none(), "session.close: {closed}");

    let (_frames, code) = obs.recv_until_close(Duration::from_secs(3)).await;
    assert_eq!(
        code,
        Some(1008),
        "revoked observer attachment must close with 1008"
    );
}

// ── 9. Malformed and oversized frames ──────────────────────────────────────────

#[tokio::test]
async fn rfc0003_09_malformed_and_oversized_frames() {
    let policy = ChannelLimitsPolicy {
        max_frame_bytes: 64,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "cat"])
        .await;

    // 9a. Short binary frame (< 8 bytes) -> 1002.
    {
        let mut ws = server
            .attach_ws(&cid, "control", &sid, &tok, None)
            .await
            .expect("attach 9a");
        ws.expect_hello().await;
        ws.send_raw_binary(vec![1, 2, 3]).await;
        let (_frames, code) = ws.recv_until_close(Duration::from_secs(3)).await;
        assert_eq!(code, Some(1002), "short binary frame must close with 1002");
    }

    // 9b. seq skipping ahead in reliable direction -> 1002.
    {
        let mut ws = server
            .attach_ws(&cid, "control", &sid, &tok, None)
            .await
            .expect("attach 9b");
        let hello = ws.expect_hello().await;
        let expected = hello["up_next_seq"].as_u64().expect("up_next_seq");
        ws.send_binary(expected + 5, b"skip").await;
        let (_frames, code) = ws.recv_until_close(Duration::from_secs(3)).await;
        assert_eq!(code, Some(1002), "seq skip-ahead must close with 1002");
    }

    // 9c. ack beyond last sent seq -> 1002.
    {
        let mut ws = server
            .attach_ws(&cid, "observe", &sid, &tok, None)
            .await
            .expect("attach 9c");
        ws.expect_hello().await;
        ws.send_ack_down(999_999).await;
        let (_frames, code) = ws.recv_until_close(Duration::from_secs(3)).await;
        assert_eq!(code, Some(1002), "ack beyond sent seq must close with 1002");
    }

    // 9d. Oversized binary frame (> max_frame_bytes = 64) -> 1009.
    {
        let mut ws = server
            .attach_ws(&cid, "control", &sid, &tok, None)
            .await
            .expect("attach 9d");
        let hello = ws.expect_hello().await;
        let up_seq = hello["up_next_seq"].as_u64().expect("up_next_seq");
        ws.send_binary(up_seq, &[b'Z'; 65]).await;
        let (_frames, code) = ws.recv_until_close(Duration::from_secs(3)).await;
        assert_eq!(
            code,
            Some(1009),
            "oversized binary frame must close with 1009"
        );
    }

    // 9e. Observer sending data -> 1008.
    {
        let mut ws = server
            .attach_ws(&cid, "observe", &sid, &tok, None)
            .await
            .expect("attach 9e");
        ws.expect_hello().await;
        ws.send_binary(0, b"nope").await;
        let (_frames, code) = ws.recv_until_close(Duration::from_secs(3)).await;
        assert_eq!(
            code,
            Some(1008),
            "observer sending upstream data must close with 1008"
        );
    }
}

// ── 10. Replay gap ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_10_replay_gap() {
    let policy = ChannelLimitsPolicy {
        max_frame_bytes: 128,
        replay_bytes: 512,
        window_bytes: 4096,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let script = concat!(
        "read _go; ",
        "i=0; while [ $i -lt 40 ]; do ",
        "echo \"GAP_${i}_YYYYYYYYYYYYYYYYYYYYYYYYYYYY\"; ",
        "i=$((i+1)); done; ",
        "echo GAP_DONE_10; sleep 5"
    );
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", script])
        .await;

    let mut ctrl = server
        .attach_ws(&cid, "control", &sid, &tok, None)
        .await
        .expect("controller attach");
    ctrl.expect_hello().await;
    ctrl.send_binary(0, b"go\n").await;
    ctrl.recv_data_containing("GAP_DONE_10", true, Duration::from_secs(5))
        .await;

    // Now seq 0 has been evicted from the 256-byte replay ring.
    let (status, body) = server
        .attach_ws(&cid, "observe", &sid, &tok, Some(0))
        .await
        .err()
        .expect("from_seq=0 must fail with replay_gap");
    assert_eq!(status, 409, "expected HTTP 409, got {status}: {body}");
    let details = &body["error"]["data"]["details"];
    assert_eq!(details["reason"], "replay_gap", "body={body}");
    let earliest = details["earliest_seq"].as_u64().expect("earliest_seq");
    let latest = details["latest_seq"].as_u64().expect("latest_seq");
    assert!(earliest > 0, "expected earliest_seq > 0, got {earliest}");
    assert!(
        earliest <= latest,
        "expected earliest_seq ({earliest}) <= latest_seq ({latest})"
    );
}

// ── 11. Session end closes channels ────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_11_session_end_closes_channels() {
    // Part A: explicit session.close.
    {
        let server = TestServer::start_default().await;
        let (sid, tok) = server.open_terminal_session(&[], false).await;
        let pid_file = server.workspace_file("pid_close.txt");
        let cmd = format!(
            "echo $$ > '{}'; echo CLOSE_READY; sleep 30",
            pid_file.display()
        );
        let cid = server
            .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", &cmd])
            .await;

        let mut ws = server
            .attach_ws(&cid, "observe", &sid, &tok, Some(0))
            .await
            .expect("attach part A");
        ws.expect_hello().await;
        ws.recv_data_containing("CLOSE_READY", true, Duration::from_secs(5))
            .await;

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .expect("read pid_close.txt")
            .trim()
            .parse()
            .expect("parse pid");

        let close_resp = server
            .rpc(
                "session.close",
                json!({ "session_id": sid, "cap_token": tok }),
            )
            .await;
        assert!(
            close_resp.get("error").is_none(),
            "session.close: {close_resp}"
        );

        let (frames, _code) = ws.recv_until_close(Duration::from_secs(5)).await;
        let end = frames
            .iter()
            .find(|f| f["type"] == "end")
            .unwrap_or_else(|| panic!("expected end frame on session.close; frames={frames:?}"));
        assert_eq!(end["close_reason"], "session_ended");

        wait_pid_dead(pid, Duration::from_secs(3)).await;
    }

    // Part B: idle timeout + reaper.
    {
        let server = TestServer::start(
            ChannelLimitsPolicy::default(),
            ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_session_idle_timeout(Some(Duration::from_millis(250))),
        )
        .await;
        let (sid, tok) = server.open_terminal_session(&[], false).await;
        let pid_file = server.workspace_file("pid_idle.txt");
        let cmd = format!(
            "echo $$ > '{}'; echo IDLE_READY; sleep 30",
            pid_file.display()
        );
        let cid = server
            .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", &cmd])
            .await;

        let mut ws = server
            .attach_ws(&cid, "observe", &sid, &tok, Some(0))
            .await
            .expect("attach part B");
        ws.expect_hello().await;
        ws.recv_data_containing("IDLE_READY", true, Duration::from_secs(5))
            .await;

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .expect("read pid_idle.txt")
            .trim()
            .parse()
            .expect("parse pid");

        // Do not send any RPCs or pings; let the idle reaper expire the session.
        let (frames, _code) = ws.recv_until_close(Duration::from_secs(5)).await;
        let end = frames
            .iter()
            .find(|f| f["type"] == "end")
            .unwrap_or_else(|| panic!("expected end frame on idle expiry; frames={frames:?}"));
        assert_eq!(end["close_reason"], "session_ended");

        wait_pid_dead(pid, Duration::from_secs(3)).await;
    }
}

// ── 12. Limits ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_12_limits() {
    let policy = ChannelLimitsPolicy {
        max_open_channels_per_session: 1,
        max_observers: 1,
        max_frames_per_sec: 5,
        ..ChannelLimitsPolicy::default()
    };
    let server = TestServer::start(policy, ServerPolicy::default().with_allow_dev_none(true)).await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;

    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "cat"])
        .await;

    // 12a. max_open_channels_per_session -> resource_limit at channel.open.
    let second = server
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", "sleep 5"] },
            }),
        )
        .await;
    assert_eq!(
        second["error"]["data"]["details"]["reason"], "resource_limit",
        "expected resource_limit on 2nd channel.open: {second}"
    );

    // 12b. max_observers -> resource_limit at attach (HTTP 400).
    let mut obs1 = server
        .attach_ws(&cid, "observe", &sid, &tok, None)
        .await
        .expect("observer 1 attach");
    obs1.expect_hello().await;

    let (status, body) = server
        .attach_ws(&cid, "observe", &sid, &tok, None)
        .await
        .err()
        .expect("observer 2 must be rejected");
    assert_eq!(status, 400, "expected HTTP 400, got {status}: {body}");
    assert_eq!(
        body["error"]["data"]["details"]["reason"], "resource_limit",
        "expected resource_limit for max_observers: {body}"
    );
    drop(obs1);

    // 12c. max_frames_per_sec -> WS error frame `rate_limited` + close 1008.
    let mut ctrl = server
        .attach_ws(&cid, "control", &sid, &tok, None)
        .await
        .expect("controller attach");
    ctrl.expect_hello().await;

    for seq in 0..12_u64 {
        let encoded = encode_bin_frame(seq, b"x");
        if ctrl.ws.send(Message::Binary(encoded.into())).await.is_err() {
            break;
        }
    }

    let (frames, close_code) = ctrl.recv_until_close(Duration::from_secs(3)).await;
    assert_eq!(
        close_code,
        Some(1008),
        "rate-limited attachment must close with 1008; frames={frames:?}"
    );
    let err_frame = frames
        .iter()
        .find(|f| f["type"] == "error")
        .unwrap_or_else(|| panic!("expected rate_limited error frame; got {frames:?}"));
    assert_eq!(err_frame["details"]["reason"], "rate_limited");
}

// ── 13. Sandbox parity and /dev/tty ────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_13_sandbox_parity_and_dev_tty() {
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("skipping rfc0003_13_sandbox_parity_and_dev_tty: Linux KernelLsm only");
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let server =
            TestServer::start(ChannelLimitsPolicy::default(), ServerPolicy::default()).await;

        let outside_dir = tempfile::tempdir().expect("outside tempdir");
        let outside_secret = outside_dir.path().join("outside_secret.txt");
        std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_13").expect("write outside secret");

        let inside_in = server.workspace_file("inside_in.txt");
        let inside_out = server.workspace_file("inside_out.txt");
        std::fs::write(&inside_in, "HELLO_WORKSPACE_13").expect("write inside file");

        let open_resp = server
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "kernel-lsm",
                    "resources": [{ "kind": "workspace", "id": server.workspace_path() }],
                    "capabilities": [
                        "fs.read($workspace)",
                        "fs.write($workspace)",
                        "proc.spawn",
                        "channel.open(terminal)",
                        "channel.control(terminal)",
                        "channel.observe(terminal)"
                    ],
                    "profiles": {
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"]
                    },
                    "required_guarantees": ["fs.read_scope", "fs.write_scope"]
                }),
            )
            .await;

        if let Some(err) = open_resp.get("error") {
            let reason = err["data"]["details"]["reason"].as_str().unwrap_or("");
            if reason == "grant_unenforced" || reason == "guarantee_unavailable" {
                eprintln!(
                    "skipping rfc0003_13_sandbox_parity_and_dev_tty: KernelLsm unavailable on host ({reason})"
                );
                return;
            }
            panic!("unexpected session.open error under kernel-lsm: {open_resp}");
        }

        let sid = open_resp["result"]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();
        let tok = open_resp["result"]["cap_token"]
            .as_str()
            .expect("tok")
            .to_owned();

        let script = format!(
            concat!(
                "cat inside_in.txt > inside_out.txt && echo WS_RW_OK; ",
                "if (exec 3<>/dev/tty) 2>/dev/null; then echo DEV_TTY_OK; else echo DEV_TTY_FAIL; fi; ",
                "if cat '{}' 2>/dev/null; then echo OUTSIDE_LEAKED; else echo OUTSIDE_DENIED; fi; ",
                "echo PARITY_DONE; sleep 2"
            ),
            outside_secret.display()
        );

        let cid = server
            .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", &script])
            .await;

        let mut obs = server
            .attach_ws(&cid, "observe", &sid, &tok, Some(0))
            .await
            .expect("attach observer");
        obs.expect_hello().await;
        let out = obs
            .recv_data_containing("PARITY_DONE", true, Duration::from_secs(5))
            .await;

        assert!(out.contains("WS_RW_OK"), "workspace R/W failed: {out:?}");
        assert!(out.contains("DEV_TTY_OK"), "/dev/tty open failed: {out:?}");
        assert!(
            out.contains("OUTSIDE_DENIED"),
            "outside read was not denied: {out:?}"
        );
        assert!(
            !out.contains("TOP_SECRET_OUTSIDE_13") && !out.contains("OUTSIDE_LEAKED"),
            "outside secret leaked: {out:?}"
        );
        assert!(
            !out.contains("DEV_TTY_FAIL"),
            "/dev/tty unexpectedly failed: {out:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&inside_out).expect("read inside_out.txt"),
            "HELLO_WORKSPACE_13"
        );
    }
}

// ── 14. Origin and ticket checks ───────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_14_origin_and_ticket_checks() {
    let server = TestServer::start(
        ChannelLimitsPolicy::default(),
        ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_channel_allowed_origins(["https://studio.example"]),
    )
    .await;
    let (sid, tok) = server.open_terminal_session(&[], false).await;
    let cid = server
        .open_terminal_channel(&sid, &tok, &["/bin/sh", "-c", "sleep 10"])
        .await;

    let attach_url = server.attach_url(&cid, "observe", &sid, None);
    let auth = format!("Bearer {tok}");

    // 14a. Disallowed Origin -> 403.
    let (status, _) = connect_ws_raw(
        &attach_url,
        &[("authorization", &auth), ("origin", "https://evil.example")],
    )
    .await
    .err()
    .expect("disallowed Origin must fail");
    assert_eq!(status, 403);

    // 14b. Allowed Origin -> 101 + hello.
    let mut allowed_ws = connect_ws_raw(
        &attach_url,
        &[
            ("authorization", &auth),
            ("origin", "https://studio.example"),
        ],
    )
    .await
    .expect("allowed Origin must succeed");
    allowed_ws.expect_hello().await;
    drop(allowed_ws);

    // 14c. Non-channel route (POST /) with allowed channel Origin -> still 403.
    let rpc_with_origin = server
        .client
        .post(format!("{}/", server.base_http))
        .header("origin", "https://studio.example")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "channel.list",
            "params": { "session_id": sid, "cap_token": tok },
        }))
        .send()
        .await
        .expect("POST / with Origin");
    assert_eq!(
        rpc_with_origin.status(),
        StatusCode::FORBIDDEN,
        "non-channel route must reject channel_allowed_origins with 403"
    );

    // 14d. Ticket minted for (c1, observe) fails with role=control (401) and is consumed.
    let ticket_resp = server
        .rpc(
            "channel.attach_ticket",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "channel_id": cid,
                "role": "observe",
            }),
        )
        .await;
    assert!(
        ticket_resp.get("error").is_none(),
        "channel.attach_ticket: {ticket_resp}"
    );
    let ticket = ticket_resp["result"]["ticket"].as_str().expect("ticket");

    let wrong_role_url = format!(
        "{}/channel/attach?channel_id={cid}&role=control&ticket={ticket}",
        server.base_ws
    );
    let (status_wrong, _) = connect_ws_raw(&wrong_role_url, &[])
        .await
        .err()
        .expect("mismatched role ticket must fail");
    assert_eq!(status_wrong, 401);

    let replay_url = format!(
        "{}/channel/attach?channel_id={cid}&role=observe&ticket={ticket}",
        server.base_ws
    );
    let (status_replay, _) = connect_ws_raw(&replay_url, &[])
        .await
        .err()
        .expect("consumed ticket must fail on subsequent observe attach");
    assert_eq!(status_replay, 401);

    // 14e. cap_token in query string -> 401.
    let query_token_url = format!(
        "{}/channel/attach?channel_id={cid}&role=observe&session_id={sid}&cap_token={tok}",
        server.base_ws
    );
    let (status_qtok, _) = connect_ws_raw(&query_token_url, &[])
        .await
        .err()
        .expect("cap_token in query string must fail");
    assert_eq!(status_qtok, 401);
}

// ── 15. Gated state ────────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_15_gated_state() {
    let server = TestServer::start_default().await;
    let (owner_sid, owner_tok) = server.open_terminal_session(&[], true).await;
    let (other_sid, other_tok) = server.open_terminal_session(&[], true).await;

    // Subscribe to state changes for both sessions before opening the channel.
    let mut owner_sse = server
        .client
        .get(format!("{}/state/subscribe", server.base_http))
        .header("authorization", format!("Bearer {owner_tok}"))
        .header("x-axp-session-id", &owner_sid)
        .send()
        .await
        .expect("owner state.subscribe");
    assert_eq!(owner_sse.status(), StatusCode::OK);

    let mut other_sse = server
        .client
        .get(format!("{}/state/subscribe", server.base_http))
        .header("authorization", format!("Bearer {other_tok}"))
        .header("x-axp-session-id", &other_sid)
        .send()
        .await
        .expect("other state.subscribe");
    assert_eq!(other_sse.status(), StatusCode::OK);

    let cid = server
        .open_terminal_channel(
            &owner_sid,
            &owner_tok,
            &["/bin/sh", "-c", "echo SCREEN_MARKER_15; sleep 10"],
        )
        .await;
    let screen_uri = format!("state://channel/{cid}/screen");

    // Owner receives state.subscribe SSE event for screen_uri.
    let owner_event = read_sse_until(&mut owner_sse, &screen_uri, Duration::from_secs(5)).await;
    assert!(
        owner_event.is_some(),
        "owner must receive state.subscribe event for {screen_uri}"
    );

    // Owner sees screen_uri in state.list, reads it via state.read and state.read_batch.
    let owner_list = server
        .rpc(
            "state.list",
            json!({ "session_id": owner_sid, "cap_token": owner_tok }),
        )
        .await;
    assert!(
        owner_list.get("error").is_none(),
        "owner state.list: {owner_list}"
    );
    let owner_entries = owner_list["result"]["entries"].as_array().expect("entries");
    assert!(
        owner_entries.iter().any(|e| e["uri"] == screen_uri),
        "owner state.list must contain {screen_uri}: {owner_entries:?}"
    );

    let owner_read = server
        .rpc(
            "state.read",
            json!({ "session_id": owner_sid, "cap_token": owner_tok, "uri": screen_uri }),
        )
        .await;
    assert!(
        owner_read.get("error").is_none(),
        "owner state.read: {owner_read}"
    );

    let owner_batch = server
        .rpc(
            "state.read_batch",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "uris": [screen_uri],
            }),
        )
        .await;
    assert!(
        owner_batch.get("error").is_none(),
        "owner state.read_batch: {owner_batch}"
    );
    assert!(owner_batch["result"]["entries"].get(&screen_uri).is_some());

    // Unrelated session without grant gets not_found on state.read and state.read_batch,
    // does NOT see screen_uri in state.list, and receives no state.subscribe event.
    let other_read = server
        .rpc(
            "state.read",
            json!({ "session_id": other_sid, "cap_token": other_tok, "uri": screen_uri }),
        )
        .await;
    assert_eq!(
        other_read["error"]["data"]["details"]["reason"], "not_found",
        "unrelated state.read must return not_found: {other_read}"
    );

    let other_batch = server
        .rpc(
            "state.read_batch",
            json!({
                "session_id": other_sid,
                "cap_token": other_tok,
                "uris": [screen_uri],
            }),
        )
        .await;
    assert_eq!(
        other_batch["error"]["data"]["details"]["reason"], "not_found",
        "unrelated state.read_batch must return not_found: {other_batch}"
    );

    let other_list = server
        .rpc(
            "state.list",
            json!({ "session_id": other_sid, "cap_token": other_tok }),
        )
        .await;
    assert!(
        other_list.get("error").is_none(),
        "other state.list: {other_list}"
    );
    let other_entries = other_list["result"]["entries"].as_array().expect("entries");
    assert!(
        !other_entries.iter().any(|e| e["uri"] == screen_uri),
        "unrelated session must not see {screen_uri} in state.list: {other_entries:?}"
    );

    let other_event = read_sse_until(&mut other_sse, &screen_uri, Duration::from_millis(250)).await;
    assert!(
        other_event.is_none(),
        "unrelated session must not receive state.subscribe events for {screen_uri}: {other_event:?}"
    );
}

// ── 16. Teardown honesty ───────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0003_16_teardown_honesty() {
    let server = TestServer::start_default().await;

    // 16a. session.open with axp.terminal + pty.open expands to terminal channel grants,
    // reports terminal.group_teardown on channel.open(terminal), and does NOT report proc.tree_teardown.
    let opened = server
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": server.workspace_path() }],
                "capabilities": [
                    "proc.spawn",
                    "pty.open"
                ],
                "profiles": {
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                }
            }),
        )
        .await;
    assert!(opened.get("error").is_none(), "session.open: {opened}");

    let grants = opened["result"]["grants"].as_array().expect("grants array");
    let open_grant = grants
        .iter()
        .find(|g| g["grant"] == "channel.open(terminal)")
        .unwrap_or_else(|| panic!("missing channel.open(terminal) grant report: {grants:?}"));
    let guarantees: Vec<&str> = open_grant["guarantees"]
        .as_array()
        .expect("guarantees")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        guarantees.contains(&"terminal.group_teardown"),
        "expected terminal.group_teardown in {guarantees:?}"
    );
    assert!(
        !guarantees.contains(&"proc.tree_teardown"),
        "must not claim proc.tree_teardown in {guarantees:?}"
    );

    // 16b. Requiring proc.tree_teardown fails with guarantee_unavailable.
    let denied = server
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": server.workspace_path() }],
                "capabilities": [
                    "proc.spawn",
                    "channel.open(terminal)"
                ],
                "profiles": {
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                },
                "required_guarantees": ["proc.tree_teardown"]
            }),
        )
        .await;
    assert_eq!(
        denied["error"]["data"]["details"]["reason"], "guarantee_unavailable",
        "expected guarantee_unavailable: {denied}"
    );
    let missing: Vec<&str> = denied["error"]["data"]["details"]["missing"]
        .as_array()
        .expect("missing guarantees")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        missing.contains(&"proc.tree_teardown"),
        "expected proc.tree_teardown in missing: {missing:?}"
    );

    // 16c. channel.close tears down the process group cleanly (close_reason == "client").
    let sid = opened["result"]["session_id"].as_str().expect("sid");
    let tok = opened["result"]["cap_token"].as_str().expect("tok");

    let parent_pid_file = server.workspace_file("pg_parent.txt");
    let child_pid_file = server.workspace_file("pg_child.txt");
    let script = format!(
        "echo $$ > '{}'; sleep 30 & echo $! > '{}'; echo PG_READY; wait",
        parent_pid_file.display(),
        child_pid_file.display()
    );
    let cid = server
        .open_terminal_channel(sid, tok, &["/bin/sh", "-c", &script])
        .await;

    let mut obs = server
        .attach_ws(&cid, "observe", sid, tok, Some(0))
        .await
        .expect("attach observer");
    obs.expect_hello().await;
    obs.recv_data_containing("PG_READY", true, Duration::from_secs(5))
        .await;

    let parent_pid: u32 = std::fs::read_to_string(&parent_pid_file)
        .expect("read pg_parent.txt")
        .trim()
        .parse()
        .expect("parse parent pid");
    let child_pid: u32 = std::fs::read_to_string(&child_pid_file)
        .expect("read pg_child.txt")
        .trim()
        .parse()
        .expect("parse child pid");

    let closed = server
        .rpc(
            "channel.close",
            json!({ "session_id": sid, "cap_token": tok, "channel_id": cid }),
        )
        .await;
    assert!(closed.get("error").is_none(), "channel.close: {closed}");
    assert_eq!(closed["result"]["ok"], true);

    let status = server
        .rpc(
            "channel.status",
            json!({ "session_id": sid, "cap_token": tok, "channel_id": cid }),
        )
        .await;
    assert!(status.get("error").is_none(), "channel.status: {status}");
    assert_eq!(status["result"]["state"], "closed");
    assert_eq!(status["result"]["close_reason"], "client");

    wait_pid_dead(parent_pid, Duration::from_secs(3)).await;
    wait_pid_dead(child_pid, Duration::from_secs(3)).await;
}
