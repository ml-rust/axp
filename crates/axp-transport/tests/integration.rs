#![allow(deprecated)]
//! Real-HTTP end-to-end integration test for `axp-transport`.
//!
//! Boots the AXP server on an ephemeral TCP port, then drives the full
//! session.open → job.start → job.status (poll to terminal) → job/attach (SSE,
//! finite replay) → job.cancel flow with a `reqwest` client over actual TCP.
//!
//! Only the crate's public API is used: `axp_transport::{AppState, serve}`.

use std::sync::Arc;
use std::time::Duration;

use axp_core::{
    CapabilityArg, CapabilityDescriptor, ExecutionSpec, McpBridgeCommand, McpToolDescriptor,
    McpToolProvider, NativeProvider, ProviderRegistry,
};
#[cfg(feature = "codemode")]
use base64::{Engine as _, engine::general_purpose};

/// Terminal `JobStatusProto` discriminant values; shared by the poll helpers.
const TERMINAL_STATUSES: [&str; 3] = ["exited", "killed", "failed"];

#[cfg(feature = "codemode")]
const NOOP_COMPONENT_WAT: &str = r#"
    (component
      (core module $m
        (func (export "run")))
      (core instance $i (instantiate $m))
      (func (export "run") (canon lift (core func $i "run"))))
"#;

#[cfg(feature = "codemode")]
fn noop_component_base64() -> String {
    let bytes = wat::parse_str(NOOP_COMPONENT_WAT).expect("valid wat");
    general_purpose::STANDARD.encode(bytes)
}

// ── Shared helpers ─────────────────────────────────────────────────────────────

/// Spawn the server with a caller-supplied AppState; returns the base URL.
async fn spawn_server_with(state: axp_transport::AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axp_transport::serve(listener, state).await;
    });
    format!("http://{addr}")
}

/// Bind an ephemeral port, spawn the AXP server as a background task, and
/// return `(base_url, TempDir)`.  The `TempDir` is returned to keep the
/// temporary workspace path alive for the duration of the test.
async fn spawn_server() -> (String, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = spawn_server_with(
        axp_transport::AppState::new().with_policy(
            axp_transport::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_enforce_artifact_read_grant(false),
        ),
    )
    .await;
    (base, dir)
}

/// Build an [`axp_transport::AppState`] whose registry holds exactly the given
/// capability descriptor on a `"test"` provider.  Used by test-specific
/// `*_state()` helpers to avoid duplicating the construction boilerplate.
fn cap_state(descriptor: CapabilityDescriptor) -> axp_transport::AppState {
    let provider = NativeProvider::new("test", vec![descriptor]).expect("valid descriptor");
    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register test provider");
    axp_transport::AppState::with_registry(registry)
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true))
}

/// Build an AppState whose registry holds a single host-independent capability
/// `say_hi` that runs `echo hi`.
fn echo_cap_state() -> axp_transport::AppState {
    cap_state(CapabilityDescriptor {
        name: "say_hi".to_string(),
        desc: "Print a fixed greeting line for tests".to_string(),
        signature: "say_hi(): string".to_string(),
        schema: serde_json::json!({"type":"object","properties":{},"additionalProperties":false}),
        exec: ExecutionSpec {
            program: "echo".to_string(),
            args_template: vec![CapabilityArg::Literal("hi".to_string())],
        },
    })
}

/// Build an AppState whose registry holds the `read_file` capability (`cat <path>`).
fn read_file_cap_state() -> axp_transport::AppState {
    cap_state(CapabilityDescriptor {
        name: "read_file".to_string(),
        desc: "Read and output the contents of a file by path".to_string(),
        signature: "read_file(path: string): string".to_string(),
        schema: serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}),
        exec: ExecutionSpec {
            program: "cat".to_string(),
            args_template: vec![CapabilityArg::Param("path".to_string())],
        },
    })
}

/// Build an AppState whose registry holds a single static MCP-backed tool.
fn mcp_tool_cap_state() -> axp_transport::AppState {
    let provider = McpToolProvider::new(
        "mcp_docs",
        vec![McpToolDescriptor {
            provider_id: "mcp_docs".to_string(),
            name: "mcp_search".to_string(),
            desc: "Search the configured MCP documentation index".to_string(),
            schema: serde_json::json!({
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
                "additionalProperties": false
            }),
            bridge: McpBridgeCommand {
                program: "echo".to_string(),
                args: vec!["call".to_string()],
            },
        }],
    )
    .expect("valid MCP tool provider");
    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register MCP provider");
    axp_transport::AppState::with_registry(registry)
}

/// POST a JSON-RPC 2.0 request to `{base}/` and return the parsed response body.
///
/// Uses a fixed `id` of `1`.  The caller is responsible for asserting the
/// presence/absence of `result` vs `error` fields.
async fn rpc(
    client: &reqwest::Client,
    base: &str,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    client
        .post(format!("{base}/"))
        .json(&body)
        .send()
        .await
        .expect("rpc POST")
        .json::<serde_json::Value>()
        .await
        .expect("rpc JSON decode")
}

/// Parse an SSE response body string: for each `data:` line, deserialize it as
/// a [`axp_proto::LogEventFrame`] and concatenate the raw log bytes.
///
/// Mirrors the helper used in `src/attach.rs` unit tests.  The `data` field of
/// a `LogEventFrame` is a `Vec<u8>` serialized as a JSON number array, so this
/// exercises the real wire contract.
fn collected_log_bytes(body: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for line in body.lines() {
        if let Some(json) = line.strip_prefix("data:")
            && let Ok(frame) = serde_json::from_str::<axp_proto::LogEventFrame>(json.trim())
        {
            out.extend_from_slice(&frame.data);
        }
    }
    out
}

/// Open a `dev-none` session with `proc.spawn` over `workspace` and return
/// `(session_id, cap_token)`. The caller must hold the `TempDir` alive.
async fn open_session(client: &reqwest::Client, base: &str, workspace: &str) -> (String, String) {
    let open = rpc(
        client,
        base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();
    (sid, token)
}

/// Open a session, start a short-lived job, poll it to a terminal state, and
/// return `(session_id, cap_token, job_id)`.  The caller must hold the `TempDir`
/// alive. The `cap_token` is the credential every authenticated call must
/// present.
async fn started_finished_job(
    client: &reqwest::Client,
    base: &str,
    workspace: &str,
) -> (String, String, String) {
    let (sid, token) = open_session(client, base, workspace).await;

    // job.start — `printf` for portability; `sh -c` is the engine's shell.
    let start = rpc(
        client,
        base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "command",
            "command": "printf 'alpha\\nbeta\\ngamma\\n'",
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    // Poll job.status until terminal.
    let mut became_terminal = false;
    for _ in 0..100 {
        let status_resp = rpc(
            client,
            base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        // `JobStatusResponse.status` is a `JobStatusProto` embedded via
        // internal tag: `{"status":"exited","code":0}` etc.
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            became_terminal = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        became_terminal,
        "job {jid} did not reach a terminal state within the polling timeout"
    );

    (sid, token, jid)
}

// ── Test 1: full happy-path flow ───────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_session_job_attach_status() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    // ── 1. session.open ────────────────────────────────────────────────────────
    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id must be a string");
    assert!(
        sid.starts_with("s_"),
        "session_id must start with s_, got: {sid}"
    );
    // Confirm the other response fields are present (wire-shape check).
    assert!(
        open["result"]["granted_tier"].is_string(),
        "granted_tier must be present: {open}"
    );
    assert!(
        open["result"]["cap_token"].is_string(),
        "cap_token must be present: {open}"
    );
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token must be a string");

    // ── 2. job.start ───────────────────────────────────────────────────────────
    // `JobStartRequest` flattens `JobPayload` via `#[serde(flatten)]`, so the
    // wire params are: `session_id`, `kind`, and the payload fields at the top
    // level (e.g. `command` for the `Command` variant).
    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "command",
            "command": "printf 'alpha\\nbeta\\ngamma\\n'",
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id must be a string");
    assert!(
        jid.starts_with("j_"),
        "job_id must start with j_, got: {jid}"
    );

    // ── 3. Poll job.status to terminal ─────────────────────────────────────────
    // `JobStatusResponse` has `{job_id, status: JobStatusProto, seq}`.
    // `JobStatusProto` is internally tagged: `{"status":"exited","code":0}`.
    // Terminal variants: see `TERMINAL_STATUSES`.
    let mut final_status_resp = serde_json::Value::Null;
    let mut became_terminal = false;
    for _ in 0..100 {
        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            became_terminal = true;
            final_status_resp = status_resp;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        became_terminal,
        "job {jid} did not reach a terminal state within the polling timeout"
    );
    // For a successful `printf` the exit code must be 0.
    let final_status = final_status_resp["result"]["status"]["status"]
        .as_str()
        .unwrap_or("");
    assert_eq!(
        final_status, "exited",
        "expected exited, got: {final_status_resp}"
    );
    let exit_code = final_status_resp["result"]["status"]["code"]
        .as_i64()
        .expect("code must be an integer");
    assert_eq!(exit_code, 0, "expected exit code 0, got: {exit_code}");

    // ── 4. GET /job/attach — finite SSE replay of a terminal job ───────────────
    // The job is already terminal so the SSE stream drains the log buffer and
    // closes.  `.text()` is therefore safe (will not block indefinitely).
    let attach_resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200, "attach must return 200");
    let ctype = attach_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ctype.contains("text/event-stream"),
        "content-type must be text/event-stream, got: {ctype}"
    );
    let body = attach_resp.text().await.expect("attach body text");
    assert!(
        body.contains("id:"),
        "SSE body must contain id: field: {body}"
    );
    assert!(
        body.contains("data:"),
        "SSE body must contain data: field: {body}"
    );
    // Decode frames and assert the real log payload is present.
    let log_bytes = collected_log_bytes(&body);
    let log_text = String::from_utf8_lossy(&log_bytes);
    assert!(
        log_text.contains("alpha"),
        "decoded log must contain 'alpha', got: {log_text:?} (raw body: {body})"
    );
    assert!(
        log_text.contains("beta"),
        "decoded log must contain 'beta', got: {log_text:?}"
    );
    assert!(
        log_text.contains("gamma"),
        "decoded log must contain 'gamma', got: {log_text:?}"
    );

    // ── 5. job.cancel on an already-finished job ───────────────────────────────
    // A finished job cancel must return `result` (no `error`); `ok` will be
    // `false` because the job is already terminal — that is the documented
    // behavior of `JobCancelResponse`.
    let cancel = rpc(
        &client,
        &base,
        "job.cancel",
        serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
    )
    .await;
    assert!(
        cancel.get("error").is_none(),
        "job.cancel on finished job must not return a JSON-RPC error: {cancel}"
    );
    // `result` must be present.
    assert!(
        cancel.get("result").is_some(),
        "job.cancel must return a result object: {cancel}"
    );
}

// ── Test 2: resume past end yields no frames ───────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn attach_resume_past_end_yields_no_frames() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let (sid, token, jid) = started_finished_job(&client, &base, workspace).await;

    // 2a. from_offset way past the end via query param.
    let resp_qp = client
        .get(format!(
            "{base}/job/attach?session_id={sid}&job_id={jid}&from_offset=1000000"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("GET /job/attach (from_offset)");
    assert_eq!(resp_qp.status(), 409);
    let json_qp: serde_json::Value = resp_qp.json().await.expect("json (from_offset)");
    assert_eq!(json_qp["error"]["data"]["details"]["reason"], "replay_gap");
    assert!(json_qp["error"]["data"]["details"]["earliest_seq"].is_u64());
    assert!(json_qp["error"]["data"]["details"]["latest_seq"].is_u64());

    // 2b. Same out-of-window offset via `Last-Event-ID` header (with from_offset=0
    //     so the header override is what triggers replay_gap).
    let resp_hdr = client
        .get(format!(
            "{base}/job/attach?session_id={sid}&job_id={jid}&from_offset=0"
        ))
        .bearer_auth(token)
        .header("last-event-id", "1000000")
        .send()
        .await
        .expect("GET /job/attach (Last-Event-ID)");
    assert_eq!(resp_hdr.status(), 409);
    let json_hdr: serde_json::Value = resp_hdr.json().await.expect("json (Last-Event-ID)");
    assert_eq!(json_hdr["error"]["data"]["details"]["reason"], "replay_gap");
    assert!(json_hdr["error"]["data"]["details"]["earliest_seq"].is_u64());
    assert!(json_hdr["error"]["data"]["details"]["latest_seq"].is_u64());
}

// ── Test: code-mode WASM component runs over HTTP without proc.spawn ──────────

#[cfg(feature = "codemode")]
#[tokio::test(flavor = "multi_thread")]
async fn code_payload_wasm_component_runs_over_http_without_proc_spawn() {
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_allow_code_jobs(true);
    let base = spawn_server_with(axp_transport::AppState::new().with_policy(policy)).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();

    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "code",
            "lang": "wasm-component",
            "code": noop_component_base64(),
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    for _ in 0..100 {
        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            assert_eq!(
                discriminant, "exited",
                "expected exited, got: {status_resp}"
            );
            let exit_code = status_resp["result"]["status"]["code"]
                .as_i64()
                .expect("code must be integer");
            assert_eq!(exit_code, 0, "expected exit code 0, got: {exit_code}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    panic!("code job {jid} did not reach a terminal state within the polling timeout");
}

// ── Test 3: unknown session → JSON-RPC UNAUTHORIZED (-32004) ──────────────────

#[tokio::test(flavor = "multi_thread")]
async fn unknown_session_index_returns_unauthorized() {
    let (base, _dir) = spawn_server().await;
    let client = reqwest::Client::new();

    // `axp.index` authenticates first. An unknown session is deliberately
    // indistinguishable from a bad token: both yield UNAUTHORIZED so an attacker
    // cannot learn whether the session id exists (no existence oracle).
    let resp = rpc(
        &client,
        &base,
        "axp.index",
        serde_json::json!({"session_id": "s_nope", "cap_token": "ct_whatever"}),
    )
    .await;

    // Must have an `error` field, not a `result`.
    assert!(
        resp.get("error").is_some(),
        "expected JSON-RPC error for unknown session, got: {resp}"
    );
    assert!(
        resp.get("result").is_none(),
        "must not have result when error is present: {resp}"
    );
    let code = resp["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        code,
        axp_transport::UNAUTHORIZED,
        "expected UNAUTHORIZED (-32004), got code: {code} in response: {resp}"
    );
}

// ── Test: capability invocation over HTTP runs and streams output ──────────────

#[tokio::test(flavor = "multi_thread")]
async fn capability_invocation_over_http_runs_and_streams() {
    let base = spawn_server_with(echo_cap_state()).await;
    let client = reqwest::Client::new();
    // The workspace directory must exist; echo doesn't use it, but session.open validates it.
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    // ── 1. session.open with tool:say_hi grant ─────────────────────────────────
    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:say_hi"],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();

    // ── 2. job.start — invoke the say_hi capability ────────────────────────────
    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "say_hi",
            "params": {},
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    // ── 3. Poll job.status until terminal ─────────────────────────────────────
    let mut became_terminal = false;
    for _ in 0..100 {
        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            became_terminal = true;
            // Assert the job exited successfully with code 0.
            assert_eq!(
                discriminant, "exited",
                "expected exited, got: {status_resp}"
            );
            let exit_code = status_resp["result"]["status"]["code"]
                .as_i64()
                .expect("code must be integer");
            assert_eq!(exit_code, 0, "expected exit code 0, got: {exit_code}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        became_terminal,
        "say_hi job {jid} did not reach a terminal state within the polling timeout"
    );

    // ── 4. GET /job/attach — finite SSE replay must contain "hi" ──────────────
    // Poll to terminal before attaching so the stream drains and closes (safe to call .text()).
    let attach_resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200, "attach must return 200");
    let ctype = attach_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ctype.contains("text/event-stream"),
        "content-type must be text/event-stream, got: {ctype}"
    );
    let body = attach_resp.text().await.expect("attach body text");
    let log_bytes = collected_log_bytes(&body);
    let log_text = String::from_utf8_lossy(&log_bytes);
    assert!(
        log_text.contains("hi"),
        "decoded log must contain 'hi', got: {log_text:?} (raw body: {body})"
    );

    let _dir = dir; // keep TempDir alive until end of test
}

// ── Test: MCP-mounted tool invocation uses bridge argv over HTTP ──────────────

#[tokio::test(flavor = "multi_thread")]
async fn mcp_tool_invocation_over_http_runs_with_narrow_tool_grant() {
    let base = spawn_server_with(
        mcp_tool_cap_state()
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:mcp_search"],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();

    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "mcp_search",
            "params": {"query": "rust && rm -rf /"},
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    let mut became_terminal = false;
    for _ in 0..100 {
        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            became_terminal = true;
            assert_eq!(
                discriminant, "exited",
                "expected exited, got: {status_resp}"
            );
            let exit_code = status_resp["result"]["status"]["code"]
                .as_i64()
                .expect("code must be integer");
            assert_eq!(exit_code, 0, "expected exit code 0, got: {exit_code}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        became_terminal,
        "MCP tool job {jid} did not reach a terminal state within the polling timeout"
    );

    let attach_resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200, "attach must return 200");
    let ctype = attach_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ctype.contains("text/event-stream"),
        "content-type must be text/event-stream, got: {ctype}"
    );
    let body = attach_resp.text().await.expect("attach body text");
    let log_bytes = collected_log_bytes(&body);
    let log_text = String::from_utf8_lossy(&log_bytes);
    assert!(
        log_text.contains("call"),
        "decoded log must contain the fixed bridge arg, got: {log_text:?} (raw body: {body})"
    );
    for expected in ["--provider", "mcp_docs", "--tool", "mcp_search", "--params"] {
        assert!(
            log_text.contains(expected),
            "decoded log must contain {expected:?}, got: {log_text:?} (raw body: {body})"
        );
    }
    assert!(
        log_text.contains(r#""query":"rust && rm -rf /""#),
        "decoded log must contain the request params, got: {log_text:?} (raw body: {body})"
    );
}

// ── Test: read_file capability reads a known file over HTTP ───────────────────

#[tokio::test(flavor = "multi_thread")]
async fn read_file_capability_reads_file_contents_over_http() {
    use std::io::Write as _;

    let base = spawn_server_with(read_file_cap_state()).await;
    let client = reqwest::Client::new();

    // Write a file with known contents inside a tempdir workspace.
    let dir = tempfile::tempdir().expect("tempdir");
    let file_path = dir.path().join("axp_read_file_test.txt");
    {
        let mut f = std::fs::File::create(&file_path).expect("create test file");
        f.write_all(b"Hello from read_file test")
            .expect("write test file");
    }
    let workspace = dir.path().to_str().expect("workspace path utf-8");
    let abs_path = file_path.to_str().expect("file path utf-8").to_owned();

    // ── 1. session.open with tool:read_file grant ─────────────────────────────
    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:read_file", "fs.read($workspace)"],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();

    // ── 2. job.start — invoke read_file with the path param ───────────────────
    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "read_file",
            "params": {"path": abs_path},
        }),
    )
    .await;
    assert!(
        start.get("error").is_none(),
        "job.start returned error: {start}"
    );
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    // ── 3. Poll job.status until terminal ────────────────────────────────────
    let mut became_terminal = false;
    for _ in 0..100 {
        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let discriminant = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&discriminant) {
            became_terminal = true;
            assert_eq!(
                discriminant, "exited",
                "expected exited, got: {status_resp}"
            );
            let exit_code = status_resp["result"]["status"]["code"]
                .as_i64()
                .expect("code must be integer");
            assert_eq!(exit_code, 0, "expected exit code 0, got: {exit_code}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        became_terminal,
        "read_file job {jid} did not reach a terminal state within the polling timeout"
    );

    // ── 4. GET /job/attach — SSE replay must contain the file contents ────────
    let attach_resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200, "attach must return 200");
    let body = attach_resp.text().await.expect("attach body text");
    let log_bytes = collected_log_bytes(&body);
    let log_text = String::from_utf8_lossy(&log_bytes);
    assert!(
        log_text.contains("Hello from read_file test"),
        "decoded log must contain file contents, got: {log_text:?} (raw body: {body})"
    );

    let _dir = dir; // keep TempDir alive until end of test
}

// ── Test: capability invocation without grant is denied (-32002) ───────────────

#[tokio::test(flavor = "multi_thread")]
async fn capability_invocation_without_grant_is_denied_over_http() {
    let base = spawn_server_with(echo_cap_state()).await;
    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    // session.open with NO capabilities granted.
    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token string")
        .to_owned();

    // job.start capability invocation — must be denied because tool:say_hi is not granted.
    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "say_hi",
            "params": {},
        }),
    )
    .await;

    // Must return a JSON-RPC error with DENIED code (-32002).
    assert!(
        start.get("error").is_some(),
        "expected JSON-RPC error for denied capability, got: {start}"
    );
    assert!(
        start.get("result").is_none(),
        "must not have result when error is present: {start}"
    );
    let code = start["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        code,
        axp_transport::DENIED,
        "expected DENIED (-32002), got code: {code} in response: {start}"
    );

    let _dir = dir; // keep TempDir alive until end of test
}

// ── Security: bad token at an authenticated endpoint → UNAUTHORIZED ────────────

#[tokio::test(flavor = "multi_thread")]
async fn index_with_wrong_cap_token_returns_unauthorized() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    // Open a real session (so the session id IS known), then present the correct
    // session id with a WRONG token. The gate must reject with UNAUTHORIZED —
    // identical to the unknown-session case — proving the token, not the
    // (guessable) session id, is the authority.
    let (sid, _token) = open_session(&client, &base, workspace).await;

    let resp = rpc(
        &client,
        &base,
        "axp.index",
        serde_json::json!({"session_id": sid, "cap_token": "ct_deadbeefdeadbeef"}),
    )
    .await;

    assert!(
        resp.get("error").is_some(),
        "expected JSON-RPC error for wrong token, got: {resp}"
    );
    let code = resp["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        code,
        axp_transport::UNAUTHORIZED,
        "wrong cap_token must yield UNAUTHORIZED, got code: {code} in: {resp}"
    );
}

fn assert_unauthorized_without_result(resp: &serde_json::Value, context: &str) {
    assert!(
        resp.get("error").is_some(),
        "expected JSON-RPC error for {context}, got: {resp}"
    );
    assert!(
        resp.get("result").is_none(),
        "must not have result when error is present for {context}: {resp}"
    );
    let code = resp["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        code,
        axp_transport::UNAUTHORIZED,
        "expected UNAUTHORIZED for {context}, got code: {code} in response: {resp}"
    );
}

// ── Security: closed session rejects job.status and job.cancel ───────────────

#[tokio::test(flavor = "multi_thread")]
async fn closed_session_rejects_job_status_and_cancel() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let (sid, token, jid) = started_finished_job(&client, &base, workspace).await;

    // Close the session, then verify the authenticated job methods reject
    // with UNAUTHORIZED.
    let close = rpc(
        &client,
        &base,
        "session.close",
        serde_json::json!({"session_id": sid, "cap_token": token}),
    )
    .await;
    assert!(
        close.get("error").is_none(),
        "session.close returned error: {close}"
    );
    assert_eq!(
        close["result"],
        serde_json::json!({"ok": true}),
        "session.close must succeed: {close}"
    );

    let status = rpc(
        &client,
        &base,
        "job.status",
        serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
    )
    .await;
    assert_unauthorized_without_result(&status, "job.status after session close");

    let cancel = rpc(
        &client,
        &base,
        "job.cancel",
        serde_json::json!({"session_id": sid, "cap_token": token, "job_id": jid}),
    )
    .await;
    assert_unauthorized_without_result(&cancel, "job.cancel after session close");
}

// ── Security: missing token field → INVALID_PARAMS (required-field deser fail) ─

#[tokio::test(flavor = "multi_thread")]
async fn index_without_cap_token_field_errors() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let (sid, _token) = open_session(&client, &base, workspace).await;

    // No `cap_token` field at all: `cap_token` is a required field, so the
    // request fails to deserialize before the gate runs → INVALID_PARAMS.
    let resp = rpc(
        &client,
        &base,
        "axp.index",
        serde_json::json!({"session_id": sid}),
    )
    .await;

    assert!(
        resp.get("error").is_some(),
        "expected JSON-RPC error for missing cap_token, got: {resp}"
    );
    let code = resp["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        code,
        axp_transport::INVALID_PARAMS,
        "missing cap_token must yield INVALID_PARAMS, got code: {code} in: {resp}"
    );
}

// ── Security: cross-session isolation — token is the authority boundary ────────

#[tokio::test(flavor = "multi_thread")]
async fn cross_session_token_is_the_authority_boundary() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    // Session A: open + start a job (poll to terminal).
    let (sid_a, token_a, jid_a) = started_finished_job(&client, &base, workspace).await;

    // Session B: a separate authenticated session.
    let (sid_b, token_b) = open_session(&client, &base, workspace).await;
    assert_ne!(
        token_a, token_b,
        "distinct sessions must have distinct tokens"
    );

    // 1. B asks about A's job using B's OWN (valid) session+token. B authenticates
    //    fine, but does not own A's job → NOT_FOUND (job ownership is enforced by
    //    the engine, independent of authentication).
    let cross = rpc(
        &client,
        &base,
        "job.status",
        serde_json::json!({"session_id": sid_b, "cap_token": token_b, "job_id": jid_a}),
    )
    .await;
    assert!(
        cross.get("result").is_none(),
        "B must not see A's job as a success: {cross}"
    );
    let cross_code = cross["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        cross_code,
        axp_transport::NOT_FOUND,
        "B querying A's job (with B's own token) must be NOT_FOUND, got: {cross}"
    );

    // 2. B tries to ACT AS A: A's session id + A's job, but B's WRONG token. The
    //    auth gate rejects this before ownership is even considered → UNAUTHORIZED.
    //    This proves the token — not the guessable session id — is the boundary.
    let impersonate = rpc(
        &client,
        &base,
        "job.status",
        serde_json::json!({"session_id": sid_a, "cap_token": token_b, "job_id": jid_a}),
    )
    .await;
    assert!(
        impersonate.get("result").is_none(),
        "B impersonating A must not succeed: {impersonate}"
    );
    let imp_code = impersonate["error"]["code"]
        .as_i64()
        .expect("error.code must be an integer");
    assert_eq!(
        imp_code,
        axp_transport::UNAUTHORIZED,
        "B's token cannot act as A's session, got: {impersonate}"
    );
}

// ── Security: attach with a wrong token must not stream logs ───────────────────

#[tokio::test(flavor = "multi_thread")]
async fn attach_with_wrong_cap_token_does_not_stream() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let (sid, _token, jid) = started_finished_job(&client, &base, workspace).await;

    // Valid session + valid job, but a WRONG cap_token in the query param: the
    // attach endpoint must reject before building the log stream — not a 200 SSE.
    let resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth("ct_wrong_token")
        .send()
        .await
        .expect("GET /job/attach (wrong token)");

    assert_ne!(
        resp.status(),
        200,
        "wrong cap_token must not yield a 200 log stream"
    );
    assert_eq!(
        resp.status(),
        401,
        "wrong cap_token must map to HTTP 401 Unauthorized"
    );
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        !ctype.contains("text/event-stream"),
        "wrong token must not open an SSE stream, got content-type: {ctype}"
    );
}

// ── Security: HTTP middleware, ServerPolicy gates, and graceful shutdown ───────

#[tokio::test(flavor = "multi_thread")]
async fn origin_header_is_rejected_with_403() {
    let (base, _dir) = spawn_server().await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/"))
        .header("origin", "https://evil.test")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "axp.index",
            "params": {}
        }))
        .send()
        .await
        .expect("POST with origin");
    assert_eq!(resp.status(), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn disallowed_host_header_is_rejected_with_403() {
    let (base, _dir) = spawn_server().await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/"))
        .header("host", "evil.test")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "axp.index",
            "params": {}
        }))
        .send()
        .await
        .expect("POST with evil host");
    assert_eq!(resp.status(), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_or_wrong_content_type_is_rejected_with_415() {
    let (base, _dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let raw_body = br#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#.to_vec();

    let missing = client
        .post(format!("{base}/"))
        .body(raw_body.clone())
        .send()
        .await
        .expect("POST without content-type");
    assert_eq!(missing.status(), 415);

    let wrong = client
        .post(format!("{base}/"))
        .header("content-type", "text/plain")
        .body(raw_body)
        .send()
        .await
        .expect("POST with text/plain");
    assert_eq!(wrong.status(), 415);
}

#[tokio::test(flavor = "multi_thread")]
async fn dev_none_is_rejected_when_disallowed_by_server_policy() {
    let policy = axp_transport::ServerPolicy::default().with_allow_dev_none(false);
    let base = spawn_server_with(axp_transport::AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");

    let resp = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    assert!(resp.get("result").is_none(), "expected error: {resp}");
    assert_eq!(resp["error"]["code"], axp_transport::DENIED);
}

#[tokio::test(flavor = "multi_thread")]
async fn allowed_workspace_roots_rejects_outside_and_allows_inside() {
    let root_dir = tempfile::tempdir().expect("root tempdir");
    let inside_dir = tempfile::tempdir_in(root_dir.path()).expect("inside tempdir");
    let outside_dir = tempfile::tempdir().expect("outside tempdir");

    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_workspace_roots([root_dir.path()])
        .expect("valid workspace root");
    let base = spawn_server_with(axp_transport::AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    let rejected = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": outside_dir.path().to_string_lossy() }],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    assert!(
        rejected.get("result").is_none(),
        "outside workspace must fail: {rejected}"
    );
    assert_eq!(rejected["error"]["code"], axp_transport::INVALID_PARAMS);

    let accepted = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": inside_dir.path().to_string_lossy() }],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    assert!(
        accepted.get("error").is_none(),
        "inside workspace must succeed: {accepted}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_token_gates_session_open() {
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_bootstrap_token("top-secret-bootstrap")
        .expect("valid token");
    let base = spawn_server_with(axp_transport::AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");

    let params = serde_json::json!({
        "protocol_version": "0.2.0",
        "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
        "sandbox_tier": "dev-none",
        "capabilities": [],
    });

    let missing = rpc(&client, &base, "session.open", params.clone()).await;
    assert_unauthorized_without_result(&missing, "session.open without bearer");

    let wrong: serde_json::Value = client
        .post(format!("{base}/"))
        .header("authorization", "Bearer wrong-token")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": params,
        }))
        .send()
        .await
        .expect("POST wrong bearer")
        .json()
        .await
        .expect("decode json");
    assert_unauthorized_without_result(&wrong, "session.open with wrong bearer");

    let valid: serde_json::Value = client
        .post(format!("{base}/"))
        .header("authorization", "Bearer top-secret-bootstrap")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": params,
        }))
        .send()
        .await
        .expect("POST valid bearer")
        .json()
        .await
        .expect("decode json");
    assert!(
        valid.get("error").is_none(),
        "valid bearer must open session: {valid}"
    );
    assert!(valid["result"]["session_id"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_with_shutdown_cancels_active_jobs_and_drains_sse() {
    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let state_view = state.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("local_addr"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        axp_transport::serve_with_shutdown(listener, state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_str().expect("workspace utf-8");
    let (sid, token) = open_session(&client, &base, workspace).await;

    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "command",
            "command": "sleep 30",
        }),
    )
    .await;
    assert!(start.get("error").is_none(), "job.start failed: {start}");
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_owned();

    let attach_resp = client
        .get(format!("{base}/job/attach?session_id={sid}&job_id={jid}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200);
    let attach_task = tokio::spawn(async move { attach_resp.text().await });

    let _ = shutdown_tx.send(());

    let _sse_body = tokio::time::timeout(Duration::from_secs(5), attach_task)
        .await
        .expect("SSE drain timeout")
        .expect("attach task join")
        .expect("SSE response body");

    let server_res = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server shutdown timeout")
        .expect("server task join");
    assert!(server_res.is_ok(), "server returned error: {server_res:?}");

    let handle = state_view
        .engine
        .jobs()
        .get(&axp_proto::JobId(jid))
        .expect("job handle must exist");
    let mut final_status = None;
    for _ in 0..200 {
        let status = handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .clone();
        if status.is_terminal() {
            final_status = Some(status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        final_status,
        Some(axp_core::JobStatus::Killed),
        "active job must be killed on shutdown"
    );
}

// ── Test: HTTP /artifacts data plane ──────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn http_artifacts_put_get_range_and_auth() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");
    let (sid, token) = open_session(&client, &base, workspace).await;

    let payload = b"0123456789abcdef".to_vec();

    // Missing auth headers -> 401.
    let unauth_put = client
        .put(format!("{base}/artifacts"))
        .body(payload.clone())
        .send()
        .await
        .expect("unauth PUT /artifacts");
    assert_eq!(unauth_put.status(), 401);

    // Wrong bearer token -> 401.
    let wrong_put = client
        .put(format!("{base}/artifacts"))
        .header("authorization", "Bearer wrong-token")
        .header("x-axp-session-id", &sid)
        .body(payload.clone())
        .send()
        .await
        .expect("wrong token PUT /artifacts");
    assert_eq!(wrong_put.status(), 401);

    // Valid PUT -> 201 Created + ArtifactMeta JSON.
    let put_resp = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", &sid)
        .header("content-type", "application/octet-stream")
        .body(payload.clone())
        .send()
        .await
        .expect("PUT /artifacts");
    assert_eq!(put_resp.status(), 201);
    let meta: axp_core::ArtifactMeta = put_resp.json().await.expect("ArtifactMeta JSON");
    assert_eq!(meta.media_type, "application/octet-stream");
    assert_eq!(meta.byte_len, payload.len() as u64);
    assert_eq!(meta.id.len(), 64);

    // Unauthorized GET -> 401.
    let unauth_get = client
        .get(format!("{base}/artifacts/{}", meta.id))
        .send()
        .await
        .expect("unauth GET /artifacts");
    assert_eq!(unauth_get.status(), 401);

    // Full GET -> 200 OK with ETag + Content-Type + full bytes.
    let get_resp = client
        .get(format!("{base}/artifacts/{}", meta.id))
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", &sid)
        .send()
        .await
        .expect("GET /artifacts");
    assert_eq!(get_resp.status(), 200);
    assert_eq!(
        get_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        get_resp.headers().get("etag").and_then(|v| v.to_str().ok()),
        Some(format!("\"{}\"", meta.id).as_str())
    );
    assert_eq!(
        get_resp.bytes().await.expect("full bytes").as_ref(),
        payload.as_slice()
    );

    // Range GET -> 206 Partial Content with slice + Content-Range + ETag + Content-Type.
    let range_resp = client
        .get(format!("{base}/artifacts/{}", meta.id))
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", &sid)
        .header("range", "bytes=2-5")
        .send()
        .await
        .expect("Range GET /artifacts");
    assert_eq!(range_resp.status(), 206);
    assert_eq!(
        range_resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some("bytes 2-5/16")
    );
    assert_eq!(
        range_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        range_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok()),
        Some(format!("\"{}\"", meta.id).as_str())
    );
    assert_eq!(
        range_resp.bytes().await.expect("slice bytes").as_ref(),
        b"2345"
    );

    // Invalid Range -> 416 Range Not Satisfiable.
    for bad_range in ["bytes=100-200", "bytes=5-2", "bytes=bad"] {
        let bad_resp = client
            .get(format!("{base}/artifacts/{}", meta.id))
            .header("authorization", format!("Bearer {token}"))
            .header("x-axp-session-id", &sid)
            .header("range", bad_range)
            .send()
            .await
            .expect("invalid Range GET /artifacts");
        assert_eq!(
            bad_resp.status(),
            416,
            "expected 416 for range {bad_range:?}"
        );
    }
}

// ── Test: idempotent job.start over HTTP ─────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn idempotent_job_start_over_http_deduplicates() {
    let (base, dir) = spawn_server().await;
    let client = reqwest::Client::new();
    let workspace = dir.path().to_str().expect("workspace path utf-8");
    let (sid, token) = open_session(&client, &base, workspace).await;

    let params = serde_json::json!({
        "session_id": sid,
        "cap_token": token,
        "kind": "command",
        "command": "echo once",
        "idempotency_key": "http-idem-1",
    });

    let first = rpc(&client, &base, "job.start", params.clone()).await;
    assert!(first.get("error").is_none(), "first start failed: {first}");
    let jid1 = first["result"]["job_id"].as_str().expect("job_id 1");

    let second = rpc(&client, &base, "job.start", params).await;
    assert!(
        second.get("error").is_none(),
        "second start failed: {second}"
    );
    let jid2 = second["result"]["job_id"].as_str().expect("job_id 2");

    assert_eq!(jid1, jid2);
}

// ── Test: structured SSE attach, job.respond, and revision conflict over HTTP ─

fn find_sse_event_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2));
    let crlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4));
    match (lf, crlf) {
        (Some((p1, l1)), Some((p2, l2))) => {
            if p1 <= p2 {
                Some((p1, l1))
            } else {
                Some((p2, l2))
            }
        }
        (a, b) => a.or(b),
    }
}

fn decode_sse_structured_block(block: &[u8]) -> Option<axp_proto::JobEventFrame> {
    let text = String::from_utf8_lossy(block);
    let mut data_lines = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    let joined = data_lines.join("\n");
    Some(
        serde_json::from_str::<axp_proto::JobEventFrame>(&joined)
            .expect("valid JobEventFrame JSON"),
    )
}

async fn next_sse_structured_frame(
    resp: &mut reqwest::Response,
    buf: &mut Vec<u8>,
) -> Option<axp_proto::JobEventFrame> {
    loop {
        if let Some((pos, sep_len)) = find_sse_event_boundary(buf) {
            let block = buf.drain(..pos + sep_len).collect::<Vec<u8>>();
            if let Some(frame) = decode_sse_structured_block(&block) {
                return Some(frame);
            }
            continue;
        }
        match resp.chunk().await.expect("SSE chunk") {
            Some(chunk) => buf.extend_from_slice(&chunk),
            None => {
                if buf.is_empty() {
                    return None;
                }
                let tail = std::mem::take(buf);
                return decode_sse_structured_block(&tail);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn structured_attach_and_job_respond_over_http() {
    let provider = axp_core::InProcessProvider::builder("sim")
        .capability(
            "hitl_step",
            "Emit progress, artifact, and approval over structured HTTP stream",
            "hitl_step(): object",
            serde_json::json!({ "type": "object" }),
            |_params, ctx| {
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter wired");
                    emitter.emit_progress(50.0, "halfway", None);
                    let meta = emitter
                        .emit_artifact("text/plain", axum::body::Bytes::from_static(b"artifact-ok"))
                        .expect("emit artifact");
                    let approval = emitter
                        .request_approval("Commit result", "Writes revision rev_http", None)
                        .await?;
                    assert_eq!(approval.decision, axp_proto::ApprovalDecision::Approve);
                    Ok(axp_core::InProcessOutput::default()
                        .with_result(serde_json::json!({ "artifact_id": meta.id }))
                        .with_revision("rev_http")
                        .with_undo_token("undo_http"))
                })
            },
        )
        .build()
        .expect("valid in-process provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let state = axp_transport::AppState::with_registry(registry)
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let sessions = state.sessions.clone();
    let base = spawn_server_with(state).await;

    let client = reqwest::Client::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_str().expect("workspace path utf-8");

    let open = rpc(
        &client,
        &base,
        "session.open",
        serde_json::json!({
            "protocol_version": "0.2.0",
            "resources": [{ "kind": "workspace", "id": workspace }],
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:hitl_step", "artifact.read(*)"],
        }),
    )
    .await;
    assert!(open.get("error").is_none(), "session.open failed: {open}");
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();
    sessions
        .get(&axp_proto::SessionId(sid.clone()))
        .expect("session exists")
        .write()
        .unwrap_or_else(|p| p.into_inner())
        .set_allow_in_process_providers(true);

    let start = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "hitl_step",
            "params": {},
        }),
    )
    .await;
    assert!(start.get("error").is_none(), "job.start failed: {start}");
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();

    let mut sse_resp = client
        .get(format!(
            "{base}/job/attach?session_id={sid}&job_id={jid}&format=structured"
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("GET /job/attach?format=structured");
    assert_eq!(sse_resp.status(), 200);
    let mut sse_buf = Vec::new();

    let f1 = tokio::time::timeout(
        Duration::from_secs(2),
        next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
    )
    .await
    .expect("progress timeout")
    .expect("progress frame");
    assert!(matches!(
        f1,
        axp_proto::JobEventFrame::Progress { seq: 1, .. }
    ));

    let f2 = tokio::time::timeout(
        Duration::from_secs(2),
        next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
    )
    .await
    .expect("artifact timeout")
    .expect("artifact frame");
    let artifact_id = match f2 {
        axp_proto::JobEventFrame::Artifact {
            seq: 2,
            artifact_id,
            ..
        } => artifact_id,
        other => panic!("expected Artifact frame, got {other:?}"),
    };

    // Fetch emitted artifact over HTTP GET /artifacts/{id}.
    let art_get = client
        .get(format!("{base}/artifacts/{artifact_id}"))
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", &sid)
        .send()
        .await
        .expect("GET emitted artifact");
    assert_eq!(art_get.status(), 200);
    assert_eq!(
        art_get.bytes().await.expect("artifact bytes").as_ref(),
        b"artifact-ok"
    );

    let f3 = tokio::time::timeout(
        Duration::from_secs(2),
        next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
    )
    .await
    .expect("awaiting timeout")
    .expect("awaiting frame");
    let approval_id = match f3 {
        axp_proto::JobEventFrame::AwaitingApproval {
            seq: 3,
            approval_id,
            ..
        } => approval_id,
        other => panic!("expected AwaitingApproval frame, got {other:?}"),
    };

    let respond = rpc(
        &client,
        &base,
        "job.respond",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "job_id": jid,
            "approval_id": approval_id,
            "decision": "approve",
        }),
    )
    .await;
    assert!(
        respond.get("error").is_none(),
        "job.respond failed: {respond}"
    );
    assert_eq!(respond["result"]["ok"], true);

    let f4 = tokio::time::timeout(
        Duration::from_secs(2),
        next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
    )
    .await
    .expect("result timeout")
    .expect("result frame");
    assert!(matches!(
        &f4,
        axp_proto::JobEventFrame::Result {
            seq: 4,
            revision: Some(rev),
            undo_token: Some(undo),
            ..
        } if rev == "rev_http" && undo == "undo_http"
    ));

    let f5 = tokio::time::timeout(
        Duration::from_secs(2),
        next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
    )
    .await
    .expect("terminal timeout")
    .expect("terminal frame");
    assert!(matches!(
        f5,
        axp_proto::JobEventFrame::Terminal {
            seq: 5,
            status: axp_proto::JobStatusProto::Exited { code: 0 },
            ..
        }
    ));
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            next_sse_structured_frame(&mut sse_resp, &mut sse_buf),
        )
        .await
        .expect("eof timeout")
        .is_none()
    );

    // Check revision conflict over HTTP maps to CONFLICT (-32005).
    let conflict = rpc(
        &client,
        &base,
        "job.start",
        serde_json::json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "capability",
            "name": "hitl_step",
            "params": {},
            "expected_revision": "stale_rev",
        }),
    )
    .await;
    assert_eq!(conflict["error"]["code"], axp_transport::CONFLICT);
}
