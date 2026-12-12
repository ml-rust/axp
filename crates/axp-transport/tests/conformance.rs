#![allow(deprecated)]
//! Black-box conformance test matrix for [`AxpRuntime`] and `axp-transport`.
//!
//! Exercises the embedded runtime and HTTP/SSE/MCP/artifacts wire surface across:
//! - zero existence oracle guarantees across auth, jobs, capabilities, and artifacts,
//! - lossless `Last-Event-ID + 1` reconnect on legacy log and structured streams,
//! - job-level capability attenuation and widening rejection,
//! - `session.delegate` attenuation, TTL capping, and recursive revocation,
//! - human-in-the-loop `AwaitingApproval` resolution (`approve` and `reject`),
//! - `session.close` cancellation of active jobs and immediate token revocation.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axp_core::{
    ArtifactMeta, AuditEventKind, AxpRuntime, CapabilitySet, Error as CoreError, InProcessOutput,
    InProcessProvider, JobStatus, ProviderRegistry, RuntimeCapability, SessionOptions,
};
use axp_proto::{
    ApprovalDecision, Capability, EnforcementTier, JobEventFrame, JobId, JobPayload,
    JobStartRequest, JobStatusProto, LogEventFrame, SessionAuditEventKind, SessionAuditResponse,
    SessionId,
};
use axp_transport::{AppState, DENIED, NOT_FOUND, UNAUTHORIZED, serve};
use axum::body::Bytes;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

const TERMINAL_STATUSES: [&str; 3] = ["exited", "killed", "failed"];

// ── Shared helpers ─────────────────────────────────────────────────────────────

async fn spawn_server_with(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{addr}")
}

async fn rpc(client: &Client, base: &str, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    client
        .post(format!("{base}/"))
        .timeout(Duration::from_secs(10))
        .json(&body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("rpc POST `{method}` to {base}: {e}"))
        .json::<Value>()
        .await
        .unwrap_or_else(|e| panic!("rpc JSON decode `{method}` from {base}: {e}"))
}

async fn post_mcp(
    client: &Client,
    base: &str,
    sid: &str,
    token: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let resp = client
        .post(format!("{base}/mcp"))
        .header("host", "localhost")
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", sid)
        .json(&payload)
        .send()
        .await
        .expect("POST /mcp");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("MCP response bytes");
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("MCP JSON decode")
    };
    (status, json)
}

async fn wait_for_terminal_http(
    client: &Client,
    base: &str,
    sid: &str,
    token: &str,
    jid: &str,
) -> Value {
    for _ in 0..200 {
        let status_resp = rpc(
            client,
            base,
            "job.status",
            json!({
                "session_id": sid,
                "cap_token": token,
                "job_id": jid,
            }),
        )
        .await;
        assert!(
            status_resp.get("error").is_none(),
            "job.status returned error: {status_resp}"
        );
        let disc = status_resp["result"]["status"]["status"]
            .as_str()
            .unwrap_or("");
        if TERMINAL_STATUSES.contains(&disc) {
            return status_resp;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("job {jid} did not reach terminal state within timeout");
}

async fn wait_for_terminal_handle(handle: &Arc<std::sync::RwLock<axp_core::Job>>) -> JobStatus {
    for _ in 0..200 {
        let status = handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .clone();
        if status.is_terminal() {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let jid = handle.read().unwrap_or_else(|p| p.into_inner()).id.clone();
    panic!("job {jid:?} did not reach terminal state within timeout");
}

async fn wait_for_terminal_runtime(runtime: &AxpRuntime, jid: &JobId) -> JobStatus {
    let handle = runtime.jobs().get(jid).expect("job handle exists");
    wait_for_terminal_handle(&handle).await
}

fn assert_masked_error_eq(
    left: &Value,
    left_needle: &str,
    right: &Value,
    right_needle: &str,
    placeholder: &str,
    context: &str,
) {
    let left_msg = left["error"]["message"]
        .as_str()
        .expect("error message")
        .replace(left_needle, placeholder);
    let right_msg = right["error"]["message"]
        .as_str()
        .expect("error message")
        .replace(right_needle, placeholder);
    assert_eq!(left_msg, right_msg, "{context}");
}

#[allow(clippy::too_many_arguments)]
async fn assert_http_surfaces_unauthorized(
    client: &Client,
    base: &str,
    sid: &str,
    tok: &str,
    artifact_id: &str,
    job_id: &str,
    expected_body: Option<&Value>,
    label: &str,
) {
    let (mcp_status, mcp_body) = post_mcp(
        client,
        base,
        sid,
        tok,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        }),
    )
    .await;
    assert_eq!(mcp_status, StatusCode::UNAUTHORIZED, "{label} /mcp");
    if let Some(expected) = expected_body {
        assert_eq!(&mcp_body, expected, "{label} /mcp body");
    }

    let put_resp = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {tok}"))
        .header("x-axp-session-id", sid)
        .body(b"probe".to_vec())
        .send()
        .await
        .expect("PUT /artifacts");
    assert_eq!(
        put_resp.status(),
        StatusCode::UNAUTHORIZED,
        "{label} PUT /artifacts"
    );
    if let Some(expected) = expected_body {
        let put_json: Value = put_resp.json().await.expect("PUT /artifacts error json");
        assert_eq!(&put_json, expected, "{label} PUT /artifacts body");
    }

    let get_resp = client
        .get(format!("{base}/artifacts/{artifact_id}"))
        .header("authorization", format!("Bearer {tok}"))
        .header("x-axp-session-id", sid)
        .send()
        .await
        .expect("GET /artifacts");
    assert_eq!(
        get_resp.status(),
        StatusCode::UNAUTHORIZED,
        "{label} GET /artifacts"
    );
    if let Some(expected) = expected_body {
        let get_json: Value = get_resp.json().await.expect("GET /artifacts error json");
        assert_eq!(&get_json, expected, "{label} GET /artifacts body");
    }

    let attach_resp = client
        .get(format!(
            "{base}/job/attach?session_id={sid}&job_id={job_id}"
        ))
        .header("authorization", format!("Bearer {tok}"))
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(
        attach_resp.status(),
        StatusCode::UNAUTHORIZED,
        "{label} GET /job/attach"
    );
    if let Some(expected) = expected_body {
        let attach_json: Value = attach_resp
            .json()
            .await
            .expect("GET /job/attach error json");
        assert_eq!(&attach_json, expected, "{label} GET /job/attach body");
    }
}

// ── SSE parsing helpers ────────────────────────────────────────────────────────

struct ParsedSseBlock {
    id: Option<u64>,
    data: String,
}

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

fn parse_sse_block(block: &[u8]) -> Option<ParsedSseBlock> {
    let text = String::from_utf8_lossy(block);
    let mut event_id = None;
    let mut data_lines = Vec::new();

    for line in text.lines() {
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("id:") {
            event_id = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }

    if data_lines.is_empty() {
        return None;
    }

    Some(ParsedSseBlock {
        id: event_id,
        data: data_lines.join("\n"),
    })
}

async fn next_sse_block(resp: &mut reqwest::Response, buf: &mut Vec<u8>) -> Option<ParsedSseBlock> {
    loop {
        if let Some((pos, sep_len)) = find_sse_event_boundary(buf) {
            let block = buf.drain(..pos + sep_len).collect::<Vec<u8>>();
            if let Some(parsed) = parse_sse_block(&block) {
                return Some(parsed);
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
                return parse_sse_block(&tail);
            }
        }
    }
}

async fn next_sse_log_frame(
    resp: &mut reqwest::Response,
    buf: &mut Vec<u8>,
) -> Option<(Option<u64>, LogEventFrame)> {
    let block = next_sse_block(resp, buf).await?;
    let frame = serde_json::from_str::<LogEventFrame>(&block.data).expect("valid LogEventFrame");
    Some((block.id, frame))
}

async fn next_sse_structured_frame(
    resp: &mut reqwest::Response,
    buf: &mut Vec<u8>,
) -> Option<(Option<u64>, JobEventFrame)> {
    let block = next_sse_block(resp, buf).await?;
    let frame = serde_json::from_str::<JobEventFrame>(&block.data).expect("valid JobEventFrame");
    Some((block.id, frame))
}

// ── Test 1: Zero existence oracle ──────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn zero_existence_oracle_across_runtime_and_http() {
    let provider = InProcessProvider::builder("conformance")
        .capability(
            "granted_tool",
            "Execute a permitted tool invocation for conformance testing",
            "granted_tool(): object",
            json!({"type": "object", "additionalProperties": false}),
            |_params, _ctx| {
                Box::pin(
                    async move { Ok(InProcessOutput::default().with_result(json!({"ok": true}))) },
                )
            },
        )
        .capability(
            "ungranted_tool",
            "Registered tool intentionally omitted from session grants",
            "ungranted_tool(): object",
            json!({"type": "object", "additionalProperties": false}),
            |_params, _ctx| {
                Box::pin(
                    async move { Ok(InProcessOutput::default().with_result(json!({"ok": true}))) },
                )
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");

    let runtime = AxpRuntime::with_registry(registry);
    runtime
        .state()
        .set("state://existing/item", "application/json", json!({"v": 1}));

    let dir = tempfile::tempdir().expect("tempdir");
    let (sid_a, tok_a) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("granted_tool".into()),
                RuntimeCapability::ProcSpawn,
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open session A");
    let (sid_b, tok_b) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("granted_tool".into()),
                RuntimeCapability::ProcSpawn,
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open session B");

    let (closed_sid, closed_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::Tool("granted_tool".into())]),
            SessionOptions::default(),
        )
        .expect("open session to close");
    runtime.close_session(&closed_sid).expect("close session");

    let (expired_sid, _, expired_tok) = runtime
        .delegate_session(
            &sid_a,
            &[Capability("tool:granted_tool".into())],
            Some(0),
            None,
        )
        .expect("delegate ttl=0 session");

    let state = AppState::with_runtime(runtime.clone()).with_policy(
        axp_transport::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_enforce_artifact_read_grant(false),
    );
    let base = spawn_server_with(state).await;
    let client = Client::new();

    // Create a real job and real artifact owned by session A so auth checks are
    // proven to precede job/artifact existence checks.
    let start_a = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": sid_a.0,
            "cap_token": tok_a.expose(),
            "kind": "command",
            "command": "echo session-a",
        }),
    )
    .await;
    assert!(start_a.get("error").is_none(), "job.start A: {start_a}");
    let jid_a = start_a["result"]["job_id"]
        .as_str()
        .expect("job_id A")
        .to_owned();
    wait_for_terminal_http(&client, &base, &sid_a.0, tok_a.expose(), &jid_a).await;

    let art_put = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {}", tok_a.expose()))
        .header("x-axp-session-id", &sid_a.0)
        .header("content-type", "application/octet-stream")
        .body(b"oracle-artifact".to_vec())
        .send()
        .await
        .expect("PUT /artifacts");
    assert_eq!(art_put.status(), StatusCode::CREATED);
    let art_meta: ArtifactMeta = art_put.json().await.expect("ArtifactMeta");

    // 1A. Unknown session vs wrong token vs closed session vs expired session.
    let auth_cases = [
        ("unknown_session", "s_nonexistent", "ct_wrong"),
        ("wrong_token", sid_a.as_str(), "ct_wrong"),
        ("closed_session", closed_sid.as_str(), closed_tok.expose()),
        (
            "expired_session",
            expired_sid.as_str(),
            expired_tok.expose(),
        ),
    ];
    let expected_rpc_error = json!({
        "code": UNAUTHORIZED,
        "message": "unauthorized",
        "data": { "kind": "unauthorized", "retryable": false },
    });
    let expected_http_error = json!({
        "error": {
            "code": UNAUTHORIZED,
            "message": "unauthorized",
            "data": { "kind": "unauthorized", "retryable": false },
        }
    });

    for (label, sid, tok) in auth_cases {
        let rpc_probes = [
            (
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "kind": "command",
                    "command": "echo nope",
                }),
            ),
            (
                "job.cancel",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "job_id": jid_a,
                }),
            ),
            (
                "job.respond",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "job_id": jid_a,
                    "approval_id": "apr_1",
                    "decision": "approve",
                }),
            ),
            (
                "session.delegate",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "capabilities": [],
                }),
            ),
            (
                "state.list",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                }),
            ),
            (
                "state.read",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "uri": "state://existing/item",
                }),
            ),
        ];

        for (method, params) in rpc_probes {
            let resp = rpc(&client, &base, method, params).await;
            assert!(
                resp.get("result").is_none(),
                "{label} {method} must not return result: {resp}"
            );
            assert_eq!(
                resp["error"], expected_rpc_error,
                "{label} {method} must return identical UNAUTHORIZED error"
            );
        }

        assert_http_surfaces_unauthorized(
            &client,
            &base,
            sid,
            tok,
            &art_meta.id,
            &jid_a,
            Some(&expected_http_error),
            label,
        )
        .await;
    }

    // 1B. Cross-session job_id vs nonexistent job_id.
    let foreign_jid = JobId(jid_a.clone());
    let missing_jid = JobId("j_nonexistent".to_owned());

    // Runtime parity: both return JobNotFound.
    assert!(matches!(
        runtime.job_status(&sid_b, &foreign_jid),
        Err(CoreError::JobNotFound(ref id)) if id == &foreign_jid
    ));
    assert!(matches!(
        runtime.job_status(&sid_b, &missing_jid),
        Err(CoreError::JobNotFound(ref id)) if id == &missing_jid
    ));
    assert!(matches!(
        runtime.cancel_job(&sid_b, &foreign_jid),
        Err(CoreError::JobNotFound(ref id)) if id == &foreign_jid
    ));
    assert!(matches!(
        runtime.cancel_job(&sid_b, &missing_jid),
        Err(CoreError::JobNotFound(ref id)) if id == &missing_jid
    ));
    assert!(matches!(
        runtime.respond_approval(&sid_b, &foreign_jid, "apr_1", ApprovalDecision::Approve, None),
        Err(CoreError::JobNotFound(ref id)) if id == &foreign_jid
    ));
    assert!(matches!(
        runtime.respond_approval(&sid_b, &missing_jid, "apr_1", ApprovalDecision::Approve, None),
        Err(CoreError::JobNotFound(ref id)) if id == &missing_jid
    ));
    assert!(matches!(
        runtime.attach_job(&sid_b, &foreign_jid, 0),
        Err(CoreError::JobNotFound(ref id)) if id == &foreign_jid
    ));
    assert!(matches!(
        runtime.attach_job(&sid_b, &missing_jid, 0),
        Err(CoreError::JobNotFound(ref id)) if id == &missing_jid
    ));
    assert!(matches!(
        runtime.attach_job_events(&sid_b, &foreign_jid, 0),
        Err(CoreError::JobNotFound(ref id)) if id == &foreign_jid
    ));
    assert!(matches!(
        runtime.attach_job_events(&sid_b, &missing_jid, 0),
        Err(CoreError::JobNotFound(ref id)) if id == &missing_jid
    ));

    // HTTP parity across job.status, job.cancel, job.respond, and /job/attach.
    let job_rpc_cases = [
        ("job.status", json!({})),
        ("job.cancel", json!({})),
        (
            "job.respond",
            json!({"approval_id": "apr_1", "decision": "approve"}),
        ),
    ];
    for (method, extra) in job_rpc_cases {
        let mut p_foreign = json!({
            "session_id": sid_b.0,
            "cap_token": tok_b.expose(),
            "job_id": jid_a,
        });
        let mut p_missing = json!({
            "session_id": sid_b.0,
            "cap_token": tok_b.expose(),
            "job_id": "j_nonexistent",
        });
        for dst_val in [&mut p_foreign, &mut p_missing] {
            if let (Some(dst), Some(src)) = (dst_val.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }

        let r_foreign = rpc(&client, &base, method, p_foreign).await;
        let r_missing = rpc(&client, &base, method, p_missing).await;
        assert_eq!(r_foreign["error"]["code"], NOT_FOUND, "{method} foreign");
        assert_eq!(r_missing["error"]["code"], NOT_FOUND, "{method} missing");
        assert_masked_error_eq(
            &r_foreign,
            &jid_a,
            &r_missing,
            "j_nonexistent",
            "<JOB>",
            &format!("{method} message must not reveal cross-session job existence"),
        );
    }

    for suffix in ["", "&format=structured"] {
        let a_foreign = client
            .get(format!(
                "{base}/job/attach?session_id={}&job_id={jid_a}{suffix}",
                sid_b.0
            ))
            .header("authorization", format!("Bearer {}", tok_b.expose()))
            .send()
            .await
            .expect("attach foreign");
        let a_missing = client
            .get(format!(
                "{base}/job/attach?session_id={}&job_id=j_nonexistent{suffix}",
                sid_b.0
            ))
            .header("authorization", format!("Bearer {}", tok_b.expose()))
            .send()
            .await
            .expect("attach missing");
        assert_eq!(a_foreign.status(), StatusCode::NOT_FOUND);
        assert_eq!(a_missing.status(), StatusCode::NOT_FOUND);
        let j_foreign: Value = a_foreign.json().await.expect("foreign attach json");
        let j_missing: Value = a_missing.json().await.expect("missing attach json");
        assert_eq!(j_foreign["error"]["code"], NOT_FOUND);
        assert_eq!(j_missing["error"]["code"], NOT_FOUND);
        assert_masked_error_eq(
            &j_foreign,
            &jid_a,
            &j_missing,
            "j_nonexistent",
            "<JOB>",
            "GET /job/attach error message",
        );
    }

    // 1C. Ungranted existing capability vs unknown capability.
    assert!(matches!(
        runtime.describe(&sid_a, "ungranted_tool"),
        Err(CoreError::CapabilityNotFound { ref name }) if name == "ungranted_tool"
    ));
    assert!(matches!(
        runtime.describe(&sid_a, "unknown_tool"),
        Err(CoreError::CapabilityNotFound { ref name }) if name == "unknown_tool"
    ));

    let desc_ungranted = rpc(
        &client,
        &base,
        "axp.describe",
        json!({"session_id": sid_a.0, "cap_token": tok_a.expose(), "name": "ungranted_tool"}),
    )
    .await;
    let desc_unknown = rpc(
        &client,
        &base,
        "axp.describe",
        json!({"session_id": sid_a.0, "cap_token": tok_a.expose(), "name": "unknown_tool"}),
    )
    .await;
    assert_eq!(desc_ungranted["error"]["code"], NOT_FOUND);
    assert_eq!(desc_unknown["error"]["code"], NOT_FOUND);
    assert_masked_error_eq(
        &desc_ungranted,
        "ungranted_tool",
        &desc_unknown,
        "unknown_tool",
        "<CAP>",
        "axp.describe error message",
    );

    for cap_name in ["ungranted_tool", "unknown_tool"] {
        let rt_err = runtime
            .start_job(&JobStartRequest {
                session_id: sid_a.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: cap_name.to_owned(),
                    params: json!({}),
                },
                cwd: None,
                capabilities: Vec::new(),
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
                wait_ms: None,
            })
            .await
            .expect_err("ungranted/unknown tool must fail");
        assert!(matches!(
            rt_err,
            CoreError::CapabilityDenied { ref required } if required == &format!("tool:{cap_name}")
        ));
    }

    let start_ungranted = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": sid_a.0,
            "cap_token": tok_a.expose(),
            "kind": "capability",
            "name": "ungranted_tool",
            "params": {},
        }),
    )
    .await;
    let start_unknown = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": sid_a.0,
            "cap_token": tok_a.expose(),
            "kind": "capability",
            "name": "unknown_tool",
            "params": {},
        }),
    )
    .await;
    assert_eq!(start_ungranted["error"]["code"], DENIED);
    assert_eq!(start_unknown["error"]["code"], DENIED);
    assert_masked_error_eq(
        &start_ungranted,
        "ungranted_tool",
        &start_unknown,
        "unknown_tool",
        "<CAP>",
        "job.start error message",
    );

    let (mcp_ungranted_status, mcp_ungranted) = post_mcp(
        &client,
        &base,
        &sid_a.0,
        tok_a.expose(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "ungranted_tool", "arguments": {}},
        }),
    )
    .await;
    let (mcp_unknown_status, mcp_unknown) = post_mcp(
        &client,
        &base,
        &sid_a.0,
        tok_a.expose(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "unknown_tool", "arguments": {}},
        }),
    )
    .await;
    assert_eq!(mcp_ungranted_status, StatusCode::OK);
    assert_eq!(mcp_unknown_status, StatusCode::OK);
    assert_eq!(mcp_ungranted["error"]["code"], DENIED);
    assert_eq!(mcp_unknown["error"]["code"], DENIED);
    assert_masked_error_eq(
        &mcp_ungranted,
        "ungranted_tool",
        &mcp_unknown,
        "unknown_tool",
        "<CAP>",
        "tools/call error message",
    );

    // 1D. Unknown /artifacts/{id}: 404 when authenticated, 401 when unauthenticated.
    let unknown_art_id = "0".repeat(64);
    let unauth_unknown_art = client
        .get(format!("{base}/artifacts/{unknown_art_id}"))
        .send()
        .await
        .expect("unauthenticated GET unknown artifact");
    assert_eq!(unauth_unknown_art.status(), StatusCode::UNAUTHORIZED);

    let auth_unknown_art = client
        .get(format!("{base}/artifacts/{unknown_art_id}"))
        .header("authorization", format!("Bearer {}", tok_a.expose()))
        .header("x-axp-session-id", &sid_a.0)
        .send()
        .await
        .expect("authenticated GET unknown artifact");
    assert_eq!(auth_unknown_art.status(), StatusCode::NOT_FOUND);
    let auth_unknown_json: Value = auth_unknown_art
        .json()
        .await
        .expect("404 artifact error json");
    assert_eq!(auth_unknown_json["error"]["code"], NOT_FOUND);
}

// ── Test 2: Last-Event-ID + 1 lossless reconnect ──────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn last_event_id_lossless_reconnect_legacy_and_structured() {
    let phase2_emitted = Arc::new(Notify::new());
    let finish_gate = Arc::new(Notify::new());
    let phase2_emitted_tx = Arc::clone(&phase2_emitted);
    let finish_gate_rx = Arc::clone(&finish_gate);

    let provider = InProcessProvider::builder("stream_sim")
        .capability(
            "structured_stream",
            "Emit multi-phase structured frames with pause gate for reconnect",
            "structured_stream(): object",
            json!({"type": "object", "additionalProperties": false}),
            move |_params, ctx| {
                let phase2_emitted_tx = Arc::clone(&phase2_emitted_tx);
                let finish_gate_rx = Arc::clone(&finish_gate_rx);
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter wired");
                    emitter.emit_progress(25.0, "phase-1", None);
                    emitter
                        .emit_artifact("text/plain", Bytes::from_static(b"part-a"))
                        .expect("emit artifact");
                    let approval = emitter
                        .request_approval("Checkpoint", "Pause for reconnect verification", None)
                        .await?;
                    assert_eq!(approval.decision, ApprovalDecision::Approve);
                    emitter.emit_progress(100.0, "phase-2", None);
                    phase2_emitted_tx.notify_one();
                    finish_gate_rx.notified().await;
                    Ok(InProcessOutput::default()
                        .with_result(json!({"done": true}))
                        .with_revision("rev_reconnect"))
                })
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let runtime = AxpRuntime::with_registry(registry);

    let dir = tempfile::tempdir().expect("tempdir");
    let (sid, tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::ProcSpawn,
                RuntimeCapability::Tool("structured_stream".into()),
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open session");

    let base = spawn_server_with(
        AppState::with_runtime(runtime.clone())
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new();
    let token = tok.expose();

    // 2A. Legacy log stream (0-based seq).
    let start_cmd = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": sid.0,
            "cap_token": token,
            "kind": "command",
            "command": "printf 'frame-zero\\n'; while [ ! -f gate1 ]; do sleep 0.01; done; printf 'frame-one\\n'; while [ ! -f gate2 ]; do sleep 0.01; done; printf 'frame-two\\n'",
        }),
    )
    .await;
    assert!(start_cmd.get("error").is_none(), "start cmd: {start_cmd}");
    let cmd_jid = start_cmd["result"]["job_id"]
        .as_str()
        .expect("cmd job_id")
        .to_owned();

    let mut resp1 = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={cmd_jid}&from_offset=0",
            sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("connect legacy SSE 1");
    assert_eq!(resp1.status(), StatusCode::OK);

    let mut buf1 = Vec::new();
    let mut conn1_frames = Vec::new();
    let mut conn1_bytes = Vec::new();
    while conn1_bytes.len() < b"frame-zero\n".len() {
        let (sse_id, frame) = tokio::time::timeout(
            Duration::from_secs(3),
            next_sse_log_frame(&mut resp1, &mut buf1),
        )
        .await
        .expect("legacy frame-zero timeout")
        .expect("legacy frame-zero present");
        assert_eq!(sse_id, Some(frame.seq));
        conn1_bytes.extend_from_slice(&frame.data);
        conn1_frames.push(frame);
    }
    assert_eq!(conn1_bytes, b"frame-zero\n");
    let last_conn1_seq = conn1_frames.last().expect("conn1 frame").seq;

    // Simulate mid-stream disconnect, trigger buffered output while disconnected.
    drop(resp1);
    std::fs::write(dir.path().join("gate1"), b"1").expect("write gate1");

    let mut buffered_while_disconnected = false;
    for _ in 0..200 {
        let st = rpc(
            &client,
            &base,
            "job.status",
            json!({"session_id": sid.0, "cap_token": token, "job_id": cmd_jid}),
        )
        .await;
        if st["result"]["seq"].as_u64().unwrap_or(0) >= last_conn1_seq + 2 {
            buffered_while_disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        buffered_while_disconnected,
        "frame-one was not buffered while disconnected"
    );

    // Reconnect with Last-Event-ID + explicit from_offset=0 (header must win).
    let mut resp2 = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={cmd_jid}&from_offset=0",
            sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("last-event-id", last_conn1_seq.to_string())
        .send()
        .await
        .expect("reconnect legacy SSE 2");
    assert_eq!(resp2.status(), StatusCode::OK);

    let mut buf2 = Vec::new();
    let mut conn2_frames = Vec::new();
    let mut conn2_bytes = Vec::new();
    while conn2_bytes.len() < b"frame-one\n".len() {
        let (sse_id, frame) = tokio::time::timeout(
            Duration::from_secs(3),
            next_sse_log_frame(&mut resp2, &mut buf2),
        )
        .await
        .expect("legacy frame-one timeout")
        .expect("legacy frame-one present");
        assert_eq!(sse_id, Some(frame.seq));
        if conn2_frames.is_empty() {
            assert_eq!(
                frame.seq,
                last_conn1_seq + 1,
                "Last-Event-ID must override from_offset=0 and resume at seq + 1"
            );
        }
        conn2_bytes.extend_from_slice(&frame.data);
        conn2_frames.push(frame);
    }
    assert_eq!(conn2_bytes, b"frame-one\n");

    // Release final output while reconnected and drain to EOF.
    std::fs::write(dir.path().join("gate2"), b"1").expect("write gate2");
    while let Some((sse_id, frame)) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_log_frame(&mut resp2, &mut buf2),
    )
    .await
    .expect("legacy tail timeout")
    {
        assert_eq!(sse_id, Some(frame.seq));
        conn2_bytes.extend_from_slice(&frame.data);
        conn2_frames.push(frame);
    }

    let mut combined_legacy = Vec::new();
    combined_legacy.extend(conn1_frames.iter().cloned());
    combined_legacy.extend(conn2_frames.iter().cloned());

    let mut total_legacy_bytes = Vec::new();
    for (expected_seq, frame) in combined_legacy.iter().enumerate() {
        assert_eq!(
            frame.seq, expected_seq as u64,
            "legacy seq must be 0-based contiguous without gaps or duplicates"
        );
        total_legacy_bytes.extend_from_slice(&frame.data);
    }
    assert_eq!(total_legacy_bytes, b"frame-zero\nframe-one\nframe-two\n");

    // Cursor parity with AxpRuntime::attach_job.
    let cmd_jid_proto = JobId(cmd_jid);
    let mut rt_all_stream = runtime
        .attach_job(&sid, &cmd_jid_proto, 0)
        .expect("runtime attach_job(0)");
    let mut rt_all = Vec::new();
    while let Some(frame) = rt_all_stream.next().await {
        rt_all.push(frame);
    }
    assert_eq!(rt_all, combined_legacy);

    let mut rt_resume_stream = runtime
        .attach_job(&sid, &cmd_jid_proto, last_conn1_seq + 1)
        .expect("runtime attach_job(last + 1)");
    let mut rt_resume = Vec::new();
    while let Some(frame) = rt_resume_stream.next().await {
        rt_resume.push(frame);
    }
    assert_eq!(rt_resume, conn2_frames);

    let mut rt_past_end = runtime
        .attach_job(&sid, &cmd_jid_proto, combined_legacy.len() as u64)
        .expect("runtime attach_job(end)");
    assert!(rt_past_end.next().await.is_none());

    // 2B. Structured event stream (?format=structured, 1-based seq).
    let start_struct = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": sid.0,
            "cap_token": token,
            "kind": "capability",
            "name": "structured_stream",
            "params": {},
        }),
    )
    .await;
    assert!(
        start_struct.get("error").is_none(),
        "start structured_stream: {start_struct}"
    );
    let struct_jid = start_struct["result"]["job_id"]
        .as_str()
        .expect("struct job_id")
        .to_owned();

    let mut s_resp1 = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={struct_jid}&format=structured&from_offset=0",
            sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("connect structured SSE 1");
    assert_eq!(s_resp1.status(), StatusCode::OK);

    let mut s_buf1 = Vec::new();
    let mut s_conn1 = Vec::new();
    for expected_seq in 1u64..=3 {
        let (sse_id, frame) = tokio::time::timeout(
            Duration::from_secs(3),
            next_sse_structured_frame(&mut s_resp1, &mut s_buf1),
        )
        .await
        .expect("structured frame timeout")
        .expect("structured frame");
        assert_eq!(sse_id, Some(expected_seq));
        assert_eq!(frame.seq(), expected_seq);
        s_conn1.push(frame);
    }
    let approval_id = match &s_conn1[2] {
        JobEventFrame::AwaitingApproval { approval_id, .. } => approval_id.clone(),
        other => panic!("expected AwaitingApproval at seq 3, got {other:?}"),
    };

    // Disconnect mid-stream, approve while disconnected, wait until seq 4 is buffered.
    drop(s_resp1);
    let respond = rpc(
        &client,
        &base,
        "job.respond",
        json!({
            "session_id": sid.0,
            "cap_token": token,
            "job_id": struct_jid,
            "approval_id": approval_id,
            "decision": "approve",
        }),
    )
    .await;
    assert!(respond.get("error").is_none(), "job.respond: {respond}");
    tokio::time::timeout(Duration::from_secs(3), phase2_emitted.notified())
        .await
        .expect("phase-2 progress emitted");

    // Reconnect with Last-Event-ID: 3 and from_offset=0 (header must win).
    let mut s_resp2 = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={struct_jid}&format=structured&from_offset=0",
            sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("last-event-id", "3")
        .send()
        .await
        .expect("reconnect structured SSE 2");
    assert_eq!(s_resp2.status(), StatusCode::OK);

    let mut s_buf2 = Vec::new();
    let (id4, f4) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut s_resp2, &mut s_buf2),
    )
    .await
    .expect("structured seq 4 timeout")
    .expect("structured seq 4 frame");
    assert_eq!(id4, Some(4));
    assert!(matches!(
        &f4,
        JobEventFrame::Progress { seq: 4, message, .. } if message == "phase-2"
    ));

    // Release completion gate and drain seq 5 + seq 6 to clean EOF.
    finish_gate.notify_one();
    let mut s_conn2 = vec![f4];
    while let Some((sse_id, frame)) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut s_resp2, &mut s_buf2),
    )
    .await
    .expect("structured tail timeout")
    {
        assert_eq!(sse_id, Some(frame.seq()));
        s_conn2.push(frame);
    }

    let mut combined_struct = Vec::new();
    combined_struct.extend(s_conn1.iter().cloned());
    combined_struct.extend(s_conn2.iter().cloned());
    assert_eq!(combined_struct.len(), 6);
    for (idx, frame) in combined_struct.iter().enumerate() {
        assert_eq!(
            frame.seq(),
            (idx + 1) as u64,
            "structured seq must be 1-based contiguous without gaps or duplicates"
        );
    }
    assert!(matches!(
        &combined_struct[4],
        JobEventFrame::Result { seq: 5, revision: Some(r), .. } if r == "rev_reconnect"
    ));
    assert!(matches!(
        &combined_struct[5],
        JobEventFrame::Terminal {
            seq: 6,
            status: JobStatusProto::Exited { code: 0 },
            ..
        }
    ));

    // Cursor parity with AxpRuntime::attach_job_events.
    let struct_jid_proto = JobId(struct_jid.clone());
    let mut rt_ev_all_stream = runtime
        .attach_job_events(&sid, &struct_jid_proto, 0)
        .expect("runtime attach_job_events(0)");
    let mut rt_ev_all = Vec::new();
    while let Some(frame) = rt_ev_all_stream.next().await {
        rt_ev_all.push(frame);
    }
    assert_eq!(rt_ev_all, combined_struct);

    let mut rt_ev_resume_stream = runtime
        .attach_job_events(&sid, &struct_jid_proto, 4)
        .expect("runtime attach_job_events(4)");
    let mut rt_ev_resume = Vec::new();
    while let Some(frame) = rt_ev_resume_stream.next().await {
        rt_ev_resume.push(frame);
    }
    assert_eq!(rt_ev_resume, s_conn2);

    let mut rt_ev_past_end = runtime
        .attach_job_events(&sid, &struct_jid_proto, 7)
        .expect("runtime attach_job_events(7)");
    assert!(rt_ev_past_end.next().await.is_none());

    // Verify Last-Event-ID: 0 on 1-based structured stream replays from 1 (all 6 frames).
    let mut s_from_zero = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={struct_jid}&format=structured&from_offset=99",
            sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("last-event-id", "0")
        .send()
        .await
        .expect("reconnect structured Last-Event-ID: 0");
    assert_eq!(s_from_zero.status(), StatusCode::OK);
    let mut z_buf = Vec::new();
    let mut z_frames = Vec::new();
    while let Some((_, frame)) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut s_from_zero, &mut z_buf),
    )
    .await
    .expect("from_zero tail")
    {
        z_frames.push(frame);
    }
    assert_eq!(z_frames, combined_struct);
}

// ── Test 3: Job-level capability attenuation ──────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn job_level_capability_attenuation_runtime_and_http() {
    let observed_caps: Arc<Mutex<Vec<CapabilitySet>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_caps_tx = Arc::clone(&observed_caps);

    let provider = InProcessProvider::builder("attenuate")
        .capability(
            "tool_a",
            "Inspect attenuated job capability context during execution",
            "tool_a(): object",
            json!({"type": "object", "additionalProperties": false}),
            move |_params, ctx| {
                let observed_caps_tx = Arc::clone(&observed_caps_tx);
                Box::pin(async move {
                    observed_caps_tx
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(ctx.effective_capabilities);
                    Ok(InProcessOutput::default().with_result(json!({"tool": "a"})))
                })
            },
        )
        .capability(
            "tool_b",
            "Secondary capability verifying exclusion by job attenuation",
            "tool_b(): object",
            json!({"type": "object", "additionalProperties": false}),
            |_params, _ctx| {
                Box::pin(
                    async move { Ok(InProcessOutput::default().with_result(json!({"tool": "b"}))) },
                )
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let runtime = AxpRuntime::with_registry(registry);
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace_str = dir.path().to_string_lossy().into_owned();

    // S1 lacks tool:ungranted, fs.write, and proc.spawn.
    let (s1_id, s1_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("tool_a".into()),
                RuntimeCapability::Tool("tool_b".into()),
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open S1");

    // S2 holds tool_a, tool_b, and proc.spawn.
    let (s2_id, s2_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("tool_a".into()),
                RuntimeCapability::Tool("tool_b".into()),
                RuntimeCapability::ProcSpawn,
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open S2");

    let base = spawn_server_with(
        AppState::with_runtime(runtime.clone())
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new();

    // 3A. Widening via AxpRuntime::start_job and HTTP job.start returns CapabilityDenied / DENIED.
    let widen_caps = [
        "tool:ungranted".to_owned(),
        format!("fs.write({workspace_str})"),
        "proc.spawn".to_owned(),
    ];
    for cap in &widen_caps {
        let rt_err = runtime
            .start_job(&JobStartRequest {
                session_id: s1_id.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "tool_a".to_owned(),
                    params: json!({}),
                },
                cwd: None,
                capabilities: vec![Capability(cap.clone())],
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
                wait_ms: None,
            })
            .await
            .expect_err("runtime widening must fail");
        assert!(
            matches!(rt_err, CoreError::CapabilityDenied { .. }),
            "expected CapabilityDenied for {cap}, got {rt_err:?}"
        );

        let http_resp = rpc(
            &client,
            &base,
            "job.start",
            json!({
                "session_id": s1_id.0,
                "cap_token": s1_tok.expose(),
                "kind": "capability",
                "name": "tool_a",
                "params": {},
                "capabilities": [cap],
            }),
        )
        .await;
        assert_eq!(
            http_resp["error"]["code"], DENIED,
            "HTTP widening for {cap} must return DENIED: {http_resp}"
        );
    }

    // 3B. Narrowing to ["tool:tool_a"] via AxpRuntime::start_job.
    let rt_a_jid = runtime
        .start_job(&JobStartRequest {
            session_id: s2_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "tool_a".to_owned(),
                params: json!({}),
            },
            cwd: None,
            capabilities: vec![Capability("tool:tool_a".into())],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect("runtime narrowed tool_a succeeds");
    assert_eq!(
        wait_for_terminal_runtime(&runtime, &rt_a_jid).await,
        JobStatus::Exited { code: 0 }
    );

    let rt_b_denied = runtime
        .start_job(&JobStartRequest {
            session_id: s2_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "tool_b".to_owned(),
                params: json!({}),
            },
            cwd: None,
            capabilities: vec![Capability("tool:tool_a".into())],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect_err("narrowed tool_b must fail");
    assert!(matches!(rt_b_denied, CoreError::CapabilityDenied { .. }));

    let rt_cmd_denied = runtime
        .start_job(&JobStartRequest {
            session_id: s2_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "echo denied".to_owned(),
            },
            cwd: None,
            capabilities: vec![Capability("tool:tool_a".into())],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect_err("narrowed command must fail");
    assert!(matches!(rt_cmd_denied, CoreError::CapabilityDenied { .. }));

    // 3C. Narrowing to ["tool:tool_a"] via HTTP job.start.
    let http_a = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": s2_id.0,
            "cap_token": s2_tok.expose(),
            "kind": "capability",
            "name": "tool_a",
            "params": {},
            "capabilities": ["tool:tool_a"],
        }),
    )
    .await;
    assert!(http_a.get("error").is_none(), "HTTP tool_a: {http_a}");
    let http_a_jid = http_a["result"]["job_id"].as_str().expect("job_id");
    let http_a_status =
        wait_for_terminal_http(&client, &base, &s2_id.0, s2_tok.expose(), http_a_jid).await;
    assert_eq!(http_a_status["result"]["status"]["status"], "exited");

    let http_b_denied = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": s2_id.0,
            "cap_token": s2_tok.expose(),
            "kind": "capability",
            "name": "tool_b",
            "params": {},
            "capabilities": ["tool:tool_a"],
        }),
    )
    .await;
    assert_eq!(http_b_denied["error"]["code"], DENIED);

    let http_cmd_denied = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": s2_id.0,
            "cap_token": s2_tok.expose(),
            "kind": "command",
            "command": "echo denied",
            "capabilities": ["tool:tool_a"],
        }),
    )
    .await;
    assert_eq!(http_cmd_denied["error"]["code"], DENIED);

    // Verify ctx.effective_capabilities exposed ONLY tool:tool_a in both runs.
    let captured = observed_caps
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(captured.len(), 2);
    for caps in &captured {
        assert_eq!(caps.grants(), &[RuntimeCapability::Tool("tool_a".into())]);
        assert!(caps.permits(&RuntimeCapability::Tool("tool_a".into())));
        assert!(!caps.permits(&RuntimeCapability::Tool("tool_b".into())));
        assert!(!caps.permits(&RuntimeCapability::ProcSpawn));
    }

    // Confirm S2 still allows tool_b and command when not narrowed.
    let full_b = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": s2_id.0,
            "cap_token": s2_tok.expose(),
            "kind": "capability",
            "name": "tool_b",
            "params": {},
        }),
    )
    .await;
    assert!(full_b.get("error").is_none());
    let full_cmd = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": s2_id.0,
            "cap_token": s2_tok.expose(),
            "kind": "command",
            "command": "echo ok",
        }),
    )
    .await;
    assert!(full_cmd.get("error").is_none());
}

// ── Test 4: session.delegate attenuation, TTL capping, and recursive revocation

#[tokio::test(flavor = "multi_thread")]
async fn session_delegate_attenuation_ttl_and_recursive_revocation_over_http() {
    let (hold_started_tx, mut hold_started_rx) = mpsc::unbounded_channel::<()>();

    let provider = InProcessProvider::builder("deleg_sim")
        .capability(
            "tool_a",
            "Fast capability used to verify delegated catalog visibility",
            "tool_a(): object",
            json!({"type": "object", "additionalProperties": false}),
            |_params, _ctx| {
                Box::pin(
                    async move { Ok(InProcessOutput::default().with_result(json!({"ok": true}))) },
                )
            },
        )
        .capability(
            "wait_hold",
            "Emit progress and block until cooperatively cancelled",
            "wait_hold(): object",
            json!({"type": "object", "additionalProperties": false}),
            move |_params, ctx| {
                let hold_started_tx = hold_started_tx.clone();
                Box::pin(async move {
                    if let Some(emitter) = ctx.emitter {
                        emitter.emit_progress(10.0, "holding", None);
                    }
                    let _ = hold_started_tx.send(());
                    ctx.cancel_token.cancelled().await;
                    Ok(InProcessOutput::default())
                })
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let runtime = AxpRuntime::with_registry(registry);
    let dir = tempfile::tempdir().expect("tempdir");

    let (inproc_root_sid, inproc_root_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::Tool("tool_a".into()),
                RuntimeCapability::Tool("wait_hold".into()),
                RuntimeCapability::ProcSpawn,
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open in-process root");

    let state = AppState::with_runtime(runtime.clone())
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let base = spawn_server_with(state).await;
    let client = Client::new();

    // 4A. Open plain session over HTTP (allow_in_process_providers = false) and check attenuation.
    let plain_open = rpc(
        &client,
        &base,
        "session.open",
        json!({
            "workspace": dir.path().to_string_lossy(),
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:tool_a"],
        }),
    )
    .await;
    assert!(plain_open.get("error").is_none());
    let plain_sid = plain_open["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let plain_tok = plain_open["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let widen_inproc = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": plain_sid,
            "cap_token": plain_tok,
            "capabilities": ["tool:tool_a"],
            "allow_in_process_providers": true,
        }),
    )
    .await;
    assert_eq!(widen_inproc["error"]["code"], DENIED);

    let widen_cap = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": plain_sid,
            "cap_token": plain_tok,
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    assert_eq!(widen_cap["error"]["code"], DENIED);

    // Empty capabilities yields empty axp.index and empty MCP tools/list.
    let empty_deleg = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": plain_sid,
            "cap_token": plain_tok,
            "capabilities": [],
        }),
    )
    .await;
    assert!(empty_deleg.get("error").is_none());
    let empty_sid = empty_deleg["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let empty_tok = empty_deleg["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let empty_index = rpc(
        &client,
        &base,
        "axp.index",
        json!({"session_id": empty_sid, "cap_token": empty_tok}),
    )
    .await;
    assert_eq!(empty_index["result"]["entries"], json!([]));

    let (empty_mcp_status, empty_mcp_body) = post_mcp(
        &client,
        &base,
        &empty_sid,
        &empty_tok,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(empty_mcp_status, StatusCode::OK);
    assert_eq!(empty_mcp_body["result"]["tools"], json!([]));

    // 4B. ttl_secs: 0 immediately expires across POST /, /mcp, /artifacts, /job/attach.
    let exp_deleg = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": inproc_root_sid.0,
            "cap_token": inproc_root_tok.expose(),
            "capabilities": ["tool:tool_a"],
            "ttl_secs": 0,
        }),
    )
    .await;
    assert!(exp_deleg.get("error").is_none(), "exp_deleg: {exp_deleg}");
    let exp_sid = exp_deleg["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let exp_tok = exp_deleg["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let exp_rpc = rpc(
        &client,
        &base,
        "axp.index",
        json!({"session_id": exp_sid, "cap_token": exp_tok}),
    )
    .await;
    assert_eq!(exp_rpc["error"]["code"], UNAUTHORIZED);

    let (exp_mcp_status, _) = post_mcp(
        &client,
        &base,
        &exp_sid,
        &exp_tok,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(exp_mcp_status, StatusCode::UNAUTHORIZED);

    let exp_art = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {exp_tok}"))
        .header("x-axp-session-id", &exp_sid)
        .body(b"nope".to_vec())
        .send()
        .await
        .expect("expired PUT /artifacts");
    assert_eq!(exp_art.status(), StatusCode::UNAUTHORIZED);

    let exp_attach = client
        .get(format!("{base}/job/attach?session_id={exp_sid}&job_id=j_1"))
        .header("authorization", format!("Bearer {exp_tok}"))
        .send()
        .await
        .expect("expired GET /job/attach");
    assert_eq!(exp_attach.status(), StatusCode::UNAUTHORIZED);

    // 4C. Delegate child (ttl=30) -> grandchild (ttl=3600 capped by child expires_at).
    let child_deleg = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": inproc_root_sid.0,
            "cap_token": inproc_root_tok.expose(),
            "capabilities": ["tool:tool_a", "tool:wait_hold"],
            "ttl_secs": 30,
        }),
    )
    .await;
    assert!(child_deleg.get("error").is_none());
    let child_sid = child_deleg["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let child_tok = child_deleg["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let child_widen = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": child_sid,
            "cap_token": child_tok,
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    assert_eq!(child_widen["error"]["code"], DENIED);

    let grandchild_deleg = rpc(
        &client,
        &base,
        "session.delegate",
        json!({
            "session_id": child_sid,
            "cap_token": child_tok,
            "capabilities": ["tool:wait_hold"],
            "ttl_secs": 3600,
            "allow_in_process_providers": true,
        }),
    )
    .await;
    assert!(
        grandchild_deleg.get("error").is_none(),
        "grandchild_deleg: {grandchild_deleg}"
    );
    let grandchild_sid = grandchild_deleg["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let grandchild_tok = grandchild_deleg["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let child_exp = runtime
        .sessions()
        .get(&SessionId(child_sid.clone()))
        .expect("child session")
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .expires_at
        .expect("child expires_at");
    let grandchild_exp = runtime
        .sessions()
        .get(&SessionId(grandchild_sid.clone()))
        .expect("grandchild session")
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .expires_at
        .expect("grandchild expires_at");
    assert!(
        grandchild_exp <= child_exp,
        "grandchild expires_at ({grandchild_exp:?}) must be <= child expires_at ({child_exp:?})"
    );

    // Child uploads an artifact before closing root.
    let child_art = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {child_tok}"))
        .header("x-axp-session-id", &child_sid)
        .body(b"child-data".to_vec())
        .send()
        .await
        .expect("child PUT /artifacts");
    assert_eq!(child_art.status(), StatusCode::CREATED);
    let child_art_meta: ArtifactMeta = child_art.json().await.expect("ArtifactMeta");

    // Start active wait_hold jobs in child and grandchild.
    let start_child = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": child_sid,
            "cap_token": child_tok,
            "kind": "capability",
            "name": "wait_hold",
            "params": {},
        }),
    )
    .await;
    assert!(
        start_child.get("error").is_none(),
        "start child: {start_child}"
    );
    let child_jid = start_child["result"]["job_id"].as_str().unwrap().to_owned();

    let start_grandchild = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": grandchild_sid,
            "cap_token": grandchild_tok,
            "kind": "capability",
            "name": "wait_hold",
            "params": {},
        }),
    )
    .await;
    assert!(
        start_grandchild.get("error").is_none(),
        "start grandchild: {start_grandchild}"
    );
    let grandchild_jid = start_grandchild["result"]["job_id"]
        .as_str()
        .unwrap()
        .to_owned();

    tokio::time::timeout(Duration::from_secs(3), hold_started_rx.recv())
        .await
        .expect("hold 1 timeout")
        .expect("hold 1");
    tokio::time::timeout(Duration::from_secs(3), hold_started_rx.recv())
        .await
        .expect("hold 2 timeout")
        .expect("hold 2");

    // Connect SSE to grandchild job before closing root.
    let mut gc_sse = client
        .get(format!(
            "{base}/job/attach?session_id={grandchild_sid}&job_id={grandchild_jid}&format=structured"
        ))
        .header("authorization", format!("Bearer {grandchild_tok}"))
        .send()
        .await
        .expect("attach grandchild SSE");
    assert_eq!(gc_sse.status(), StatusCode::OK);
    let mut gc_buf = Vec::new();
    let (_, first_gc) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut gc_sse, &mut gc_buf),
    )
    .await
    .expect("grandchild progress timeout")
    .expect("grandchild progress");
    assert!(matches!(first_gc, JobEventFrame::Progress { seq: 1, .. }));

    // Capture handles and structured event stream before closing root (closing a session
    // evicts terminal jobs from JobStore once cancelled jobs finish).
    let child_handle = runtime
        .jobs()
        .get(&JobId(child_jid.clone()))
        .expect("child job handle exists");
    let grandchild_handle = runtime
        .jobs()
        .get(&JobId(grandchild_jid.clone()))
        .expect("grandchild job handle exists");
    let mut child_ev_stream = runtime
        .attach_job_events(&SessionId(child_sid.clone()), &JobId(child_jid.clone()), 0)
        .expect("attach child structured events");

    // Close root parent over HTTP -> kills child + grandchild jobs and revokes all tokens.
    let close_root = rpc(
        &client,
        &base,
        "session.close",
        json!({
            "session_id": inproc_root_sid.0,
            "cap_token": inproc_root_tok.expose(),
        }),
    )
    .await;
    assert_eq!(close_root["result"], json!({"ok": true}));

    let mut gc_frames = Vec::new();
    while let Some((_, frame)) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut gc_sse, &mut gc_buf),
    )
    .await
    .expect("grandchild SSE drain timeout")
    {
        gc_frames.push(frame);
    }
    assert!(matches!(
        gc_frames.last(),
        Some(JobEventFrame::Terminal {
            status: JobStatusProto::Killed,
            ..
        })
    ));

    assert_eq!(
        wait_for_terminal_handle(&child_handle).await,
        JobStatus::Killed
    );
    assert_eq!(
        wait_for_terminal_handle(&grandchild_handle).await,
        JobStatus::Killed
    );
    let mut child_ev_frames = Vec::new();
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), child_ev_stream.next())
        .await
        .expect("child event stream timeout")
    {
        child_ev_frames.push(frame);
    }
    assert!(matches!(
        child_ev_frames.last(),
        Some(JobEventFrame::Terminal {
            status: JobStatusProto::Killed,
            ..
        })
    ));

    // Every session in the hierarchy is revoked across POST /, /mcp, /artifacts, and /job/attach.
    for (sid, tok, jid) in [
        (
            inproc_root_sid.as_str(),
            inproc_root_tok.expose(),
            child_jid.as_str(),
        ),
        (child_sid.as_str(), child_tok.as_str(), child_jid.as_str()),
        (
            grandchild_sid.as_str(),
            grandchild_tok.as_str(),
            grandchild_jid.as_str(),
        ),
    ] {
        let idx_after = rpc(
            &client,
            &base,
            "axp.index",
            json!({"session_id": sid, "cap_token": tok}),
        )
        .await;
        assert_eq!(idx_after["error"]["code"], UNAUTHORIZED);

        assert_http_surfaces_unauthorized(
            &client,
            &base,
            sid,
            tok,
            &child_art_meta.id,
            jid,
            None,
            "revoked",
        )
        .await;
    }
}

// ── Test 5: HITL AwaitingApproval -> job.respond approve & reject ─────────────

#[tokio::test(flavor = "multi_thread")]
async fn hitl_awaiting_approval_approve_and_reject_runtime_and_http() {
    type ApprovalRecord = (ApprovalDecision, Option<Value>);
    let recorded_decisions: Arc<Mutex<Vec<ApprovalRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_tx = Arc::clone(&recorded_decisions);

    let provider = InProcessProvider::builder("hitl")
        .capability(
            "approval_gate",
            "Pause for approval and branch on approve or reject decision",
            "approval_gate(): object",
            json!({"type": "object", "additionalProperties": false}),
            move |_params, ctx| {
                let recorded_tx = Arc::clone(&recorded_tx);
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter wired");
                    emitter.emit_progress(50.0, "awaiting-review", None);
                    let response = emitter
                        .request_approval(
                            "Review mutation",
                            "Applies configuration change",
                            Some(json!({"type": "object"})),
                        )
                        .await?;
                    recorded_tx
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push((response.decision, response.input.clone()));
                    match response.decision {
                        ApprovalDecision::Approve => Ok(InProcessOutput::default()
                            .with_result(json!({
                                "decision": "approve",
                                "input": response.input,
                            }))
                            .with_revision("rev_approved")),
                        ApprovalDecision::Reject => Err(CoreError::CapabilityDenied {
                            required: "approval_rejected".to_owned(),
                        }),
                    }
                })
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let runtime = AxpRuntime::with_registry(registry);
    let dir = tempfile::tempdir().expect("tempdir");

    let (sid, tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::Tool("approval_gate".into())]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open session");
    let (other_sid, other_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::Tool("approval_gate".into())]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open other session");

    let base = spawn_server_with(
        AppState::with_runtime(runtime.clone())
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new();

    // 5A. AxpRuntime path for Approve and Reject.
    for (idx, decision) in [ApprovalDecision::Approve, ApprovalDecision::Reject]
        .into_iter()
        .enumerate()
    {
        let note = json!({"case": idx, "source": "runtime"});
        let jid = runtime
            .start_job(&JobStartRequest {
                session_id: sid.clone(),
                cap_token: String::new(),
                payload: JobPayload::Capability {
                    name: "approval_gate".to_owned(),
                    params: json!({}),
                },
                cwd: None,
                capabilities: Vec::new(),
                idempotency_key: None,
                dry_run: false,
                expected_revision: None,
                wait_ms: None,
            })
            .await
            .expect("runtime start_job");

        let mut events = runtime
            .attach_job_events(&sid, &jid, 0)
            .expect("attach events");
        let f1 = tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .expect("progress timeout")
            .expect("progress frame");
        assert!(matches!(f1, JobEventFrame::Progress { seq: 1, .. }));

        let f2 = tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .expect("awaiting timeout")
            .expect("awaiting frame");
        let approval_id = match f2 {
            JobEventFrame::AwaitingApproval {
                seq: 2,
                approval_id,
                ..
            } => approval_id,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };

        let paused = runtime.job_status(&sid, &jid).expect("job_status");
        assert!(matches!(
            paused.status,
            JobStatusProto::AwaitingApproval { approval_id: ref aid, .. } if aid == &approval_id
        ));

        // Wrong-session respond returns JobNotFound.
        assert!(matches!(
            runtime.respond_approval(&other_sid, &jid, &approval_id, decision, None),
            Err(CoreError::JobNotFound(ref id)) if id == &jid
        ));

        let resp = runtime
            .respond_approval(&sid, &jid, &approval_id, decision, Some(note.clone()))
            .expect("respond_approval");
        assert!(resp.ok);

        // Duplicate respond returns ApprovalNotFound.
        assert!(matches!(
            runtime.respond_approval(&sid, &jid, &approval_id, decision, None),
            Err(CoreError::ApprovalNotFound { ref job_id, approval_id: ref aid })
                if job_id == &jid && aid == &approval_id
        ));

        let mut terminal_frame = None;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .expect("stream tail timeout")
        {
            if let JobEventFrame::Terminal { status, .. } = frame {
                terminal_frame = Some(status);
            }
        }
        let terminal_proto = terminal_frame.expect("terminal frame");
        let final_status = runtime.job_status(&sid, &jid).expect("final job_status");
        assert_eq!(final_status.status, terminal_proto);

        match decision {
            ApprovalDecision::Approve => {
                assert_eq!(terminal_proto, JobStatusProto::Exited { code: 0 });
            }
            ApprovalDecision::Reject => {
                assert!(
                    matches!(&terminal_proto, JobStatusProto::Failed { reason, .. } if reason.contains("approval_rejected")),
                    "expected Failed(approval_rejected), got {terminal_proto:?}"
                );
            }
        }

        let audit = runtime.audit_events(&sid).expect("audit_events");
        assert!(audit.iter().any(|ev| matches!(
            &ev.kind,
            AuditEventKind::ApprovalResponded {
                job_id,
                approval_id: aid,
                decision: dec,
            } if job_id == &jid && aid == &approval_id && *dec == decision
        )));
    }

    // 5B. HTTP/SSE path for Approve and Reject.
    for (idx, (decision, decision_wire)) in [
        (ApprovalDecision::Approve, "approve"),
        (ApprovalDecision::Reject, "reject"),
    ]
    .into_iter()
    .enumerate()
    {
        let note = json!({"case": idx, "source": "http"});
        let start = rpc(
            &client,
            &base,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": tok.expose(),
                "kind": "capability",
                "name": "approval_gate",
                "params": {},
            }),
        )
        .await;
        assert!(start.get("error").is_none(), "HTTP job.start: {start}");
        let jid = start["result"]["job_id"]
            .as_str()
            .expect("job_id")
            .to_owned();

        let mut sse = tokio::time::timeout(
            Duration::from_secs(10),
            client
                .get(format!(
                    "{base}/job/attach?session_id={}&job_id={jid}&format=structured",
                    sid.0
                ))
                .header("authorization", format!("Bearer {}", tok.expose()))
                .send(),
        )
        .await
        .expect("attach structured SSE connect timeout")
        .expect("attach structured SSE");
        assert_eq!(sse.status(), StatusCode::OK);
        let mut buf = Vec::new();

        let (_, f1) = tokio::time::timeout(
            Duration::from_secs(2),
            next_sse_structured_frame(&mut sse, &mut buf),
        )
        .await
        .expect("progress timeout")
        .expect("progress frame");
        assert!(matches!(f1, JobEventFrame::Progress { seq: 1, .. }));

        let (_, f2) = tokio::time::timeout(
            Duration::from_secs(2),
            next_sse_structured_frame(&mut sse, &mut buf),
        )
        .await
        .expect("awaiting timeout")
        .expect("awaiting frame");
        let approval_id = match f2 {
            JobEventFrame::AwaitingApproval {
                seq: 2,
                approval_id,
                ..
            } => approval_id,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };

        let status_resp = rpc(
            &client,
            &base,
            "job.status",
            json!({
                "session_id": sid.0,
                "cap_token": tok.expose(),
                "job_id": jid,
            }),
        )
        .await;
        assert_eq!(
            status_resp["result"]["status"]["status"],
            "awaiting_approval"
        );
        assert_eq!(status_resp["result"]["status"]["approval_id"], approval_id);

        // Wrong-session job.respond returns NOT_FOUND (-32001).
        let wrong_sess_respond = rpc(
            &client,
            &base,
            "job.respond",
            json!({
                "session_id": other_sid.0,
                "cap_token": other_tok.expose(),
                "job_id": jid,
                "approval_id": approval_id,
                "decision": decision_wire,
            }),
        )
        .await;
        assert_eq!(wrong_sess_respond["error"]["code"], NOT_FOUND);

        let respond = rpc(
            &client,
            &base,
            "job.respond",
            json!({
                "session_id": sid.0,
                "cap_token": tok.expose(),
                "job_id": jid,
                "approval_id": approval_id,
                "decision": decision_wire,
                "input": note,
            }),
        )
        .await;
        assert!(respond.get("error").is_none(), "job.respond: {respond}");
        assert_eq!(respond["result"]["ok"], true);

        // Duplicate job.respond returns NOT_FOUND (-32001).
        let dup_respond = rpc(
            &client,
            &base,
            "job.respond",
            json!({
                "session_id": sid.0,
                "cap_token": tok.expose(),
                "job_id": jid,
                "approval_id": approval_id,
                "decision": decision_wire,
            }),
        )
        .await;
        assert_eq!(dup_respond["error"]["code"], NOT_FOUND);

        let mut terminal_frame = None;
        while let Some((_, frame)) = tokio::time::timeout(
            Duration::from_secs(2),
            next_sse_structured_frame(&mut sse, &mut buf),
        )
        .await
        .expect("SSE tail timeout")
        {
            if let JobEventFrame::Terminal { status, .. } = frame {
                terminal_frame = Some(status);
            }
        }
        let terminal_proto = terminal_frame.expect("HTTP terminal frame");

        let final_status_resp =
            wait_for_terminal_http(&client, &base, &sid.0, tok.expose(), &jid).await;
        let wire_status: JobStatusProto =
            serde_json::from_value(final_status_resp["result"]["status"].clone())
                .expect("JobStatusProto");
        assert_eq!(wire_status, terminal_proto);

        match decision {
            ApprovalDecision::Approve => {
                assert_eq!(terminal_proto, JobStatusProto::Exited { code: 0 });
            }
            ApprovalDecision::Reject => {
                assert!(
                    matches!(&terminal_proto, JobStatusProto::Failed { reason, .. } if reason.contains("approval_rejected")),
                    "expected Failed(approval_rejected), got {terminal_proto:?}"
                );
            }
        }

        let audit_resp = rpc(
            &client,
            &base,
            "session.audit",
            json!({"session_id": sid.0, "cap_token": tok.expose()}),
        )
        .await;
        assert!(audit_resp.get("error").is_none());
        let audit_parsed: SessionAuditResponse =
            serde_json::from_value(audit_resp["result"].clone()).expect("SessionAuditResponse");
        assert!(audit_parsed.events.iter().any(|ev| matches!(
            &ev.kind,
            SessionAuditEventKind::ApprovalResponded {
                job_id,
                approval_id: aid,
                decision: dec,
            } if job_id.0 == jid && aid == &approval_id && *dec == decision
        )));
    }

    let decisions = recorded_decisions.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(decisions.len(), 4);
    assert_eq!(decisions[0].0, ApprovalDecision::Approve);
    assert_eq!(decisions[1].0, ApprovalDecision::Reject);
    assert_eq!(decisions[2].0, ApprovalDecision::Approve);
    assert_eq!(decisions[3].0, ApprovalDecision::Reject);
}

// ── Test 6: session.close killing active jobs ──────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn session_close_kills_active_jobs_runtime_and_http() {
    let hold_count = Arc::new(AtomicUsize::new(0));
    let hold_count_tx = Arc::clone(&hold_count);

    let provider = InProcessProvider::builder("close_sim")
        .capability(
            "wait_hold",
            "Emit progress then block until cancelled by session close",
            "wait_hold(): object",
            json!({"type": "object", "additionalProperties": false}),
            move |_params, ctx| {
                let hold_count_tx = Arc::clone(&hold_count_tx);
                Box::pin(async move {
                    if let Some(emitter) = ctx.emitter {
                        emitter.emit_progress(10.0, "running", None);
                    }
                    hold_count_tx.fetch_add(1, Ordering::Release);
                    ctx.cancel_token.cancelled().await;
                    Ok(InProcessOutput::default())
                })
            },
        )
        .capability(
            "pause_approval",
            "Enter awaiting approval state until cancelled by session close",
            "pause_approval(): object",
            json!({"type": "object", "additionalProperties": false}),
            |_params, ctx| {
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter wired");
                    let _ = emitter
                        .request_approval("Pending operation", "Waits until closed", None)
                        .await?;
                    Ok(InProcessOutput::default())
                })
            },
        )
        .build()
        .expect("valid provider");

    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register provider");
    let runtime = AxpRuntime::with_registry(registry);
    let dir = tempfile::tempdir().expect("tempdir");

    // 6A. AxpRuntime: command + in-process + awaiting-approval jobs all killed on close.
    let (rt_sid, _rt_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::ProcSpawn,
                RuntimeCapability::Tool("wait_hold".into()),
                RuntimeCapability::Tool("pause_approval".into()),
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open runtime session");

    let rt_cmd_jid = runtime
        .start_job(&JobStartRequest {
            session_id: rt_sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "sleep 30".to_owned(),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect("start runtime command job");

    let rt_hold_jid = runtime
        .start_job(&JobStartRequest {
            session_id: rt_sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "wait_hold".to_owned(),
                params: json!({}),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect("start runtime wait_hold job");

    let rt_apr_jid = runtime
        .start_job(&JobStartRequest {
            session_id: rt_sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "pause_approval".to_owned(),
                params: json!({}),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .expect("start runtime pause_approval job");

    // Wait until wait_hold has entered its handler and pause_approval is AwaitingApproval.
    for _ in 0..200 {
        if hold_count.load(Ordering::Acquire) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(hold_count.load(Ordering::Acquire), 1);

    let mut apr_events = runtime
        .attach_job_events(&rt_sid, &rt_apr_jid, 0)
        .expect("attach pause_approval");
    let first_apr = tokio::time::timeout(Duration::from_secs(2), apr_events.next())
        .await
        .expect("awaiting timeout")
        .expect("awaiting frame");
    assert!(matches!(first_apr, JobEventFrame::AwaitingApproval { .. }));

    let rt_cmd_handle = runtime.jobs().get(&rt_cmd_jid).expect("rt_cmd handle");
    let rt_hold_handle = runtime.jobs().get(&rt_hold_jid).expect("rt_hold handle");
    let rt_apr_handle = runtime.jobs().get(&rt_apr_jid).expect("rt_apr handle");

    let cancelled_count = runtime
        .close_session(&rt_sid)
        .expect("close runtime session");
    assert_eq!(cancelled_count, 3);
    assert_eq!(
        wait_for_terminal_handle(&rt_cmd_handle).await,
        JobStatus::Killed
    );
    assert_eq!(
        wait_for_terminal_handle(&rt_hold_handle).await,
        JobStatus::Killed
    );
    assert_eq!(
        wait_for_terminal_handle(&rt_apr_handle).await,
        JobStatus::Killed
    );

    // 6B. HTTP session.close while SSE /job/attach streams are connected.
    let (http_sid, http_tok) = runtime
        .open_session(
            Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![
                RuntimeCapability::ProcSpawn,
                RuntimeCapability::Tool("wait_hold".into()),
            ]),
            SessionOptions {
                allow_in_process_providers: true,
                ..SessionOptions::default()
            },
        )
        .expect("open HTTP session");

    let base = spawn_server_with(
        AppState::with_runtime(runtime.clone())
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new();
    let token = http_tok.expose().to_owned();

    let put_art = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {token}"))
        .header("x-axp-session-id", &http_sid.0)
        .body(b"before-close".to_vec())
        .send()
        .await
        .expect("PUT /artifacts");
    assert_eq!(put_art.status(), StatusCode::CREATED);
    let art_meta: ArtifactMeta = put_art.json().await.expect("ArtifactMeta");

    let start_cmd = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": http_sid.0,
            "cap_token": token,
            "kind": "command",
            "command": "printf 'live-before-close\\n'; sleep 30",
        }),
    )
    .await;
    assert!(start_cmd.get("error").is_none());
    let http_cmd_jid = start_cmd["result"]["job_id"].as_str().unwrap().to_owned();

    let start_hold = rpc(
        &client,
        &base,
        "job.start",
        json!({
            "session_id": http_sid.0,
            "cap_token": token,
            "kind": "capability",
            "name": "wait_hold",
            "params": {},
        }),
    )
    .await;
    assert!(start_hold.get("error").is_none());
    let http_hold_jid = start_hold["result"]["job_id"].as_str().unwrap().to_owned();

    // Open both legacy and structured SSE streams and wait for initial live output.
    let mut legacy_sse = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={http_cmd_jid}",
            http_sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("legacy SSE");
    assert_eq!(legacy_sse.status(), StatusCode::OK);
    let mut legacy_buf = Vec::new();
    let mut initial_log_bytes = Vec::new();
    while initial_log_bytes.len() < b"live-before-close\n".len() {
        let (_, initial_log) = tokio::time::timeout(
            Duration::from_secs(3),
            next_sse_log_frame(&mut legacy_sse, &mut legacy_buf),
        )
        .await
        .expect("initial log timeout")
        .expect("initial log frame");
        initial_log_bytes.extend_from_slice(&initial_log.data);
    }
    assert_eq!(initial_log_bytes, b"live-before-close\n");

    let mut struct_sse = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={http_hold_jid}&format=structured",
            http_sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("structured SSE");
    assert_eq!(struct_sse.status(), StatusCode::OK);
    let mut struct_buf = Vec::new();
    let (_, initial_progress) = tokio::time::timeout(
        Duration::from_secs(3),
        next_sse_structured_frame(&mut struct_sse, &mut struct_buf),
    )
    .await
    .expect("initial progress timeout")
    .expect("initial progress frame");
    assert!(matches!(
        initial_progress,
        JobEventFrame::Progress { seq: 1, .. }
    ));

    let legacy_drain = tokio::spawn(async move {
        let mut frames = Vec::new();
        while let Some((_, frame)) = next_sse_log_frame(&mut legacy_sse, &mut legacy_buf).await {
            frames.push(frame);
        }
        frames
    });
    let struct_drain = tokio::spawn(async move {
        let mut frames = Vec::new();
        while let Some((_, frame)) =
            next_sse_structured_frame(&mut struct_sse, &mut struct_buf).await
        {
            frames.push(frame);
        }
        frames
    });

    // Ensure wait_hold is inside cancel_token.cancelled().await before closing.
    for _ in 0..200 {
        if hold_count.load(Ordering::Acquire) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(hold_count.load(Ordering::Acquire), 2);

    let http_cmd_handle = runtime
        .jobs()
        .get(&JobId(http_cmd_jid.clone()))
        .expect("http_cmd handle");
    let http_hold_handle = runtime
        .jobs()
        .get(&JobId(http_hold_jid.clone()))
        .expect("http_hold handle");

    let close_resp = rpc(
        &client,
        &base,
        "session.close",
        json!({"session_id": http_sid.0, "cap_token": token}),
    )
    .await;
    assert_eq!(close_resp["result"], json!({"ok": true}));

    let _ = tokio::time::timeout(Duration::from_secs(5), legacy_drain)
        .await
        .expect("legacy SSE drain timeout")
        .expect("legacy drain join");
    let struct_tail = tokio::time::timeout(Duration::from_secs(5), struct_drain)
        .await
        .expect("structured SSE drain timeout")
        .expect("structured drain join");
    assert!(matches!(
        struct_tail.last(),
        Some(JobEventFrame::Terminal {
            status: JobStatusProto::Killed,
            ..
        })
    ));

    assert_eq!(
        wait_for_terminal_handle(&http_cmd_handle).await,
        JobStatus::Killed
    );
    assert_eq!(
        wait_for_terminal_handle(&http_hold_handle).await,
        JobStatus::Killed
    );

    // Subsequent RPCs, /mcp, /artifacts, and /job/attach all return UNAUTHORIZED / 401.
    for (method, params) in [
        (
            "axp.index",
            json!({"session_id": http_sid.0, "cap_token": token}),
        ),
        (
            "axp.describe",
            json!({"session_id": http_sid.0, "cap_token": token, "name": "wait_hold"}),
        ),
        (
            "job.start",
            json!({"session_id": http_sid.0, "cap_token": token, "kind": "command", "command": "echo no"}),
        ),
        (
            "job.status",
            json!({"session_id": http_sid.0, "cap_token": token, "job_id": http_cmd_jid}),
        ),
        (
            "job.cancel",
            json!({"session_id": http_sid.0, "cap_token": token, "job_id": http_cmd_jid}),
        ),
        (
            "job.respond",
            json!({"session_id": http_sid.0, "cap_token": token, "job_id": http_hold_jid, "approval_id": "apr_1", "decision": "approve"}),
        ),
        (
            "session.delegate",
            json!({"session_id": http_sid.0, "cap_token": token, "capabilities": []}),
        ),
        (
            "session.audit",
            json!({"session_id": http_sid.0, "cap_token": token}),
        ),
        (
            "state.list",
            json!({"session_id": http_sid.0, "cap_token": token}),
        ),
        (
            "state.read",
            json!({"session_id": http_sid.0, "cap_token": token, "uri": "state://missing"}),
        ),
        (
            "session.close",
            json!({"session_id": http_sid.0, "cap_token": token}),
        ),
    ] {
        let resp = rpc(&client, &base, method, params).await;
        assert_eq!(
            resp["error"]["code"], UNAUTHORIZED,
            "{method} after close must return UNAUTHORIZED"
        );
    }

    assert_http_surfaces_unauthorized(
        &client,
        &base,
        &http_sid.0,
        &token,
        &art_meta.id,
        &http_cmd_jid,
        None,
        "after close",
    )
    .await;

    let attach_struct_after = client
        .get(format!(
            "{base}/job/attach?session_id={}&job_id={http_cmd_jid}&format=structured",
            http_sid.0
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("GET /job/attach structured after close");
    assert_eq!(attach_struct_after.status(), StatusCode::UNAUTHORIZED);
}

// ── 7. L0 Endpoint Discovery, Base-Path Mounting & MCP Browser Explainer ───────

#[tokio::test]
async fn l0_discovery_base_path_content_negotiation_and_zero_leak() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_tool_name = "secret_internal_solver";
    let secret_tool_desc = "Internal proprietary solver never leaked on L0";

    let mut registry = axp_core::builtin_registry();
    let provider = axp_core::InProcessProvider::builder("private_host")
        .capability(
            secret_tool_name,
            secret_tool_desc,
            "secret_internal_solver(): object",
            serde_json::json!({"type": "object"}),
            |_params, _ctx| {
                Box::pin(async { axp_core::InProcessOutput::json(&json!({"ok": true})) })
            },
        )
        .build()
        .expect("valid provider");
    registry.register(Arc::new(provider)).expect("register");

    let policy = axp_transport::ServerPolicy::default()
        .with_base_path("/axp")
        .expect("base_path")
        .with_title("Acme <Studio> Runtime")
        .expect("title")
        .with_summary("Sandboxed AXP & MCP host")
        .expect("summary")
        .with_bootstrap_token("super-secret-bootstrap-token-999")
        .expect("bootstrap")
        .with_workspace_roots([dir.path()])
        .expect("workspace roots");
    let state = AppState::with_registry(registry).with_policy(policy);
    let base = spawn_server_with(state).await;
    let client = Client::new();

    // 1. Default / JSON negotiation on both /axp and /axp/, ignoring untrusted proxy headers.
    for url in [format!("{base}/axp"), format!("{base}/axp/")] {
        let resp = client
            .get(&url)
            .header("accept", "application/json")
            .header("x-forwarded-prefix", "/evil-prefix")
            .header("x-forwarded-host", "evil.example")
            .send()
            .await
            .expect("GET discovery JSON");
        assert_eq!(resp.status(), StatusCode::OK, "url={url}");
        assert_eq!(
            resp.headers()
                .get("axp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some(axp_proto::PROTOCOL_VERSION)
        );
        assert_eq!(
            resp.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("Accept")
        );
        let json_etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .expect("ETag")
            .to_owned();
        assert!(json_etag.starts_with("\"json-"), "etag={json_etag}");
        let body_bytes = resp.bytes().await.expect("bytes");
        let body_str = std::str::from_utf8(&body_bytes).expect("utf8");
        let doc: axp_proto::DiscoveryDocument =
            serde_json::from_slice(&body_bytes).expect("decode DiscoveryDocument");
        assert_eq!(doc.protocol, "axp");
        assert_eq!(doc.protocol_version, axp_proto::PROTOCOL_VERSION);
        assert_eq!(doc.title, "Acme <Studio> Runtime");
        assert_eq!(doc.endpoints.rpc, "/axp");
        assert_eq!(doc.endpoints.attach, "/axp/job/attach");
        assert_eq!(doc.endpoints.artifacts, "/axp/artifacts");
        assert_eq!(doc.endpoints.artifact, "/axp/artifacts/{id}");
        assert_eq!(
            doc.endpoints.state_subscribe.as_deref(),
            Some("/axp/state/subscribe")
        );
        assert_eq!(doc.endpoints.mcp.as_deref(), Some("/axp/mcp"));

        // Zero-leak checks: no tool names, workspace paths, secrets, or proxy injection.
        for forbidden in [
            secret_tool_name,
            secret_tool_desc,
            "private_host",
            "super-secret-bootstrap-token-999",
            "evil-prefix",
            "evil.example",
            &dir.path().to_string_lossy(),
        ] {
            assert!(
                !body_str.contains(forbidden),
                "L0 JSON leaked forbidden string {forbidden:?}: {body_str}"
            );
        }

        // HEAD parity: exact same headers & Content-Length, empty body.
        let head_resp = client
            .head(&url)
            .header("accept", "application/json")
            .send()
            .await
            .expect("HEAD discovery JSON");
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(
            head_resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok()),
            Some(json_etag.as_str())
        );
        assert_eq!(
            head_resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(body_bytes.len().to_string().as_str())
        );
        assert!(head_resp.bytes().await.expect("head bytes").is_empty());

        // RFC 9110 If-None-Match weak match, comma list, and wildcard -> 304.
        for inm in [
            json_etag.clone(),
            format!("W/{json_etag}"),
            format!("\"html-0000\", W/{json_etag}"),
            "*".to_owned(),
        ] {
            let not_mod = client
                .get(&url)
                .header("accept", "application/json")
                .header("if-none-match", &inm)
                .send()
                .await
                .expect("GET If-None-Match");
            assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED, "inm={inm}");
            assert!(not_mod.bytes().await.expect("304 bytes").is_empty());
        }
    }

    // 2. Markdown & HTML negotiation + distinct ETags + XSS escaping + zero-leak.
    let md_resp = client
        .get(format!("{base}/axp"))
        .header("accept", "text/markdown, text/html;q=0.8")
        .send()
        .await
        .expect("GET markdown");
    assert_eq!(md_resp.status(), StatusCode::OK);
    assert!(
        md_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("text/markdown")
    );
    let md_etag = md_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("md etag")
        .to_owned();
    assert!(md_etag.starts_with("\"md-"));
    let md_body = md_resp.text().await.expect("md body");
    assert!(md_body.contains("POST /axp"));
    assert!(md_body.contains("session.open"));
    assert!(!md_body.contains(secret_tool_name));

    let html_resp = client
        .get(format!("{base}/axp"))
        .header(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .header("if-none-match", &md_etag)
        .send()
        .await
        .expect("GET html with md ETag must not collide");
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert!(
        html_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("default-src 'none'")
    );
    let html_etag = html_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("html etag")
        .to_owned();
    assert!(html_etag.starts_with("\"html-"));
    assert_ne!(html_etag, md_etag);
    let html_body = html_resp.text().await.expect("html body");
    assert!(html_body.contains("Acme &lt;Studio&gt; Runtime"));
    assert!(!html_body.contains("<Studio>"));
    assert!(!html_body.contains(secret_tool_name));

    // 3. Unsupported Accept -> 406 Not Acceptable with Vary + version header.
    let not_acc = client
        .get(format!("{base}/axp"))
        .header("accept", "image/png")
        .send()
        .await
        .expect("GET 406");
    assert_eq!(not_acc.status(), StatusCode::NOT_ACCEPTABLE);
    assert_eq!(
        not_acc.headers().get("vary").and_then(|v| v.to_str().ok()),
        Some("Accept")
    );

    // 4. Origin header on GET discovery still rejected with 403.
    let origin_resp = client
        .get(format!("{base}/axp"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .expect("GET with Origin");
    assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);

    // 5. MCP edge GET/HEAD: 405 for SSE / JSON / wildcard, 200 HTML for browsers.
    for accept in ["text/event-stream", "application/json", "*/*"] {
        let resp = client
            .get(format!("{base}/axp/mcp"))
            .header("accept", accept)
            .send()
            .await
            .expect("GET /axp/mcp");
        assert_eq!(
            resp.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "accept={accept}"
        );
        assert_eq!(
            resp.headers().get("allow").and_then(|v| v.to_str().ok()),
            Some("POST, DELETE")
        );
    }
    let mcp_browser = client
        .get(format!("{base}/axp/mcp"))
        .header(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .send()
        .await
        .expect("GET /axp/mcp browser");
    assert_eq!(mcp_browser.status(), StatusCode::OK);
    let mcp_etag = mcp_browser
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("mcp etag")
        .to_owned();
    assert!(mcp_etag.starts_with("\"mcp-html-"));
    let mcp_html = mcp_browser.text().await.expect("mcp html");
    assert!(mcp_html.contains("Model Context Protocol"));
    assert!(mcp_html.contains("Served under AXP"));
    assert!(mcp_html.contains("https://modelcontextprotocol.io/specification"));
    assert!(mcp_html.contains("href=\"/axp\""));
    assert!(!mcp_html.contains(secret_tool_name));

    let mcp_head = client
        .head(format!("{base}/axp/mcp"))
        .header("accept", "text/html")
        .header("if-none-match", &mcp_etag)
        .send()
        .await
        .expect("HEAD /axp/mcp 304");
    assert_eq!(mcp_head.status(), StatusCode::NOT_MODIFIED);
    assert!(mcp_head.bytes().await.expect("bytes").is_empty());

    // 6. POST /axp enforces Content-Type: application/json.
    let bad_ct = client
        .post(format!("{base}/axp"))
        .header("content-type", "text/plain")
        .body("{}")
        .send()
        .await
        .expect("POST bad ct");
    assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn disabling_mcp_edge_unmounts_route_and_omits_mcp_from_discovery() {
    let policy = axp_transport::ServerPolicy::default()
        .with_base_path("/axp")
        .expect("base_path")
        .with_mcp_edge(false);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = Client::new();

    let doc: axp_proto::DiscoveryDocument = client
        .get(format!("{base}/axp"))
        .header("accept", "application/json")
        .send()
        .await
        .expect("GET discovery")
        .json()
        .await
        .expect("decode DiscoveryDocument");
    assert_eq!(doc.endpoints.mcp, None);

    let mcp_get = client
        .get(format!("{base}/axp/mcp"))
        .header("accept", "text/html")
        .send()
        .await
        .expect("GET disabled mcp");
    assert_eq!(mcp_get.status(), StatusCode::NOT_FOUND);

    let mcp_post = client
        .post(format!("{base}/axp/mcp"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("POST disabled mcp");
    assert_eq!(mcp_post.status(), StatusCode::NOT_FOUND);
}

// ── 8. Host State Subscriptions (SSE) & Lazy StateProvider ─────────────────────

struct LazySceneProvider {
    reads: Arc<AtomicUsize>,
}

impl axp_core::StateProvider for LazySceneProvider {
    fn list(&self, prefix: Option<&str>) -> Vec<axp_proto::StateSummary> {
        let s = axp_proto::StateSummary {
            uri: "state://scene/viewport".into(),
            content_type: "application/json".into(),
            revision: 4,
        };
        if prefix.is_none_or(|p| s.uri.starts_with(p)) {
            vec![s]
        } else {
            Vec::new()
        }
    }

    fn read(&self, uri: &str) -> Option<axp_proto::StateEntry> {
        if uri != "state://scene/viewport" {
            return None;
        }
        let n = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        Some(axp_proto::StateEntry {
            uri: uri.to_owned(),
            content_type: "application/json".into(),
            revision: 4,
            value: json!({ "materialized_reads": n }),
        })
    }
}

#[tokio::test]
async fn state_subscribe_sse_replays_resumes_filters_and_closes_on_session_close() {
    let dir = tempfile::tempdir().expect("tempdir");
    let reads = Arc::new(AtomicUsize::new(0));
    let state = AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    state.runtime.state().register_provider(
        "scene",
        Arc::new(LazySceneProvider {
            reads: Arc::clone(&reads),
        }),
    );
    let runtime = state.runtime.clone();
    let base = spawn_server_with(state).await;
    let client = Client::new();

    // Open session.
    let open = rpc(
        &client,
        &base,
        "session.open",
        json!({
            "workspace": dir.path().to_string_lossy(),
            "sandbox_tier": "dev-none",
            "capabilities": []
        }),
    )
    .await;
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();

    // POST state.subscribe returns INVALID_REQUEST pointing to GET /state/subscribe.
    let rpc_sub = rpc(&client, &base, "state.subscribe", json!({})).await;
    assert_eq!(rpc_sub["error"]["code"], axp_transport::INVALID_REQUEST);
    assert!(
        rpc_sub["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("GET /state/subscribe")
    );

    // Unknown session / bad token -> 401 Unauthorized (no existence oracle).
    let unauth = client
        .get(format!("{base}/state/subscribe?session_id={sid}"))
        .header("authorization", "Bearer ct_wrong")
        .send()
        .await
        .expect("unauth subscribe");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Lazy provider listed without materializing value; notify_changed emits event without reading.
    let listed = rpc(
        &client,
        &base,
        "state.list",
        json!({ "session_id": sid, "cap_token": token, "prefix": "state://scene/" }),
    )
    .await;
    assert_eq!(
        listed["result"]["entries"][0]["uri"],
        "state://scene/viewport"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    runtime
        .state()
        .set("state://scene/other", "application/json", json!({"v": 1}));
    runtime
        .state()
        .set("state://ignored/x", "application/json", json!({"v": 2}));
    runtime
        .state()
        .notify_changed("state://scene/viewport", "application/json", 4);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Close session shortly after subscribing so SSE stream terminates cleanly after replay.
    let client_close = client.clone();
    let base_close = base.clone();
    let sid_close = sid.clone();
    let token_close = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = rpc(
            &client_close,
            &base_close,
            "session.close",
            json!({ "session_id": sid_close, "cap_token": token_close }),
        )
        .await;
    });

    // Subscribe with Last-Event-ID: 1 so seq 1 ("state://scene/other") is skipped,
    // seq 2 ("state://ignored/x") is filtered out, and seq 3 ("state://scene/viewport") arrives.
    let sse_resp = client
        .get(format!(
            "{base}/state/subscribe?session_id={sid}&prefix=state%3A%2F%2Fscene%2F"
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("last-event-id", "1")
        .send()
        .await
        .expect("GET /state/subscribe");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    let sse_text = sse_resp.text().await.expect("sse text");
    assert!(sse_text.contains("id: 3"), "expected seq 3 in: {sse_text}");
    assert!(
        sse_text.contains("state://scene/viewport"),
        "expected viewport event in: {sse_text}"
    );
    assert!(
        !sse_text.contains("state://scene/other"),
        "Last-Event-ID: 1 must skip seq 1: {sse_text}"
    );
    assert!(
        !sse_text.contains("state://ignored/x"),
        "prefix filter must exclude unrelated URI: {sse_text}"
    );
}

// ── 9. Policy Defaults, Ceilings, Ephemeral Workspaces & Artifact Read Grants ──

#[tokio::test]
async fn policy_defaults_distinguish_omitted_vs_explicit_empty_caps_and_clean_up_ephemeral_dirs() {
    let root_dir = tempfile::tempdir().expect("root_dir");
    let disk_art_dir = tempfile::tempdir().expect("disk_art_dir");
    let runtime = axp_core::AxpRuntime::new().with_artifacts(
        axp_core::ArtifactStore::on_disk(disk_art_dir.path(), 1024 * 1024).expect("disk store"),
    );
    let policy = axp_transport::ServerPolicy::default()
        .with_default_workspace_per_session(root_dir.path())
        .expect("per-session workspace")
        .with_workspace_roots([root_dir.path()])
        .expect("workspace roots")
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_allow_dev_none(true)
        .with_default_capabilities(axp_core::CapabilitySet::new(vec![RuntimeCapability::Tool(
            "read_file".into(),
        )]))
        .with_max_capabilities(axp_core::CapabilitySet::new(vec![
            RuntimeCapability::Tool("read_file".into()),
            RuntimeCapability::ArtifactRead(None),
        ]))
        .with_enforce_artifact_read_grant(true);
    let state = AppState::with_runtime(runtime).with_policy(policy);
    let base = spawn_server_with(state).await;
    let client = Client::new();

    // 1. Omitted params (null / {}) -> receives server defaults + isolated ephemeral workspace.
    let default_open = rpc(&client, &base, "session.open", Value::Null).await;
    let default_sid = default_open["result"]["session_id"]
        .as_str()
        .expect("default sid")
        .to_owned();
    let default_tok = default_open["result"]["cap_token"]
        .as_str()
        .expect("default tok")
        .to_owned();

    let default_idx = rpc(
        &client,
        &base,
        "axp.index",
        json!({ "session_id": default_sid, "cap_token": default_tok }),
    )
    .await;
    assert_eq!(
        default_idx["result"]["entries"].as_array().unwrap().len(),
        1
    );
    assert_eq!(default_idx["result"]["entries"][0]["name"], "read_file");

    // Confirm an isolated per-session subdir was created under root_dir.
    let subdirs_before: Vec<_> = std::fs::read_dir(root_dir.path())
        .expect("read_dir")
        .flatten()
        .collect();
    assert_eq!(subdirs_before.len(), 1);

    // 2. Explicit `"capabilities": []` MUST remain zero-privilege (B2 fix).
    let empty_open = rpc(
        &client,
        &base,
        "session.open",
        json!({ "capabilities": [] }),
    )
    .await;
    let empty_sid = empty_open["result"]["session_id"]
        .as_str()
        .expect("empty sid")
        .to_owned();
    let empty_tok = empty_open["result"]["cap_token"]
        .as_str()
        .expect("empty tok")
        .to_owned();
    let empty_idx = rpc(
        &client,
        &base,
        "axp.index",
        json!({ "session_id": empty_sid, "cap_token": empty_tok }),
    )
    .await;
    assert!(
        empty_idx["result"]["entries"]
            .as_array()
            .unwrap()
            .is_empty(),
        "explicit empty capabilities must never receive default_capabilities"
    );

    // 3. Exceeding max_capabilities ceiling is denied.
    let over = rpc(
        &client,
        &base,
        "session.open",
        json!({ "capabilities": ["proc.spawn"] }),
    )
    .await;
    assert_eq!(over["error"]["code"], DENIED);

    // 4. enforce_artifact_read_grant blocks GET without artifact.read, allows with grant (on DiskArtifactBackend).
    let art_meta: axp_core::ArtifactMeta = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {default_tok}"))
        .header("x-axp-session-id", &default_sid)
        .header("content-type", "model/step")
        .header("x-axp-filename", "part.step")
        .body(b"secret-cad".as_slice())
        .send()
        .await
        .expect("put artifact")
        .json()
        .await
        .expect("meta");
    assert_eq!(art_meta.filename.as_deref(), Some("part.step"));
    let denied_get = client
        .get(format!("{base}/artifacts/{}", art_meta.id))
        .header("authorization", format!("Bearer {default_tok}"))
        .header("x-axp-session-id", &default_sid)
        .send()
        .await
        .expect("denied get");
    assert_eq!(denied_get.status(), StatusCode::FORBIDDEN);

    let art_open = rpc(
        &client,
        &base,
        "session.open",
        json!({ "capabilities": [format!("artifact.read({})", art_meta.id)] }),
    )
    .await;
    let art_sid = art_open["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let art_tok = art_open["result"]["cap_token"].as_str().unwrap().to_owned();
    let ok_get = client
        .get(format!("{base}/artifacts/{}", art_meta.id))
        .header("authorization", format!("Bearer {art_tok}"))
        .header("x-axp-session-id", &art_sid)
        .send()
        .await
        .expect("allowed get");
    assert_eq!(ok_get.status(), StatusCode::OK);
    assert_eq!(
        ok_get
            .headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok()),
        Some("attachment; filename=\"part.step\"")
    );
    assert_eq!(ok_get.bytes().await.expect("bytes").as_ref(), b"secret-cad");

    // 5. Closing sessions removes all ephemeral subdirs.
    for (sid, tok) in [
        (default_sid, default_tok),
        (empty_sid, empty_tok),
        (art_sid, art_tok),
    ] {
        let _ = rpc(
            &client,
            &base,
            "session.close",
            json!({ "session_id": sid, "cap_token": tok }),
        )
        .await;
    }
    let subdirs_after: Vec<_> = std::fs::read_dir(root_dir.path())
        .expect("read_dir")
        .flatten()
        .collect();
    assert!(
        subdirs_after.is_empty(),
        "ephemeral per-session workspaces must be deleted on close"
    );
}

#[tokio::test]
async fn l0_discovery_output_is_identical_with_or_without_server_defaults() {
    let dir = tempfile::tempdir().expect("dir");
    let bare_base = spawn_server_with(AppState::new()).await;
    let configured_policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token("secret-boot-xyz")
        .expect("boot")
        .with_default_workspace_per_session(dir.path())
        .expect("ws")
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_allow_dev_none(true)
        .with_default_capabilities(axp_core::CapabilitySet::new(vec![RuntimeCapability::Tool(
            "read_file".into(),
        )]));
    let configured_base = spawn_server_with(AppState::new().with_policy(configured_policy)).await;
    let client = Client::new();

    for accept in ["application/json", "text/markdown", "text/html"] {
        let bare = client
            .get(format!("{bare_base}/"))
            .header("accept", accept)
            .send()
            .await
            .expect("bare")
            .text()
            .await
            .expect("bare text");
        let configured = client
            .get(format!("{configured_base}/"))
            .header("accept", accept)
            .send()
            .await
            .expect("configured")
            .text()
            .await
            .expect("configured text");
        assert_eq!(
            bare, configured,
            "L0 output for {accept} must not leak server defaults or bootstrap posture"
        );
    }
}

// ── 10. Hardened MCP Auto-Sessions, DELETE /mcp & Protocol Compliance ──────────

#[tokio::test]
async fn mcp_auto_session_csprng_auth_first_cap_ttl_approval_and_delete() {
    let ws_root = tempfile::tempdir().expect("ws_root");
    let mut registry = axp_core::builtin_registry();
    let provider = InProcessProvider::builder("cad")
        .capability(
            "extrude",
            "Extrude a sketch into a 3D solid body",
            "extrude(): object",
            json!({"type": "object"}),
            |_params, _ctx| Box::pin(async { InProcessOutput::json(&json!({"volume": 42})) }),
        )
        .capability(
            "confirm_delete",
            "Destructive action requiring interactive approval",
            "confirm_delete(): object",
            json!({"type": "object"}),
            |_params, ctx| {
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter");
                    let _ = emitter
                        .request_approval("Delete part", "Removes mesh", None)
                        .await?;
                    InProcessOutput::json(&json!({"deleted": true}))
                })
            },
        )
        .build()
        .expect("provider");
    registry.register(Arc::new(provider)).expect("register");

    let bootstrap = "mcp-boot-secret-777";
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("boot")
        .with_default_workspace_per_session(ws_root.path())
        .expect("ws")
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_allow_dev_none(true)
        .with_default_capabilities(CapabilitySet::new(vec![
            RuntimeCapability::Tool("extrude".into()),
            RuntimeCapability::Tool("confirm_delete".into()),
        ]))
        .with_allow_in_process_providers(true)
        .with_mcp_expose_resources(false)
        .with_max_mcp_sessions(1)
        .with_mcp_session_idle_ttl(Duration::from_secs(30));
    let base = spawn_server_with(AppState::with_registry(registry).with_policy(policy)).await;
    let client = Client::new();

    // 1. Auth-first: wrong/missing bootstrap token -> 401 even with fake Mcp-Session-Id (zero oracle).
    let unauth = client
        .post(format!("{base}/mcp"))
        .header("mcp-session-id", "mcp_does_not_exist")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("unauth mcp");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid bootstrap + unknown Mcp-Session-Id -> 404 Not Found per MCP spec.
    let unknown_sid = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", "mcp_does_not_exist")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("unknown mcp sid");
    assert_eq!(unknown_sid.status(), StatusCode::NOT_FOUND);

    // 3. Mixed x-axp-session-id + Mcp-Session-Id -> 400 Bad Request.
    let mixed = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("x-axp-session-id", "s_1")
        .header("mcp-session-id", "mcp_abc")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("mixed headers");
    assert_eq!(mixed.status(), StatusCode::BAD_REQUEST);

    // 4. Accept excluding application/json -> 406 Not Acceptable; unsupported MCP-Protocol-Version -> 400.
    let bad_accept = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("accept", "text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .expect("bad accept");
    assert_eq!(bad_accept.status(), StatusCode::NOT_ACCEPTABLE);

    let bad_ver = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-protocol-version", "1999-01-01")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .expect("bad ver");
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    // 5. initialize auto-opens a scoped session and mints a CSPRNG mcp_... session ID (never s_N).
    let init_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .send()
        .await
        .expect("initialize");
    assert_eq!(init_resp.status(), StatusCode::OK);
    let mcp_sid = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    assert!(
        mcp_sid.starts_with("mcp_") && mcp_sid.len() >= 40,
        "mcp_sid={mcp_sid}"
    );
    let init_json: Value = init_resp.json().await.expect("init json");
    assert_eq!(init_json["result"]["protocolVersion"], "2025-06-18");
    assert!(
        init_json["result"]["capabilities"]
            .get("resources")
            .is_none(),
        "mcp_expose_resources=false must omit resources capability"
    );

    // 6. Second concurrent initialize hits max_mcp_sessions(1) -> 429 Too Many Requests.
    let cap_hit = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "initialize"}))
        .send()
        .await
        .expect("cap hit");
    assert_eq!(cap_hit.status(), StatusCode::TOO_MANY_REQUESTS);

    // 7. Follow-up tools/call executes in-process provider, and AwaitingApproval fails cleanly without hanging.
    let call_ok: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .header("mcp-protocol-version", "2025-06-18")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "extrude", "arguments": {} }
        }))
        .send()
        .await
        .expect("tools/call extrude")
        .json()
        .await
        .expect("call json");
    assert_eq!(call_ok["result"]["isError"], false);
    assert_eq!(call_ok["result"]["structuredContent"]["volume"], 42);

    let call_approval: Value = tokio::time::timeout(
        Duration::from_secs(3),
        client
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {bootstrap}"))
            .header("mcp-session-id", &mcp_sid)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "confirm_delete", "arguments": {} }
            }))
            .send(),
    )
    .await
    .expect("AwaitingApproval must not hang")
    .expect("approval resp")
    .json()
    .await
    .expect("approval json");
    assert_eq!(call_approval["result"]["isError"], true);
    assert!(
        call_approval["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("interactive approval")
    );

    // 8. resources/list is denied when mcp_expose_resources=false.
    let res_denied: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "resources/list"}))
        .send()
        .await
        .expect("resources/list")
        .json()
        .await
        .expect("resources json");
    assert_eq!(res_denied["error"]["code"], DENIED);

    // 9. DELETE /mcp closes session, deletes ephemeral workspace, and subsequent use returns 404.
    let del = client
        .delete(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .send()
        .await
        .expect("DELETE /mcp");
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    let after_del = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .json(&json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}))
        .send()
        .await
        .expect("after DELETE");
    assert_eq!(after_del.status(), StatusCode::NOT_FOUND);
    assert!(
        std::fs::read_dir(ws_root.path())
            .expect("read_dir")
            .next()
            .is_none(),
        "DELETE /mcp must clean up ephemeral workspace"
    );
}

#[tokio::test]
async fn malformed_caps_do_not_leak_ephemeral_dir_and_mcp_idle_ttl_expires_and_enforces_artifact_grants()
 {
    let ws_root = tempfile::tempdir().expect("ws_root");
    let disk_art = tempfile::tempdir().expect("disk_art");
    let runtime = axp_core::AxpRuntime::new().with_artifacts(
        axp_core::ArtifactStore::on_disk(disk_art.path(), 1024 * 1024).expect("disk store"),
    );
    let meta = runtime
        .artifacts()
        .put("text/plain", Bytes::from_static(b"0123456789"))
        .expect("put");
    let bootstrap = "ttl-boot-secret";
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("boot")
        .with_default_workspace_per_session(ws_root.path())
        .expect("ws")
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_allow_dev_none(true)
        .with_default_capabilities(CapabilitySet::new(vec![RuntimeCapability::Tool(
            "read_file".into(),
        )]))
        .with_enforce_artifact_read_grant(true)
        .with_mcp_session_idle_ttl(Duration::from_millis(80));
    let base = spawn_server_with(AppState::with_runtime(runtime).with_policy(policy)).await;
    let client = Client::new();

    // 1. Malformed capability string in session.open must NOT leak an ephemeral directory (Finding #5).
    let bad_open = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": { "capabilities": ["fs.read(/unclosed"] }
        }))
        .send()
        .await
        .expect("bad open");
    assert_eq!(bad_open.status(), StatusCode::OK);
    assert!(
        std::fs::read_dir(ws_root.path())
            .expect("read_dir")
            .next()
            .is_none(),
        "failed session.open must not leave orphaned ephemeral workspace dirs"
    );

    // 2. MCP auto-session resources/read artifact:// enforces artifact.read grant.
    let init_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "initialize"}))
        .send()
        .await
        .expect("init");
    assert_eq!(init_resp.status(), StatusCode::OK);
    let mcp_sid = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id")
        .to_owned();

    let art_denied: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": format!("artifact://{}", meta.id) }
        }))
        .send()
        .await
        .expect("resources/read")
        .json()
        .await
        .expect("json");
    assert_eq!(art_denied["error"]["code"], DENIED);

    // 3. Wait past idle TTL (80ms) -> next request returns 404 and ephemeral dir is cleaned up.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let expired = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .header("mcp-session-id", &mcp_sid)
        .json(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .send()
        .await
        .expect("expired");
    assert_eq!(expired.status(), StatusCode::NOT_FOUND);
    assert!(
        std::fs::read_dir(ws_root.path())
            .expect("read_dir")
            .next()
            .is_none(),
        "expired MCP session must clean up ephemeral workspace"
    );

    // 4. Range read on DiskArtifactBackend works over HTTP without full read.
    let ok_open: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session.open",
            "params": { "capabilities": ["artifact.read(*)"] }
        }))
        .send()
        .await
        .expect("ok open")
        .json()
        .await
        .expect("json");
    let sid = ok_open["result"]["session_id"].as_str().unwrap();
    let tok = ok_open["result"]["cap_token"].as_str().unwrap();
    let range_resp = client
        .get(format!("{base}/artifacts/{}", meta.id))
        .header("authorization", format!("Bearer {tok}"))
        .header("x-axp-session-id", sid)
        .header("range", "bytes=2-5")
        .send()
        .await
        .expect("range get");
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_resp.bytes().await.expect("bytes").as_ref(), b"2345");
}

#[tokio::test]
async fn rfc0002_workspace_less_session_runs_capability_and_rejects_command() {
    let bootstrap = "boot-ws-less";
    let provider = InProcessProvider::builder("wsless")
        .capability(
            "probe_ctx",
            "Inspect workspace/cwd on InvocationContext",
            "probe_ctx() -> object",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            |_params, ctx| {
                let ws_none = ctx.workspace.is_none();
                let cwd_none = ctx.cwd.is_none();
                Box::pin(async move {
                    InProcessOutput::json(&json!({
                        "workspace_is_none": ws_none,
                        "cwd_is_none": cwd_none,
                    }))
                })
            },
        )
        .build()
        .expect("build provider");
    let runtime = AxpRuntime::new();
    runtime
        .register_provider(Arc::new(provider))
        .expect("register provider");

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_allow_in_process_providers(true)
        .with_default_workspace_empty();
    let base = spawn_server_with(AppState::with_runtime(runtime).with_policy(policy)).await;
    let client = reqwest::Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [],
                "capabilities": ["tool:probe_ctx", "proc.spawn"]
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    assert_eq!(open_resp["result"]["protocol_version"], "0.2.0");
    assert_eq!(open_resp["result"]["resources"], json!([]));
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    let cap_start: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "capability",
                "name": "probe_ctx",
                "params": {},
                "wait_ms": 5000
            }
        }))
        .send()
        .await
        .expect("cap start")
        .json()
        .await
        .expect("json");
    assert_eq!(cap_start["result"]["status"]["status"], "exited");
    assert_eq!(
        cap_start["result"]["result"],
        json!({ "workspace_is_none": true, "cwd_is_none": true })
    );

    let cmd_start: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi"
            }
        }))
        .send()
        .await
        .expect("cmd start")
        .json()
        .await
        .expect("json");
    assert_eq!(cmd_start["error"]["code"], -32602);
    assert_eq!(
        cmd_start["error"]["data"]["details"]["reason"],
        "workspace_required"
    );
}

#[tokio::test]
async fn rfc0002_opaque_default_workspace_rewrites_grants_and_delegates() {
    let bootstrap = "boot-opaque-ws";
    let root = tempfile::tempdir().expect("tempdir");
    let root_str = root.path().to_string_lossy().into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_per_session(root.path())
        .expect("default workspace per session")
        .with_default_capabilities(axp_core::CapabilitySet::new(vec![
            axp_core::RuntimeCapability::parse_str("fs.write($workspace)").expect("cap"),
        ]));
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none"
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    let resources = open_resp["result"]["resources"]
        .as_array()
        .expect("resources");
    assert_eq!(resources.len(), 1);
    let ws_uri = resources[0]["id"].as_str().unwrap();
    assert!(
        !ws_uri.contains(&root_str),
        "opaque workspace URI must not leak host path: {ws_uri}"
    );
    let grants = open_resp["result"]["grants"].as_array().expect("grants");
    assert!(
        grants
            .iter()
            .any(|g| g["grant"].as_str() == Some("fs.write($workspace)")),
        "grants must report rewritten $workspace: {grants:?}"
    );

    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();
    let del_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.delegate",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "capabilities": ["fs.write($workspace/sub)"]
            }
        }))
        .send()
        .await
        .expect("delegate")
        .json()
        .await
        .expect("json");
    assert!(del_resp["error"].is_null(), "delegate error: {del_resp}");
    let del_resources = del_resp["result"]["resources"].as_array().unwrap();
    assert!(
        !del_resources[0]["id"].as_str().unwrap().contains(&root_str),
        "delegated resources must not leak host path"
    );
}

#[tokio::test]
async fn rfc0002_mixed_version_and_min_version_fail_closed() {
    let bootstrap = "boot-ver";
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().to_string_lossy().into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    // 1. required_guarantees with omitted / 0.1.0 protocol_version -> version_field_mismatch
    let r1: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "workspace": ws,
                "required_guarantees": ["fs.write_scope"]
            }
        }))
        .send()
        .await
        .expect("r1")
        .json()
        .await
        .expect("json");
    assert_eq!(r1["error"]["code"], -32602);
    assert_eq!(
        r1["error"]["data"]["details"]["reason"],
        "version_field_mismatch"
    );

    // 2. workspace with 0.2.0 -> version_field_mismatch
    let r2: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "workspace": ws
            }
        }))
        .send()
        .await
        .expect("r2")
        .json()
        .await
        .expect("json");
    assert_eq!(r2["error"]["code"], -32602);
    assert_eq!(
        r2["error"]["data"]["details"]["reason"],
        "version_field_mismatch"
    );

    // 3. features with 0.2.0 -> version_field_mismatch
    let r3: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "resources": [],
                "features": ["state"]
            }
        }))
        .send()
        .await
        .expect("r3")
        .json()
        .await
        .expect("json");
    assert_eq!(r3["error"]["code"], -32602);
    assert_eq!(
        r3["error"]["data"]["details"]["reason"],
        "version_field_mismatch"
    );

    // 4. min_protocol_version("0.2.0") rejects "0.1.0" -> unsupported_protocol_version
    let min_policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_min_protocol_version("0.2.0");
    let min_base = spawn_server_with(AppState::new().with_policy(min_policy)).await;
    let r4: Value = client
        .post(format!("{min_base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session.open",
            "params": {
                "protocol_version": "0.1.0",
                "workspace": ws
            }
        }))
        .send()
        .await
        .expect("r4")
        .json()
        .await
        .expect("json");
    assert_eq!(r4["error"]["code"], -32602);
    assert_eq!(
        r4["error"]["data"]["details"]["reason"],
        "unsupported_protocol_version"
    );
}

#[tokio::test]
async fn rfc0002_profile_negotiation_and_gating() {
    let bootstrap = "boot-profiles";
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty()
        .with_enabled_profiles(vec!["axp.core".to_owned(), "axp.delegation".to_owned()]);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    // 1. required_profiles missing/unenabled -> profile_unavailable
    let missing: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "required_profiles": ["axp.state"]
            }
        }))
        .send()
        .await
        .expect("missing profile")
        .json()
        .await
        .expect("json");
    assert_eq!(missing["error"]["code"], -32602);
    assert_eq!(
        missing["error"]["data"]["details"]["reason"],
        "profile_unavailable"
    );
    assert_eq!(
        missing["error"]["data"]["details"]["missing"],
        json!(["axp.state"])
    );

    // 2. required_profiles outside explicit profiles -> -32602
    let outside: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.2"] },
                "required_profiles": ["axp.delegation"]
            }
        }))
        .send()
        .await
        .expect("outside profile")
        .json()
        .await
        .expect("json");
    assert_eq!(outside["error"]["code"], -32602);

    // 3. Session without axp.state and axp.artifact
    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.2"] }
            }
        }))
        .send()
        .await
        .expect("open core-only")
        .json()
        .await
        .expect("json");
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    let state_list: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "state.list",
            "params": { "session_id": sid, "cap_token": tok }
        }))
        .send()
        .await
        .expect("state.list")
        .json()
        .await
        .expect("json");
    assert_eq!(state_list["error"]["code"], -32003);

    let sub_resp = client
        .get(format!("{base}/state/subscribe?session_id={sid}"))
        .header("authorization", format!("Bearer {tok}"))
        .send()
        .await
        .expect("state subscribe");
    assert_eq!(sub_resp.status(), StatusCode::NOT_IMPLEMENTED);

    let put_art = client
        .put(format!("{base}/artifacts"))
        .header("authorization", format!("Bearer {tok}"))
        .header("x-axp-session-id", sid)
        .body("hello")
        .send()
        .await
        .expect("put artifact");
    assert_eq!(put_art.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn rfc0002_grants_and_required_guarantees_fail_closed() {
    let bootstrap = "boot-grants";
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty();
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    // 1. pty.open -> grant_unimplemented even under dev-none
    let pty_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.2"] },
                "capabilities": ["pty.open"]
            }
        }))
        .send()
        .await
        .expect("pty")
        .json()
        .await
        .expect("json");
    assert_eq!(pty_resp["error"]["code"], -32002);
    assert_eq!(
        pty_resp["error"]["data"]["details"]["reason"],
        "grant_unimplemented"
    );

    // 2. net.connect(example.com) under dev-none -> enforced_by: "none"
    let net_dev: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["net.connect(example.com)"]
            }
        }))
        .send()
        .await
        .expect("net dev-none")
        .json()
        .await
        .expect("json");
    let grants = net_dev["result"]["grants"].as_array().unwrap();
    assert_eq!(grants[0]["enforced_by"], "none");

    // 3. net.connect(example.com) under kernel-lsm -> net.egress_scope when probe_egress is true,
    //    or grant_unenforced (egress_backend_unavailable) when unavailable.
    let net_os: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lsm",
                "capabilities": ["net.connect(example.com)"]
            }
        }))
        .send()
        .await
        .expect("net os-sandbox")
        .json()
        .await
        .expect("json");
    if axp_core::AxpRuntime::new()
        .egress_availability(axp_proto::EnforcementTier::KernelLsm)
        .await
        == axp_core::EgressAvailability::Available
    {
        let grants = net_os["result"]["grants"].as_array().unwrap();
        assert_eq!(grants[0]["enforced_by"], "runtime");
        assert_eq!(grants[0]["guarantees"], json!(["net.egress_scope"]));
    } else {
        assert_eq!(net_os["error"]["code"], -32002);
        assert_eq!(
            net_os["error"]["data"]["details"]["reason"],
            "grant_unenforced"
        );
        assert_eq!(
            net_os["error"]["data"]["details"]["cause"],
            "egress_backend_unavailable"
        );
    }

    // 3b. net.connect(example.com) under container -> grant_unenforced (egress_backend_unavailable)
    let net_container: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "container",
                "capabilities": ["net.connect(example.com)"]
            }
        }))
        .send()
        .await
        .expect("net container")
        .json()
        .await
        .expect("json");
    assert_eq!(net_container["error"]["code"], -32002);
    assert_eq!(
        net_container["error"]["data"]["details"]["reason"],
        "grant_unenforced"
    );
    assert_eq!(
        net_container["error"]["data"]["details"]["cause"],
        "egress_backend_unavailable"
    );

    // 4. required_guarantees: ["fs.write_scope"] under dev-none -> guarantee_unavailable
    let req_g: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "required_guarantees": ["fs.write_scope"]
            }
        }))
        .send()
        .await
        .expect("req_g")
        .json()
        .await
        .expect("json");
    assert_eq!(req_g["error"]["code"], -32002);
    assert_eq!(
        req_g["error"]["data"]["details"]["reason"],
        "guarantee_unavailable"
    );
    assert_eq!(
        req_g["error"]["data"]["details"]["missing"],
        json!(["fs.write_scope"])
    );
}

#[tokio::test]
async fn rfc0002_delegation_resource_subset_and_widening_rejected() {
    let bootstrap = "boot-del-res";
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().to_string_lossy().into_owned();
    let other_dir = tempfile::tempdir().expect("other tempdir");
    let other_ws = other_dir.path().to_string_lossy().into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    // Open 0.2.0 parent with workspace resource
    let p2: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["fs.read($workspace)"]
            }
        }))
        .send()
        .await
        .expect("p2")
        .json()
        .await
        .expect("json");
    let sid2 = p2["result"]["session_id"].as_str().unwrap();
    let tok2 = p2["result"]["cap_token"].as_str().unwrap();

    // Narrowing to resources: [] succeeds
    let narrow: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok2}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.delegate",
            "params": {
                "session_id": sid2,
                "cap_token": tok2,
                "capabilities": [],
                "resources": []
            }
        }))
        .send()
        .await
        .expect("narrow")
        .json()
        .await
        .expect("json");
    assert_eq!(narrow["result"]["resources"], json!([]));

    // Widening to unbound resource -> delegation_widens
    let widen: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok2}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.delegate",
            "params": {
                "session_id": sid2,
                "cap_token": tok2,
                "capabilities": [],
                "resources": [{ "kind": "workspace", "id": other_ws }]
            }
        }))
        .send()
        .await
        .expect("widen")
        .json()
        .await
        .expect("json");
    assert_eq!(widen["error"]["code"], -32002);
    assert_eq!(
        widen["error"]["data"]["details"]["reason"],
        "delegation_widens"
    );

    // 0.1.0 parent session rejects `resources` on session.delegate -> version_field_mismatch
    let p1: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session.open",
            "params": {
                "protocol_version": "0.1.0",
                "sandbox_tier": "dev-none",
                "workspace": ws
            }
        }))
        .send()
        .await
        .expect("p1")
        .json()
        .await
        .expect("json");
    let sid1 = p1["result"]["session_id"].as_str().unwrap();
    let tok1 = p1["result"]["cap_token"].as_str().unwrap();

    let del1: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok1}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session.delegate",
            "params": {
                "session_id": sid1,
                "cap_token": tok1,
                "capabilities": [],
                "resources": []
            }
        }))
        .send()
        .await
        .expect("del1")
        .json()
        .await
        .expect("json");
    assert_eq!(del1["error"]["code"], -32602);
    assert_eq!(
        del1["error"]["data"]["details"]["reason"],
        "version_field_mismatch"
    );
}

#[tokio::test]
async fn rfc0002_idempotency_conflict_and_state_replay_gap() {
    let bootstrap = "boot-idem-gap";
    let provider = InProcessProvider::builder("idem")
        .capability(
            "echo_val",
            "Echoes a value",
            "echo_val(v: integer) -> object",
            json!({ "type": "object", "properties": { "v": { "type": "integer" } } }),
            |params, _ctx| Box::pin(async move { InProcessOutput::json(&params) }),
        )
        .build()
        .expect("provider");
    let runtime = AxpRuntime::new();
    runtime
        .register_provider(Arc::new(provider))
        .expect("register");

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_allow_in_process_providers(true)
        .with_default_workspace_empty();
    let base = spawn_server_with(AppState::with_runtime(runtime).with_policy(policy)).await;
    let client = reqwest::Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["tool:echo_val"]
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    // 1. Idempotency conflict (-32005)
    let first: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "idempotency_key": "k1",
                "kind": "capability",
                "name": "echo_val",
                "params": { "v": 1 }
            }
        }))
        .send()
        .await
        .expect("first")
        .json()
        .await
        .expect("json");
    assert!(first["error"].is_null(), "first job.start failed: {first}");

    let conflict: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "idempotency_key": "k1",
                "kind": "capability",
                "name": "echo_val",
                "params": { "v": 2 }
            }
        }))
        .send()
        .await
        .expect("conflict")
        .json()
        .await
        .expect("json");
    assert_eq!(conflict["error"]["code"], -32005);
    assert_eq!(
        conflict["error"]["data"]["details"]["reason"],
        "idempotency_conflict"
    );

    // 2. State replay gap (HTTP 409)
    let gap_resp = client
        .get(format!("{base}/state/subscribe?session_id={sid}"))
        .header("authorization", format!("Bearer {tok}"))
        .header("last-event-id", "999999")
        .send()
        .await
        .expect("state subscribe");
    assert_eq!(gap_resp.status(), StatusCode::CONFLICT);
    let gap_body: Value = gap_resp.json().await.expect("gap json");
    assert_eq!(gap_body["error"]["data"]["details"]["reason"], "replay_gap");
    assert!(gap_body["error"]["data"]["details"]["earliest_seq"].is_u64());
    assert!(gap_body["error"]["data"]["details"]["latest_seq"].is_u64());
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0002_no_implicit_workspace_read_enforced_for_read_file_and_0_1_0_compat() {
    let bootstrap = "boot-read-file-compat";
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().to_string_lossy().into_owned();
    std::fs::write(dir.path().join("hello.txt"), "hello-rfc0002").expect("write hello.txt");

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = Client::new();

    // 1. 0.2.0 session with tool:read_file but NO fs.read($workspace) -> -32002 CapabilityDenied.
    let open_v2_denied: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["tool:read_file"]
            }
        }))
        .send()
        .await
        .expect("open v2 denied")
        .json()
        .await
        .expect("json");
    assert!(open_v2_denied["error"].is_null(), "open: {open_v2_denied}");
    let sid_denied = open_v2_denied["result"]["session_id"].as_str().unwrap();
    let tok_denied = open_v2_denied["result"]["cap_token"].as_str().unwrap();

    let start_denied: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok_denied}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid_denied,
                "cap_token": tok_denied,
                "kind": "capability",
                "name": "read_file",
                "params": { "path": "hello.txt" },
                "wait_ms": 5000
            }
        }))
        .send()
        .await
        .expect("start denied")
        .json()
        .await
        .expect("json");
    assert_eq!(start_denied["error"]["code"], DENIED);
    assert_eq!(start_denied["error"]["data"]["kind"], "forbidden");

    // 2. 0.2.0 session with tool:read_file + fs.read($workspace) -> succeeds.
    let open_v2_ok: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["tool:read_file", "fs.read($workspace)"]
            }
        }))
        .send()
        .await
        .expect("open v2 ok")
        .json()
        .await
        .expect("json");
    assert!(open_v2_ok["error"].is_null(), "open: {open_v2_ok}");
    let sid_ok = open_v2_ok["result"]["session_id"].as_str().unwrap();
    let tok_ok = open_v2_ok["result"]["cap_token"].as_str().unwrap();

    let start_ok: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok_ok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "job.start",
            "params": {
                "session_id": sid_ok,
                "cap_token": tok_ok,
                "kind": "capability",
                "name": "read_file",
                "params": { "path": "hello.txt" },
                "wait_ms": 5000
            }
        }))
        .send()
        .await
        .expect("start ok")
        .json()
        .await
        .expect("json");
    assert!(start_ok["error"].is_null(), "start ok error: {start_ok}");
    assert_eq!(start_ok["result"]["status"]["status"], "exited");
    assert_eq!(start_ok["result"]["status"]["code"], 0);
    let jid_ok = start_ok["result"]["job_id"].as_str().unwrap();
    let mut attach_ok = client
        .get(format!(
            "{base}/job/attach?session_id={sid_ok}&job_id={jid_ok}&from_offset=0"
        ))
        .header("authorization", format!("Bearer {tok_ok}"))
        .send()
        .await
        .expect("attach ok");
    assert_eq!(attach_ok.status(), StatusCode::OK);
    let mut buf = Vec::new();
    let mut content = Vec::new();
    while let Some((_, frame)) = next_sse_log_frame(&mut attach_ok, &mut buf).await {
        content.extend_from_slice(&frame.data);
    }
    assert!(
        String::from_utf8_lossy(&content).contains("hello-rfc0002"),
        "expected file contents in attach stream, got: {:?}",
        String::from_utf8_lossy(&content)
    );

    // 3. 0.1.0 session with tool:read_file only (no fs.read) -> still succeeds for compatibility.
    let open_v1: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session.open",
            "params": {
                "protocol_version": "0.1.0",
                "sandbox_tier": "dev-none",
                "workspace": ws,
                "capabilities": ["tool:read_file"]
            }
        }))
        .send()
        .await
        .expect("open v1")
        .json()
        .await
        .expect("json");
    assert!(open_v1["error"].is_null(), "open v1: {open_v1}");
    let sid_v1 = open_v1["result"]["session_id"].as_str().unwrap();
    let tok_v1 = open_v1["result"]["cap_token"].as_str().unwrap();

    let start_v1: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok_v1}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "job.start",
            "params": {
                "session_id": sid_v1,
                "cap_token": tok_v1,
                "kind": "capability",
                "name": "read_file",
                "params": { "path": "hello.txt" },
                "wait_ms": 5000
            }
        }))
        .send()
        .await
        .expect("start v1")
        .json()
        .await
        .expect("json");
    assert!(start_v1["error"].is_null(), "start v1 error: {start_v1}");
    assert_eq!(start_v1["result"]["status"]["status"], "exited");
    assert_eq!(start_v1["result"]["status"]["code"], 0);
}

#[tokio::test]
async fn rfc0002_opaque_workspace_redacts_error_paths_and_rejects_relative_id() {
    let bootstrap = "boot-opaque-redact";
    let root = tempfile::tempdir().expect("tempdir");
    let root_raw = root.path().to_string_lossy().into_owned();
    let root_canon = std::fs::canonicalize(root.path())
        .expect("canonicalize root")
        .to_string_lossy()
        .into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_per_session(root.path())
        .expect("default workspace per session")
        .with_max_capabilities(CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::Tool("read_file".into()),
        ]));
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = Client::new();

    let assert_no_root_leak = |resp: &Value, label: &str| {
        let text = resp.to_string();
        assert!(
            !text.contains(&root_raw),
            "{label}: error leaked raw root `{root_raw}`: {text}"
        );
        assert!(
            !text.contains(&root_canon),
            "{label}: error leaked canonical root `{root_canon}`: {text}"
        );
    };

    // 1. max_capabilities ceiling error on opaque workspace must redact real path.
    let ceil_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["fs.write($workspace)"]
            }
        }))
        .send()
        .await
        .expect("ceiling err")
        .json()
        .await
        .expect("json");
    assert_eq!(ceil_err["error"]["code"], DENIED);
    assert_no_root_leak(&ceil_err, "max_capabilities ceiling");

    // 2. Open valid opaque session, then trigger resolve_cwd error -> redacts real path.
    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["proc.spawn"]
            }
        }))
        .send()
        .await
        .expect("open opaque")
        .json()
        .await
        .expect("json");
    assert!(open_resp["error"].is_null(), "open: {open_resp}");
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    let cwd_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi",
                "cwd": "nonexistent"
            }
        }))
        .send()
        .await
        .expect("cwd err")
        .json()
        .await
        .expect("json");
    assert_eq!(cwd_err["error"]["code"], axp_transport::INVALID_PARAMS);
    assert_no_root_leak(&cwd_err, "resolve_cwd");

    // 3. Remove ephemeral session dir, then trigger verify_identity -> resource_unavailable, redacted.
    let subdirs: Vec<_> = std::fs::read_dir(root.path())
        .expect("read_dir")
        .flatten()
        .collect();
    assert_eq!(subdirs.len(), 1);
    std::fs::remove_dir_all(subdirs[0].path()).expect("remove ephemeral workspace");

    let unavail_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi"
            }
        }))
        .send()
        .await
        .expect("unavail err")
        .json()
        .await
        .expect("json");
    assert_eq!(unavail_err["error"]["code"], axp_transport::CONFLICT);
    assert_eq!(
        unavail_err["error"]["data"]["details"]["reason"],
        "resource_unavailable"
    );
    assert_no_root_leak(&unavail_err, "verify_identity");

    // 4. Relative workspace id "." in 0.2.0 resources is rejected with -32602.
    let rel_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": "." }]
            }
        }))
        .send()
        .await
        .expect("rel err")
        .json()
        .await
        .expect("json");
    assert_eq!(rel_err["error"]["code"], axp_transport::INVALID_PARAMS);
}

#[tokio::test]
async fn rfc0002_workspace_deleted_or_replaced_returns_resource_unavailable() {
    let bootstrap = "boot-ws-unavail";
    let parent = tempfile::tempdir().expect("tempdir");
    let ws_dir = parent.path().join("ws");
    std::fs::create_dir(&ws_dir).expect("create ws");
    let ws = ws_dir.to_string_lossy().into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true);
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["proc.spawn"]
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    assert!(open_resp["error"].is_null(), "open: {open_resp}");
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    // 1. Delete bound workspace directory -> -32005 conflict / resource_unavailable.
    std::fs::remove_dir_all(&ws_dir).expect("remove ws_dir");
    let deleted_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi"
            }
        }))
        .send()
        .await
        .expect("deleted job.start")
        .json()
        .await
        .expect("json");
    assert_eq!(deleted_err["error"]["code"], axp_transport::CONFLICT);
    assert_eq!(deleted_err["error"]["data"]["kind"], "conflict");
    assert_eq!(
        deleted_err["error"]["data"]["details"]["reason"],
        "resource_unavailable"
    );

    // 2. Recreate a different directory at the same path -> still resource_unavailable.
    std::fs::create_dir(&ws_dir).expect("recreate ws_dir");
    let replaced_err: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi"
            }
        }))
        .send()
        .await
        .expect("replaced job.start")
        .json()
        .await
        .expect("json");
    assert_eq!(replaced_err["error"]["code"], axp_transport::CONFLICT);
    assert_eq!(replaced_err["error"]["data"]["kind"], "conflict");
    assert_eq!(
        replaced_err["error"]["data"]["details"]["reason"],
        "resource_unavailable"
    );
}

#[tokio::test]
async fn rfc0002_profile_validation_resource_limits_and_check_precedence() {
    let bootstrap = "boot-profile-precedence";
    let dir1 = tempfile::tempdir().expect("dir1");
    let dir2 = tempfile::tempdir().expect("dir2");
    let ws1 = dir1.path().to_string_lossy().into_owned();
    let ws2 = dir2.path().to_string_lossy().into_owned();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty();
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = Client::new();

    // 1. Malformed profile versions ("0.2.0", "bad") -> -32602.
    for bad_ver in ["0.2.0", "bad"] {
        let resp: Value = client
            .post(format!("{base}/"))
            .header("authorization", format!("Bearer {bootstrap}"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "session.open",
                "params": {
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "dev-none",
                    "profiles": { "axp.core": [bad_ver] }
                }
            }))
            .send()
            .await
            .expect("malformed profile version")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["code"],
            axp_transport::INVALID_PARAMS,
            "expected -32602 for version `{bad_ver}`, got: {resp}"
        );
    }

    // 2. Exact <major>.<minor> mismatch including axp.core: ["0.1"] -> profile_unavailable.
    let core_mismatch: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.1"] }
            }
        }))
        .send()
        .await
        .expect("core mismatch")
        .json()
        .await
        .expect("json");
    assert_eq!(
        core_mismatch["error"]["code"],
        axp_transport::INVALID_PARAMS
    );
    assert_eq!(
        core_mismatch["error"]["data"]["details"]["reason"],
        "profile_unavailable"
    );

    let state_mismatch: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.2"], "axp.state": ["0.1"] },
                "required_profiles": ["axp.state"]
            }
        }))
        .send()
        .await
        .expect("state mismatch")
        .json()
        .await
        .expect("json");
    assert_eq!(
        state_mismatch["error"]["code"],
        axp_transport::INVALID_PARAMS
    );
    assert_eq!(
        state_mismatch["error"]["data"]["details"]["reason"],
        "profile_unavailable"
    );
    assert_eq!(
        state_mismatch["error"]["data"]["details"]["missing"],
        json!(["axp.state"])
    );

    // 3. resource_limit (>1 workspace) -> -32602.
    let multi_ws: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [
                    { "kind": "workspace", "id": ws1 },
                    { "kind": "workspace", "id": ws2 }
                ]
            }
        }))
        .send()
        .await
        .expect("multi ws")
        .json()
        .await
        .expect("json");
    assert_eq!(multi_ws["error"]["code"], axp_transport::INVALID_PARAMS);
    assert_eq!(
        multi_ws["error"]["data"]["details"]["reason"],
        "resource_limit"
    );

    // 4. resource_kind_unsupported (kind: "display") -> -32602.
    let bad_kind: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "display", "id": ":0" }]
            }
        }))
        .send()
        .await
        .expect("bad kind")
        .json()
        .await
        .expect("json");
    assert_eq!(bad_kind["error"]["code"], axp_transport::INVALID_PARAMS);
    assert_eq!(
        bad_kind["error"]["data"]["details"]["reason"],
        "resource_kind_unsupported"
    );

    // 5. GET /artifacts/not-a-valid-digest returns 403 (not 404) when artifact.read grant is missing.
    let no_art_open: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": []
            }
        }))
        .send()
        .await
        .expect("open no art")
        .json()
        .await
        .expect("json");
    let no_art_sid = no_art_open["result"]["session_id"].as_str().unwrap();
    let no_art_tok = no_art_open["result"]["cap_token"].as_str().unwrap();
    let invalid_digest_get = client
        .get(format!("{base}/artifacts/not-a-valid-digest"))
        .header("authorization", format!("Bearer {no_art_tok}"))
        .header("x-axp-session-id", no_art_sid)
        .send()
        .await
        .expect("get invalid digest");
    assert_eq!(invalid_digest_get.status(), StatusCode::FORBIDDEN);

    // 6. Unauthenticated 401/-32004 precedes 501/-32003 on disabled profile routes.
    let core_policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty()
        .with_enabled_profiles(vec!["axp.core".to_owned()]);
    let core_base = spawn_server_with(AppState::new().with_policy(core_policy)).await;

    let core_open: Value = client
        .post(format!("{core_base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["0.2"] }
            }
        }))
        .send()
        .await
        .expect("open core")
        .json()
        .await
        .expect("json");
    let core_sid = core_open["result"]["session_id"].as_str().unwrap();
    let core_tok = core_open["result"]["cap_token"].as_str().unwrap();
    let wrong_tok = "ct_wrong_token";

    let unauth_state_rpc: Value = client
        .post(format!("{core_base}/"))
        .header("authorization", format!("Bearer {wrong_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "state.list",
            "params": { "session_id": core_sid, "cap_token": wrong_tok }
        }))
        .send()
        .await
        .expect("unauth state.list")
        .json()
        .await
        .expect("json");
    assert_eq!(unauth_state_rpc["error"]["code"], UNAUTHORIZED);

    let unauth_job_rpc: Value = client
        .post(format!("{core_base}/"))
        .header("authorization", format!("Bearer {wrong_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "job.start",
            "params": {
                "session_id": core_sid,
                "cap_token": wrong_tok,
                "kind": "command",
                "command": "echo hi"
            }
        }))
        .send()
        .await
        .expect("unauth job.start")
        .json()
        .await
        .expect("json");
    assert_eq!(unauth_job_rpc["error"]["code"], UNAUTHORIZED);

    for resp in [
        client
            .get(format!("{core_base}/state/subscribe?session_id={core_sid}"))
            .header("authorization", format!("Bearer {wrong_tok}"))
            .send()
            .await
            .expect("unauth state/subscribe"),
        client
            .put(format!("{core_base}/artifacts"))
            .header("authorization", format!("Bearer {wrong_tok}"))
            .header("x-axp-session-id", core_sid)
            .body("hello")
            .send()
            .await
            .expect("unauth put artifacts"),
        client
            .get(format!("{core_base}/artifacts/not-a-valid-digest"))
            .header("authorization", format!("Bearer {wrong_tok}"))
            .header("x-axp-session-id", core_sid)
            .send()
            .await
            .expect("unauth get artifact"),
        client
            .get(format!(
                "{core_base}/job/attach?session_id={core_sid}&job_id=j_1"
            ))
            .header("authorization", format!("Bearer {wrong_tok}"))
            .send()
            .await
            .expect("unauth job/attach"),
    ] {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value = resp.json().await.expect("unauth body json");
        assert_eq!(body["error"]["code"], UNAUTHORIZED);
    }

    // Authenticated core-only calls still yield 501 / -32003.
    let disabled_state_rpc: Value = client
        .post(format!("{core_base}/"))
        .header("authorization", format!("Bearer {core_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "state.list",
            "params": { "session_id": core_sid, "cap_token": core_tok }
        }))
        .send()
        .await
        .expect("disabled state.list")
        .json()
        .await
        .expect("json");
    assert_eq!(
        disabled_state_rpc["error"]["code"],
        axp_transport::NOT_IMPLEMENTED
    );
    assert_eq!(
        client
            .get(format!(
                "{core_base}/job/attach?session_id={core_sid}&job_id=j_1"
            ))
            .header("authorization", format!("Bearer {core_tok}"))
            .send()
            .await
            .expect("disabled job/attach")
            .status(),
        StatusCode::NOT_IMPLEMENTED
    );
}

#[tokio::test]
async fn rfc0002_state_subscribe_last_event_id_zero_and_eviction_gap() {
    let bootstrap = "boot-state-zero-evict";
    let runtime = AxpRuntime::new();
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty();
    let base = spawn_server_with(AppState::with_runtime(runtime.clone()).with_policy(policy)).await;
    let client = Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none"
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    let sid = open_resp["result"]["session_id"].as_str().unwrap();
    let tok = open_resp["result"]["cap_token"].as_str().unwrap();

    // 1. Last-Event-ID: 0 on an empty store returns 200 OK.
    let empty_sub = client
        .get(format!("{base}/state/subscribe?session_id={sid}"))
        .header("authorization", format!("Bearer {tok}"))
        .header("last-event-id", "0")
        .send()
        .await
        .expect("empty state subscribe");
    assert_eq!(empty_sub.status(), StatusCode::OK);
    drop(empty_sub);

    // 2. Push > capacity events so seq 1 is evicted.
    let total_events = axp_core::DEFAULT_STATE_EVENT_CAPACITY + 5;
    for i in 0..total_events {
        runtime.state().set(
            format!("state://test/{i}"),
            "application/json",
            json!({ "i": i }),
        );
    }

    // 3. Last-Event-ID: 0 now fails with 409 replay_gap + earliest_seq/latest_seq.
    let gap_resp = client
        .get(format!("{base}/state/subscribe?session_id={sid}"))
        .header("authorization", format!("Bearer {tok}"))
        .header("last-event-id", "0")
        .send()
        .await
        .expect("evicted state subscribe");
    assert_eq!(gap_resp.status(), StatusCode::CONFLICT);
    let gap_body: Value = gap_resp.json().await.expect("gap json");
    assert_eq!(gap_body["error"]["data"]["details"]["reason"], "replay_gap");
    let earliest = gap_body["error"]["data"]["details"]["earliest_seq"]
        .as_u64()
        .expect("earliest_seq u64");
    let latest = gap_body["error"]["data"]["details"]["latest_seq"]
        .as_u64()
        .expect("latest_seq u64");
    assert!(earliest > 1, "expected seq 1 evicted, earliest={earliest}");
    assert!(latest >= earliest, "latest={latest} < earliest={earliest}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0002_session_ttl_expiry_cancels_inflight_job_and_closes_attach() {
    let bootstrap = "boot-ttl-expiry";
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().to_string_lossy().into_owned();
    let runtime = AxpRuntime::new();

    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true);
    let base = spawn_server_with(AppState::with_runtime(runtime.clone()).with_policy(policy)).await;
    let client = Client::new();

    let open_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["proc.spawn"]
            }
        }))
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    let parent_sid = open_resp["result"]["session_id"].as_str().unwrap();
    let parent_tok = open_resp["result"]["cap_token"].as_str().unwrap();

    let del_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {parent_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.delegate",
            "params": {
                "session_id": parent_sid,
                "cap_token": parent_tok,
                "capabilities": ["proc.spawn"],
                "ttl_secs": 1
            }
        }))
        .send()
        .await
        .expect("delegate")
        .json()
        .await
        .expect("json");
    assert!(del_resp["error"].is_null(), "delegate: {del_resp}");
    let child_sid = del_resp["result"]["session_id"].as_str().unwrap();
    let child_tok = del_resp["result"]["cap_token"].as_str().unwrap();

    let start_resp: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {child_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": child_sid,
                "cap_token": child_tok,
                "kind": "command",
                "command": "sleep 10"
            }
        }))
        .send()
        .await
        .expect("job.start")
        .json()
        .await
        .expect("json");
    assert!(start_resp["error"].is_null(), "job.start: {start_resp}");
    let jid = start_resp["result"]["job_id"].as_str().unwrap();

    let mut attach_resp = client
        .get(format!(
            "{base}/job/attach?session_id={child_sid}&job_id={jid}&from_offset=0"
        ))
        .header("authorization", format!("Bearer {child_tok}"))
        .send()
        .await
        .expect("attach");
    assert_eq!(attach_resp.status(), StatusCode::OK);

    // Upon TTL=1s expiry, the attach stream must close promptly (within 3s).
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(_chunk) = attach_resp.chunk().await.expect("attach chunk") {}
    })
    .await
    .expect("attach stream did not close promptly after delegated session TTL expiry");

    // The in-flight job must be cancelled/reclaimed and the expired token rejected.
    let job_id = JobId(jid.to_owned());
    let mut cancelled_or_reclaimed = false;
    for _ in 0..80 {
        match runtime.jobs().get(&job_id) {
            None => {
                cancelled_or_reclaimed = true;
                break;
            }
            Some(handle) => {
                let status = handle
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .status
                    .clone();
                if status == JobStatus::Killed {
                    cancelled_or_reclaimed = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cancelled_or_reclaimed,
        "expected job {jid} to be cancelled (Killed) or reclaimed after delegated session expiry"
    );

    let after_status: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {child_tok}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "job.status",
            "params": {
                "session_id": child_sid,
                "cap_token": child_tok,
                "job_id": jid
            }
        }))
        .send()
        .await
        .expect("post-expiry status")
        .json()
        .await
        .expect("json");
    assert_eq!(after_status["error"]["code"], UNAUTHORIZED);
}

#[tokio::test]
async fn vendor_profile_negotiation_respects_policy_and_version() {
    let bootstrap = "boot-vendor";
    let enabled_policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty()
        .with_enabled_profiles(vec!["axp.core".to_owned(), "x-acme.cad".to_owned()]);
    let base = spawn_server_with(AppState::new().with_policy(enabled_policy)).await;
    let client = reqwest::Client::new();

    // 1. Omitted profiles negotiates enabled vendor profile at 0.2.
    let omitted: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none"
            }
        }))
        .send()
        .await
        .expect("omitted profiles")
        .json()
        .await
        .expect("json");
    assert_eq!(
        omitted["result"]["profiles"]["x-acme.cad"]["version"],
        "0.2"
    );

    // 2. Explicit profiles + required_profiles succeeds when 0.2 is requested.
    let explicit: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": {
                    "axp.core": ["0.2"],
                    "x-acme.cad": ["0.2"]
                },
                "required_profiles": ["x-acme.cad"]
            }
        }))
        .send()
        .await
        .expect("explicit vendor profile")
        .json()
        .await
        .expect("json");
    assert_eq!(
        explicit["result"]["profiles"]["x-acme.cad"]["version"],
        "0.2"
    );

    // 3. Unsupported version fails closed with ProfileUnavailable.
    let bad_version: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": {
                    "axp.core": ["0.2"],
                    "x-acme.cad": ["9.9"]
                },
                "required_profiles": ["x-acme.cad"]
            }
        }))
        .send()
        .await
        .expect("unsupported vendor version")
        .json()
        .await
        .expect("json");
    assert_eq!(bad_version["error"]["code"], -32602);
    assert_eq!(
        bad_version["error"]["data"]["details"]["reason"],
        "profile_unavailable"
    );
    assert_eq!(
        bad_version["error"]["data"]["details"]["missing"],
        json!(["x-acme.cad"])
    );

    // 4. Unenabled vendor profile fails closed with ProfileUnavailable.
    let disabled_policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_default_workspace_empty()
        .with_enabled_profiles(vec!["axp.core".to_owned()]);
    let disabled_base = spawn_server_with(AppState::new().with_policy(disabled_policy)).await;
    let unenabled: Value = client
        .post(format!("{disabled_base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "profiles": {
                    "axp.core": ["0.2"],
                    "x-acme.cad": ["0.2"]
                },
                "required_profiles": ["x-acme.cad"]
            }
        }))
        .send()
        .await
        .expect("unenabled vendor profile")
        .json()
        .await
        .expect("json");
    assert_eq!(unenabled["error"]["code"], -32602);
    assert_eq!(
        unenabled["error"]["data"]["details"]["reason"],
        "profile_unavailable"
    );
    assert_eq!(
        unenabled["error"]["data"]["details"]["missing"],
        json!(["x-acme.cad"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0002_job_attach_replay_gap() {
    let bootstrap = "rfc0002-replay-gap-bootstrap";
    let dir = tempfile::tempdir().expect("tempdir");
    let policy = axp_transport::ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap token")
        .with_allow_dev_none(true)
        .with_workspace_roots([dir.path()])
        .expect("workspace roots");
    let base = spawn_server_with(AppState::new().with_policy(policy)).await;
    let client = reqwest::Client::new();

    let open: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {bootstrap}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["proc.spawn"],
                "resources": [{"kind": "workspace", "id": dir.path()}]
            }
        }))
        .send()
        .await
        .expect("session.open")
        .json()
        .await
        .expect("json");
    let sid = open["result"]["session_id"].as_str().expect("session_id");
    let token = open["result"]["cap_token"].as_str().expect("cap_token");

    // Start a command job (emits both legacy log frames and structured event frames).
    let sub: Value = client
        .post(format!("{base}/"))
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": token,
                "kind": "command",
                "command": "echo replay-gap-check",
                "wait_ms": 5000
            }
        }))
        .send()
        .await
        .expect("job.start command")
        .json()
        .await
        .expect("json");
    let jid = sub["result"]["job_id"].as_str().expect("job_id");

    for fmt in ["log", "structured"] {
        // Attach from 0 to drain and find the last SSE id.
        let full_resp = client
            .get(format!(
                "{base}/job/attach?session_id={sid}&job_id={jid}&format={fmt}&from_offset=0"
            ))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .expect("full attach");
        assert_eq!(full_resp.status(), StatusCode::OK);
        let full_body = full_resp.text().await.expect("body");
        let last_seq: u64 = full_body
            .lines()
            .filter_map(|l| l.strip_prefix("id:"))
            .filter_map(|v| v.trim().parse::<u64>().ok())
            .max()
            .expect("at least one SSE id");
        // Valid Last-Event-ID at last_seq returns 200 OK with empty tail
        // (attach_sse resumes at Last-Event-ID + 1).
        let eos_resp = client
            .get(format!(
                "{base}/job/attach?session_id={sid}&job_id={jid}&format={fmt}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("last-event-id", last_seq.to_string())
            .send()
            .await
            .expect("eos attach");
        assert_eq!(eos_resp.status(), StatusCode::OK);
        let eos_body = eos_resp.text().await.expect("eos body");
        assert!(
            !eos_body.lines().any(|l| l.starts_with("id:")),
            "expected empty tail for {fmt} at {last_seq}: {eos_body}"
        );

        // Out-of-window Last-Event-ID returns 409 Conflict with replay_gap details.
        let gap_resp = client
            .get(format!(
                "{base}/job/attach?session_id={sid}&job_id={jid}&format={fmt}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("last-event-id", "1000000")
            .send()
            .await
            .expect("gap attach");
        assert_eq!(gap_resp.status(), StatusCode::CONFLICT);
        let gap_json: Value = gap_resp.json().await.expect("gap json");
        assert_eq!(gap_json["error"]["data"]["details"]["reason"], "replay_gap");
        assert!(gap_json["error"]["data"]["details"]["earliest_seq"].is_u64());
        assert_eq!(gap_json["error"]["data"]["details"]["latest_seq"], last_seq);
    }
}

#[tokio::test]
async fn rfc0002_session_idle_timeout() {
    let client = Client::new();

    // 1. Omitted idle timeout -> lifecycle.idle_timeout_ms is null.
    let no_idle_state = AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let no_idle_base = spawn_server_with(no_idle_state).await;
    let open_no_idle: Value = client
        .post(&no_idle_base)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": []
            }
        }))
        .send()
        .await
        .expect("session.open without idle timeout")
        .json()
        .await
        .expect("json");
    assert!(open_no_idle["result"]["lifecycle"]["idle_timeout_ms"].is_null());

    // 2. Configured idle timeout + PerSessionSubdir ephemeral workspace.
    let temp = tempfile::tempdir().expect("tempdir");
    let mut policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_session_idle_timeout(Some(std::time::Duration::from_millis(120)));
    policy.default_workspace = Some(axp_transport::DefaultWorkspace::PerSessionSubdir(
        temp.path().to_path_buf(),
    ));
    let state = AppState::new().with_policy(policy);
    let base = spawn_server_with(state.clone()).await;

    let open_resp: Value = client
        .post(&base)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session.open",
            "params": {
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": []
            }
        }))
        .send()
        .await
        .expect("session.open with idle timeout")
        .json()
        .await
        .expect("json");
    assert_eq!(
        open_resp["result"]["lifecycle"]["idle_timeout_ms"],
        json!(120)
    );
    let sid = open_resp["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let token = open_resp["result"]["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();

    // Ephemeral workspace directory should exist while session is active.
    let entries_before: Vec<_> = std::fs::read_dir(temp.path()).expect("read_dir").collect();
    assert_eq!(entries_before.len(), 1);

    // Authenticated call before timeout keeps the session alive.
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let ping_ok = client
        .post(&base)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "axp.index",
            "params": { "session_id": sid }
        }))
        .send()
        .await
        .expect("axp.index");
    assert_eq!(ping_ok.status(), StatusCode::OK);
    let ping_ok_body: Value = ping_ok.json().await.expect("json");
    assert!(ping_ok_body["result"].is_object());

    // Wait another 70ms (140ms total, 70ms since axp.index) -> still alive.
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let ping_still_ok = client
        .post(&base)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "axp.index",
            "params": { "session_id": sid }
        }))
        .send()
        .await
        .expect("axp.index 2");
    assert_eq!(ping_still_ok.status(), StatusCode::OK);
    let ping_still_ok_body: Value = ping_still_ok.json().await.expect("json");
    assert!(ping_still_ok_body["result"].is_object());

    // Wait past idle_timeout -> subsequent RPC fails with JSON-RPC UNAUTHORIZED (-32004).
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let ping_expired = client
        .post(&base)
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "axp.index",
            "params": { "session_id": sid }
        }))
        .send()
        .await
        .expect("axp.index expired");
    assert_eq!(ping_expired.status(), StatusCode::OK);
    let ping_expired_body: Value = ping_expired.json().await.expect("json");
    assert_eq!(ping_expired_body["error"]["code"], json!(-32004));

    // Reaping tears down the session and removes the PerSessionSubdir ephemeral workspace.
    state.reap_expired_sessions();
    assert!(
        state
            .sessions
            .get(&axp_proto::SessionId(sid.to_owned()))
            .is_none()
    );
    let entries_after: Vec<_> = std::fs::read_dir(temp.path()).expect("read_dir").collect();
    assert!(
        entries_after.is_empty(),
        "ephemeral workspace should be removed after reaping"
    );
}
