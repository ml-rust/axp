//! A real AXP server on an ephemeral port, and a proxy that can spoil its answers.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axp_conformance::{ConformanceConfig, StateTrigger, SuiteReport};
use axp_proto::{HostActor, HostPresence};
use axp_transport::{AppState, ServerPolicy, serve};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use axum::routing::any;
use bytes::Bytes;
use serde_json::{Value, json};

pub const BOOTSTRAP_TOKEN: &str = "conformance-bootstrap-token";

/// A running server and the workspace it serves.
pub struct Server {
    pub addr: SocketAddr,
    pub workspace: tempfile::TempDir,
    pub workspace_path: String,
    pub state_trigger: StateTrigger,
}

/// Start the real router with a bootstrap token, `dev-none` allowed, and one presence entry.
pub async fn start_server() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind an ephemeral port");
    let addr = listener.local_addr().expect("local address");
    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_bootstrap_token(BOOTSTRAP_TOKEN)
        .expect("valid bootstrap token");
    let state = AppState::new()
        .try_with_policy(policy)
        .expect("valid policy");
    let store = state.runtime.state().clone();
    store.set_presence(&HostPresence::new(HostActor::Idle, false, now_millis()));
    let trigger_store = store.clone();
    let state_trigger = StateTrigger::new(move || {
        trigger_store.set_presence(&HostPresence::new(HostActor::Agent, true, now_millis()));
        Ok(())
    });
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let workspace = tempfile::tempdir().expect("tempdir");
    let workspace_path = workspace
        .path()
        .canonicalize()
        .expect("canonicalize the workspace")
        .to_string_lossy()
        .into_owned();
    Server {
        addr,
        workspace,
        workspace_path,
        state_trigger,
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

/// The suite config for a server that is reached at `url`.
pub fn config_for(server: &Server, url: String) -> ConformanceConfig {
    ConformanceConfig::new(url, server.workspace_path.clone())
        .with_token(BOOTSTRAP_TOKEN)
        .with_sandbox_tier("dev-none")
        .with_builtin_tools()
        .with_state_trigger(server.state_trigger.clone())
}

/// Names of the cases that did not pass, with the reason.
pub fn describe_problems(report: &SuiteReport) -> String {
    report
        .cases
        .iter()
        .filter(|c| c.status != axp_conformance::Status::Passed)
        .map(|c| {
            format!(
                "{:?} {}::{}: {}",
                c.status,
                c.group,
                c.name,
                c.detail.as_deref().unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Names `group::name` of the failed cases.
pub fn failed(report: &SuiteReport) -> Vec<String> {
    report
        .cases
        .iter()
        .filter(|c| c.status == axp_conformance::Status::Failed)
        .map(|c| format!("{}::{}", c.group, c.name))
        .collect()
}

// ── Proxy ──────────────────────────────────────────────────────────────────

/// How the proxy spoils the answers of the real server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutation {
    /// Forward everything untouched.
    Transparent,
    /// Turn every refusal of a missing right or credential into a success.
    GrantEverything,
    /// Accept requests with unknown fields.
    IgnoreUnknownFields,
    /// Drop every resume position, so no stream replays or reports a gap.
    NoReplay,
    /// Answer 200 for 201 and 400 for 416.
    WrongStatus,
    /// Let a single-use ticket work again.
    TicketReusable,
    /// Hide foreign Host and Origin headers from the server.
    HostOriginIgnored,
    /// Keep the last of two equal names in a body or a query, as a parser that ignores repeats.
    IgnoreRepeatedFields,
    /// Reject valid `session.open` requests that bind a `workspace` resource.
    RejectWorkspaceKind,
    /// 01: `axp.describe_batch` returns a different signature than `axp.describe`.
    DiscoveryDescribeMismatch,
    /// 02: Advertised capability fails dispatch with `not_found`.
    AdvertisedCapabilityNoDispatch,
    /// 03: Capability `job.start` with invalid params is accepted instead of `-32602`.
    IncorrectSchemaAcceptance,
    /// 05: `session.delegate` accepts widening instead of returning `delegation_widens`.
    InvalidCapabilityNarrowing,
    /// 06: Cross-session `job.status` succeeds instead of returning `not_found`.
    IncorrectSessionOwnership,
    /// 07: `job.status` reports `failed` even when the SSE terminal event reported `exited`.
    ContradictoryTerminalStates,
    /// 09: `state.read` regresses `revision` on repeated reads.
    InvalidStateRevision,
    /// 10: `PUT /artifacts` reports a `byte_len` larger than the uploaded bytes.
    ArtifactLengthMismatch,
    /// 11: `GET /artifacts/{id}` truncates the returned artifact body.
    MissingArtifactBytes,
    /// 12: `GET /artifacts/{id}` with `Range` returns a wrong `Content-Range` header.
    IncorrectRangeResponse,
    /// 13: Closed session's token is still accepted on state/core calls.
    ClosedSessionStillAccepted,
    /// 14: `session.open` claims `enforced_by: "kernel_lsm"` on `dev-none`.
    IncorrectEnforcementReporting,
}

struct Proxy {
    upstream: String,
    own_authority: String,
    mutation: Mutation,
    client: reqwest::Client,
    /// `ticket` to `(session_id, cap_token)`, learned from `job.attach_ticket`.
    tickets: Mutex<HashMap<String, (String, String)>>,
    used: Mutex<HashSet<String>>,
    /// Tracks closed sessions for `ClosedSessionStillAccepted`.
    closed_sessions: Mutex<HashSet<String>>,
    /// Counter for mutations that alter repeated responses (e.g. `InvalidStateRevision`).
    counter: AtomicU64,
}

/// Start a proxy in front of `upstream` and return its base URL.
pub async fn start_proxy(upstream: SocketAddr, mutation: Mutation) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the proxy port");
    let addr = listener.local_addr().expect("proxy address");
    let proxy = Arc::new(Proxy {
        upstream: format!("http://{upstream}"),
        own_authority: addr.to_string(),
        mutation,
        client: reqwest::Client::new(),
        tickets: Mutex::new(HashMap::new()),
        used: Mutex::new(HashSet::new()),
        closed_sessions: Mutex::new(HashSet::new()),
        counter: AtomicU64::new(0),
    });
    let app = Router::new().fallback(any(forward)).with_state(proxy);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_owned(), v.to_owned()),
            None => (p.to_owned(), String::new()),
        })
        .collect()
}

fn join_query(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

async fn forward(State(p): State<Arc<Proxy>>, req: Request<Body>) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap_or_default();
    let path = parts.uri.path().to_owned();
    let mut pairs = query_pairs(parts.uri.query().unwrap_or(""));
    let mut headers = parts.headers.clone();
    let mut body: Bytes = body;
    let mut request_json: Option<Value> = serde_json::from_slice(&body).ok();

    match p.mutation {
        Mutation::NoReplay => {
            headers.remove("last-event-id");
            pairs.retain(|(k, _)| k != "from_offset" && k != "from_seq");
            if let Some(Value::Object(map)) = request_json.as_mut()
                && (map.remove("from_offset").is_some() || map.remove("from_seq").is_some())
            {
                body = Bytes::from(
                    request_json
                        .as_ref()
                        .map(Value::to_string)
                        .unwrap_or_default(),
                );
            }
        }
        Mutation::HostOriginIgnored => {
            headers.remove("origin");
            headers.remove("host");
        }
        Mutation::IgnoreRepeatedFields => {
            // Parsing into a value keeps the last of two equal names.
            if let Some(value) = request_json.as_ref() {
                body = Bytes::from(value.to_string());
            }
            let mut last: Vec<(String, String)> = Vec::new();
            for (name, value) in pairs.drain(..) {
                last.retain(|(seen, _)| *seen != name);
                last.push((name, value));
            }
            pairs = last;
        }
        Mutation::TicketReusable => {
            let ticket = pairs
                .iter()
                .find(|(k, _)| k == "ticket")
                .map(|(_, v)| v.clone());
            if let Some(ticket) = ticket {
                let seen = !p.used.lock().expect("lock").insert(ticket.clone());
                let known = p.tickets.lock().expect("lock").get(&ticket).cloned();
                if let (true, Some((sid, tok))) = (seen, known) {
                    pairs.retain(|(k, _)| k != "ticket");
                    pairs.push(("session_id".to_owned(), sid));
                    if let Ok(value) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                        headers.insert("authorization", value);
                    }
                }
            }
        }
        _ => {}
    }

    // Send the request on. The proxy authority is dropped so the server sees its own.
    if headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h == p.own_authority)
    {
        headers.remove("host");
    }
    headers.remove("content-length");
    let url = if pairs.is_empty() {
        format!("{}{path}", p.upstream)
    } else {
        format!("{}{path}?{}", p.upstream, join_query(&pairs))
    };
    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut rb = p.client.request(method, &url).body(body.to_vec());
    for (name, value) in &headers {
        rb = rb.header(name.as_str(), value.as_bytes());
    }
    let mut resp = match rb.send().await {
        Ok(resp) => resp,
        Err(e) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::from(format!("proxy: {e}")))
                .expect("response");
        }
    };

    let mut status = resp.status().as_u16();
    let mut out_headers = HeaderMap::new();
    for (name, value) in resp.headers() {
        if matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out_headers.insert(n, v);
        }
    }
    let is_json = out_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));

    if !is_json {
        let status = rewrite_status(p.mutation, status);
        if p.mutation == Mutation::MissingArtifactBytes
            && path.starts_with("/artifacts/")
            && status == 200
        {
            let mut body_bytes = resp.bytes().await.unwrap_or_default().to_vec();
            body_bytes.pop();
            let mut builder = Response::builder().status(status);
            if let Some(h) = builder.headers_mut() {
                *h = out_headers;
            }
            return builder.body(Body::from(body_bytes)).expect("response");
        }
        if p.mutation == Mutation::IncorrectRangeResponse
            && path.starts_with("/artifacts/")
            && status == 206
        {
            out_headers.insert(
                HeaderName::from_static("content-range"),
                HeaderValue::from_static("bytes 0-0/64"),
            );
        }
        let stream = async_stream::stream! {
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => yield Ok::<Bytes, std::io::Error>(chunk),
                    Ok(None) => break,
                    Err(e) => {
                        yield Err(std::io::Error::other(e));
                        break;
                    }
                }
            }
        };
        let mut builder = Response::builder().status(status);
        if let Some(h) = builder.headers_mut() {
            *h = out_headers;
        }
        return builder.body(Body::from_stream(stream)).expect("response");
    }

    let bytes = resp.bytes().await.unwrap_or_default();
    let mut answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    // Learn tickets from the real answer.
    if let (Some(req), Some(result)) = (request_json.as_ref(), answer.get("result"))
        && req.get("method").and_then(Value::as_str) == Some("job.attach_ticket")
    {
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let sid = params.get("session_id").and_then(Value::as_str);
        let tok = params.get("cap_token").and_then(Value::as_str);
        let ticket = result.get("ticket").and_then(Value::as_str);
        if let (Some(sid), Some(tok), Some(ticket)) = (sid, tok, ticket) {
            p.tickets
                .lock()
                .expect("lock")
                .insert(ticket.to_owned(), (sid.to_owned(), tok.to_owned()));
        }
    }

    if let Some(req) = request_json.as_ref()
        && req.get("method").and_then(Value::as_str) == Some("session.close")
        && answer.get("result").is_some()
        && let Some(sid) = req
            .get("params")
            .and_then(|pr| pr.get("session_id"))
            .and_then(Value::as_str)
    {
        p.closed_sessions
            .lock()
            .expect("lock")
            .insert(sid.to_owned());
    }

    let req_method = request_json
        .as_ref()
        .and_then(|req| req.get("method"))
        .and_then(Value::as_str);
    let code = answer
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64);
    let reason = answer
        .get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("details"))
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    match p.mutation {
        Mutation::DiscoveryDescribeMismatch
            if req_method == Some("axp.describe_batch") && answer.get("result").is_some() =>
        {
            if let Some(caps) = answer
                .get_mut("result")
                .and_then(|r| r.get_mut("capabilities"))
                .and_then(Value::as_object_mut)
            {
                for entry in caps.values_mut() {
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert("signature".to_owned(), json!("mismatched_signature()"));
                    }
                }
            }
        }
        Mutation::AdvertisedCapabilityNoDispatch
            if req_method == Some("job.start")
                && answer.get("result").is_some()
                && request_json
                    .as_ref()
                    .and_then(|r| r.get("params"))
                    .and_then(|pr| pr.get("kind"))
                    .and_then(Value::as_str)
                    == Some("capability") =>
        {
            answer = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32001,
                    "message": "capability not found",
                    "data": { "kind": "not_found", "retryable": false, "details": { "reason": "not_found" } }
                }
            });
        }
        Mutation::IncorrectSchemaAcceptance
            if req_method == Some("job.start")
                && code == Some(-32602)
                && request_json
                    .as_ref()
                    .and_then(|r| r.get("params"))
                    .and_then(|pr| pr.get("kind"))
                    .and_then(Value::as_str)
                    == Some("capability") =>
        {
            answer =
                json!({ "jsonrpc": "2.0", "id": 1, "result": { "job_id": "j-fake-accepted" } });
        }
        Mutation::InvalidCapabilityNarrowing
            if req_method == Some("session.delegate")
                && reason.as_deref() == Some("delegation_widens") =>
        {
            answer = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "session_id": "s-fake-widened",
                    "granted_tier": "dev-none",
                    "cap_token": "tok-fake-widened",
                    "resources": [],
                    "grants": []
                }
            });
        }
        Mutation::IncorrectSessionOwnership
            if matches!(req_method, Some("job.status" | "job.cancel"))
                && code == Some(-32001)
                && request_json
                    .as_ref()
                    .and_then(|r| r.get("params"))
                    .and_then(|pr| pr.get("job_id"))
                    .and_then(Value::as_str)
                    .is_some_and(|jid| jid != "j-conformance-none") =>
        {
            let jid = request_json
                .as_ref()
                .and_then(|r| r.get("params"))
                .and_then(|pr| pr.get("job_id"))
                .and_then(Value::as_str)
                .unwrap_or("j-1");
            answer = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "job_id": jid,
                    "status": { "status": "exited", "code": 0 },
                    "seq": 1,
                    "reattachable": false
                }
            });
        }
        Mutation::ContradictoryTerminalStates
            if req_method == Some("job.status") && answer.get("result").is_some() =>
        {
            if let Some(st) = answer.get_mut("result").and_then(|r| r.get_mut("status"))
                && st.get("status").and_then(Value::as_str) == Some("exited")
            {
                *st = json!({ "status": "failed", "reason": "contradictory" });
            }
        }
        Mutation::InvalidStateRevision
            if req_method == Some("state.read") && answer.get("result").is_some() =>
        {
            let n = p.counter.fetch_add(1, Ordering::Relaxed);
            if let Some(result) = answer.get_mut("result").and_then(Value::as_object_mut) {
                let rev = 1000u64.saturating_sub(n);
                result.insert("revision".to_owned(), json!(rev));
            }
        }
        Mutation::ArtifactLengthMismatch if path == "/artifacts" && status == 201 => {
            if let Some(obj) = answer.as_object_mut()
                && let Some(len) = obj.get("byte_len").and_then(Value::as_u64)
            {
                obj.insert("byte_len".to_owned(), json!(len + 1));
            }
        }
        Mutation::ClosedSessionStillAccepted if code == Some(-32004) => {
            let sid = request_json
                .as_ref()
                .and_then(|r| r.get("params"))
                .and_then(|pr| pr.get("session_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(sid) = sid
                && p.closed_sessions.lock().expect("lock").contains(&sid)
            {
                answer = json!({ "jsonrpc": "2.0", "id": 1, "result": { "entries": [] } });
                status = 200;
            }
        }
        Mutation::IncorrectEnforcementReporting
            if req_method == Some("session.open") && answer.get("result").is_some() =>
        {
            if let Some(grants) = answer
                .get_mut("result")
                .and_then(|r| r.get_mut("grants"))
                .and_then(Value::as_array_mut)
            {
                for g in grants {
                    if let Some(obj) = g.as_object_mut() {
                        obj.insert("enforced_by".to_owned(), json!("kernel_lsm"));
                        obj.insert("guarantees".to_owned(), json!(["fs.read_scope"]));
                    }
                }
            }
        }
        Mutation::GrantEverything if matches!(code, Some(-32002 | -32004)) => {
            if path.contains("/artifacts")
                || path.ends_with("/job/attach")
                || path.ends_with("/state/subscribe")
            {
                return Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("response");
            }
            answer = json!({ "jsonrpc": "2.0", "id": 1, "result": {} });
            status = 200;
        }
        Mutation::IgnoreUnknownFields if reason.as_deref() == Some("unknown_field") => {
            answer = json!({ "jsonrpc": "2.0", "id": 1, "result": {} });
            status = 200;
        }
        Mutation::RejectWorkspaceKind
            if answer.get("result").is_some()
                && let Some(req) = request_json.as_ref()
                && req.get("method").and_then(Value::as_str) == Some("session.open") =>
        {
            let binds_workspace = req
                .get("params")
                .and_then(|p| p.get("resources"))
                .and_then(Value::as_array)
                .is_some_and(|resources| {
                    resources
                        .iter()
                        .any(|r| r.get("kind").and_then(Value::as_str) == Some("workspace"))
                });
            if binds_workspace {
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                answer = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32004,
                        "message": "resource kind not supported",
                        "data": {
                            "details": {
                                "reason": "resource_kind_unsupported",
                                "path": "/resources/0/kind"
                            }
                        }
                    }
                });
                status = StatusCode::BAD_REQUEST.as_u16();
            } else if let Some(optional) = answer
                .get_mut("result")
                .and_then(|r| r.get_mut("profiles"))
                .and_then(|p| p.get_mut("axp.execution"))
                .and_then(|e| e.get_mut("optional"))
                .and_then(Value::as_array_mut)
            {
                optional.retain(|v| v.as_str() != Some("command"));
            }
        }
        _ => {}
    }
    let status = rewrite_status(p.mutation, status);
    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = out_headers;
    }
    let out = if answer.is_null() {
        bytes.to_vec()
    } else {
        answer.to_string().into_bytes()
    };
    builder.body(Body::from(out)).expect("response")
}

fn rewrite_status(mutation: Mutation, status: u16) -> u16 {
    match (mutation, status) {
        (Mutation::WrongStatus, 201) => 200,
        (Mutation::WrongStatus, 416) => 400,
        (_, other) => other,
    }
}
