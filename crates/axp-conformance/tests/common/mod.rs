//! A real AXP server on an ephemeral port, and a proxy that can spoil its answers.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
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
}

struct Proxy {
    upstream: String,
    own_authority: String,
    mutation: Mutation,
    client: reqwest::Client,
    /// `ticket` to `(session_id, cap_token)`, learned from `job.attach_ticket`.
    tickets: Mutex<HashMap<String, (String, String)>>,
    used: Mutex<HashSet<String>>,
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
