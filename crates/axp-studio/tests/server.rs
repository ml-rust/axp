//! Loopback router guards, policy hooks, in-process execution, and unified AXP state SSE.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axp_core::{
    AxpRuntime, CapabilitySet, InProcessOutput, InProcessProvider, ProviderRegistry,
    RuntimeCapability,
};
use axp_proto::{EnforcementTier, HOST_PRESENCE_URI};
use axp_studio::server::{
    build_loopback_router, check_loopback_host_and_origin, generate_loopback_token,
    is_loopback_host, serve_loopback_axp, serve_loopback_axp_with_policy,
};
use axp_studio::{
    ActivityBus, ActivityPhase, Error as StudioError, STATE_URI_STUDIO_ACTIVITY,
    STATE_URI_STUDIO_STATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::json;
use support::{Actor, TestResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[derive(Debug, Clone, Default, serde::Serialize)]
struct State {
    title: String,
}

#[test]
fn loopback_host_parsing() {
    for ok in [
        "localhost",
        "LOCALHOST:80",
        "127.0.0.1",
        "127.0.0.1:9",
        "[::1]:8080",
        "::1",
    ] {
        assert!(is_loopback_host(ok), "{ok}");
    }
    for bad in [
        "",
        "example.com",
        "127.0.0.1:",
        "127.0.0.1:x",
        "[::1]x",
        "10.0.0.1",
        "localhost.evil.com",
    ] {
        assert!(!is_loopback_host(bad), "{bad}");
    }
}

#[test]
fn host_and_origin_guard() {
    let mut headers = HeaderMap::new();
    assert_eq!(
        check_loopback_host_and_origin(&headers),
        Err(StatusCode::FORBIDDEN)
    );
    headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:4000"));
    assert_eq!(check_loopback_host_and_origin(&headers), Ok(()));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("http://localhost:3000"),
    );
    assert_eq!(check_loopback_host_and_origin(&headers), Ok(()));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("http://evil.example"),
    );
    assert_eq!(
        check_loopback_host_and_origin(&headers),
        Err(StatusCode::FORBIDDEN)
    );
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://localhost"),
    );
    assert_eq!(
        check_loopback_host_and_origin(&headers),
        Err(StatusCode::FORBIDDEN)
    );
    headers.remove(header::ORIGIN);
    headers.insert(header::HOST, HeaderValue::from_static("evil.example"));
    assert_eq!(
        check_loopback_host_and_origin(&headers),
        Err(StatusCode::FORBIDDEN)
    );
}

/// Sends a raw HTTP/1.1 GET and returns the response head plus as much body
/// as arrives before `read_for` elapses.
async fn raw_get(
    addr: std::net::SocketAddr,
    path: &str,
    extra_headers: &str,
    read_for: Duration,
) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{extra_headers}Connection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(read_for, stream.read_to_end(&mut buf)).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn loopback_router_runs_in_process_tools_streams_activity_state_and_omits_spawn_prefix()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let provider = InProcessProvider::builder("studio")
        .capability(
            "echo_cad",
            "Echo parameters cleanly in-process for studio tests",
            "echo_cad(x: string): object",
            json!({
                "type": "object",
                "properties": { "x": { "type": "string" } },
                "required": ["x"]
            }),
            |params, _ctx| {
                Box::pin(async move {
                    Ok(InProcessOutput::default()
                        .with_result(json!({ "echo": params["x"] }))
                        .with_revision("rev_1"))
                })
            },
        )
        .capability(
            "fail_cad",
            "Return a domain error without spawning any OS process",
            "fail_cad(): object",
            json!({"type": "object"}),
            |_params, _ctx| {
                Box::pin(async move {
                    Err(
                        StudioError::Server("geometry kernel: zero thickness".to_owned())
                            .into_axp_error(),
                    )
                })
            },
        )
        .build()?;

    let mut registry = ProviderRegistry::new();
    registry.register(Arc::new(provider))?;
    let runtime = AxpRuntime::with_registry(registry);

    let bus = Arc::new(ActivityBus::<Actor, State>::new());
    bus.attach_state_store(runtime.state().clone());
    bus.set_studio_state(State {
        title: "Bracket".to_owned(),
    });

    let ws_root = dir.path().to_path_buf();
    let handle =
        serve_loopback_axp_with_policy(runtime, dir.path(), "127.0.0.1:0", move |policy| {
            let policy = policy
                .with_title("Demo Studio")
                .map_err(|e| StudioError::Server(e.to_string()))?
                .with_summary("Interactive CAD studio over AXP")
                .map_err(|e| StudioError::Server(e.to_string()))?
                .with_default_workspace_shared(&ws_root)?
                .with_default_sandbox_tier(EnforcementTier::DevNone)
                .with_allow_dev_none(true)
                .with_default_capabilities(CapabilitySet::new(vec![
                    RuntimeCapability::Tool("echo_cad".to_owned()),
                    RuntimeCapability::Tool("fail_cad".to_owned()),
                ]));
            Ok(policy)
        })
        .await?;

    let base = format!("http://{}", handle.addr());
    let client = reqwest::Client::new();

    // 1. L0 discovery reflects custom policy title and 0.2 features.
    let disc: serde_json::Value = client
        .get(format!("{base}/"))
        .header("accept", "application/json")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(disc["title"], "Demo Studio");
    assert_eq!(disc["endpoints"]["state_subscribe"], "/state/subscribe");

    // 2. session.open succeeds with defaults + allow_in_process_providers(true) enabled
    //    and advertises 0.2 features.
    let open: serde_json::Value = client
        .post(format!("{base}/"))
        .bearer_auth(handle.token())
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {}
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(open.get("error").is_none(), "session.open failed: {open}");
    let features = open["result"]["features"]
        .as_array()
        .expect("features array");
    assert!(features.iter().any(|f| f == "discovery"));
    assert!(features.iter().any(|f| f == "state-subscribe"));
    assert!(features.iter().any(|f| f == "wait-ms"));
    let sid = open["result"]["session_id"].as_str().expect("sid");
    let tok = open["result"]["cap_token"].as_str().expect("tok");

    // 3. In-process capability runs in 1 RTT via wait_ms without policy denial.
    let ok_job: serde_json::Value = client
        .post(format!("{base}/"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "capability",
                "name": "echo_cad",
                "params": { "x": "ok" },
                "wait_ms": 5000
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(ok_job["result"]["status"]["status"], "exited");
    assert_eq!(ok_job["result"]["result"]["echo"], "ok");

    // 4. In-process domain error does NOT carry misleading "failed to spawn job process:" prefix.
    let err_job: serde_json::Value = client
        .post(format!("{base}/"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "job.start",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "kind": "capability",
                "name": "fail_cad",
                "params": {},
                "wait_ms": 5000
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(err_job["result"]["status"]["status"], "failed");
    let reason = err_job["result"]["status"]["reason"]
        .as_str()
        .expect("reason");
    assert!(
        reason.contains("geometry kernel: zero thickness"),
        "{reason}"
    );
    assert!(
        !reason.contains("failed to spawn job process"),
        "misleading spawn wrapper in: {reason}"
    );

    // 5. Unified AXP state.read + GET /state/subscribe serves ActivityBus state & presence.
    bus.publish(
        Actor::Human,
        ActivityPhase::PointerActive {
            action: "orbit".to_owned(),
        },
        None,
    );
    let state_read: serde_json::Value = client
        .post(format!("{base}/"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "state.read",
            "params": {
                "session_id": sid,
                "cap_token": tok,
                "uri": STATE_URI_STUDIO_STATE
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(state_read["result"]["value"]["title"], "Bracket");

    let sse = raw_get(
        handle.addr(),
        &format!("/state/subscribe?session_id={sid}&from_seq=0"),
        &format!("Authorization: Bearer {tok}\r\n"),
        Duration::from_millis(250),
    )
    .await?;
    assert!(sse.starts_with("HTTP/1.1 200"), "{sse}");
    assert!(sse.contains(STATE_URI_STUDIO_STATE), "{sse}");
    assert!(sse.contains(STATE_URI_STUDIO_ACTIVITY), "{sse}");
    assert!(sse.contains(HOST_PRESENCE_URI), "{sse}");

    // 6. Default 16 MiB body limit is genuinely applied (9 MiB artifact exceeds axp-transport's 8 MiB default).
    let nine_mib = vec![b'x'; 9 * 1024 * 1024];
    let upload = client
        .put(format!("{base}/artifacts"))
        .bearer_auth(tok)
        .header("x-axp-session-id", sid)
        .header("content-type", "application/octet-stream")
        .body(nine_mib)
        .send()
        .await?;
    assert_eq!(upload.status(), StatusCode::CREATED);

    // 7. Strict AXP Origin rejection applies on the loopback router (including loopback Origins).
    let origin_resp = client
        .get(format!("{base}/"))
        .header("origin", "http://localhost:3000")
        .send()
        .await?;
    assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn loopback_server_refuses_public_bind_and_guards_requests() -> TestResult {
    let dir = tempfile::tempdir()?;
    assert!(
        serve_loopback_axp(AxpRuntime::new(), dir.path(), "0.0.0.0:0")
            .await
            .is_err()
    );
    let token = generate_loopback_token()?;
    assert!(!token.is_empty());
    assert!(build_loopback_router(AxpRuntime::new(), &token, dir.path()).is_ok());

    let handle = serve_loopback_axp(AxpRuntime::new(), dir.path(), "127.0.0.1:0").await?;
    assert!(handle.addr().ip().is_loopback());
    assert!(!handle.token().is_empty());
    let evil = raw_get(
        handle.addr(),
        "/",
        "Origin: http://evil.example\r\n",
        Duration::from_secs(2),
    )
    .await?;
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn dropping_handle_aborts_server_task() -> TestResult {
    let dir = tempfile::tempdir()?;
    let handle = serve_loopback_axp(AxpRuntime::new(), dir.path(), "127.0.0.1:0").await?;
    let addr = handle.addr();
    // An idle client must not keep the server alive once the handle is gone.
    let _held = tokio::net::TcpStream::connect(addr).await?;
    drop(handle);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            return Ok(());
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "server still accepting after handle drop"
        );
        tokio::task::yield_now().await;
    }
}
