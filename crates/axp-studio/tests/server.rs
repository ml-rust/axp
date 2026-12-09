//! Loopback router guards and automation SSE replay.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axp_core::AxpRuntime;
use axp_studio::server::{
    build_automation_router, build_loopback_router, check_loopback_host_and_origin,
    generate_loopback_token, is_loopback_host, serve_loopback_axp,
};
use axp_studio::{ActivityBus, ActivityPhase};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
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

async fn serve(router: axum::Router) -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(addr)
}

#[tokio::test]
async fn automation_router_requires_single_bearer_token() -> TestResult {
    assert!(build_automation_router(Arc::new(ActivityBus::<Actor, State>::new()), " ").is_err());
    let bus = Arc::new(ActivityBus::<Actor, State>::new());
    bus.set_studio_state(State {
        title: "Plate".to_owned(),
    });
    let addr = serve(build_automation_router(Arc::clone(&bus), "tok")?).await?;
    let wait = Duration::from_secs(2);

    let none = raw_get(addr, "/v1/state", "", wait).await?;
    assert!(none.starts_with("HTTP/1.1 401"), "{none}");
    let wrong = raw_get(addr, "/v1/state", "Authorization: Bearer tok2\r\n", wait).await?;
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    let dup = raw_get(
        addr,
        "/v1/state",
        "Authorization: Bearer tok\r\nAuthorization: Bearer tok\r\n",
        wait,
    )
    .await?;
    assert!(dup.starts_with("HTTP/1.1 401"), "{dup}");
    let evil = raw_get(
        addr,
        "/v1/state",
        "Authorization: Bearer tok\r\nOrigin: http://evil.example\r\n",
        wait,
    )
    .await?;
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");
    let ok = raw_get(addr, "/v1/state", "Authorization: Bearer tok\r\n", wait).await?;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("Plate"), "{ok}");
    Ok(())
}

#[tokio::test]
async fn events_stream_replays_after_last_event_id() -> TestResult {
    let bus = Arc::new(ActivityBus::<Actor, State>::new());
    for _ in 0..3 {
        bus.publish(Actor::Assistant, ActivityPhase::Idle, None);
    }
    let addr = serve(build_automation_router(Arc::clone(&bus), "tok")?).await?;
    let body = raw_get(
        addr,
        "/v1/events",
        "Authorization: Bearer tok\r\nLast-Event-ID: 1\r\n",
        Duration::from_millis(600),
    )
    .await?;
    assert!(body.contains("text/event-stream"), "{body}");
    assert!(!body.contains("id: 1\n"), "{body}");
    assert!(body.contains("id: 2"), "{body}");
    assert!(body.contains("id: 3"), "{body}");

    let since = raw_get(
        addr,
        "/v1/events?since=2",
        "Authorization: Bearer tok\r\n",
        Duration::from_millis(600),
    )
    .await?;
    assert!(!since.contains("id: 2"), "{since}");
    assert!(since.contains("id: 3"), "{since}");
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
