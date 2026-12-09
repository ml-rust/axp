//! Loopback HTTP glue: the AXP/MCP router over an in-process runtime and the
//! bearer-authenticated automation router over an [`ActivityBus`].
//!
//! Both routers reject non-loopback `Host`/`Origin` headers (DNS-rebinding
//! guard) and cap request bodies at [`MAX_AXP_HTTP_BODY_BYTES`].

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axp_core::AxpRuntime;
use axp_transport::{AppState, ServerPolicy};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::oneshot;

use crate::activity::{ActivityBus, ActivityEvent, StudioActor};
use crate::error::{Error, Result};

/// Maximum HTTP request body accepted by both routers (16 MiB).
pub const MAX_AXP_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// SSE keep-alive interval of `GET /v1/events`.
const SSE_KEEP_ALIVE: Duration = Duration::from_secs(5);

/// Generates a fresh random bearer token for a loopback listener.
///
/// # Errors
///
/// Returns [`Error::Axp`] when the system random source fails.
pub fn generate_loopback_token() -> Result<String> {
    Ok(axp_core::CapToken::generate()?.expose().to_owned())
}

/// Returns `true` when `host` (optionally with `:port`, IPv6 in brackets) is
/// `localhost`, `127.0.0.1`, or `::1`.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "::1" {
        return true;
    }
    let is_port = |port: &str| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, suffix)) = rest.split_once(']') else {
            return false;
        };
        match suffix.strip_prefix(':') {
            Some(port) if !is_port(port) => return false,
            Some(_) => {}
            None if !suffix.is_empty() => return false,
            None => {}
        }
        ipv6
    } else if let Some((name, port)) = trimmed.rsplit_once(':') {
        if name.contains(':') || !is_port(port) {
            return false;
        }
        name
    } else {
        trimmed
    };
    host_only.eq_ignore_ascii_case("localhost") || host_only == "127.0.0.1" || host_only == "::1"
}

/// Checks that the request has exactly one loopback `Host` and at most one
/// plain-`http` loopback `Origin`.
///
/// # Errors
///
/// Returns [`StatusCode::FORBIDDEN`] on any violation.
pub fn check_loopback_host_and_origin(headers: &HeaderMap) -> std::result::Result<(), StatusCode> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(first_host) = hosts.next() else {
        return Err(StatusCode::FORBIDDEN);
    };
    if hosts.next().is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let host = first_host.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
    if !is_loopback_host(host) {
        return Err(StatusCode::FORBIDDEN);
    }

    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(first_origin) = origins.next() {
        if origins.next().is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        let raw = first_origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        let parsed = reqwest::Url::parse(raw).map_err(|_| StatusCode::FORBIDDEN)?;
        if parsed.scheme() != "http"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let origin_host = parsed.host_str().ok_or(StatusCode::FORBIDDEN)?;
        if !is_loopback_host(origin_host) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

async fn dns_rebinding_guard(
    req: Request,
    next: Next,
) -> std::result::Result<Response, StatusCode> {
    check_loopback_host_and_origin(req.headers())?;
    Ok(next.run(req).await)
}

/// Builds the AXP/MCP JSON-RPC router over `runtime`, authenticated with the
/// bootstrap `token`, confined to `workspace_root`, guarded against DNS
/// rebinding, and capped at [`MAX_AXP_HTTP_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`Error::Axp`] for an invalid token or workspace root.
pub fn build_loopback_router(
    runtime: AxpRuntime,
    token: &str,
    workspace_root: impl AsRef<Path>,
) -> Result<Router> {
    let policy = ServerPolicy::default()
        .with_bootstrap_token(token)?
        .with_workspace_roots(vec![workspace_root.as_ref().to_path_buf()])?;
    Ok(
        axp_transport::build_router(AppState::with_runtime(runtime).with_policy(policy))
            .layer(DefaultBodyLimit::max(MAX_AXP_HTTP_BODY_BYTES))
            .layer(middleware::from_fn(dns_rebinding_guard)),
    )
}

/// Bound address and bearer token of a loopback listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackServerInfo {
    /// Bound socket address (with the OS-assigned port for `:0`).
    pub addr: SocketAddr,
    /// Bootstrap bearer token clients must send.
    pub token: String,
}

/// Handle of a background loopback server.
///
/// [`shutdown`](Self::shutdown) stops the server gracefully and awaits it.
/// Dropping the handle signals graceful shutdown and then aborts the server
/// task, so a client holding a connection cannot keep the server alive.
#[derive(Debug)]
pub struct LoopbackServerHandle {
    info: LoopbackServerInfo,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl LoopbackServerHandle {
    /// Returns the bound address and token.
    #[must_use]
    pub const fn info(&self) -> &LoopbackServerInfo {
        &self.info
    }

    /// Returns the bound address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.info.addr
    }

    /// Returns the bearer token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.info.token
    }

    /// Stops the server gracefully and waits for it to finish.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Server`] when the server task failed or panicked.
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        match self.join_handle.take() {
            Some(handle) => handle
                .await
                .map_err(|err| Error::Server(format!("loopback server task failed: {err}")))?,
            None => Ok(()),
        }
    }
}

impl Drop for LoopbackServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

async fn bind_loopback(
    runtime: AxpRuntime,
    workspace_root: &Path,
    bind_addr: &str,
) -> Result<(tokio::net::TcpListener, Router, LoopbackServerInfo)> {
    if !is_loopback_host(bind_addr) {
        return Err(Error::InvalidInput(format!(
            "refusing non-loopback bind address `{bind_addr}` (expected 127.0.0.1, localhost, or [::1])"
        )));
    }
    let token = generate_loopback_token()?;
    let router = build_loopback_router(runtime, &token, workspace_root)?;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|err| Error::Server(format!("failed to bind `{bind_addr}`: {err}")))?;
    let addr = listener
        .local_addr()
        .map_err(|err| Error::Server(format!("failed to read local address: {err}")))?;
    Ok((listener, router, LoopbackServerInfo { addr, token }))
}

/// Serves the AXP/MCP router on loopback until `shutdown` resolves.
///
/// Register the studio provider on `runtime` first. `on_bound` receives the
/// address and generated token before serving starts.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] for a non-loopback `bind_addr`, and
/// [`Error::Server`] when binding or serving fails.
pub async fn serve_loopback_until_shutdown<F, S>(
    runtime: AxpRuntime,
    workspace_root: impl AsRef<Path>,
    bind_addr: &str,
    on_bound: F,
    shutdown: S,
) -> Result<()>
where
    F: FnOnce(&LoopbackServerInfo),
    S: Future<Output = ()> + Send + 'static,
{
    let (listener, router, info) =
        bind_loopback(runtime, workspace_root.as_ref(), bind_addr).await?;
    on_bound(&info);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|err| Error::Server(format!("loopback server error on `{}`: {err}", info.addr)))
}

/// Serves the AXP/MCP router on loopback in a background task.
///
/// # Errors
///
/// Same as [`serve_loopback_until_shutdown`].
pub async fn serve_loopback_axp(
    runtime: AxpRuntime,
    workspace_root: impl AsRef<Path>,
    bind_addr: &str,
) -> Result<LoopbackServerHandle> {
    let (listener, router, info) =
        bind_loopback(runtime, workspace_root.as_ref(), bind_addr).await?;
    let bound = info.addr;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let join_handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(|err| Error::Server(format!("loopback server error on `{bound}`: {err}")))
    });
    Ok(LoopbackServerHandle {
        info,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

struct AutomationState<A: StudioActor, S> {
    bus: Arc<ActivityBus<A, S>>,
    bearer_token: Arc<str>,
}

impl<A: StudioActor, S> Clone for AutomationState<A, S> {
    fn clone(&self) -> Self {
        Self {
            bus: Arc::clone(&self.bus),
            bearer_token: Arc::clone(&self.bearer_token),
        }
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    since: Option<u64>,
}

/// Compares in time independent of where the inputs differ and of the
/// supplied length.
fn constant_time_eq(supplied: &[u8], expected: &[u8]) -> bool {
    let len = supplied.len().max(expected.len());
    let mut diff = u8::from(supplied.len() != expected.len());
    for idx in 0..len {
        let lhs = supplied.get(idx).copied().unwrap_or(0);
        let rhs = expected.get(idx).copied().unwrap_or(0);
        diff |= lhs ^ rhs;
    }
    diff == 0
}

/// Requires exactly one `Authorization: Bearer <token>` header.
fn check_bearer_auth(headers: &HeaderMap, expected: &str) -> std::result::Result<(), StatusCode> {
    let mut auths = headers.get_all(header::AUTHORIZATION).iter();
    let first = auths.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if auths.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let raw = first.to_str().map_err(|_| StatusCode::UNAUTHORIZED)?;
    let supplied = raw
        .strip_prefix("Bearer ")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

/// Builds the bearer-authenticated automation router over `bus`:
///
/// - `GET /v1/activity`: [`crate::ActivitySnapshot`]
/// - `GET /v1/events`: SSE of [`ActivityEvent`] with `Last-Event-ID` or
///   `?since=` replay, and ring replay after a lagged receiver
/// - `GET /v1/ui-tree`: [`crate::UiTreeSnapshot`]
/// - `GET /v1/state`: the studio state `S`
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] for an empty token.
pub fn build_automation_router<A, S>(
    bus: Arc<ActivityBus<A, S>>,
    bearer_token: &str,
) -> Result<Router>
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    if bearer_token.trim().is_empty() {
        return Err(Error::InvalidInput(
            "automation bearer token must not be empty".to_owned(),
        ));
    }
    let state = AutomationState {
        bus,
        bearer_token: Arc::from(bearer_token),
    };
    Ok(Router::new()
        .route("/v1/activity", get(handle_activity::<A, S>))
        .route("/v1/events", get(handle_events::<A, S>))
        .route("/v1/ui-tree", get(handle_ui_tree::<A, S>))
        .route("/v1/state", get(handle_state::<A, S>))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_AXP_HTTP_BODY_BYTES))
        .layer(middleware::from_fn(dns_rebinding_guard)))
}

async fn handle_activity<A, S>(
    State(state): State<AutomationState<A, S>>,
    headers: HeaderMap,
) -> Response
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    match check_bearer_auth(&headers, &state.bearer_token) {
        Ok(()) => Json(state.bus.snapshot()).into_response(),
        Err(code) => code.into_response(),
    }
}

async fn handle_ui_tree<A, S>(
    State(state): State<AutomationState<A, S>>,
    headers: HeaderMap,
) -> Response
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    match check_bearer_auth(&headers, &state.bearer_token) {
        Ok(()) => Json(state.bus.ui_tree()).into_response(),
        Err(code) => code.into_response(),
    }
}

async fn handle_state<A, S>(
    State(state): State<AutomationState<A, S>>,
    headers: HeaderMap,
) -> Response
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    match check_bearer_auth(&headers, &state.bearer_token) {
        Ok(()) => Json(state.bus.studio_state()).into_response(),
        Err(code) => code.into_response(),
    }
}

fn event_to_sse<A: StudioActor>(ev: &ActivityEvent<A>) -> Event {
    let payload = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_owned());
    Event::default()
        .id(ev.seq.to_string())
        .event("activity")
        .data(payload)
}

async fn handle_events<A, S>(
    State(state): State<AutomationState<A, S>>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Response
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    if let Err(code) = check_bearer_auth(&headers, &state.bearer_token) {
        return code.into_response();
    }
    let header_since = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let since = match (header_since, query.since) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };

    // Subscribe before reading the ring so no event falls between the two.
    let mut rx = state.bus.subscribe();
    let mut replay: VecDeque<ActivityEvent<A>> =
        since.map_or_else(VecDeque::new, |seq| state.bus.replay_since(seq).into());
    let mut last_sent = since.unwrap_or(0);
    let bus = Arc::clone(&state.bus);

    let events = async_stream::stream! {
        loop {
            if let Some(ev) = replay.pop_front() {
                if ev.seq > last_sent {
                    last_sent = ev.seq;
                    yield Ok::<Event, Infallible>(event_to_sse(&ev));
                }
                continue;
            }
            match rx.recv().await {
                Ok(ev) => {
                    if ev.seq > last_sent {
                        last_sent = ev.seq;
                        yield Ok(event_to_sse(&ev));
                    }
                }
                Err(RecvError::Lagged(_)) => replay.extend(bus.replay_since(last_sent)),
                Err(RecvError::Closed) => break,
            }
        }
    };

    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(SSE_KEEP_ALIVE).text("keep-alive"))
        .into_response()
}
