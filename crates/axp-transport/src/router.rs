//! Axum router and JSON-RPC dispatcher.
//!
//! Exposes a `POST /` endpoint that speaks JSON-RPC 2.0 and a separate
//! `GET /job/attach` endpoint that streams a job's log frames as SSE.  The
//! `dispatch` function routes each JSON-RPC method to its handler in
//! [`crate::handlers`].

use std::sync::Arc;

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State, connect_info::Connected},
    http::{Extensions, HeaderMap, Method, Request, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing,
};

use crate::{
    discovery::PreparedDiscovery,
    fast,
    handlers::{self, Reply},
    jsonrpc::{
        BorrowedRpcId, INVALID_REQUEST, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
        JsonRpcSuccessResponse, METHOD_NOT_FOUND, parse_raw_envelope,
    },
    state::AppState,
};

/// A TCP listener that sets `TCP_NODELAY` on each accepted connection.
struct NoDelayTcpListener(tokio::net::TcpListener);

impl axum::serve::Listener for NoDelayTcpListener {
    type Io = tokio::net::TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(&mut self.0).await;
        let _ = io.set_nodelay(true);
        (io, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// Connection peer identity attached by `axp-transport` listeners via `ConnectInfo`.
#[derive(Clone, Debug)]
pub(crate) enum PeerAddr {
    Tcp(std::net::SocketAddr),
    #[cfg(unix)]
    Unix,
}

impl PeerAddr {
    pub(crate) fn is_local(&self) -> bool {
        match self {
            Self::Tcp(addr) => is_loopback_ip(addr.ip()),
            #[cfg(unix)]
            Self::Unix => true,
        }
    }
}

pub(crate) fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub(crate) fn peer_is_local(extensions: &Extensions) -> bool {
    if let Some(ConnectInfo(peer)) = extensions.get::<ConnectInfo<PeerAddr>>() {
        return peer.is_local();
    }
    if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<std::net::SocketAddr>>() {
        return is_loopback_ip(addr.ip());
    }
    false
}

/// Infallible extractor reporting whether the request came from a known local peer.
pub(crate) struct PeerLocality(pub(crate) bool);

impl<S: Send + Sync> FromRequestParts<S> for PeerLocality {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(peer_is_local(&parts.extensions)))
    }
}

impl Connected<axum::serve::IncomingStream<'_, NoDelayTcpListener>> for PeerAddr {
    fn connect_info(stream: axum::serve::IncomingStream<'_, NoDelayTcpListener>) -> Self {
        Self::Tcp(*stream.remote_addr())
    }
}

#[cfg(unix)]
impl Connected<axum::serve::IncomingStream<'_, tokio::net::UnixListener>> for PeerAddr {
    fn connect_info(_stream: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Self::Unix
    }
}

/// Bind `listener` and serve the AXP router until the process is terminated.
///
/// This is the single place that calls `axum::serve`, keeping `axum` an
/// implementation detail of `axp-transport`.  Callers (e.g. `axp-cli`) bind
/// the [`tokio::net::TcpListener`] and delegate to this function.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    serve_listener_with_shutdown(
        NoDelayTcpListener(listener),
        state,
        std::future::pending::<()>(),
    )
    .await
}

/// Bind `listener` and serve the AXP router until `shutdown` resolves.
///
/// When `shutdown` completes, all active jobs are cancelled via
/// [`JobEngine::cancel_all`](axp_core::JobEngine::cancel_all) so attached SSE
/// streams drain and exit cleanly.
pub async fn serve_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_listener_with_shutdown(NoDelayTcpListener(listener), state, shutdown).await
}

async fn serve_listener_with_shutdown<L, F>(
    listener: L,
    state: AppState,
    shutdown: F,
) -> std::io::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
    for<'a> PeerAddr: Connected<axum::serve::IncomingStream<'a, L>>,
    F: Future<Output = ()> + Send + 'static,
{
    state.init_windows_sandbox_if_needed().await;
    if state.runtime.environments().has_environments_or_templates() {
        let (restored_sessions, restored_trees) = state
            .restored_state()
            .map(|r| (r.session_ids.clone(), r.reattached_owners.clone()))
            .unwrap_or_default();
        let _ = state
            .runtime
            .environments()
            .startup_reconcile_with_trees(
                &state.policy.host_id,
                state.runtime.is_durable(),
                &restored_sessions,
                &restored_trees,
            )
            .await;
    }
    let router = build_router(state.clone());
    let reaper_handle = state.policy.session_idle_timeout.map(|idle| {
        let interval = (idle / 2).clamp(
            std::time::Duration::from_millis(50),
            std::time::Duration::from_secs(30),
        );
        let reaper_state = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                reaper_state.reap_expired_sessions_async().await;
            }
        })
    });
    let signal = async move {
        shutdown.await;
        state.close_all_mcp_sessions().await;
        if !state.policy.reattach_window.is_zero() {
            let _ = state.runtime.engine().detach_all().await;
            let _ = state.runtime.channels().detach_all().await;
        }
        state.runtime.shutdown();
        state.cleanup_all_ephemeral_workspaces();
    };
    let result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(signal)
    .await;
    if let Some(handle) = reaper_handle {
        handle.abort();
        let _ = handle.await;
    }
    result
}

#[cfg(unix)]
#[derive(Debug)]
struct UnixSocketGuard {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn ensure_unix_socket_parent_dir(parent: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to use symlinked unix socket parent directory {}",
                        parent.display()
                    ),
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "unix socket parent path is not a directory: {}",
                        parent.display()
                    ),
                ));
            }
            if meta.mode() & 0o077 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "unix socket parent directory {} must not be accessible to group or others (mode {:o})",
                        parent.display(),
                        meta.mode() & 0o7777
                    ),
                ));
            }
            if let Ok(self_meta) = std::fs::metadata("/proc/self")
                && meta.uid() != self_meta.uid()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "unix socket parent directory {} is not owned by current user",
                        parent.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            let meta = std::fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to use symlinked unix socket parent directory {}",
                        parent.display()
                    ),
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "unix socket parent path is not a directory: {}",
                        parent.display()
                    ),
                ));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn bind_unix_socket(
    path: &std::path::Path,
) -> std::io::Result<(tokio::net::UnixListener, UnixSocketGuard)> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unix socket path has no parent directory: {}",
                    path.display()
                ),
            )
        })?;
    if path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unix socket path has no file name: {}", path.display()),
        ));
    }

    ensure_unix_socket_parent_dir(parent)?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to bind unix socket over symlink {}",
                        path.display()
                    ),
                ));
            }
            if !ft.is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to bind unix socket over existing non-socket {}",
                        path.display()
                    ),
                ));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!("unix socket is already in use: {}", path.display()),
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(err) => return Err(err),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = tokio::net::UnixListener::bind(path)?;
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }

    Ok((
        listener,
        UnixSocketGuard {
            path: path.to_path_buf(),
        },
    ))
}

/// Bind a Unix domain socket at `path` and serve the AXP router until the process is terminated.
#[cfg(unix)]
pub async fn serve_unix(path: &std::path::Path, state: AppState) -> std::io::Result<()> {
    serve_unix_with_shutdown(path, state, std::future::pending::<()>()).await
}

/// Bind a Unix domain socket at `path` and serve the AXP router until `shutdown` resolves.
#[cfg(unix)]
pub async fn serve_unix_with_shutdown<F>(
    path: &std::path::Path,
    state: AppState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (listener, _guard) = bind_unix_socket(path)?;
    serve_listener_with_shutdown(listener, state, shutdown).await
}

/// Build the axum [`Router`](axum::Router) for the AXP endpoints.
///
/// Mounts all routes under `state.policy.base_path`:
/// - `POST` + `GET`/`HEAD` on `<base>` (and `<base>/` for non-root mounts) for
///   JSON-RPC 2.0 and L0 discovery,
/// - `GET <base>/job/attach` for resumable SSE job streams,
/// - `GET <base>/channel/attach` for WebSocket channel data planes,
/// - `PUT <base>/artifacts` and `GET <base>/artifacts/{id}` for content-addressed artifacts,
/// - `POST` + `GET`/`HEAD` on `<base>/mcp` when `state.policy.mcp_enabled` is `true`.
pub fn build_router(state: AppState) -> axum::Router {
    let discovery = Arc::new(PreparedDiscovery::from_policy(&state.policy));
    let base = &state.policy.base_path;

    let axp_get = {
        let d = Arc::clone(&discovery);
        move |method: Method, headers: HeaderMap| {
            let d = Arc::clone(&d);
            async move { d.serve_axp(&method, &headers) }
        }
    };

    let mut router = axum::Router::new()
        .route(
            base.rpc_path(),
            routing::post(rpc_handler).get(axp_get.clone()),
        )
        .route(
            &base.attach_path(),
            routing::get(crate::attach::attach_sse).post(crate::attach::attach_sse_post),
        )
        .route(
            &base.state_subscribe_path(),
            routing::get(crate::state_subscribe::state_subscribe_sse)
                .post(crate::state_subscribe::state_subscribe_sse_post),
        )
        .route(
            &base.channel_attach_path(),
            routing::get(crate::channel_attach::channel_attach_ws),
        );

    let artifacts_enabled = state
        .policy
        .enabled_profiles
        .iter()
        .any(|p| p == axp_proto::PROFILE_ARTIFACT);
    if artifacts_enabled {
        router = router
            .route(&base.artifacts_path(), routing::put(handlers::put_artifact))
            .route(
                &base.artifact_item_path(),
                routing::get(handlers::get_artifact),
            );
    }

    if let Some(slash_path) = base.rpc_slash_path() {
        router = router.route(&slash_path, routing::post(rpc_handler).get(axp_get));
    }

    if state.policy.mcp_enabled {
        let mcp_get = {
            let d = Arc::clone(&discovery);
            move |method: Method, headers: HeaderMap| {
                let d = Arc::clone(&d);
                async move { d.serve_mcp_get(&method, &headers) }
            }
        };
        router = router.route(
            &base.mcp_path(),
            routing::post(crate::mcp_edge::mcp_handler)
                .get(mcp_get)
                .delete(crate::mcp_edge::mcp_delete_handler),
        );
    }

    let max_body = state.policy.max_request_body_bytes;
    router
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

/// Request extension carrying the request URI with any `ticket=` or `cap_token=`
/// query parameters redacted, suitable for safe diagnostics and logging.
#[derive(Clone, Debug)]
pub struct RedactedUri(pub String);

impl RedactedUri {
    /// Return the redacted request URI as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

async fn security_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if req.uri().query().is_some() {
        let redacted = redact_query_secrets(&req.uri().to_string()).into_owned();
        req.extensions_mut().insert(RedactedUri(redacted));
    }

    if req.headers().contains_key(header::ORIGIN) {
        let is_channel_attach = req.method() == Method::GET
            && req.uri().path() == state.policy.base_path.channel_attach_path();
        if !is_channel_attach
            || !is_allowed_channel_origin(req.headers(), &state.policy.channel_allowed_origins)
        {
            return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
        }
    }

    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(first_host) = hosts.next() else {
        return (StatusCode::FORBIDDEN, "missing Host header").into_response();
    };
    if hosts.next().is_some() {
        return (StatusCode::FORBIDDEN, "multiple Host headers").into_response();
    }
    let Ok(raw_host) = first_host.to_str() else {
        return (StatusCode::FORBIDDEN, "invalid Host header").into_response();
    };
    let Some(host) = normalize_host_header(raw_host) else {
        return (StatusCode::FORBIDDEN, "invalid Host header").into_response();
    };
    if !is_allowed_host(host, &state.policy.allowed_hosts) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }

    if req.method() == Method::POST
        && (state
            .policy
            .base_path
            .is_json_rpc_post_path(req.uri().path(), state.policy.mcp_enabled)
            || req.uri().path() == state.policy.base_path.attach_path()
            || req.uri().path() == state.policy.base_path.state_subscribe_path())
    {
        let mut content_types = req.headers().get_all(header::CONTENT_TYPE).iter();
        let Some(first_ct) = content_types.next() else {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        };
        if content_types.next().is_some() {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
        let Ok(raw_ct) = first_ct.to_str() else {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        };
        let media_type = raw_ct.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
    }

    next.run(req).await
}

fn normalize_host_header(raw: &str) -> Option<&str> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }

    if raw.starts_with('[') {
        let close = raw.find(']')?;
        let bracketed = &raw[..=close];
        let inner = &raw[1..close];
        if inner.is_empty() || inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &raw[close + 1..];
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        return Some(bracketed);
    }

    if raw.contains('[') || raw.contains(']') {
        return None;
    }

    let host = match raw.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            host
        }
        None => raw,
    };

    let host = match host.strip_suffix('.') {
        Some(stripped) => {
            if stripped.parse::<std::net::Ipv4Addr>().is_ok() {
                return None;
            }
            stripped
        }
        None => host,
    };
    if host.is_empty()
        || host.ends_with('.')
        || host.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
    {
        return None;
    }

    Some(host)
}

fn parse_bracketed_ipv6(s: &str) -> Option<std::net::Ipv6Addr> {
    s.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse().ok())
}

fn is_allowed_host(host: &str, allowed_hosts: &[String]) -> bool {
    if let Some(ip) = parse_bracketed_ipv6(host) {
        if ip == std::net::Ipv6Addr::LOCALHOST {
            return true;
        }
        return allowed_hosts
            .iter()
            .any(|allowed| parse_bracketed_ipv6(allowed) == Some(ip));
    }

    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

fn is_allowed_channel_origin(headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    if allowed_origins.is_empty() {
        return false;
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(first_origin) = origins.next() else {
        return false;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(raw_origin) = first_origin.to_str() else {
        return false;
    };
    !raw_origin.is_empty()
        && allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(raw_origin))
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = value.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return None;
    }
    Some(token)
}

pub(crate) fn extract_session_id_header(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all("x-axp-session-id").iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = value.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    Some(raw)
}

/// Build the JSON-RPC response for a typed handler result, echoing the raw request id.
///
/// A success is serialized once, straight to bytes. An error takes the general response.
fn direct_rpc_response<R: serde::Serialize>(
    id: Option<&serde_json::value::RawValue>,
    res: Result<R, crate::TransportError>,
) -> Response {
    match res {
        Ok(result) => crate::codec::json_response(
            StatusCode::OK,
            &JsonRpcSuccessResponse {
                jsonrpc: "2.0",
                id: BorrowedRpcId::from_raw(id),
                result: &result,
            },
        ),
        Err(te) => {
            let id = id
                .and_then(|r| serde_json::from_str(r.get()).ok())
                .unwrap_or(serde_json::Value::Null);
            crate::codec::json_response(
                StatusCode::OK,
                &JsonRpcResponse::error(id, te.to_jsonrpc_error()),
            )
        }
    }
}

/// Run `work` to its end, even when the caller goes away.
///
/// axum drops a handler when its client disconnects. A start, an open or a
/// close that stops halfway leaves a process tree that no session owns, or a
/// session that never finishes its close.
pub(crate) async fn run_to_end<F>(work: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match tokio::spawn(work).await {
        Ok(output) => output,
        Err(err) => match err.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Only a runtime that shuts down cancels the task. It drops this
            // future too.
            Err(_) => std::future::pending().await,
        },
    }
}

/// The text of `params` as a slice of `body`, which shares the buffer. `raw` borrows from
/// `body`, so the slice always exists. A copy covers a `raw` that does not.
fn params_slice(body: &Bytes, raw: &serde_json::value::RawValue) -> Bytes {
    let text = raw.get().as_bytes();
    let start = (text.as_ptr() as usize).wrapping_sub(body.as_ptr() as usize);
    let end = start.saturating_add(text.len());
    match body.get(start..end) {
        Some(found) if found == text => body.slice(start..end),
        _ => Bytes::copy_from_slice(text),
    }
}

/// Axum handler for `POST /`.
///
/// Parses the raw request bytes as a JSON-RPC 2.0 request and delegates to
/// [`dispatch_with_headers`].  Parse failures return a JSON-RPC PARSE_ERROR with
/// id `null` (HTTP 200 — protocol errors are in-body per JSON-RPC spec).
async fn rpc_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let parsed = match parse_raw_envelope(&body) {
        Ok(r) => r,
        Err((id, err)) => {
            return crate::codec::json_response(StatusCode::OK, &JsonRpcResponse::error(id, err));
        }
    };

    let bearer = extract_bearer_token(&headers);
    let session_header = extract_session_id_header(&headers);

    // The hot methods read their params from the request text and answer typed. A request
    // that the strict rules refuse, or a `0.2.0` request that only the older rules allow,
    // falls through to the general path below, which owns every error and every old rule.
    match parsed.method.as_ref() {
        "axp.index" => {
            if let Some(res) = fast::index(&state, parsed.params, bearer, session_header) {
                return direct_rpc_response(parsed.id, res);
            }
        }
        "axp.describe" => {
            if let Some(res) = fast::describe(&state, parsed.params, bearer, session_header) {
                return direct_rpc_response(parsed.id, res);
            }
        }
        "state.read" => {
            if let Some(res) = fast::state_read(&state, parsed.params, bearer, session_header).await
            {
                return direct_rpc_response(parsed.id, res);
            }
        }
        "job.start" => match fast::job_start(&state, parsed.params, bearer, session_header) {
            Some(Ok(req)) => {
                let res = run_to_end(async move { fast::start_job(&state, req).await }).await;
                return direct_rpc_response(parsed.id, res);
            }
            Some(Err(err)) => return direct_rpc_response(parsed.id, Err::<Reply, _>(err)),
            None => {}
        },
        _ => {}
    }

    let id = parsed
        .id
        .and_then(|r| serde_json::from_str(r.get()).ok())
        .unwrap_or(serde_json::Value::Null);

    let params = match parsed.params {
        None => serde_json::Value::Null,
        Some(raw) => match crate::codec::from_slice(raw.get().as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                return crate::codec::json_response(
                    StatusCode::OK,
                    &JsonRpcResponse::error(
                        id,
                        JsonRpcError {
                            code: crate::jsonrpc::INVALID_PARAMS,
                            message: e,
                            data: None,
                        },
                    ),
                );
            }
        },
    };

    let req = JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: Some(id),
        method: parsed.method.into_owned(),
        params,
    };
    // A parsed `params` has lost a repeated field name. A `1.x` session refuses one, so the
    // handler gets the text. Taking a slice of the body copies nothing.
    let params_text = parsed.params.map(|raw| params_slice(&body, raw));
    let bearer = bearer.map(str::to_owned);
    let session_header = session_header.map(str::to_owned);
    let (id, outcome) = run_to_end(async move {
        dispatch_typed(
            &state,
            req,
            params_text.as_deref(),
            bearer.as_deref(),
            session_header.as_deref(),
        )
        .await
    })
    .await;
    match outcome {
        Ok(reply) => crate::codec::json_response(
            StatusCode::OK,
            &JsonRpcSuccessResponse {
                jsonrpc: "2.0",
                id: BorrowedRpcId::from_raw(parsed.id),
                result: &reply,
            },
        ),
        Err(err) => crate::codec::json_response(StatusCode::OK, &JsonRpcResponse::error(id, err)),
    }
}

/// Dispatch a parsed JSON-RPC request to the appropriate method handler.
///
/// Each known method delegates to its handler in `crate::handlers`.  The
/// result of the handler (`Ok(Value)` or `Err(TransportError)`) is converted
/// into a [`JsonRpcResponse`] with the echoed request id.
///
/// `job.attach` is not dispatched here — it is a streaming endpoint served over
/// `GET /job/attach` (SSE).  The JSON-RPC arm returns `INVALID_REQUEST` directing
/// clients to that endpoint.
///
/// The response id always echoes the request id (`null` when absent).
///
/// `req` is already parsed, so `dispatch` cannot see a field name that the request text
/// repeated: the parsed `params` keeps the last value. Only a request that arrives as text
/// over HTTP gets the `duplicate_field` check of a `1.x` session. A caller that parses the
/// text itself must refuse a repeated name before it calls `dispatch`.
pub async fn dispatch(state: &AppState, req: JsonRpcRequest) -> JsonRpcResponse {
    dispatch_with_headers(state, req, None, None).await
}

/// Dispatch a parsed JSON-RPC request with optional HTTP bearer and session headers.
pub(crate) async fn dispatch_with_headers(
    state: &AppState,
    req: JsonRpcRequest,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> JsonRpcResponse {
    let (id, outcome) = dispatch_typed(state, req, None, bearer, session_header).await;
    match outcome.and_then(|reply| reply.into_value().map_err(|te| te.to_jsonrpc_error())) {
        Ok(value) => JsonRpcResponse::success(id, value),
        Err(err) => JsonRpcResponse::error(id, err),
    }
}

/// Run the handler of `req`. Returns the id to echo and the typed reply, so that the HTTP
/// edge can write a typed response without building a `Value` tree first.
///
/// `raw` is the text of `req.params` when the request arrived as text. The handlers of a
/// `1.x` session read it to refuse a repeated field name.
async fn dispatch_typed(
    state: &AppState,
    mut req: JsonRpcRequest,
    raw: Option<&[u8]>,
    bearer: Option<&str>,
    session_header: Option<&str>,
) -> (serde_json::Value, Result<Reply, JsonRpcError>) {
    if req
        .id
        .as_ref()
        .is_some_and(|req_id| !crate::jsonrpc::is_valid_id(req_id))
    {
        return (
            serde_json::Value::Null,
            Err(JsonRpcError {
                code: INVALID_REQUEST,
                message: "request id must be a string, number, or null".into(),
                data: None,
            }),
        );
    }

    let id = req.id.unwrap_or(serde_json::Value::Null);

    if req.jsonrpc != "2.0" {
        return (
            id,
            Err(JsonRpcError {
                code: INVALID_REQUEST,
                message: "jsonrpc must be \"2.0\"".into(),
                data: None,
            }),
        );
    }

    if req.method != "session.open" {
        if req.params.is_null() && (bearer.is_some() || session_header.is_some()) {
            req.params = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(obj) = req.params.as_object_mut() {
            if let Some(sid) = session_header {
                obj.entry("session_id")
                    .or_insert_with(|| serde_json::Value::String(sid.to_owned()));
            }
            if let Some(token) = bearer {
                obj.entry("cap_token")
                    .or_insert_with(|| serde_json::Value::String(token.to_owned()));
            }
        }
    }

    let result = match req.method.as_str() {
        "session.open" => handlers::session_open(state, req.params, raw, bearer)
            .await
            .map(Reply::Value),
        "session.delegate" => handlers::session_delegate(state, req.params, raw)
            .await
            .map(Reply::Value),
        "session.close" => handlers::session_close(state, req.params, raw)
            .await
            .map(Reply::Value),
        "session.audit" => handlers::session_audit(state, req.params, raw)
            .await
            .map(Reply::SessionAudit),
        "axp.index" => handlers::index(state, req.params, raw)
            .await
            .map(Reply::Index),
        "axp.describe" => handlers::describe(state, req.params, raw)
            .await
            .map(Reply::Describe),
        "axp.describe_batch" => handlers::describe_batch(state, req.params, raw)
            .await
            .map(Reply::DescribeBatch),
        "state.list" => handlers::state_list(state, req.params, raw)
            .await
            .map(Reply::StateList),
        "state.read" => handlers::state_read(state, req.params, raw)
            .await
            .map(Reply::StateRead),
        "state.read_batch" => handlers::state_read_batch(state, req.params, raw)
            .await
            .map(Reply::StateReadBatch),
        "job.start" => handlers::job_start(state, req.params, raw)
            .await
            .map(Reply::JobStart),
        "job.status" => handlers::job_status(state, req.params, raw)
            .await
            .map(Reply::JobStatus),
        "job.attach_ticket" => handlers::job_attach_ticket(state, req.params, raw)
            .await
            .map(Reply::Value),
        "job.cancel" => handlers::job_cancel(state, req.params, raw)
            .await
            .map(Reply::Value),
        "job.respond" => handlers::job_respond(state, req.params, raw)
            .await
            .map(Reply::Value),
        "environment.create" => handlers::environment_create(state, req.params, raw)
            .await
            .map(Reply::Value),
        "environment.status" => handlers::environment_status(state, req.params, raw)
            .await
            .map(Reply::Value),
        "environment.list" => handlers::environment_list(state, req.params, raw)
            .await
            .map(Reply::Value),
        "environment.remove" => handlers::environment_remove(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.open" => handlers::channel_open(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.status" => handlers::channel_status(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.list" => handlers::channel_list(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.close" => handlers::channel_close(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.attach_ticket" => handlers::channel_attach_ticket(state, req.params, raw)
            .await
            .map(Reply::Value),
        "lease.acquire" => handlers::lease_acquire(state, req.params, raw)
            .await
            .map(Reply::Value),
        "lease.renew" => handlers::lease_renew(state, req.params, raw)
            .await
            .map(Reply::Value),
        "lease.release" => handlers::lease_release(state, req.params, raw)
            .await
            .map(Reply::Value),
        "channel.attach" => {
            return (
                id,
                Err(JsonRpcError {
                    code: INVALID_REQUEST,
                    message: format!(
                        "channel.attach is a streaming endpoint; connect with GET {} (WebSocket)",
                        state.policy.base_path.channel_attach_path()
                    ),
                    data: None,
                }),
            );
        }
        "job.attach" => {
            return (
                id,
                Err(JsonRpcError {
                    code: INVALID_REQUEST,
                    message: format!(
                        "job.attach is a streaming endpoint; connect with POST or GET {} (text/event-stream)",
                        state.policy.base_path.attach_path()
                    ),
                    data: None,
                }),
            );
        }
        "state.subscribe" => {
            return (
                id,
                Err(JsonRpcError {
                    code: INVALID_REQUEST,
                    message: format!(
                        "state.subscribe is a streaming endpoint; connect with POST or GET {} (text/event-stream)",
                        state.policy.base_path.state_subscribe_path()
                    ),
                    data: None,
                }),
            );
        }
        _ => {
            return (
                id,
                Err(JsonRpcError {
                    code: METHOD_NOT_FOUND,
                    message: format!("method not found: {}", req.method),
                    data: None,
                }),
            );
        }
    };

    match result {
        Ok(reply) => (id, Ok(reply)),
        Err(te) => (id, Err(te.to_jsonrpc_error())),
    }
}

/// Redact any `ticket=...` or `cap_token=...` query parameters from a URI string before logging.
pub(crate) fn redact_query_secrets(uri: &str) -> std::borrow::Cow<'_, str> {
    let Some(query_start) = uri.find('?') else {
        return std::borrow::Cow::Borrowed(uri);
    };
    let (path, query) = uri.split_at(query_start + 1);
    let mut changed = false;
    let mut out = String::new();
    for (idx, part) in query.split('&').enumerate() {
        let replacement = if part.starts_with("ticket=") {
            Some("ticket=[REDACTED]")
        } else if part.starts_with("cap_token=") {
            Some("cap_token=[REDACTED]")
        } else {
            None
        };
        if let Some(redacted) = replacement {
            if !changed {
                out.reserve(uri.len());
                out.push_str(path);
                for prev in query.split('&').take(idx) {
                    out.push_str(prev);
                    out.push('&');
                }
                changed = true;
            } else {
                out.push('&');
            }
            out.push_str(redacted);
        } else if changed {
            out.push('&');
            out.push_str(part);
        }
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(uri)
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::jsonrpc::PARSE_ERROR;

    #[tokio::test]
    async fn completely_unknown_method_returns_method_not_found() {
        let state = AppState::new();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "completely.unknown".into(),
            params: serde_json::Value::Null,
        };
        let resp = dispatch(&state, req).await;
        let s = serde_json::to_string(&resp).unwrap();
        assert!(s.contains("-32601"), "expected METHOD_NOT_FOUND code: {s}");
        assert!(
            s.contains("completely.unknown"),
            "expected method name in message: {s}"
        );
    }

    #[tokio::test]
    async fn response_id_echoes_request_id() {
        let state = AppState::new();
        // Use a completely unknown method so the id-echo invariant is easy to
        // check without worrying about params decoding.
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(99)),
            method: "no.such.method".into(),
            params: serde_json::Value::Null,
        };
        let resp = dispatch(&state, req).await;
        assert_eq!(resp.id, json!(99), "id must be echoed verbatim");
    }

    #[tokio::test]
    async fn null_id_when_request_has_no_id() {
        let state = AppState::new();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: None,
            method: "no.such.method".into(),
            params: serde_json::Value::Null,
        };
        let resp = dispatch(&state, req).await;
        assert_eq!(resp.id, serde_json::Value::Null);
    }

    #[tokio::test]
    async fn job_attach_directs_to_streaming_endpoint() {
        let state = AppState::new();
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "job.attach".into(),
            params: serde_json::Value::Null,
        };
        let resp = dispatch(&state, req).await;
        let s = serde_json::to_string(&resp).unwrap();
        assert!(
            s.contains(&INVALID_REQUEST.to_string()),
            "expected INVALID_REQUEST for job.attach: {s}"
        );
        assert!(
            s.contains("GET /job/attach"),
            "expected message directing to the streaming endpoint: {s}"
        );
        // The dispatcher must not treat job.attach as an unknown method.
        assert!(
            !s.contains(&METHOD_NOT_FOUND.to_string()),
            "job.attach must not be METHOD_NOT_FOUND: {s}"
        );
    }

    #[tokio::test]
    async fn middleware_rejects_origin_header_with_403() {
        use axum::http::HeaderValue;
        use tower::ServiceExt;

        let router = build_router(AppState::new());
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost:7300")
                    .header(
                        header::ORIGIN,
                        HeaderValue::from_static("https://evil.test"),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#,
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn middleware_rejects_bad_malformed_duplicate_and_non_ascii_host_headers() {
        use axum::http::HeaderValue;
        use tower::ServiceExt;

        let router = build_router(AppState::new());
        let body_str = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#;

        for host in [
            "evil.test",
            "evil.test:7300",
            "localhost:",
            "localhost:abc",
            "[::1]:",
            "[::1]:abc",
            "::1",
            "[::1",
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header(header::HOST, host)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body_str))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={host}");
        }

        let missing_host = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing_host.status(), StatusCode::FORBIDDEN);

        let dup = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::HOST, "127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(dup.status(), StatusCode::FORBIDDEN);

        let non_ascii = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(
                        header::HOST,
                        HeaderValue::from_bytes(b"local\x80host").expect("header bytes"),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(non_ascii.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn middleware_allows_loopback_and_configured_hosts() {
        use tower::ServiceExt;

        let policy =
            crate::ServerPolicy::default().with_allowed_hosts(["API.INTERNAL", "2001:DB8::1"]);
        let router = build_router(AppState::new().with_policy(policy));
        let body_str = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{"session_id":"s_1","cap_token":"ct_x"}}"#;

        for host in [
            "localhost",
            "LOCALHOST:7300",
            "127.0.0.1:7300",
            "[::1]",
            "[::1]:7300",
            "api.internal:8080",
            "[2001:db8::1]:9000",
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header(header::HOST, host)
                        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                        .body(Body::from(body_str))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::OK, "host={host}");
        }
    }

    #[tokio::test]
    async fn middleware_enforces_json_content_type_on_post_root() {
        use tower::ServiceExt;

        let router = build_router(AppState::new());
        let body_str = r#"{"jsonrpc":"2.0","id":1,"method":"no.such","params":{}}"#;

        let missing = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let wrong = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let valid = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "Application/JSON ; charset=utf-8")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(valid.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn middleware_enforces_max_request_body_bytes() {
        use tower::ServiceExt;

        let router = build_router(
            AppState::new()
                .with_policy(crate::ServerPolicy::default().with_max_request_body_bytes(64)),
        );

        let oversized = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{{"pad":"{}"}}}}"#,
            "a".repeat(32)
        );
        assert!(oversized.len() > 64);

        let too_large_root = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(too_large_root.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let valid_body = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#;
        assert!(valid_body.len() <= 64);

        let ok_root = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(valid_body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(ok_root.status(), StatusCode::OK);

        let too_large_mcp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(too_large_mcp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn rpc_handler_extracts_case_insensitive_bearer_for_session_open() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_bootstrap_token("boot-secret")
            .expect("token");
        let router = build_router(AppState::new().with_policy(policy));
        let body_str = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": []
            }
        })
        .to_string();

        let missing_auth = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let missing_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(missing_auth.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(missing_json["error"]["code"], crate::jsonrpc::UNAUTHORIZED);

        let empty_bearer = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer ")
                    .body(Body::from(body_str.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let empty_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(empty_bearer.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(empty_json["error"]["code"], crate::jsonrpc::UNAUTHORIZED);

        let valid_auth = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "bearer boot-secret")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        let valid_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(valid_auth.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert!(
            valid_json.get("result").is_some(),
            "expected session.open result, got: {valid_json}"
        );
    }

    #[tokio::test]
    async fn rpc_handler_returns_parse_error_on_invalid_json_and_invalid_request_on_bad_envelope() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let router = build_router(AppState::new());

        let bad_json = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not-json"))
                    .expect("request"),
            )
            .await
            .expect("response");
        let bad_json_val: serde_json::Value = serde_json::from_slice(
            &to_bytes(bad_json.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(bad_json_val["id"], serde_json::Value::Null);
        assert_eq!(bad_json_val["error"]["code"], PARSE_ERROR);

        let missing_version = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":9,"method":"axp.index","params":{}}"#))
                    .expect("request"),
            )
            .await
            .expect("response");
        let missing_version_val: serde_json::Value = serde_json::from_slice(
            &to_bytes(missing_version.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(missing_version_val["id"], json!(9));
        assert_eq!(missing_version_val["error"]["code"], INVALID_REQUEST);
    }

    #[tokio::test]
    async fn dispatch_rejects_wrong_jsonrpc_version_and_invalid_id() {
        let state = AppState::new();

        let wrong_version = dispatch(
            &state,
            JsonRpcRequest {
                jsonrpc: "1.0".into(),
                id: Some(json!(7)),
                method: "axp.index".into(),
                params: serde_json::Value::Null,
            },
        )
        .await;
        let wrong_val = serde_json::to_value(&wrong_version).expect("serialize");
        assert_eq!(wrong_val["id"], json!(7));
        assert_eq!(wrong_val["error"]["code"], INVALID_REQUEST);

        let bad_id = dispatch(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(true)),
                method: "axp.index".into(),
                params: serde_json::Value::Null,
            },
        )
        .await;
        let bad_id_val = serde_json::to_value(&bad_id).expect("serialize");
        assert_eq!(bad_id_val["id"], serde_json::Value::Null);
        assert_eq!(bad_id_val["error"]["code"], INVALID_REQUEST);
    }

    #[tokio::test]
    async fn rpc_handler_authenticates_with_bearer_and_session_id_headers() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::new();
        let (sid, token) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::new(vec![
                    axp_core::RuntimeCapability::ProcSpawn,
                    axp_core::RuntimeCapability::Tool("git_diff".into()),
                ]),
                axp_core::SessionOptions::default(),
            )
            .expect("open session");
        let router = build_router(state);

        // Body omits both session_id and cap_token; headers supply them.
        let index_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", format!("  {}  ", sid.0))
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 10,
                            "method": "axp.index",
                            "params": {}
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(index_resp.status(), StatusCode::OK);
        let index_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(index_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        let entries = index_json["result"]["entries"]
            .as_array()
            .expect("entries array");
        assert!(entries.iter().any(|e| e["name"] == "git_diff"));

        // Explicit body fields take precedence over header values.
        let wrong_body_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "axp.index",
                            "params": {
                                "cap_token": "ct_wrong_body"
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        let wrong_body_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(wrong_body_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(
            wrong_body_json["error"]["code"],
            crate::jsonrpc::UNAUTHORIZED
        );

        // Duplicate x-axp-session-id headers are ignored -> missing session_id.
        let dup_hdr_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", &sid.0)
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 12,
                            "method": "axp.index",
                            "params": {}
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        let dup_hdr_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(dup_hdr_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(
            dup_hdr_json["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS
        );
    }

    #[tokio::test]
    async fn rpc_handler_supports_describe_batch_with_header_only_auth() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::new();
        let (sid, token) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::new(vec![
                    axp_core::RuntimeCapability::Tool("git_diff".into()),
                    axp_core::RuntimeCapability::Tool("read_file".into()),
                ]),
                axp_core::SessionOptions::default(),
            )
            .expect("open session");
        let router = build_router(state);

        let batch_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 20,
                            "method": "axp.describe_batch",
                            "params": {
                                "names": ["git_diff", "read_file"]
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(batch_resp.status(), StatusCode::OK);
        let batch_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(batch_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert!(
            batch_json.get("error").is_none(),
            "unexpected error: {batch_json}"
        );
        assert_eq!(
            batch_json["result"]["capabilities"]["git_diff"]["signature"],
            "git_diff(): string"
        );
        assert_eq!(
            batch_json["result"]["capabilities"]["read_file"]["signature"],
            "read_file(path: string): string"
        );
    }

    #[tokio::test]
    async fn rpc_handler_supports_state_read_batch_with_header_only_auth() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::new();
        state.runtime.state().set(
            "state://project/mesh",
            "application/json",
            json!({"elements": 128}),
        );
        state.runtime.state().set(
            "state://solver/tol",
            "application/json",
            json!({"tol": 1e-6}),
        );
        let (sid, token) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::default(),
                axp_core::SessionOptions::default(),
            )
            .expect("open session");
        let router = build_router(state);

        let batch_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 21,
                            "method": "state.read_batch",
                            "params": {
                                "uris": ["state://project/mesh", "state://solver/tol"]
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(batch_resp.status(), StatusCode::OK);
        let batch_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(batch_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert!(
            batch_json.get("error").is_none(),
            "unexpected error: {batch_json}"
        );
        assert_eq!(
            batch_json["result"]["entries"]["state://project/mesh"]["value"],
            json!({"elements": 128})
        );
        assert_eq!(
            batch_json["result"]["entries"]["state://solver/tol"]["value"],
            json!({"tol": 1e-6})
        );

        let missing_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 22,
                            "method": "state.read_batch",
                            "params": {
                                "uris": ["state://project/mesh", "state://missing"]
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing_resp.status(), StatusCode::OK);
        let missing_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(missing_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(missing_json["error"]["code"], crate::jsonrpc::NOT_FOUND);
    }

    #[test]
    fn redact_query_secrets_masks_ticket_and_cap_token_params() {
        assert_eq!(
            redact_query_secrets("/job/attach?job_id=j_1"),
            "/job/attach?job_id=j_1"
        );
        assert_eq!(
            redact_query_secrets("/job/attach?job_id=j_1&ticket=ct_secret123&from_offset=0"),
            "/job/attach?job_id=j_1&ticket=[REDACTED]&from_offset=0"
        );
        assert_eq!(
            redact_query_secrets("/state/subscribe?ticket=ct_secret123"),
            "/state/subscribe?ticket=[REDACTED]"
        );
        assert_eq!(
            redact_query_secrets("/job/attach?job_id=j_1&cap_token=tok_secret&from_offset=0"),
            "/job/attach?job_id=j_1&cap_token=[REDACTED]&from_offset=0"
        );
        assert_eq!(
            redact_query_secrets("/job/attach?ticket=ct_1&cap_token=tok_2&job_id=j_1"),
            "/job/attach?ticket=[REDACTED]&cap_token=[REDACTED]&job_id=j_1"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_unix_sets_permissions_serves_http_and_removes_socket_on_shutdown() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_dir = dir.path().join("run");
        let sock_path = sock_dir.join("axp.sock");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let server_path = sock_path.clone();
        let server = tokio::spawn(async move {
            serve_unix_with_shutdown(&server_path, AppState::new(), async move {
                let _ = rx.await;
            })
            .await
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match tokio::net::UnixStream::connect(&sock_path).await {
                Ok(s) => break s,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(err) => panic!("failed to connect to UDS: {err}"),
            }
        };

        let dir_mode = std::fs::metadata(&sock_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::metadata(&sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "expected HTTP 200 over UDS, got: {resp}"
        );

        let _ = tx.send(());
        server
            .await
            .expect("server join")
            .expect("serve_unix_with_shutdown ok");
        assert!(
            !sock_path.exists(),
            "socket file should be removed on shutdown"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_unix_socket_rejects_symlink_and_regular_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        let regular = dir.path().join("regular.sock");
        std::fs::write(&regular, b"not a socket").expect("write regular file");
        let err = bind_unix_socket(&regular).expect_err("regular file must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&regular, &link).expect("create symlink");
        let err = bind_unix_socket(&link).expect_err("symlink must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_unix_socket_cleans_stale_socket_and_rejects_live_listener() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let sock_path = dir.path().join("axp.sock");

        // Create a stale socket by binding and dropping a std UnixListener.
        {
            let _stale = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind stale");
        }
        assert!(sock_path.exists());

        // Binding over the stale socket should succeed.
        let (_listener, _guard) = bind_unix_socket(&sock_path).expect("clean stale socket");

        // Binding a second listener while the first is live must fail with AddrInUse.
        let err = bind_unix_socket(&sock_path).expect_err("live listener must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_unix_socket_rejects_world_readable_parent_dir_without_mutating_it() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let open_dir = dir.path().join("open_parent");
        std::fs::create_dir(&open_dir).expect("create open_parent");
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        let sock_path = open_dir.join("axp.sock");
        let err = bind_unix_socket(&sock_path).expect_err("0755 parent dir must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        let mode = std::fs::metadata(&open_dir)
            .expect("stat open_parent")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "pre-existing parent directory permissions must not be mutated"
        );
    }

    #[tokio::test]
    async fn security_middleware_enforces_channel_allowed_origins_strictly() {
        use axum::http::HeaderValue;
        use tower::ServiceExt;

        // 1. Default policy (empty channel_allowed_origins) rejects Origin even on GET /channel/attach.
        let default_router = build_router(AppState::new());
        let resp = default_router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://studio.example.com")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 2. Policy with channel_allowed_origins + custom base_path.
        let policy = crate::ServerPolicy::default()
            .with_base_path("/axp")
            .expect("base_path")
            .with_channel_allowed_origins(["https://studio.example.com"]);
        let router = build_router(AppState::new().with_policy(policy));

        // Allowed Origin (case-insensitive ASCII) passes security_middleware on GET /axp/channel/attach
        // and reaches the handler (returning 401 for missing auth, NOT 403 from middleware).
        let allowed = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/axp/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "HTTPS://STUDIO.EXAMPLE.COM")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(allowed.status(), StatusCode::UNAUTHORIZED);

        // Disallowed Origin on GET /axp/channel/attach -> 403.
        let disallowed = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/axp/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://evil.example.com")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(disallowed.status(), StatusCode::FORBIDDEN);

        // Allowed Origin on ANY other route (e.g. POST /axp, GET /axp/job/attach) -> 403.
        let other_route = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/axp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, "https://studio.example.com")
                    .body(Body::from("{}"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(other_route.status(), StatusCode::FORBIDDEN);

        // Non-GET method on /axp/channel/attach with Origin -> 403.
        let wrong_method = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/axp/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://studio.example.com")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong_method.status(), StatusCode::FORBIDDEN);

        // Multiple Origin headers -> 403 even if both match.
        let multiple = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/axp/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://studio.example.com")
                    .header(header::ORIGIN, "https://studio.example.com")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(multiple.status(), StatusCode::FORBIDDEN);

        // Non-UTF-8 Origin header -> 403.
        let non_utf8 = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/axp/channel/attach?channel_id=c_1&role=observe")
                    .header(header::HOST, "localhost")
                    .header(
                        header::ORIGIN,
                        HeaderValue::from_bytes(b"https://studio.\xff.example.com").expect("hv"),
                    )
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(non_utf8.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn raw_fast_path_preserves_header_auth_and_error_codes() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_bootstrap_token("boot-secret")
            .expect("token");
        let router = build_router(AppState::new().with_policy(policy));

        // Open a session first.
        let open_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session.open",
            "params": {
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": []
            }
        })
        .to_string();
        let open_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer boot-secret")
                    .body(Body::from(open_body))
                    .expect("request"),
            )
            .await
            .expect("response");
        let open_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(open_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        let session_id = open_json["result"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();
        let cap_token = open_json["result"]["cap_token"]
            .as_str()
            .expect("cap_token")
            .to_owned();

        // 1. axp.index with omitted params + header auth succeeds via raw fast path.
        let index_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {cap_token}"))
                    .header("x-axp-session-id", &session_id)
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":2,"method":"axp.index"}"#,
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        let index_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(index_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(index_json["id"], 2);
        assert!(
            index_json.get("result").is_some(),
            "expected result: {index_json}"
        );

        // 2. state.read with header auth + missing uri returns INVALID_PARAMS.
        let bad_state = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {cap_token}"))
                    .header("x-axp-session-id", &session_id)
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":"s1","method":"state.read","params":{}}"#,
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        let bad_state_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(bad_state.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(bad_state_json["id"], "s1");
        assert_eq!(
            bad_state_json["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS
        );

        // 3. Non-object JSON body returns INVALID_REQUEST.
        let arr_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"[1, 2, 3]"#))
                    .expect("request"),
            )
            .await
            .expect("response");
        let arr_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(arr_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(arr_json["id"], serde_json::Value::Null);
        assert_eq!(arr_json["error"]["code"], INVALID_REQUEST);
    }

    #[tokio::test]
    async fn no_delay_tcp_listener_enables_tcp_nodelay() {
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let mut listener = NoDelayTcpListener(raw);
        let addr = axum::serve::Listener::local_addr(&listener).expect("local_addr");

        let client_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = axum::serve::Listener::accept(&mut listener);
        let (client_res, (accepted_io, _)) = tokio::join!(client_fut, accept_fut);
        let _client = client_res.expect("connect");

        assert_eq!(accepted_io.nodelay().ok(), Some(true));
    }

    fn wire_router() -> axum::Router {
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_default_workspace_empty();
        build_router(AppState::new().with_policy(policy))
    }

    async fn rpc_call(
        router: &axum::Router,
        headers: &[(&str, &str)],
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        post_text(router, headers, body.to_string()).await
    }

    /// Like `rpc_call`, with the text of `params` written by the caller. A parsed value cannot
    /// hold a repeated field name, so the tests of that rule send text.
    async fn text_call(
        router: &axum::Router,
        headers: &[(&str, &str)],
        method: &str,
        params: &str,
    ) -> serde_json::Value {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        post_text(router, headers, body).await
    }

    async fn post_text(
        router: &axum::Router,
        headers: &[(&str, &str)],
        body: String,
    ) -> serde_json::Value {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let resp = router
            .clone()
            .oneshot(builder.body(Body::from(body)).expect("request"))
            .await
            .expect("response");
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.expect("bytes"))
            .expect("json")
    }

    async fn open_wire_session(
        router: &axum::Router,
        version: &str,
        extra: serde_json::Value,
    ) -> (String, String) {
        let mut params = json!({
            "protocol_version": version,
            "sandbox_tier": "dev-none",
            "capabilities": []
        });
        if let (Some(target), Some(extra)) = (params.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let opened = rpc_call(router, &[], "session.open", params).await;
        let sid = opened["result"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("session.open on {version} failed: {opened}"))
            .to_owned();
        let token = opened["result"]["cap_token"]
            .as_str()
            .expect("cap_token")
            .to_owned();
        (sid, token)
    }

    #[tokio::test]
    async fn session_open_refuses_an_unknown_sandbox_tier_on_every_version() {
        let router = wire_router();
        let old = rpc_call(
            &router,
            &[],
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lms",
                "capabilities": []
            }),
        )
        .await;
        assert_eq!(
            old["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS,
            "{old}"
        );
        let message = old["error"]["message"].as_str().expect("message");
        assert!(
            message.contains(
                "unknown variant `kernel-lms`, expected one of `kernel-lsm`, `container`, `process-token`, `dev-none`"
            ),
            "{message}"
        );

        let new = rpc_call(
            &router,
            &[],
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "kernel-lms",
                "capabilities": []
            }),
        )
        .await;
        assert_eq!(
            new["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS,
            "{new}"
        );
        assert_eq!(new["error"]["data"]["details"]["reason"], "unknown_value");
        assert_eq!(new["error"]["data"]["field_path"], "/sandbox_tier");
    }

    #[tokio::test]
    async fn credentials_with_the_wrong_shape_answer_invalid_params_on_every_version() {
        let router = wire_router();
        for version in ["0.2.0", "1.0.0"] {
            let (sid, token) = open_wire_session(&router, version, json!({})).await;
            let cases = [
                (json!({}), "missing field `session_id`"),
                (json!({ "session_id": sid }), "missing field `cap_token`"),
                (
                    json!({ "session_id": null, "cap_token": token }),
                    "field `session_id` must not be null",
                ),
                (
                    json!({ "session_id": sid, "cap_token": null }),
                    "field `cap_token` must not be null",
                ),
                (
                    json!({ "session_id": 5, "cap_token": token }),
                    "field `session_id` must be a string",
                ),
                (
                    json!({ "session_id": sid, "cap_token": 7 }),
                    "field `cap_token` must be a string",
                ),
                (
                    json!({ "session_id": "s_nonexistent" }),
                    "missing field `cap_token`",
                ),
            ];
            for (params, expected) in cases {
                let resp = rpc_call(&router, &[], "axp.index", params.clone()).await;
                assert_eq!(
                    resp["error"]["code"],
                    crate::jsonrpc::INVALID_PARAMS,
                    "{version} {params}: {resp}"
                );
                let message = resp["error"]["message"].as_str().expect("message");
                assert!(message.contains(expected), "{version} {params}: {message}");
            }

            // An explicit null never falls back to a header credential.
            let bearer = format!("Bearer {token}");
            let resp = rpc_call(
                &router,
                &[
                    ("authorization", bearer.as_str()),
                    ("x-axp-session-id", sid.as_str()),
                ],
                "axp.index",
                json!({ "session_id": null }),
            )
            .await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::INVALID_PARAMS,
                "{version}: {resp}"
            );

            // Well-formed but wrong credentials keep the unauthorized answer.
            for (sid_arg, token_arg) in [(sid.as_str(), "ct_wrong"), ("s_nonexistent", "ct_wrong")]
            {
                let resp = rpc_call(
                    &router,
                    &[],
                    "axp.index",
                    json!({ "session_id": sid_arg, "cap_token": token_arg }),
                )
                .await;
                assert_eq!(
                    resp["error"]["code"],
                    crate::jsonrpc::UNAUTHORIZED,
                    "{version}: {resp}"
                );
            }

            // Header credentials still merge into a request that omits them.
            let resp = rpc_call(
                &router,
                &[
                    ("authorization", bearer.as_str()),
                    ("x-axp-session-id", sid.as_str()),
                ],
                "axp.index",
                json!({}),
            )
            .await;
            assert!(resp.get("result").is_some(), "{version}: {resp}");
        }
    }

    #[tokio::test]
    async fn attach_ticket_kind_selects_the_profile_check_on_the_wire() {
        let router = wire_router();

        let (sid, token) = open_wire_session(
            &router,
            "1.0.0",
            json!({ "profiles": { "axp.core": ["1.0"] } }),
        )
        .await;
        // The profile of the kind comes before the field checks, so a ticket with no
        // `job_id` still fails on the profile.
        for kind in ["job", "channel", "state_subscribe"] {
            let resp = rpc_call(
                &router,
                &[],
                "job.attach_ticket",
                json!({ "session_id": sid, "cap_token": token, "kind": kind }),
            )
            .await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::NOT_IMPLEMENTED,
                "1.0.0 {kind}: {resp}"
            );
        }
        let unknown = rpc_call(
            &router,
            &[],
            "job.attach_ticket",
            json!({ "session_id": sid, "cap_token": token, "kind": "bogus" }),
        )
        .await;
        assert_eq!(
            unknown["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS,
            "{unknown}"
        );
        assert_eq!(
            unknown["error"]["data"]["details"]["reason"],
            "unknown_value"
        );
        assert_eq!(unknown["error"]["data"]["field_path"], "/kind");

        // `0.2.0` keeps its order: the request parses first, then the profile applies.
        let (sid, token) = open_wire_session(
            &router,
            "0.2.0",
            json!({ "profiles": { "axp.core": ["0.2"] } }),
        )
        .await;
        let malformed = rpc_call(
            &router,
            &[],
            "job.attach_ticket",
            json!({ "session_id": sid, "cap_token": token, "kind": "job" }),
        )
        .await;
        assert_eq!(
            malformed["error"]["code"],
            crate::jsonrpc::INVALID_PARAMS,
            "{malformed}"
        );
        let well_formed = rpc_call(
            &router,
            &[],
            "job.attach_ticket",
            json!({ "session_id": sid, "cap_token": token, "kind": "job", "job_id": "j_1" }),
        )
        .await;
        assert_eq!(
            well_formed["error"]["code"],
            crate::jsonrpc::NOT_IMPLEMENTED,
            "{well_formed}"
        );
    }

    #[tokio::test]
    async fn preview_grants_need_their_profile_only_on_a_1x_session() {
        let router = wire_router();
        for grant in ["environment.create(alpine)", "channel.open(x-acme.cad)"] {
            let old = rpc_call(
                &router,
                &[],
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "dev-none",
                    "capabilities": [grant],
                    "profiles": { "axp.core": ["0.2"] }
                }),
            )
            .await;
            assert!(old.get("result").is_some(), "0.2.0 {grant}: {old}");

            let new = rpc_call(
                &router,
                &[],
                "session.open",
                json!({
                    "protocol_version": "1.0.0",
                    "sandbox_tier": "dev-none",
                    "capabilities": [grant],
                    "profiles": { "axp.core": ["1.0"] }
                }),
            )
            .await;
            assert_eq!(
                new["error"]["data"]["details"]["reason"], "grant_unimplemented",
                "1.0.0 {grant}: {new}"
            );
        }
    }

    // ── Repeated field names (RFC 0010 section 4) ────────────────────────────────

    fn workspace_state() -> AppState {
        AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true))
    }

    /// Open a session of `version` that holds `proc.spawn` and has `dir` as its workspace.
    async fn open_with_workspace(
        router: &axum::Router,
        dir: &std::path::Path,
        version: &str,
    ) -> (String, String) {
        let mut extra = json!({
            "resources": [{ "kind": "workspace", "id": dir.to_string_lossy() }],
            "capabilities": ["proc.spawn"]
        });
        if version == "0.2.0" {
            extra["profiles"] = json!({
                "axp.core": ["0.2"],
                "axp.execution": ["0.2"],
                "axp.state": ["0.2"]
            });
        }
        open_wire_session(router, version, extra).await
    }

    fn credentials_text(sid: &str, token: &str) -> String {
        format!(r#""session_id":"{sid}","cap_token":"{token}""#)
    }

    fn reason_of(resp: &serde_json::Value) -> Option<&str> {
        resp["error"]["data"]["details"]["reason"].as_str()
    }

    /// A request per method family with one repeated name: the method, the text of its
    /// members after the credentials, and the pointer of the error.
    const REPEATS: &[(&str, &str, &str)] = &[
        // The fast path reads these methods.
        ("axp.index", r#""limit":1,"limit":2"#, "/limit"),
        ("axp.index", r#""x-a":1,"x-a":2"#, "/x-a"),
        ("axp.describe", r#""name":"a","name":"a""#, "/name"),
        (
            "state.read",
            r#""uri":"state://host/presence","uri":"state://host/presence""#,
            "/uri",
        ),
        (
            "job.start",
            r#""kind":"command","command":"echo x","dry_run":true,"dry_run":false"#,
            "/dry_run",
        ),
        // Only the general path handles these.
        ("session.audit", r#""x-a":1,"x-a":2"#, "/x-a"),
        ("state.list", r#""prefix":"a","prefix":"b""#, "/prefix"),
        (
            "axp.describe_batch",
            r#""names":["a"],"names":["b"]"#,
            "/names",
        ),
        (
            "state.read_batch",
            r#""uris":["state://host/presence"],"uris":["state://host/presence"]"#,
            "/uris",
        ),
        ("job.status", r#""job_id":"j","job_id":"j""#, "/job_id"),
        (
            "job.attach_ticket",
            r#""kind":"job","job_id":"j","job_id":"j""#,
            "/job_id",
        ),
        (
            "session.delegate",
            r#""resources":[{"kind":"workspace","id":"a","id":"b"}]"#,
            "/resources/0/id",
        ),
    ];

    #[tokio::test]
    async fn a_1x_session_refuses_a_repeated_field_and_a_0_2_session_keeps_the_last_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let router = build_router(workspace_state());

        let (sid, token) = open_with_workspace(&router, dir.path(), "1.0.0").await;
        let auth = credentials_text(&sid, &token);
        for &(method, members, path) in REPEATS {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::INVALID_PARAMS,
                "{method}: {resp}"
            );
            assert_eq!(
                reason_of(&resp),
                Some("duplicate_field"),
                "{method}: {resp}"
            );
            assert_eq!(
                resp["error"]["data"]["field_path"], path,
                "{method}: {resp}"
            );
        }

        let (sid, token) = open_with_workspace(&router, dir.path(), "0.2.0").await;
        let auth = credentials_text(&sid, &token);
        for &(method, members, _) in REPEATS {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert_ne!(
                reason_of(&resp),
                Some("duplicate_field"),
                "0.2.0 {method}: {resp}"
            );
        }
        for (method, members) in [
            ("axp.index", r#""limit":1,"limit":2"#),
            ("session.audit", r#""x-a":1,"x-a":2"#),
        ] {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert!(resp.get("result").is_some(), "0.2.0 {method}: {resp}");
        }
    }

    #[tokio::test]
    async fn a_refused_repeat_starts_nothing_and_a_0_2_session_runs_the_last_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = workspace_state();
        let router = build_router(state.clone());
        let members = r#""kind":"command","command":"echo x","dry_run":true,"dry_run":false"#;

        let (sid, token) = open_with_workspace(&router, dir.path(), "1.0.0").await;
        let params = format!("{{{},{members}}}", credentials_text(&sid, &token));
        let resp = text_call(&router, &[], "job.start", &params).await;
        assert_eq!(reason_of(&resp), Some("duplicate_field"), "{resp}");
        let jobs = state
            .engine
            .jobs()
            .list_for_session(&axp_proto::SessionId(sid));
        assert!(jobs.is_empty(), "a refused job.start started {jobs:?}");

        let (sid, token) = open_with_workspace(&router, dir.path(), "0.2.0").await;
        let params = format!("{{{},{members}}}", credentials_text(&sid, &token));
        let resp = text_call(&router, &[], "job.start", &params).await;
        assert!(resp["result"]["job_id"].is_string(), "{resp}");
        let jobs = state
            .engine
            .jobs()
            .list_for_session(&axp_proto::SessionId(sid));
        assert_eq!(jobs.len(), 1, "0.2.0 keeps the last value: {jobs:?}");
    }

    #[tokio::test]
    async fn a_repeated_field_ranks_after_authentication_profile_and_kind() {
        let router = wire_router();
        let (core_sid, core_token) = open_wire_session(
            &router,
            "1.0.0",
            json!({ "profiles": { "axp.core": ["1.0"] } }),
        )
        .await;
        let (sid, token) = open_wire_session(&router, "1.0.0", json!({})).await;

        // Authentication comes first, on the fast path and on the general path.
        for (method, members) in [
            ("axp.index", r#""limit":1,"limit":2"#),
            ("session.audit", r#""x-a":1,"x-a":2"#),
        ] {
            let wrong = format!(r#"{{"session_id":"{sid}","cap_token":"ct_wrong",{members}}}"#);
            let resp = text_call(&router, &[], method, &wrong).await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::UNAUTHORIZED,
                "{method}: {resp}"
            );
            assert!(resp["error"]["data"]["field_path"].is_null(), "{resp}");
            assert_eq!(reason_of(&resp), None, "{resp}");

            let none = format!("{{{members}}}");
            let resp = text_call(&router, &[], method, &none).await;
            assert_eq!(
                reason_of(&resp),
                None,
                "{method} without credentials: {resp}"
            );
            let message = resp["error"]["message"].as_str().expect("message");
            assert!(!message.contains("repeated"), "{message}");
        }

        // The profile of the method comes next.
        let core_auth = credentials_text(&core_sid, &core_token);
        for (method, members) in [
            ("state.read", r#""uri":"u","uri":"u""#),
            ("job.status", r#""job_id":"j","job_id":"j""#),
            (
                "job.start",
                r#""kind":"command","command":"x","dry_run":true,"dry_run":false"#,
            ),
        ] {
            let params = format!("{{{core_auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::NOT_IMPLEMENTED,
                "{method}: {resp}"
            );
        }

        // The kind of a job or a ticket comes after that.
        let auth = credentials_text(&sid, &token);
        for (method, members) in [
            ("job.start", r#""kind":"code","code":"x","code":"y""#),
            (
                "job.attach_ticket",
                r#""kind":"channel","job_id":"j","job_id":"j""#,
            ),
        ] {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert_eq!(
                resp["error"]["code"],
                crate::jsonrpc::NOT_IMPLEMENTED,
                "{method}: {resp}"
            );
        }

        // Then the repeat comes with the other field checks, and it comes first among them.
        let params = format!(r#"{{{auth},"bogus":1,"limit":1,"limit":2}}"#);
        let resp = text_call(&router, &[], "axp.index", &params).await;
        assert_eq!(reason_of(&resp), Some("duplicate_field"), "{resp}");
    }

    #[tokio::test]
    async fn repeated_credentials_and_version_are_refused_after_they_take_effect() {
        let router = wire_router();
        let (sid, token) = open_wire_session(&router, "1.0.0", json!({})).await;

        // The server authenticates with the last value, then refuses the repeat.
        let cases = [
            (
                format!(r#""session_id":"{sid}","session_id":"{sid}","cap_token":"{token}""#),
                Some("/session_id"),
            ),
            (
                format!(r#""session_id":"{sid}","cap_token":"{token}","cap_token":"{token}""#),
                Some("/cap_token"),
            ),
            (
                format!(r#""session_id":"s_none","session_id":"{sid}","cap_token":"{token}""#),
                Some("/session_id"),
            ),
            (
                format!(r#""session_id":"{sid}","session_id":"s_none","cap_token":"{token}""#),
                None,
            ),
        ];
        for (members, path) in cases {
            let resp = text_call(&router, &[], "axp.index", &format!("{{{members}}}")).await;
            match path {
                Some(path) => {
                    assert_eq!(
                        reason_of(&resp),
                        Some("duplicate_field"),
                        "{members}: {resp}"
                    );
                    assert_eq!(
                        resp["error"]["data"]["field_path"], path,
                        "{members}: {resp}"
                    );
                }
                None => assert_eq!(
                    resp["error"]["code"],
                    crate::jsonrpc::UNAUTHORIZED,
                    "{members}: {resp}"
                ),
            }
        }
        let params = format!(
            r#"{{"session_id":"{sid}","cap_token":"{token}","kind":"command","kind":"command","command":"x"}}"#
        );
        let resp = text_call(&router, &[], "job.start", &params).await;
        assert_eq!(resp["error"]["data"]["field_path"], "/kind", "{resp}");

        // `session.open` negotiates with the last value. A `1.x` result is then refused.
        let rest = r#""sandbox_tier":"dev-none","capabilities":[]"#;
        for first in ["1.0.0", "0.2.0"] {
            let params =
                format!(r#"{{"protocol_version":"{first}","protocol_version":"1.0.0",{rest}}}"#);
            let resp = text_call(&router, &[], "session.open", &params).await;
            assert_eq!(reason_of(&resp), Some("duplicate_field"), "{first}: {resp}");
            assert_eq!(
                resp["error"]["data"]["field_path"], "/protocol_version",
                "{resp}"
            );
            let versions = &resp["error"]["data"]["details"]["supported_versions"];
            assert!(versions.is_array(), "{resp}");
        }
        let params = format!(r#"{{"protocol_version":"1.0.0","protocol_version":"0.2.0",{rest}}}"#);
        let resp = text_call(&router, &[], "session.open", &params).await;
        assert!(
            resp.get("result").is_some(),
            "0.2.0 keeps the last value: {resp}"
        );
        let params = format!(r#"{{"protocol_version":"9.0.0","protocol_version":"9.0.0",{rest}}}"#);
        let resp = text_call(&router, &[], "session.open", &params).await;
        assert!(resp.get("error").is_some(), "{resp}");
        assert_ne!(reason_of(&resp), Some("duplicate_field"), "{resp}");

        // A repeated name in an object of the request, and in a nested object.
        let params = format!(r#"{{"protocol_version":"1.0.0",{rest},"sandbox_tier":"dev-none"}}"#);
        let resp = text_call(&router, &[], "session.open", &params).await;
        assert_eq!(
            resp["error"]["data"]["field_path"], "/sandbox_tier",
            "{resp}"
        );
        let params = format!(
            r#"{{"protocol_version":"1.0.0",{rest},"resources":[{{"kind":"workspace","id":"a","id":"b"}}]}}"#
        );
        let resp = text_call(&router, &[], "session.open", &params).await;
        assert_eq!(
            resp["error"]["data"]["field_path"], "/resources/0/id",
            "{resp}"
        );
    }

    #[tokio::test]
    async fn names_that_others_own_may_repeat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let router = build_router(workspace_state());
        let (sid, token) = open_with_workspace(&router, dir.path(), "1.0.0").await;
        let auth = credentials_text(&sid, &token);

        // The params of a `capability` job and the input of an approval.
        let job = r#""kind":"capability","name":"read_file","params":{"a":1,"a":2}"#;
        let respond =
            r#""job_id":"j_none","approval_id":"a","decision":"approve","input":{"a":1,"a":2}"#;
        for (method, members) in [("job.start", job), ("job.respond", respond)] {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], method, &params).await;
            assert_ne!(
                reason_of(&resp),
                Some("duplicate_field"),
                "{method}: {resp}"
            );
            assert_ne!(reason_of(&resp), Some("unknown_field"), "{method}: {resp}");
        }

        // The value of an `x-` field, with one extension on the fast path and two off it.
        for members in [r#""x-a":{"b":1,"b":2}"#, r#""x-a":1,"x-b":{"c":1,"c":2}"#] {
            let params = format!("{{{auth},{members}}}");
            let resp = text_call(&router, &[], "axp.index", &params).await;
            assert!(resp.get("result").is_some(), "{members}: {resp}");
        }
    }

    #[tokio::test]
    async fn a_repeated_name_reaches_the_batch_methods_over_http() {
        let router = build_router(workspace_state());
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_with_workspace(&router, dir.path(), "1.0.0").await;
        let bearer = format!("Bearer {token}");
        let headers = [
            ("authorization", bearer.as_str()),
            ("x-axp-session-id", sid.as_str()),
        ];
        for (method, params, path) in [
            (
                "axp.describe_batch",
                r#"{"names":["read_file"],"names":["read_file"]}"#,
                "/names",
            ),
            (
                "state.read_batch",
                r#"{"uris":["state://host/presence"],"uris":[]}"#,
                "/uris",
            ),
        ] {
            let resp = text_call(&router, &headers, method, params).await;
            assert_eq!(
                reason_of(&resp),
                Some("duplicate_field"),
                "{method}: {resp}"
            );
            assert_eq!(
                resp["error"]["data"]["field_path"], path,
                "{method}: {resp}"
            );
        }
    }

    #[tokio::test]
    async fn middleware_returns_informative_403_reasons() {
        use axum::http::HeaderValue;
        use tower::ServiceExt;

        let router = build_router(AppState::new());
        let body_str = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#;

        async fn body_text(resp: Response) -> String {
            let bytes = axum::body::to_bytes(resp.into_body(), 1024)
                .await
                .expect("body bytes");
            String::from_utf8(bytes.to_vec()).expect("utf8 body")
        }

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://evil.test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_text(resp).await, "origin not allowed");

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_text(resp).await, "missing Host header");

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "localhost")
                    .header(header::HOST, "127.0.0.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_text(resp).await, "multiple Host headers");

        for bad in [
            HeaderValue::from_bytes(b"local\x80host").expect("bytes"),
            HeaderValue::from_static("."),
            HeaderValue::from_static("example.com.."),
            HeaderValue::from_static("localhost:abc"),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header(header::HOST, bad)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body_str))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(body_text(resp).await, "invalid Host header");
        }

        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::HOST, "evil.test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body_str))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_text(resp).await, "host not allowed");
    }

    #[tokio::test]
    async fn middleware_normalizes_trailing_dot_and_canonical_ipv6_hosts() {
        use tower::ServiceExt;

        let policy =
            crate::ServerPolicy::default().with_allowed_hosts(["example.com.", "2001:0db8::1"]);
        let router = build_router(AppState::new().with_policy(policy));
        let body_str = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{"session_id":"s_1","cap_token":"ct_x"}}"#;

        for host in [
            "localhost.",
            "localhost.:7300",
            "example.com",
            "example.com.:8080",
            "[2001:db8::1]",
            "[2001:0db8:0000:0000::1]:9000",
            "[0:0:0:0:0:0:0:1]:7300",
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header(header::HOST, host)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body_str))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::OK, "host={host}");
        }

        for rejected in [
            ".",
            "example.com..",
            ".:8080",
            "example.com..:8080",
            "127.0.0.1.",
            "127.0.0.1.:8080",
            "10.0.0.1.",
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header(header::HOST, rejected)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body_str))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "rejected={rejected}");
        }
    }

    #[tokio::test]
    async fn artifact_routes_return_404_when_profile_disabled() {
        use tower::ServiceExt;

        let enabled_router = build_router(AppState::new());
        let put_enabled = enabled_router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/artifacts")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from("hello"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_ne!(put_enabled.status(), StatusCode::NOT_FOUND);

        let disabled_policy =
            crate::ServerPolicy::default().with_enabled_profiles(["axp.core", "axp.execution"]);
        let disabled_router = build_router(AppState::new().with_policy(disabled_policy));

        let put_disabled = disabled_router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/artifacts")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from("hello"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(put_disabled.status(), StatusCode::NOT_FOUND);

        let get_disabled = disabled_router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/artifacts/0123456789abcdef")
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(get_disabled.status(), StatusCode::NOT_FOUND);
    }
}
