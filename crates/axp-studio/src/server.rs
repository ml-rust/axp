//! Loopback HTTP glue for the unified AXP/MCP router over an in-process studio runtime.
//!
//! Relies on `axp-transport`'s built-in security middleware (loopback `Host` enforcement,
//! strict `Origin` rejection per AXP HTTP security policy, and `Content-Type` validation),
//! enables in-process studio providers by default, and sets the default request body cap to
//! [`MAX_AXP_HTTP_BODY_BYTES`] (16 MiB).

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;

use axp_core::AxpRuntime;
use axp_transport::{AppState, ServerPolicy};
use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use tokio::sync::oneshot;

use crate::error::{Error, Result};

/// Default maximum HTTP request body accepted by [`default_loopback_policy`] (16 MiB).
pub const MAX_AXP_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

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

/// Standalone header helper for custom non-AXP loopback routes: checks that the request
/// has exactly one loopback `Host` and at most one plain-`http` loopback `Origin`.
///
/// Note: routers built with [`build_loopback_router`] and [`build_loopback_router_with_policy`]
/// use `axp-transport`'s stricter security middleware, which rejects **all** `Origin` headers
/// with `403 Forbidden` (RFC 0000 §6).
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

/// Builds the default loopback [`ServerPolicy`] for a desktop studio:
/// bootstrap bearer auth, confinement to `workspace_root`,
/// `allow_in_process_providers(true)` so studio capabilities execute over HTTP, and
/// `max_request_body_bytes(MAX_AXP_HTTP_BODY_BYTES)` (16 MiB).
///
/// Chain additional [`ServerPolicy`] builders (such as `with_title`, `with_summary`,
/// `with_default_workspace_shared`, `with_default_sandbox_tier`, or
/// `with_default_capabilities_wire`) before passing to [`build_loopback_router_with_policy`].
///
/// # Errors
///
/// Returns [`Error::Axp`] for an invalid token or workspace root.
pub fn default_loopback_policy(
    token: &str,
    workspace_root: impl AsRef<Path>,
) -> Result<ServerPolicy> {
    Ok(ServerPolicy::default()
        .with_bootstrap_token(token)?
        .with_workspace_roots(vec![workspace_root.as_ref().to_path_buf()])?
        .with_allow_in_process_providers(true)
        .with_max_request_body_bytes(MAX_AXP_HTTP_BODY_BYTES))
}

/// Builds the AXP/MCP JSON-RPC router over `runtime` using an explicit [`ServerPolicy`].
///
/// Enforces `axp-transport`'s security middleware (strict `Host` check, `403` on any
/// `Origin` header, and `policy.max_request_body_bytes` body limit).
#[allow(deprecated)]
pub fn build_loopback_router_with_policy(runtime: AxpRuntime, policy: ServerPolicy) -> Router {
    axp_transport::build_router(AppState::with_runtime(runtime).with_policy(policy))
}

/// Builds the AXP/MCP JSON-RPC router over `runtime`, authenticated with the
/// bootstrap `token`, confined to `workspace_root`, with in-process providers
/// enabled and body limit set to [`MAX_AXP_HTTP_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`Error::Axp`] for an invalid token or workspace root.
pub fn build_loopback_router(
    runtime: AxpRuntime,
    token: &str,
    workspace_root: impl AsRef<Path>,
) -> Result<Router> {
    let policy = default_loopback_policy(token, workspace_root)?;
    Ok(build_loopback_router_with_policy(runtime, policy))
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

async fn bind_loopback_with_policy<C>(
    runtime: AxpRuntime,
    workspace_root: &Path,
    bind_addr: &str,
    configure: C,
) -> Result<(tokio::net::TcpListener, Router, LoopbackServerInfo)>
where
    C: FnOnce(ServerPolicy) -> Result<ServerPolicy>,
{
    if !is_loopback_host(bind_addr) {
        return Err(Error::InvalidInput(format!(
            "refusing non-loopback bind address `{bind_addr}` (expected 127.0.0.1, localhost, or [::1])"
        )));
    }
    let token = generate_loopback_token()?;
    let policy = configure(default_loopback_policy(&token, workspace_root)?)?;
    let router = build_loopback_router_with_policy(runtime, policy);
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
    serve_loopback_until_shutdown_with_policy(
        runtime,
        workspace_root,
        bind_addr,
        Ok,
        on_bound,
        shutdown,
    )
    .await
}

/// Serves the AXP/MCP router on loopback until `shutdown` resolves, allowing
/// callers to customize the [`ServerPolicy`] (title, summary, session defaults,
/// base path, etc.) starting from [`default_loopback_policy`].
///
/// # Errors
///
/// Same as [`serve_loopback_until_shutdown`], plus any error returned by `configure`.
pub async fn serve_loopback_until_shutdown_with_policy<C, F, S>(
    runtime: AxpRuntime,
    workspace_root: impl AsRef<Path>,
    bind_addr: &str,
    configure: C,
    on_bound: F,
    shutdown: S,
) -> Result<()>
where
    C: FnOnce(ServerPolicy) -> Result<ServerPolicy>,
    F: FnOnce(&LoopbackServerInfo),
    S: Future<Output = ()> + Send + 'static,
{
    let (listener, router, info) =
        bind_loopback_with_policy(runtime, workspace_root.as_ref(), bind_addr, configure).await?;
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
    serve_loopback_axp_with_policy(runtime, workspace_root, bind_addr, Ok).await
}

/// Serves the AXP/MCP router on loopback in a background task, allowing callers
/// to customize the [`ServerPolicy`] starting from [`default_loopback_policy`].
///
/// # Errors
///
/// Same as [`serve_loopback_until_shutdown_with_policy`].
pub async fn serve_loopback_axp_with_policy<C>(
    runtime: AxpRuntime,
    workspace_root: impl AsRef<Path>,
    bind_addr: &str,
    configure: C,
) -> Result<LoopbackServerHandle>
where
    C: FnOnce(ServerPolicy) -> Result<ServerPolicy>,
{
    let (listener, router, info) =
        bind_loopback_with_policy(runtime, workspace_root.as_ref(), bind_addr, configure).await?;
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
