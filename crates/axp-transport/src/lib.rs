//! `axp-transport` — JSON-RPC-2.0-over-HTTP transport for AXP.
//!
//! This crate provides the wire-protocol layer: envelope types, error mapping,
//! shared application state, the axum router, the six core JSON-RPC method
//! handlers, a resumable SSE endpoint for streaming `job.attach`, and a
//! [`serve`] entry-point that owns the `axum::serve` call.

mod attach;
mod channel_attach;
mod codec;

mod discovery;
mod error;
mod fast;
mod handlers;
mod jsonrpc;
mod local_discovery;
mod mcp_edge;
mod raw_params;
mod router;
mod state;
mod state_subscribe;
pub(crate) mod strict_validate;

pub use axp_core::WindowsAppContainerMode;
pub use discovery::{
    AXP_DOCS_URL, AXP_SPEC_URL, BasePath, DEFAULT_DISCOVERY_SUMMARY, DEFAULT_DISCOVERY_TITLE,
    MAX_DISCOVERY_SUMMARY_BYTES, MAX_DISCOVERY_TITLE_BYTES, MCP_SPEC_URL,
};
pub use error::TransportError;
pub use jsonrpc::{
    CONFLICT, DENIED, INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, JsonRpcError,
    JsonRpcRequest, JsonRpcResponse, METHOD_NOT_FOUND, NOT_FOUND, NOT_IMPLEMENTED, PARSE_ERROR,
    UNAUTHORIZED,
};
pub use local_discovery::{LocalEndpointGuard, default_local_run_dir, prune_stale_manifests};
pub use router::{RedactedUri, build_router, dispatch, serve, serve_with_shutdown};
#[cfg(unix)]
pub use router::{serve_unix, serve_unix_with_shutdown};
pub use state::{
    AppState, DEFAULT_MAX_REQUEST_BODY_BYTES, DefaultWorkspace, ServerPolicy,
    validate_and_normalize_allowed_host,
};
