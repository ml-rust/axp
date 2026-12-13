//! Outbound network egress proxy engine, parsers, limits, and policy (RFC 0005).

pub mod addr;
pub mod http;
pub mod limits;
pub mod proxy;
pub mod socks5;
pub mod tls;

pub use addr::{NormalizedHost, is_public_ip, normalize_request_host};
pub use http::{
    HttpMethod, HttpParseError, MAX_HTTP_HEAD_BYTES, ParsedHttpRequest, parse_http_head,
    verify_basic_auth,
};
pub use limits::{
    DnsResolver, EgressRuntimeState, FdBudgetGuard, SessionConnectionGuard, SystemDnsResolver,
    TokenBucket, TotalConnectionGuard, TreeLimits, detect_soft_nofile,
    effective_max_connections_total,
};
pub use proxy::{
    EgressOwner, EgressProxyHandle, EnvironmentTreeGuard, ProxyAuthMode, RegisteredTree,
    SingleTreeAuth, generate_proxy_password, proxy_env_vars,
};
pub use socks5::{
    SOCKS5_CMD_BIND, SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, SOCKS5_METHOD_NO_ACCEPTABLE,
    SOCKS5_METHOD_USERPASS, SOCKS5_REP_ADDR_NOT_SUPPORTED, SOCKS5_REP_CMD_NOT_SUPPORTED,
    SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE,
    SOCKS5_REP_NOT_ALLOWED, SOCKS5_REP_SUCCEEDED, Socks5Auth, Socks5Greeting, Socks5ParseError,
    Socks5Request, Socks5Target, parse_socks5_auth, parse_socks5_greeting, parse_socks5_request,
    socks5_reply, verify_socks5_auth,
};
pub use tls::{ClientHelloOutcome, MAX_TLS_CLIENT_HELLO_BYTES, inspect_tls_client_hello};

use crate::capability::NetConnectTarget;

/// Default maximum number of concurrent outbound egress connections per job/channel.
pub const DEFAULT_MAX_EGRESS_CONNECTIONS: usize = 64;
/// Default maximum number of concurrent outbound egress connections per session.
pub const DEFAULT_MAX_EGRESS_CONNECTIONS_PER_SESSION: usize = 256;
/// Default maximum number of concurrent outbound egress connections across the runtime.
pub const DEFAULT_MAX_EGRESS_CONNECTIONS_TOTAL: usize = 1024;
/// Default maximum number of concurrent in-flight TLS/connect handshakes.
pub const DEFAULT_MAX_EGRESS_HANDSHAKES: usize = 16;
/// Default sustained outbound egress connection rate limit per session (connections/sec).
pub const DEFAULT_EGRESS_CONNECT_RATE_PER_SECOND: u32 = 20;
/// Default maximum number of concurrent DNS lookups per session.
pub const DEFAULT_MAX_EGRESS_LOOKUPS: usize = 8;
/// Default maximum number of concurrent DNS lookups across the runtime.
pub const DEFAULT_MAX_EGRESS_LOOKUPS_TOTAL: usize = 256;
/// Default HTTP/CONNECT request header timeout in milliseconds.
pub const DEFAULT_EGRESS_REQUEST_TIMEOUT_MS: u64 = 10_000;
/// Default DNS resolution timeout in milliseconds.
pub const DEFAULT_EGRESS_RESOLVE_TIMEOUT_MS: u64 = 5_000;
/// Default upstream TCP connect timeout in milliseconds.
pub const DEFAULT_EGRESS_CONNECT_TIMEOUT_MS: u64 = 10_000;
/// Default idle connection timeout in milliseconds.
pub const DEFAULT_EGRESS_IDLE_TIMEOUT_MS: u64 = 300_000;
/// Default per-session cap on egress audit events.
pub const DEFAULT_MAX_EGRESS_AUDIT_EVENTS: usize = 1024;

/// Runtime policy governing outbound network egress proxy limits, timeouts, and
/// explicitly permitted private destinations (RFC 0005 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Private/internal destinations explicitly exempted from the private-IP blocklist.
    pub egress_private_hosts: Vec<NetConnectTarget>,
    /// Maximum concurrent outbound egress connections per job/channel.
    pub max_egress_connections: usize,
    /// Maximum concurrent outbound egress connections per session.
    pub max_egress_connections_per_session: usize,
    /// Maximum concurrent outbound egress connections across the runtime.
    pub max_egress_connections_total: usize,
    /// Maximum concurrent in-flight handshakes.
    pub max_egress_handshakes: usize,
    /// Sustained outbound connection rate limit per session (connections/sec).
    pub egress_connect_rate_per_second: u32,
    /// Maximum concurrent DNS lookups per session.
    pub max_egress_lookups: usize,
    /// Maximum concurrent DNS lookups across the runtime.
    pub max_egress_lookups_total: usize,
    /// Request header timeout in milliseconds.
    pub egress_request_timeout_ms: u64,
    /// DNS resolution timeout in milliseconds.
    pub egress_resolve_timeout_ms: u64,
    /// Upstream TCP connect timeout in milliseconds.
    pub egress_connect_timeout_ms: u64,
    /// Idle connection timeout in milliseconds.
    pub egress_idle_timeout_ms: u64,
    /// Per-session cap on egress audit events.
    pub max_egress_audit_events: usize,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            egress_private_hosts: Vec::new(),
            max_egress_connections: DEFAULT_MAX_EGRESS_CONNECTIONS,
            max_egress_connections_per_session: DEFAULT_MAX_EGRESS_CONNECTIONS_PER_SESSION,
            max_egress_connections_total: DEFAULT_MAX_EGRESS_CONNECTIONS_TOTAL,
            max_egress_handshakes: DEFAULT_MAX_EGRESS_HANDSHAKES,
            egress_connect_rate_per_second: DEFAULT_EGRESS_CONNECT_RATE_PER_SECOND,
            max_egress_lookups: DEFAULT_MAX_EGRESS_LOOKUPS,
            max_egress_lookups_total: DEFAULT_MAX_EGRESS_LOOKUPS_TOTAL,
            egress_request_timeout_ms: DEFAULT_EGRESS_REQUEST_TIMEOUT_MS,
            egress_resolve_timeout_ms: DEFAULT_EGRESS_RESOLVE_TIMEOUT_MS,
            egress_connect_timeout_ms: DEFAULT_EGRESS_CONNECT_TIMEOUT_MS,
            egress_idle_timeout_ms: DEFAULT_EGRESS_IDLE_TIMEOUT_MS,
            max_egress_audit_events: DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
        }
    }
}
