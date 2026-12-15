//! Async HTTP/SOCKS5 egress proxy engine, tunnel relay, and audit accounting (RFC 0005 §§3, 4, 7, 9).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axp_proto::{ChannelId, EgressDestinationSummary, JobId, SessionId};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::capability::{NetConnectHost, NetConnectTarget};
use crate::session::{AuditEventKind, SessionStore};
use crate::{Error, Result};

use super::EgressPolicy;
use super::addr::{NormalizedHost, is_public_ip, normalize_request_host};
use super::http::{
    HttpMethod, HttpParseError, MAX_HTTP_HEAD_BYTES, ParsedHttpRequest,
    extract_basic_auth_password, has_bare_line_ending, parse_http_head, verify_basic_auth,
};
use super::limits::{DnsResolver, EgressRuntimeState, FdBudgetGuard, TreeLimits};
use super::socks5::{
    SOCKS_VERSION_5, SOCKS5_AUTH_VERSION, SOCKS5_METHOD_NO_ACCEPTABLE, SOCKS5_METHOD_USERPASS,
    SOCKS5_REP_ADDR_NOT_SUPPORTED, SOCKS5_REP_CMD_NOT_SUPPORTED, SOCKS5_REP_CONNECTION_REFUSED,
    SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE, SOCKS5_REP_NOT_ALLOWED,
    SOCKS5_REP_SUCCEEDED, Socks5ParseError, Socks5Target, extract_socks5_auth_password,
    parse_socks5_auth, parse_socks5_greeting, parse_socks5_request, socks5_reply,
    verify_socks5_auth,
};
use super::tls::{ClientHelloOutcome, MAX_TLS_CLIENT_HELLO_BYTES, inspect_tls_client_hello};

const PROXY_PASSWORD_BYTES: usize = 16;
const RELAY_BUF_SIZE: usize = 16 * 1024;
const MAX_SOCKS5_HANDSHAKE_BYTES: usize = 1024;
const MAX_DENIAL_KEYS: usize = 256;
const MAX_DESTINATIONS: usize = 256;
const MAX_SUMMARY_DESTINATIONS: usize = 64;

/// Owner of a proxied process tree for audit event attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressOwner {
    /// Egress proxy attached to a command or tool job.
    Job(JobId),
    /// Egress proxy attached to a terminal channel.
    Channel(ChannelId),
}

impl EgressOwner {
    fn ids(&self) -> (Option<JobId>, Option<ChannelId>) {
        match self {
            Self::Job(id) => (Some(id.clone()), None),
            Self::Channel(id) => (None, Some(id.clone())),
        }
    }
}

/// Generate a 128-bit random lowercase-hex proxy password from the OS CSPRNG.
pub fn generate_proxy_password() -> Result<String> {
    let mut bytes = [0u8; PROXY_PASSWORD_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Entropy)?;
    let mut out = String::with_capacity(PROXY_PASSWORD_BYTES * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Return the 8 proxy environment variables injected into a proxied process tree (RFC 0005 §4).
pub fn proxy_env_vars(port: u16, password: &str) -> [(&'static str, String); 8] {
    let http_val = format!("http://axp:{password}@127.0.0.1:{port}");
    let socks_val = format!("socks5h://axp:{password}@127.0.0.1:{port}");
    [
        ("HTTP_PROXY", http_val.clone()),
        ("http_proxy", http_val.clone()),
        ("HTTPS_PROXY", http_val.clone()),
        ("https_proxy", http_val),
        ("ALL_PROXY", socks_val.clone()),
        ("all_proxy", socks_val),
        ("NO_PROXY", String::new()),
        ("no_proxy", String::new()),
    ]
}

#[derive(Debug)]
struct TunnelCancel {
    cancelled: AtomicBool,
    notify: Notify,
}

impl TunnelCancel {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    async fn notified(&self) {
        let fut = self.notify.notified();
        if self.is_cancelled() {
            return;
        }
        fut.await;
    }
}

#[derive(Debug)]
struct RegisteredTunnel {
    id: u64,
    host: NormalizedHost,
    port: u16,
    cancel: Arc<TunnelCancel>,
}

struct TunnelRegistrationGuard {
    id: u64,
    tunnels: Arc<Mutex<Vec<RegisteredTunnel>>>,
}

impl Drop for TunnelRegistrationGuard {
    fn drop(&mut self) {
        let mut list = self.tunnels.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = list.iter().position(|t| t.id == self.id) {
            list.swap_remove(pos);
        }
    }
}

#[derive(Debug, Default)]
struct DestStats {
    allowed: u64,
    denied: u64,
    bytes_up: u64,
    bytes_down: u64,
}

#[derive(Debug, Default)]
struct AuditState {
    denial_keys: HashSet<(String, u16, String)>,
    destinations: HashMap<(String, u16), DestStats>,
    truncated: bool,
}

#[derive(Clone)]
struct AuditTracker {
    owner: EgressOwner,
    session_id: SessionId,
    sessions: SessionStore,
    state: Arc<Mutex<AuditState>>,
}

impl AuditTracker {
    fn new(owner: EgressOwner, session_id: SessionId, sessions: SessionStore) -> Self {
        Self {
            owner,
            session_id,
            sessions,
            state: Arc::new(Mutex::new(AuditState::default())),
        }
    }

    fn record_denial(&self, host: &str, port: u16, reason: &str) {
        let should_emit = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let dest_key = (host.to_owned(), port);
            if let Some(entry) = st.destinations.get_mut(&dest_key) {
                entry.denied += 1;
            } else if st.destinations.len() < MAX_DESTINATIONS {
                st.destinations.insert(
                    dest_key,
                    DestStats {
                        denied: 1,
                        ..DestStats::default()
                    },
                );
            } else {
                st.truncated = true;
            }

            let denial_key = (host.to_owned(), port, reason.to_owned());
            if st.denial_keys.contains(&denial_key) {
                false
            } else if st.denial_keys.len() < MAX_DENIAL_KEYS {
                st.denial_keys.insert(denial_key);
                true
            } else {
                st.truncated = true;
                false
            }
        };

        if should_emit {
            let (job_id, channel_id) = self.owner.ids();
            self.emit_audit(AuditEventKind::EgressDenied {
                job_id,
                channel_id,
                host: host.to_owned(),
                port,
                reason: reason.to_owned(),
            });
        }
    }

    fn record_allowed(&self, host: &str, port: u16) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let dest_key = (host.to_owned(), port);
        if let Some(entry) = st.destinations.get_mut(&dest_key) {
            entry.allowed += 1;
        } else if st.destinations.len() < MAX_DESTINATIONS {
            st.destinations.insert(
                dest_key,
                DestStats {
                    allowed: 1,
                    ..DestStats::default()
                },
            );
        } else {
            st.truncated = true;
        }
    }

    fn record_bytes(&self, host: &str, port: u16, bytes_up: u64, bytes_down: u64) {
        if bytes_up == 0 && bytes_down == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let dest_key = (host.to_owned(), port);
        if let Some(entry) = st.destinations.get_mut(&dest_key) {
            entry.bytes_up = entry.bytes_up.saturating_add(bytes_up);
            entry.bytes_down = entry.bytes_down.saturating_add(bytes_down);
        }
    }

    fn emit_summary(&self) {
        let (destinations, truncated) = {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let total_dests = st.destinations.len();
            let mut list: Vec<EgressDestinationSummary> = st
                .destinations
                .iter()
                .map(|((host, port), stats)| EgressDestinationSummary {
                    host: host.clone(),
                    port: *port,
                    allowed: stats.allowed,
                    denied: stats.denied,
                    bytes_up: stats.bytes_up,
                    bytes_down: stats.bytes_down,
                })
                .collect();
            list.sort_by(|a, b| {
                let a_reqs = a.allowed.saturating_add(a.denied);
                let b_reqs = b.allowed.saturating_add(b.denied);
                b_reqs
                    .cmp(&a_reqs)
                    .then_with(|| a.host.cmp(&b.host))
                    .then_with(|| a.port.cmp(&b.port))
            });
            let truncated = st.truncated || total_dests > MAX_SUMMARY_DESTINATIONS;
            list.truncate(MAX_SUMMARY_DESTINATIONS);
            (list, truncated)
        };

        let (job_id, channel_id) = self.owner.ids();
        self.emit_audit(AuditEventKind::EgressSummary {
            job_id,
            channel_id,
            destinations,
            truncated,
        });
    }

    fn emit_audit(&self, kind: AuditEventKind) {
        if let Some(handle) = self.sessions.get(&self.session_id) {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            session.record_audit(kind);
        }
    }
}

struct InFlightCounter {
    count: AtomicUsize,
    zero_notify: Notify,
}

impl InFlightCounter {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            zero_notify: Notify::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        InFlightGuard {
            counter: Arc::clone(self),
        }
    }

    async fn wait_zero(&self) {
        loop {
            let notified = self.zero_notify.notified();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct InFlightGuard {
    counter: Arc<InFlightCounter>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.counter.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.counter.zero_notify.notify_waiters();
        }
    }
}

/// Single-tree credential and state for a dedicated per-tree egress proxy.
#[derive(Clone)]
pub struct SingleTreeAuth {
    session_id: SessionId,
    password: Arc<String>,
    tunnels: Arc<Mutex<Vec<RegisteredTunnel>>>,
    tree_limits: Arc<TreeLimits>,
    audit: AuditTracker,
}

impl SingleTreeAuth {
    fn to_dispatch(&self) -> TreeDispatch {
        TreeDispatch {
            session_id: self.session_id.clone(),
            tunnels: Arc::clone(&self.tunnels),
            tree_limits: Arc::clone(&self.tree_limits),
            audit: self.audit.clone(),
            finished: None,
            _tree_in_flight: None,
        }
    }
}

/// Registered process-tree entry on a shared environment egress proxy (RFC 0006 §7).
#[derive(Clone)]
pub struct RegisteredTree {
    session_id: SessionId,
    tunnels: Arc<Mutex<Vec<RegisteredTunnel>>>,
    tree_limits: Arc<TreeLimits>,
    audit: AuditTracker,
    in_flight: Arc<InFlightCounter>,
    finished: Arc<AtomicBool>,
    summary_emitted: Arc<AtomicBool>,
}

impl RegisteredTree {
    fn to_dispatch(&self, tree_in_flight: InFlightGuard) -> TreeDispatch {
        TreeDispatch {
            session_id: self.session_id.clone(),
            tunnels: Arc::clone(&self.tunnels),
            tree_limits: Arc::clone(&self.tree_limits),
            audit: self.audit.clone(),
            finished: Some(Arc::clone(&self.finished)),
            _tree_in_flight: Some(tree_in_flight),
        }
    }
}

/// Authentication and per-tree accounting mode for an [`EgressProxyHandle`].
#[derive(Clone)]
pub enum ProxyAuthMode {
    /// Dedicated per-tree proxy with a single password (RFC 0005).
    Single(SingleTreeAuth),
    /// Shared per-environment proxy keyed by per-tree passwords (RFC 0006 §7).
    Shared(Arc<RwLock<HashMap<String, RegisteredTree>>>),
}

struct TreeDispatch {
    session_id: SessionId,
    tunnels: Arc<Mutex<Vec<RegisteredTunnel>>>,
    tree_limits: Arc<TreeLimits>,
    audit: AuditTracker,
    /// Set when the tree ended. A dedicated proxy ends with its tree instead.
    finished: Option<Arc<AtomicBool>>,
    _tree_in_flight: Option<InFlightGuard>,
}

/// RAII guard for a process tree registered on a shared environment egress proxy.
///
/// Calling [`EnvironmentTreeGuard::finish`] revokes the tree's password, cancels
/// its active tunnels, waits for its in-flight connections to complete, and
/// emits `EgressSummary` to the tree's starting session. Dropping the guard
/// without calling `finish` performs synchronous cleanup.
pub struct EnvironmentTreeGuard {
    password: String,
    tree: RegisteredTree,
    map: Arc<RwLock<HashMap<String, RegisteredTree>>>,
    completed: bool,
}

impl EnvironmentTreeGuard {
    /// Revoke this tree's password, cancel its active tunnels, wait for its
    /// in-flight connections, and emit `EgressSummary` to its starting session.
    pub async fn finish(mut self) {
        self.completed = true;
        {
            let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
            map.remove(&self.password);
        }
        self.tree.finished.store(true, Ordering::Release);
        {
            let tunnels = self.tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
            for tunnel in tunnels.iter() {
                tunnel.cancel.cancel();
            }
        }
        self.tree.in_flight.wait_zero().await;
        if !self.tree.summary_emitted.swap(true, Ordering::AcqRel) {
            self.tree.audit.emit_summary();
        }
    }
}

impl Drop for EnvironmentTreeGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        {
            let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
            map.remove(&self.password);
        }
        self.tree.finished.store(true, Ordering::Release);
        {
            let tunnels = self.tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
            for tunnel in tunnels.iter() {
                tunnel.cancel.cancel();
            }
        }
        if !self.tree.summary_emitted.swap(true, Ordering::AcqRel) {
            self.tree.audit.emit_summary();
        }
    }
}

#[derive(Clone)]
struct ProxyContext {
    auth_mode: ProxyAuthMode,
    grants: Arc<RwLock<Vec<NetConnectTarget>>>,
    next_tunnel_id: Arc<AtomicU64>,
    policy: Arc<EgressPolicy>,
    runtime_state: EgressRuntimeState,
    shared_handshake_limiter: Arc<Semaphore>,
    resolver: Arc<dyn DnsResolver>,
    in_flight: Arc<InFlightCounter>,
    shutdown_rx: watch::Receiver<bool>,
}

impl ProxyContext {
    fn try_acquire_handshake(&self) -> Option<OwnedSemaphorePermit> {
        match &self.auth_mode {
            ProxyAuthMode::Single(single) => single.tree_limits.try_acquire_handshake(),
            ProxyAuthMode::Shared(_) => self
                .shared_handshake_limiter
                .clone()
                .try_acquire_owned()
                .ok(),
        }
    }
}

/// Handle to a running per-tree or shared-environment HTTP/SOCKS5 egress proxy.
pub struct EgressProxyHandle {
    password: String,
    local_addrs: Vec<SocketAddr>,
    #[cfg(unix)]
    unix_socket_path: Option<PathBuf>,
    auth_mode: ProxyAuthMode,
    grants: Arc<RwLock<Vec<NetConnectTarget>>>,
    policy: Arc<EgressPolicy>,
    context: ProxyContext,
    shutdown_tx: watch::Sender<bool>,
    accept_handles: Vec<JoinHandle<()>>,
    in_flight: Arc<InFlightCounter>,
    _fd_guard: Option<FdBudgetGuard>,
}

impl EgressProxyHandle {
    /// Spawn accept loop(s) on `listeners` for a sandboxed process tree.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        listeners: Vec<TcpListener>,
        owner: EgressOwner,
        session_id: SessionId,
        sessions: SessionStore,
        grants: Vec<NetConnectTarget>,
        password: String,
        policy: EgressPolicy,
        runtime_state: EgressRuntimeState,
        resolver: Arc<dyn DnsResolver>,
        fd_guard: Option<FdBudgetGuard>,
    ) -> Self {
        let local_addrs = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let grants = Arc::new(RwLock::new(grants));
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(InFlightCounter::new());
        let audit = AuditTracker::new(owner, session_id.clone(), sessions);
        let tree_limits = Arc::new(TreeLimits::new(&policy));
        let shared_handshake_limiter =
            Arc::new(Semaphore::new(policy.max_egress_handshakes.max(1)));

        let auth_mode = ProxyAuthMode::Single(SingleTreeAuth {
            session_id,
            password: Arc::new(password.clone()),
            tunnels,
            tree_limits,
            audit,
        });
        let policy_arc = Arc::new(policy.clone());

        let ctx = ProxyContext {
            auth_mode: auth_mode.clone(),
            grants: Arc::clone(&grants),
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
            policy: Arc::clone(&policy_arc),
            runtime_state,
            shared_handshake_limiter,
            resolver,
            in_flight: Arc::clone(&in_flight),
            shutdown_rx,
        };

        let mut accept_handles = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let loop_ctx = ctx.clone();
            accept_handles.push(tokio::spawn(accept_loop(listener, loop_ctx)));
        }

        Self {
            password,
            local_addrs,
            #[cfg(unix)]
            unix_socket_path: None,
            auth_mode,
            grants,
            policy: policy_arc,
            context: ctx,
            shutdown_tx,
            accept_handles,
            in_flight,
            _fd_guard: fd_guard,
        }
    }

    /// Spawn a shared Unix-socket egress proxy for an execution environment (RFC 0006 §7).
    ///
    /// Binds `socket_path` with mode `0o666`, accepts connections using
    /// [`ProxyAuthMode::Shared`], and unlinks `socket_path` on shutdown.
    #[cfg(unix)]
    pub fn spawn_environment_unix(
        socket_path: PathBuf,
        grants: Vec<NetConnectTarget>,
        policy: EgressPolicy,
        runtime_state: EgressRuntimeState,
        resolver: Arc<dyn DnsResolver>,
        fd_guard: Option<FdBudgetGuard>,
    ) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let listener =
            tokio::net::UnixListener::bind(&socket_path).map_err(|err| Error::ExecutionFailed {
                reason: format!(
                    "failed to bind environment egress socket `{}`: {err}",
                    socket_path.display()
                ),
            })?;
        if let Err(err) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))
        {
            let _ = std::fs::remove_file(&socket_path);
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "failed to set permissions on `{}`: {err}",
                    socket_path.display()
                ),
            });
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let grants = Arc::new(RwLock::new(grants));
        let in_flight = Arc::new(InFlightCounter::new());
        let shared_handshake_limiter =
            Arc::new(Semaphore::new(policy.max_egress_handshakes.max(1)));
        let auth_mode = ProxyAuthMode::Shared(Arc::new(RwLock::new(HashMap::new())));
        let policy_arc = Arc::new(policy);

        let ctx = ProxyContext {
            auth_mode: auth_mode.clone(),
            grants: Arc::clone(&grants),
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
            policy: Arc::clone(&policy_arc),
            runtime_state,
            shared_handshake_limiter,
            resolver,
            in_flight: Arc::clone(&in_flight),
            shutdown_rx,
        };

        let accept_handle = tokio::spawn(accept_loop_unix(listener, ctx.clone()));

        Ok(Self {
            password: String::new(),
            local_addrs: Vec::new(),
            unix_socket_path: Some(socket_path),
            auth_mode,
            grants,
            policy: policy_arc,
            context: ctx,
            shutdown_tx,
            accept_handles: vec![accept_handle],
            in_flight,
            _fd_guard: fd_guard,
        })
    }

    /// Create an in-process shared-environment egress proxy with no TCP or Unix
    /// listener (RFC 0008 §5, §13).
    ///
    /// Callers feed accepted streams (e.g. from a vsock/Hyper-V socket relay)
    /// into [`Self::serve_stream`].
    pub fn spawn_in_process(
        grants: Vec<NetConnectTarget>,
        policy: EgressPolicy,
        runtime_state: EgressRuntimeState,
        resolver: Arc<dyn DnsResolver>,
        fd_guard: Option<FdBudgetGuard>,
    ) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let grants = Arc::new(RwLock::new(grants));
        let in_flight = Arc::new(InFlightCounter::new());
        let shared_handshake_limiter =
            Arc::new(Semaphore::new(policy.max_egress_handshakes.max(1)));
        let auth_mode = ProxyAuthMode::Shared(Arc::new(RwLock::new(HashMap::new())));
        let policy_arc = Arc::new(policy);

        let context = ProxyContext {
            auth_mode: auth_mode.clone(),
            grants: Arc::clone(&grants),
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
            policy: Arc::clone(&policy_arc),
            runtime_state,
            shared_handshake_limiter,
            resolver,
            in_flight: Arc::clone(&in_flight),
            shutdown_rx,
        };

        Self {
            password: String::new(),
            local_addrs: Vec::new(),
            #[cfg(unix)]
            unix_socket_path: None,
            auth_mode,
            grants,
            policy: policy_arc,
            context,
            shutdown_tx,
            accept_handles: Vec::new(),
            in_flight,
            _fd_guard: fd_guard,
        }
    }

    /// Serve one accepted stream through the proxy, enforcing the at-accept
    /// handshake, total-connection, and 2-fd limits.
    ///
    /// Returns `false` if the proxy is shutting down or any at-accept limit
    /// rejects the stream.
    pub fn serve_stream<S>(&self, stream: S) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if *self.context.shutdown_rx.borrow() {
            drop(stream);
            return false;
        }
        spawn_accepted_client(stream, &self.context)
    }

    /// Register a new process tree on a shared environment proxy, returning a
    /// fresh 128-bit password and a guard that revokes and summarizes the tree.
    pub fn register_tree(
        &self,
        owner: EgressOwner,
        session_id: SessionId,
        sessions: SessionStore,
    ) -> Result<(String, EnvironmentTreeGuard)> {
        let ProxyAuthMode::Shared(map) = &self.auth_mode else {
            return Err(Error::InvalidParams {
                reason: "register_tree requires a shared environment proxy".to_owned(),
            });
        };

        let mut guard = map.write().unwrap_or_else(|p| p.into_inner());
        let mut password = generate_proxy_password()?;
        while guard.contains_key(&password) {
            password = generate_proxy_password()?;
        }
        let tree_guard = self.insert_tree(
            map,
            &mut guard,
            owner,
            session_id,
            sessions,
            password.clone(),
        );
        Ok((password, tree_guard))
    }

    /// Register a restored tree under the credential it already holds
    /// (RFC 0009 §10).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidParams`] if this is not a shared environment
    /// proxy, or if another tree holds the credential.
    #[cfg(unix)]
    pub(crate) fn register_tree_with_password(
        &self,
        owner: EgressOwner,
        session_id: SessionId,
        sessions: SessionStore,
        password: String,
    ) -> Result<EnvironmentTreeGuard> {
        let ProxyAuthMode::Shared(map) = &self.auth_mode else {
            return Err(Error::InvalidParams {
                reason: "register_tree requires a shared environment proxy".to_owned(),
            });
        };
        let mut guard = map.write().unwrap_or_else(|p| p.into_inner());
        if guard.contains_key(&password) {
            return Err(Error::InvalidParams {
                reason: "the proxy credential is already registered".to_owned(),
            });
        }
        Ok(self.insert_tree(map, &mut guard, owner, session_id, sessions, password))
    }

    fn insert_tree(
        &self,
        map: &Arc<RwLock<HashMap<String, RegisteredTree>>>,
        trees: &mut HashMap<String, RegisteredTree>,
        owner: EgressOwner,
        session_id: SessionId,
        sessions: SessionStore,
        password: String,
    ) -> EnvironmentTreeGuard {
        let tree = RegisteredTree {
            session_id: session_id.clone(),
            tunnels: Arc::new(Mutex::new(Vec::new())),
            tree_limits: Arc::new(TreeLimits::new(&self.policy)),
            audit: AuditTracker::new(owner, session_id, sessions),
            in_flight: Arc::new(InFlightCounter::new()),
            finished: Arc::new(AtomicBool::new(false)),
            summary_emitted: Arc::new(AtomicBool::new(false)),
        };
        trees.insert(password.clone(), tree.clone());
        EnvironmentTreeGuard {
            password,
            tree,
            map: Arc::clone(map),
            completed: false,
        }
    }

    /// Return the proxy password (`axp:<password>`). Empty for shared proxies.
    pub fn password(&self) -> &str {
        &self.password
    }

    /// Return the local socket addresses the proxy is listening on.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Return the bound Unix socket path when running as a shared Unix proxy.
    #[cfg(unix)]
    pub fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket_path.as_deref()
    }

    /// Withdraw `revoked` grants from the proxy's effective set and immediately
    /// cancel every open tunnel no remaining grant covers (RFC 0005 §3).
    pub fn revoke_grants(&self, revoked: &[NetConnectTarget]) {
        if revoked.is_empty() {
            return;
        }
        let mut grants = self.grants.write().unwrap_or_else(|p| p.into_inner());
        grants.retain(|g| !revoked.contains(g));

        match &self.auth_mode {
            ProxyAuthMode::Single(single) => {
                let tunnels = single.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                for tunnel in tunnels.iter() {
                    if !host_is_granted(&grants, &tunnel.host, tunnel.port) {
                        tunnel.cancel.cancel();
                    }
                }
            }
            ProxyAuthMode::Shared(map) => {
                let trees: Vec<RegisteredTree> = {
                    let guard = map.read().unwrap_or_else(|p| p.into_inner());
                    guard.values().cloned().collect()
                };
                for tree in trees {
                    let tunnels = tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                    for tunnel in tunnels.iter() {
                        if !host_is_granted(&grants, &tunnel.host, tunnel.port) {
                            tunnel.cancel.cancel();
                        }
                    }
                }
            }
        }
    }

    /// Signal the proxy to stop accepting connections and cancel all active tunnels
    /// without consuming `self` (used when shared behind an `Arc`).
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        match &self.auth_mode {
            ProxyAuthMode::Single(single) => {
                let tunnels = single.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                for tunnel in tunnels.iter() {
                    tunnel.cancel.cancel();
                }
            }
            ProxyAuthMode::Shared(map) => {
                let trees: Vec<RegisteredTree> = {
                    let mut guard = map.write().unwrap_or_else(|p| p.into_inner());
                    guard.drain().map(|(_, tree)| tree).collect()
                };
                for tree in trees {
                    tree.finished.store(true, Ordering::Release);
                    let tunnels = tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                    for tunnel in tunnels.iter() {
                        tunnel.cancel.cancel();
                    }
                }
            }
        }
    }

    /// Stop all listeners, close all open tunnels, wait for in-flight handlers
    /// to finish accounting, and emit `EgressSummary` (always after `EgressDenied`).
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        match &self.auth_mode {
            ProxyAuthMode::Single(single) => {
                let tunnels = single.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                for tunnel in tunnels.iter() {
                    tunnel.cancel.cancel();
                }
            }
            ProxyAuthMode::Shared(map) => {
                let trees: Vec<RegisteredTree> = {
                    let mut guard = map.write().unwrap_or_else(|p| p.into_inner());
                    guard.drain().map(|(_, tree)| tree).collect()
                };
                for tree in trees {
                    tree.finished.store(true, Ordering::Release);
                    {
                        let tunnels = tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                        for tunnel in tunnels.iter() {
                            tunnel.cancel.cancel();
                        }
                    }
                    tree.in_flight.wait_zero().await;
                    if !tree.summary_emitted.swap(true, Ordering::AcqRel) {
                        tree.audit.emit_summary();
                    }
                }
            }
        }
        let handles = std::mem::take(&mut self.accept_handles);
        for handle in handles {
            let _ = handle.await;
        }
        self.in_flight.wait_zero().await;
        if let ProxyAuthMode::Single(single) = &self.auth_mode {
            single.audit.emit_summary();
        }
        #[cfg(unix)]
        if let Some(path) = self.unix_socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        #[cfg(unix)]
        if let Some(path) = self.unix_socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn accept_loop(listener: TcpListener, mut ctx: ProxyContext) {
    loop {
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        spawn_accepted_client(stream, &ctx);
                    }
                    Err(err) => {
                        let backoff = if is_fd_exhaustion(&err) {
                            Duration::from_millis(100)
                        } else {
                            Duration::from_millis(10)
                        };
                        tokio::select! {
                            _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
async fn accept_loop_unix(listener: tokio::net::UnixListener, mut ctx: ProxyContext) {
    loop {
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        spawn_accepted_client(stream, &ctx);
                    }
                    Err(err) => {
                        let backoff = if is_fd_exhaustion(&err) {
                            Duration::from_millis(100)
                        } else {
                            Duration::from_millis(10)
                        };
                        tokio::select! {
                            _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                }
            }
        }
    }
}

fn spawn_accepted_client<S>(stream: S, ctx: &ProxyContext) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // At-accept limits: handshakes, total connections, and 2-fd budget.
    let Some(handshake_guard) = ctx.try_acquire_handshake() else {
        drop(stream);
        return false;
    };
    let Some(total_conn_guard) = ctx.runtime_state.try_acquire_total_connection() else {
        drop(stream);
        return false;
    };
    let Some(fd_guard) = ctx.runtime_state.try_reserve_connection_fds() else {
        drop(stream);
        return false;
    };

    let task_guard = ctx.in_flight.enter();
    let conn_ctx = ctx.clone();
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let _total_conn_guard = total_conn_guard;
        let _fd_guard = fd_guard;
        handle_client(stream, conn_ctx, handshake_guard).await;
    });
    true
}

#[cfg(unix)]
fn is_fd_exhaustion(err: &std::io::Error) -> bool {
    // ENFILE = 23, EMFILE = 24 on Linux, macOS, and BSDs.
    matches!(err.raw_os_error(), Some(23 | 24))
}

#[cfg(not(unix))]
fn is_fd_exhaustion(_err: &std::io::Error) -> bool {
    false
}

enum ClientProtocol {
    Http {
        req: ParsedHttpRequest,
        initial_client_bytes: Vec<u8>,
    },
    Socks5 {
        target: Socks5Target,
        port: u16,
        initial_client_bytes: Vec<u8>,
    },
}

#[derive(Clone, Copy)]
enum DenialReason {
    InvalidHost,
    NotGranted,
    PrivateAddress,
    ResolveFailed,
    ConnectFailed,
    Limit,
}

impl DenialReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHost => "invalid_host",
            Self::NotGranted => "egress_not_granted",
            Self::PrivateAddress => "egress_private_address",
            Self::ResolveFailed => "egress_resolve_failed",
            Self::ConnectFailed => "egress_connect_failed",
            Self::Limit => "egress_limit",
        }
    }

    fn http_status(self) -> (u16, &'static str) {
        match self {
            Self::InvalidHost => (400, "Bad Request"),
            Self::NotGranted | Self::PrivateAddress => (403, "Forbidden"),
            Self::Limit => (429, "Too Many Requests"),
            Self::ResolveFailed | Self::ConnectFailed => (502, "Bad Gateway"),
        }
    }

    fn socks5_rep(self) -> u8 {
        match self {
            Self::Limit => SOCKS5_REP_GENERAL_FAILURE,
            Self::NotGranted | Self::PrivateAddress => SOCKS5_REP_NOT_ALLOWED,
            Self::ResolveFailed => SOCKS5_REP_HOST_UNREACHABLE,
            Self::ConnectFailed => SOCKS5_REP_CONNECTION_REFUSED,
            Self::InvalidHost => SOCKS5_REP_ADDR_NOT_SUPPORTED,
        }
    }
}

async fn handle_client<S>(
    mut client: S,
    mut ctx: ProxyContext,
    handshake_guard: OwnedSemaphorePermit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request_timeout = Duration::from_millis(ctx.policy.egress_request_timeout_ms);

    // Steps 1 & 2: Read request and verify credential within egress_request_timeout_ms.
    let step1_res = tokio::select! {
        _ = wait_shutdown(&mut ctx.shutdown_rx) => return,
        res = tokio::time::timeout(request_timeout, read_and_auth_request(&mut client, &ctx.auth_mode)) => res,
    };

    let (proto, tree) = match step1_res {
        Ok(Some(res)) => res,
        Ok(None) | Err(_) => return,
    };

    let (is_socks5, http_method, forward_head, raw_host, port, initial_client_bytes) = match proto {
        ClientProtocol::Http {
            req,
            initial_client_bytes,
        } => (
            false,
            Some(req.method),
            req.forward_head,
            req.raw_host,
            req.port,
            initial_client_bytes,
        ),
        ClientProtocol::Socks5 {
            target,
            port,
            initial_client_bytes,
        } => {
            let raw = match target {
                Socks5Target::Ip(ip) => ip.to_string(),
                Socks5Target::Domain(d) => d,
            };
            (true, None, None, raw, port, initial_client_bytes)
        }
    };

    // Step 3: Normalize destination host and match against active grants before resolution.
    let Ok(normalized_host) = normalize_request_host(&raw_host) else {
        deny_and_audit(
            &tree.audit,
            &mut client,
            is_socks5,
            &raw_host,
            port,
            DenialReason::InvalidHost,
        )
        .await;
        return;
    };
    let audit_host = normalized_host.to_string();

    let Some((tunnel_cancel, _reg_guard)) =
        register_if_granted(&ctx, &tree, &normalized_host, port)
    else {
        deny_and_audit(
            &tree.audit,
            &mut client,
            is_socks5,
            &audit_host,
            port,
            DenialReason::NotGranted,
        )
        .await;
        return;
    };

    // Step 4: Limits (per-tree connections, per-session connections, lookup slots, connect rate).
    let Some(_tree_conn_guard) = tree.tree_limits.try_acquire_connection() else {
        deny_and_audit(
            &tree.audit,
            &mut client,
            is_socks5,
            &audit_host,
            port,
            DenialReason::Limit,
        )
        .await;
        return;
    };
    let Some(_session_conn_guard) = ctx.runtime_state.try_acquire_session_connection(
        &tree.session_id,
        ctx.policy.max_egress_connections_per_session,
    ) else {
        deny_and_audit(
            &tree.audit,
            &mut client,
            is_socks5,
            &audit_host,
            port,
            DenialReason::Limit,
        )
        .await;
        return;
    };

    let lookup_permits = match &normalized_host {
        NormalizedHost::Dns(_) => {
            let Some(tree_l) = tree.tree_limits.try_acquire_lookup() else {
                deny_and_audit(
                    &tree.audit,
                    &mut client,
                    is_socks5,
                    &audit_host,
                    port,
                    DenialReason::Limit,
                )
                .await;
                return;
            };
            let Some(total_l) = ctx.runtime_state.try_acquire_lookup_slot() else {
                deny_and_audit(
                    &tree.audit,
                    &mut client,
                    is_socks5,
                    &audit_host,
                    port,
                    DenialReason::Limit,
                )
                .await;
                return;
            };
            Some((tree_l, total_l))
        }
        NormalizedHost::Ip(_) => None,
    };

    if !tree.tree_limits.try_take_connect_token() {
        deny_and_audit(
            &tree.audit,
            &mut client,
            is_socks5,
            &audit_host,
            port,
            DenialReason::Limit,
        )
        .await;
        return;
    }

    // Steps 5 & 6: DNS resolution & address class check.
    let target_addrs: Vec<SocketAddr> = match (&normalized_host, lookup_permits) {
        (NormalizedHost::Ip(ip), _) => vec![SocketAddr::new(*ip, port)],
        (NormalizedHost::Dns(dns), Some((tree_permit, total_permit))) => {
            let resolve_timeout = Duration::from_millis(ctx.policy.egress_resolve_timeout_ms);
            let resolver = Arc::clone(&ctx.resolver);
            let dns_owned = dns.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _tree_permit = tree_permit;
                let _total_permit = total_permit;
                let res = resolver.resolve(&dns_owned, port);
                let _ = tx.send(res);
            });

            let resolved = tokio::select! {
                _ = tunnel_cancel.notified() => return,
                _ = wait_shutdown(&mut ctx.shutdown_rx) => return,
                res = tokio::time::timeout(resolve_timeout, rx) => res,
            };

            let addrs = match resolved {
                Ok(Ok(Ok(addrs))) if !addrs.is_empty() => addrs,
                _ => {
                    deny_and_audit(
                        &tree.audit,
                        &mut client,
                        is_socks5,
                        &audit_host,
                        port,
                        DenialReason::ResolveFailed,
                    )
                    .await;
                    return;
                }
            };

            let private_allowed = ctx
                .policy
                .egress_private_hosts
                .iter()
                .any(|exempt| exempt.matches_destination(dns, None, port));
            if !private_allowed && addrs.iter().any(|a| !is_public_ip(a.ip())) {
                deny_and_audit(
                    &tree.audit,
                    &mut client,
                    is_socks5,
                    &audit_host,
                    port,
                    DenialReason::PrivateAddress,
                )
                .await;
                return;
            }
            addrs
        }
        (NormalizedHost::Dns(_), None) => return,
    };

    // Step 7: Upstream TCP connect to checked addresses without re-resolving.
    let connect_timeout = Duration::from_millis(ctx.policy.egress_connect_timeout_ms);
    let connect_res = tokio::select! {
        _ = tunnel_cancel.notified() => return,
        _ = wait_shutdown(&mut ctx.shutdown_rx) => return,
        res = tokio::time::timeout(connect_timeout, TcpStream::connect(target_addrs.as_slice())) => res,
    };

    let mut upstream = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if is_fd_exhaustion(&err) => {
            deny_and_audit(
                &tree.audit,
                &mut client,
                is_socks5,
                &audit_host,
                port,
                DenialReason::Limit,
            )
            .await;
            return;
        }
        Ok(Err(_)) | Err(_) => {
            deny_and_audit(
                &tree.audit,
                &mut client,
                is_socks5,
                &audit_host,
                port,
                DenialReason::ConnectFailed,
            )
            .await;
            return;
        }
    };

    if tunnel_cancel.is_cancelled() || *ctx.shutdown_rx.borrow() {
        return;
    }

    // Step 8: Send success reply (or rewritten HTTP forward head), release handshake
    // permit, and run bidirectional tunnel relay.
    let mut initial_up_bytes = 0u64;
    let mut expected_tls_sni: Option<String> = None;
    let mut pending_client_bytes = initial_client_bytes;

    match http_method {
        Some(HttpMethod::Forward(_)) => {
            let Some(head) = forward_head else {
                return;
            };
            tree.audit.record_allowed(&audit_host, port);
            drop(handshake_guard);
            if upstream.write_all(&head).await.is_err() {
                return;
            }
            initial_up_bytes = initial_up_bytes.saturating_add(head.len() as u64);
            if !pending_client_bytes.is_empty() {
                if upstream.write_all(&pending_client_bytes).await.is_err() {
                    tree.audit
                        .record_bytes(&audit_host, port, initial_up_bytes, 0);
                    return;
                }
                initial_up_bytes =
                    initial_up_bytes.saturating_add(pending_client_bytes.len() as u64);
                pending_client_bytes.clear();
            }
        }
        Some(HttpMethod::Connect) => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            tree.audit.record_allowed(&audit_host, port);
            drop(handshake_guard);
            if let NormalizedHost::Dns(dns) = &normalized_host {
                expected_tls_sni = Some(dns.clone());
            }
        }
        None => {
            let reply = socks5_reply(SOCKS5_REP_SUCCEEDED, unspec_v4());
            if client.write_all(&reply).await.is_err() {
                return;
            }
            tree.audit.record_allowed(&audit_host, port);
            drop(handshake_guard);
            if let NormalizedHost::Dns(dns) = &normalized_host {
                expected_tls_sni = Some(dns.clone());
            }
        }
    }

    let idle_timeout = Duration::from_millis(ctx.policy.egress_idle_timeout_ms);
    let (up_bytes, down_bytes) = relay_tunnel(
        client,
        upstream,
        pending_client_bytes,
        expected_tls_sni,
        request_timeout,
        idle_timeout,
        &tree.audit,
        &audit_host,
        port,
        tunnel_cancel,
        ctx.shutdown_rx,
    )
    .await;

    tree.audit.record_bytes(
        &audit_host,
        port,
        initial_up_bytes.saturating_add(up_bytes),
        down_bytes,
    );
}

#[allow(clippy::too_many_arguments)]
async fn relay_tunnel<S>(
    client: S,
    upstream: TcpStream,
    initial_client_bytes: Vec<u8>,
    expected_tls_sni: Option<String>,
    request_timeout: Duration,
    idle_timeout: Duration,
    audit: &AuditTracker,
    audit_host: &str,
    port: u16,
    cancel: Arc<TunnelCancel>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> (u64, u64)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = upstream.into_split();

    let tunnel_start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let server_spoke_first = Arc::new(AtomicBool::new(false));
    let bytes_up = Arc::new(AtomicU64::new(0));
    let bytes_down = Arc::new(AtomicU64::new(0));

    let up_to_client = {
        let last_activity_ms = Arc::clone(&last_activity_ms);
        let server_spoke_first = Arc::clone(&server_spoke_first);
        let bytes_down = Arc::clone(&bytes_down);
        async move {
            let mut buf = vec![0u8; RELAY_BUF_SIZE];
            loop {
                match up_r.read(&mut buf).await {
                    Ok(0) => {
                        let _ = client_w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        server_spoke_first.store(true, Ordering::Release);
                        touch_activity(tunnel_start, &last_activity_ms);
                        if client_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                        touch_activity(tunnel_start, &last_activity_ms);
                    }
                    Err(_) => break,
                }
            }
        }
    };

    let client_to_up = {
        let last_activity_ms = Arc::clone(&last_activity_ms);
        let server_spoke_first = Arc::clone(&server_spoke_first);
        let bytes_up = Arc::clone(&bytes_up);
        let cancel_ref = Arc::clone(&cancel);
        async move {
            let mut buf = initial_client_bytes;
            if buf.is_empty() && expected_tls_sni.is_some() {
                let mut first = [0u8; 4096];
                match client_r.read(&mut first).await {
                    Ok(0) | Err(_) => {
                        let _ = up_w.shutdown().await;
                        return;
                    }
                    Ok(n) => {
                        touch_activity(tunnel_start, &last_activity_ms);
                        buf.extend_from_slice(&first[..n]);
                    }
                }
            }

            if let Some(expected_sni) = expected_tls_sni {
                if !server_spoke_first.load(Ordering::Acquire) && buf.first().copied() == Some(0x16)
                {
                    let deadline = Instant::now() + request_timeout;
                    loop {
                        match inspect_tls_client_hello(&buf) {
                            ClientHelloOutcome::NoSni => break,
                            ClientHelloOutcome::Sni(sni) => {
                                if sni != expected_sni {
                                    audit.record_denial(
                                        audit_host,
                                        port,
                                        "egress_tls_name_mismatch",
                                    );
                                    cancel_ref.cancel();
                                    return;
                                }
                                break;
                            }
                            ClientHelloOutcome::Invalid => {
                                audit.record_denial(audit_host, port, "egress_tls_invalid");
                                cancel_ref.cancel();
                                return;
                            }
                            ClientHelloOutcome::NeedMore => {
                                if buf.len() >= MAX_TLS_CLIENT_HELLO_BYTES {
                                    audit.record_denial(audit_host, port, "egress_tls_invalid");
                                    cancel_ref.cancel();
                                    return;
                                }
                                let rem = MAX_TLS_CLIENT_HELLO_BYTES - buf.len();
                                let mut tmp = [0u8; 4096];
                                let read_cap = rem.min(tmp.len());
                                match tokio::time::timeout_at(
                                    deadline,
                                    client_r.read(&mut tmp[..read_cap]),
                                )
                                .await
                                {
                                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                                        audit.record_denial(audit_host, port, "egress_tls_invalid");
                                        cancel_ref.cancel();
                                        return;
                                    }
                                    Ok(Ok(n)) => {
                                        touch_activity(tunnel_start, &last_activity_ms);
                                        buf.extend_from_slice(&tmp[..n]);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !buf.is_empty() {
                if up_w.write_all(&buf).await.is_err() {
                    return;
                }
                bytes_up.fetch_add(buf.len() as u64, Ordering::Relaxed);
                touch_activity(tunnel_start, &last_activity_ms);
            }

            buf.resize(RELAY_BUF_SIZE, 0);
            loop {
                match client_r.read(&mut buf).await {
                    Ok(0) => {
                        let _ = up_w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        touch_activity(tunnel_start, &last_activity_ms);
                        if up_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                        touch_activity(tunnel_start, &last_activity_ms);
                    }
                    Err(_) => break,
                }
            }
        }
    };

    tokio::select! {
        _ = async { tokio::join!(client_to_up, up_to_client) } => {}
        _ = wait_idle(tunnel_start, &last_activity_ms, idle_timeout) => {}
        _ = cancel.notified() => {}
        _ = wait_shutdown(&mut shutdown_rx) => {}
    }

    (
        bytes_up.load(Ordering::Acquire),
        bytes_down.load(Ordering::Acquire),
    )
}

fn touch_activity(tunnel_start: Instant, last_activity_ms: &AtomicU64) {
    let ms = tunnel_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
    last_activity_ms.store(ms, Ordering::Release);
}

async fn wait_idle(tunnel_start: Instant, last_activity_ms: &AtomicU64, idle_timeout: Duration) {
    loop {
        let last_ms = last_activity_ms.load(Ordering::Acquire);
        let deadline = tunnel_start + Duration::from_millis(last_ms) + idle_timeout;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
        if last_activity_ms.load(Ordering::Acquire) == last_ms
            && Instant::now() >= tunnel_start + Duration::from_millis(last_ms) + idle_timeout
        {
            return;
        }
    }
}

fn register_if_granted(
    ctx: &ProxyContext,
    tree: &TreeDispatch,
    host: &NormalizedHost,
    port: u16,
) -> Option<(Arc<TunnelCancel>, TunnelRegistrationGuard)> {
    let grants = ctx.grants.read().unwrap_or_else(|p| p.into_inner());
    if !host_is_granted(&grants, host, port) {
        return None;
    }

    let id = ctx.next_tunnel_id.fetch_add(1, Ordering::Relaxed);
    let cancel = Arc::new(TunnelCancel::new());
    let mut tunnels = tree.tunnels.lock().unwrap_or_else(|p| p.into_inner());
    // A tree that ends sets `finished` and then cancels the tunnels in this
    // list. A tunnel that comes after that pass has nobody to cancel it.
    if tree
        .finished
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire))
    {
        cancel.cancel();
    }
    tunnels.push(RegisteredTunnel {
        id,
        host: host.clone(),
        port,
        cancel: Arc::clone(&cancel),
    });

    Some((
        cancel,
        TunnelRegistrationGuard {
            id,
            tunnels: Arc::clone(&tree.tunnels),
        },
    ))
}

fn host_is_granted(grants: &[NetConnectTarget], host: &NormalizedHost, port: u16) -> bool {
    match host {
        NormalizedHost::Ip(ip) => grants.iter().any(|g| {
            matches!(g.host, NetConnectHost::Ip(_)) && g.matches_destination("", Some(*ip), port)
        }),
        NormalizedHost::Dns(dns) => grants
            .iter()
            .any(|g| g.matches_destination(dns, None, port)),
    }
}

fn authenticate_socks5(
    auth: &super::socks5::Socks5Auth,
    auth_mode: &ProxyAuthMode,
) -> Option<TreeDispatch> {
    match auth_mode {
        ProxyAuthMode::Single(single) => {
            verify_socks5_auth(auth, &single.password).then(|| single.to_dispatch())
        }
        ProxyAuthMode::Shared(map) => {
            let pw = extract_socks5_auth_password(auth)?;
            let guard = map.read().unwrap_or_else(|p| p.into_inner());
            let tree = guard.get(pw)?;
            if tree.finished.load(Ordering::Acquire) {
                return None;
            }
            let in_flight_guard = tree.in_flight.enter();
            Some(tree.to_dispatch(in_flight_guard))
        }
    }
}

fn authenticate_http(header: Option<&str>, auth_mode: &ProxyAuthMode) -> Option<TreeDispatch> {
    let hdr = header?;
    match auth_mode {
        ProxyAuthMode::Single(single) => {
            verify_basic_auth(hdr, &single.password).then(|| single.to_dispatch())
        }
        ProxyAuthMode::Shared(map) => {
            let pw = extract_basic_auth_password(hdr)?;
            let guard = map.read().unwrap_or_else(|p| p.into_inner());
            let tree = guard.get(&pw)?;
            if tree.finished.load(Ordering::Acquire) {
                return None;
            }
            let in_flight_guard = tree.in_flight.enter();
            Some(tree.to_dispatch(in_flight_guard))
        }
    }
}

async fn read_and_auth_request<S>(
    client: &mut S,
    auth_mode: &ProxyAuthMode,
) -> Option<(ClientProtocol, TreeDispatch)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        let n = client.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if !buf.is_empty() {
            break;
        }
    }

    match buf[0] {
        // SOCKS4 / SOCKS4a: refused silently by closing connection.
        0x04 => None,
        SOCKS_VERSION_5 => handle_socks5_negotiation(client, buf, auth_mode).await,
        _ => handle_http_head_and_auth(client, buf, auth_mode).await,
    }
}

async fn handle_socks5_negotiation<S>(
    client: &mut S,
    mut buf: Vec<u8>,
    auth_mode: &ProxyAuthMode,
) -> Option<(ClientProtocol, TreeDispatch)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. Greeting
    let greeting = loop {
        match parse_socks5_greeting(&buf) {
            Ok(g) => break g,
            Err(Socks5ParseError::Incomplete) => {
                if !read_more_into(client, &mut buf, MAX_SOCKS5_HANDSHAKE_BYTES).await {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    buf.drain(..greeting.consumed);

    if !greeting.supports_userpass() {
        let _ = client
            .write_all(&[SOCKS_VERSION_5, SOCKS5_METHOD_NO_ACCEPTABLE])
            .await;
        return None;
    }
    if client
        .write_all(&[SOCKS_VERSION_5, SOCKS5_METHOD_USERPASS])
        .await
        .is_err()
    {
        return None;
    }

    // 2. RFC 1929 Username/Password auth
    let auth = loop {
        match parse_socks5_auth(&buf) {
            Ok(a) => break a,
            Err(Socks5ParseError::Incomplete) => {
                if !read_more_into(client, &mut buf, MAX_SOCKS5_HANDSHAKE_BYTES).await {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    buf.drain(..auth.consumed);

    let Some(tree) = authenticate_socks5(&auth, auth_mode) else {
        let _ = client.write_all(&[SOCKS5_AUTH_VERSION, 0x01]).await;
        return None;
    };
    if client
        .write_all(&[SOCKS5_AUTH_VERSION, 0x00])
        .await
        .is_err()
    {
        return None;
    }

    // 3. SOCKS5 request
    let req = loop {
        match parse_socks5_request(&buf) {
            Ok(r) => break r,
            Err(Socks5ParseError::Incomplete) => {
                if !read_more_into(client, &mut buf, MAX_SOCKS5_HANDSHAKE_BYTES).await {
                    return None;
                }
            }
            Err(Socks5ParseError::CommandNotSupported(_)) => {
                let _ = client
                    .write_all(&socks5_reply(SOCKS5_REP_CMD_NOT_SUPPORTED, unspec_v4()))
                    .await;
                return None;
            }
            Err(Socks5ParseError::InvalidAddress) => {
                let _ = client
                    .write_all(&socks5_reply(SOCKS5_REP_ADDR_NOT_SUPPORTED, unspec_v4()))
                    .await;
                return None;
            }
            Err(_) => return None,
        }
    };
    buf.drain(..req.consumed);

    Some((
        ClientProtocol::Socks5 {
            target: req.target,
            port: req.port,
            initial_client_bytes: buf,
        },
        tree,
    ))
}

async fn handle_http_head_and_auth<S>(
    client: &mut S,
    mut buf: Vec<u8>,
    auth_mode: &ProxyAuthMode,
) -> Option<(ClientProtocol, TreeDispatch)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (parsed, initial_client_bytes) = loop {
        let search_len = buf.len().min(MAX_HTTP_HEAD_BYTES);
        if let Some(pos) = buf[..search_len].windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            match parse_http_head(&buf[..head_end]) {
                Ok(req) => break (req, buf[head_end..].to_vec()),
                Err(HttpParseError::InvalidHost) => {
                    send_http_error(client, 400, "Bad Request", "invalid_host\n").await;
                    return None;
                }
                Err(err) => {
                    let body = format!("bad_request: {err}\n");
                    send_http_error(client, 400, "Bad Request", &body).await;
                    return None;
                }
            }
        }

        if has_bare_line_ending(&buf[..search_len]) {
            send_http_error(client, 400, "Bad Request", "invalid HTTP request framing\n").await;
            return None;
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            send_http_error(
                client,
                400,
                "Bad Request",
                "HTTP request head exceeds 16 KiB limit\n",
            )
            .await;
            return None;
        }

        if !read_more_into(client, &mut buf, MAX_HTTP_HEAD_BYTES + 1).await {
            return None;
        }
    };

    let Some(tree) = authenticate_http(parsed.auth_header.as_deref(), auth_mode) else {
        let body = "proxy authentication required\n";
        let resp = format!(
            "HTTP/1.1 407 Proxy Authentication Required\r\n\
             Proxy-Authenticate: Basic realm=\"axp\"\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return None;
    };

    Some((
        ClientProtocol::Http {
            req: parsed,
            initial_client_bytes,
        },
        tree,
    ))
}

async fn read_more_into<S>(client: &mut S, buf: &mut Vec<u8>, max_len: usize) -> bool
where
    S: AsyncRead + Unpin,
{
    if buf.len() >= max_len {
        return false;
    }
    let mut tmp = [0u8; 4096];
    let limit = (max_len - buf.len()).min(tmp.len());
    match client.read(&mut tmp[..limit]).await {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            true
        }
    }
}

async fn deny_and_audit<S>(
    audit: &AuditTracker,
    client: &mut S,
    is_socks5: bool,
    host: &str,
    port: u16,
    reason: DenialReason,
) where
    S: AsyncWrite + Unpin,
{
    audit.record_denial(host, port, reason.as_str());
    send_denial(client, is_socks5, host, port, reason).await;
}

async fn send_denial<S>(
    client: &mut S,
    is_socks5: bool,
    host: &str,
    port: u16,
    reason: DenialReason,
) where
    S: AsyncWrite + Unpin,
{
    if is_socks5 {
        let reply = socks5_reply(reason.socks5_rep(), unspec_v4());
        let _ = client.write_all(&reply).await;
    } else {
        let (code, phrase) = reason.http_status();
        let body = format!("{} {host} {port}\n", reason.as_str());
        send_http_error(client, code, phrase, &body).await;
    }
}

async fn send_http_error<S>(client: &mut S, code: u16, phrase: &str, body: &str)
where
    S: AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 {code} {phrase}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
}

fn unspec_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CapToken;
    use crate::capability::CapabilitySet;
    use axp_proto::EnforcementTier;
    use base64::{Engine as _, engine::general_purpose};
    use std::net::Ipv6Addr;

    struct MockDns {
        map: HashMap<String, Vec<IpAddr>>,
        delay: Duration,
        fail: bool,
    }

    impl MockDns {
        fn fixed(entries: Vec<(&str, IpAddr)>) -> Arc<dyn DnsResolver> {
            let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
            for (h, ip) in entries {
                map.entry(h.to_owned()).or_default().push(ip);
            }
            Arc::new(Self {
                map,
                delay: Duration::ZERO,
                fail: false,
            })
        }
    }

    impl DnsResolver for MockDns {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            if self.fail {
                return Err(std::io::Error::other("mock dns failure"));
            }
            Ok(self
                .map
                .get(host)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        }
    }

    fn open_test_session() -> (SessionStore, SessionId) {
        let store = SessionStore::new();
        let sid = SessionId("s_test".into());
        let token = CapToken::generate().unwrap();
        store
            .open(
                sid.clone(),
                None,
                EnforcementTier::KernelLsm,
                CapabilitySet::default(),
                token,
            )
            .unwrap();
        (store, sid)
    }

    fn basic_auth_header(password: &str) -> String {
        let b64 = general_purpose::STANDARD.encode(format!("axp:{password}"));
        format!("Basic {b64}")
    }

    async fn spawn_echo_server() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    async fn spawn_proxy(
        grants: Vec<&str>,
        policy: EgressPolicy,
        resolver: Arc<dyn DnsResolver>,
    ) -> (EgressProxyHandle, SocketAddr, SessionStore, SessionId) {
        let (sessions, sid) = open_test_session();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let parsed_grants: Vec<NetConnectTarget> = grants
            .into_iter()
            .map(|g| NetConnectTarget::parse(g).unwrap())
            .collect();
        let password = generate_proxy_password().unwrap();
        let runtime_state = EgressRuntimeState::with_soft_nofile(&policy, None);
        let proxy = EgressProxyHandle::spawn(
            vec![listener],
            EgressOwner::Job(JobId("j_1".into())),
            sid.clone(),
            sessions.clone(),
            parsed_grants,
            password,
            policy,
            runtime_state,
            resolver,
            None,
        );
        (proxy, addr, sessions, sid)
    }

    #[tokio::test]
    async fn tunnel_of_a_tree_that_ends_is_cancelled_at_registration() {
        let (sessions, sid) = open_test_session();
        let policy = EgressPolicy::default();
        let runtime_state = EgressRuntimeState::with_soft_nofile(&policy, None);
        let proxy = EgressProxyHandle::spawn_in_process(
            vec![NetConnectTarget::parse("allowed.example").unwrap()],
            policy,
            runtime_state,
            MockDns::fixed(Vec::new()),
            None,
        );
        let (password, guard) = proxy
            .register_tree(EgressOwner::Job(JobId("j_1".into())), sid, sessions)
            .unwrap();

        // The client authenticates, then its tree ends before the proxy
        // registers the tunnel.
        let tree = authenticate_http(Some(&basic_auth_header(&password)), &proxy.auth_mode)
            .expect("known credential");
        let finish = tokio::spawn(guard.finish());
        while !proxy_trees(&proxy).is_empty() {
            tokio::task::yield_now().await;
        }
        let host = NormalizedHost::Dns("allowed.example".to_owned());
        let (cancel, registration) =
            register_if_granted(&proxy.context, &tree, &host, 443).expect("granted");
        assert!(cancel.is_cancelled());

        drop((registration, tree));
        finish.await.unwrap();
    }

    fn proxy_trees(proxy: &EgressProxyHandle) -> Vec<String> {
        match &proxy.auth_mode {
            ProxyAuthMode::Single(_) => Vec::new(),
            ProxyAuthMode::Shared(map) => map.read().unwrap().keys().cloned().collect(),
        }
    }

    async fn socks5_handshake_and_connect(
        stream: &mut TcpStream,
        password: &str,
        atyp: u8,
        addr_bytes: &[u8],
        port: u16,
    ) -> u8 {
        stream.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x02]);

        let mut auth = vec![0x01, 3];
        auth.extend_from_slice(b"axp");
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await.unwrap();
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, atyp];
        if atyp == 0x03 {
            req.push(addr_bytes.len() as u8);
        }
        req.extend_from_slice(addr_bytes);
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await.unwrap();

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.unwrap();
        let tail_len = match head[3] {
            0x01 => 6,
            0x04 => 18,
            _ => panic!("unexpected atyp in reply"),
        };
        let mut tail = vec![0u8; tail_len];
        stream.read_exact(&mut tail).await.unwrap();
        if head[1] == SOCKS5_REP_SUCCEEDED {
            assert_eq!(
                head[3], 0x01,
                "SOCKS5 success reply must use IPv4 0.0.0.0:0"
            );
            assert_eq!(
                tail,
                [0, 0, 0, 0, 0, 0],
                "SOCKS5 success reply must not leak host local addr/port"
            );
        }
        head[1]
    }

    fn build_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let h = host.as_bytes();
            let entry_len = 1 + 2 + h.len();
            let ext_len = 2 + entry_len;
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
            exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(h.len() as u16).to_be_bytes());
            exts.extend_from_slice(h);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }
        let mut hs = vec![0x01];
        let l = body.len();
        hs.push(((l >> 16) & 0xff) as u8);
        hs.push(((l >> 8) & 0xff) as u8);
        hs.push((l & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn env_vars_and_password_format() {
        let pw = generate_proxy_password().unwrap();
        assert_eq!(pw.len(), 32);
        assert!(pw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let vars = proxy_env_vars(3128, &pw);
        let expected_http = format!("http://axp:{pw}@127.0.0.1:3128");
        let expected_socks = format!("socks5h://axp:{pw}@127.0.0.1:3128");
        assert_eq!(vars[0], ("HTTP_PROXY", expected_http.clone()));
        assert_eq!(vars[1], ("http_proxy", expected_http.clone()));
        assert_eq!(vars[2], ("HTTPS_PROXY", expected_http.clone()));
        assert_eq!(vars[3], ("https_proxy", expected_http));
        assert_eq!(vars[4], ("ALL_PROXY", expected_socks.clone()));
        assert_eq!(vars[5], ("all_proxy", expected_socks));
        assert_eq!(vars[6], ("NO_PROXY", String::new()));
        assert_eq!(vars[7], ("no_proxy", String::new()));
    }

    #[tokio::test]
    async fn connect_and_forward_and_denial_decisions() {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let port = echo_addr.port();

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_server = tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 4096];
            let n = s.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]).to_string();
            assert!(!req_text.contains("Proxy-Authorization"));
            assert!(req_text.starts_with("GET /hello HTTP/1.1\r\n"));
            assert!(req_text.contains("Connection: close\r\n"));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        });

        let grant_connect = format!("granted.example:{port}");
        let grant_http = format!("granted.example:{http_port}");
        let policy = EgressPolicy {
            egress_private_hosts: vec![NetConnectTarget::parse("granted.example").unwrap()],
            ..EgressPolicy::default()
        };
        let resolver = MockDns::fixed(vec![
            ("granted.example", "127.0.0.1".parse().unwrap()),
            ("private.example", "127.0.0.1".parse().unwrap()),
        ]);

        let (proxy, proxy_addr, sessions, sid) = spawn_proxy(
            vec![&grant_connect, &grant_http, "private.example"],
            policy,
            resolver,
        )
        .await;
        let auth = basic_auth_header(proxy.password());

        // 1. Missing auth -> 407
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(format!("CONNECT granted.example:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 407 "));

        // 2. Denied host -> 403 egress_not_granted (and repeated denial deduplicated)
        for _ in 0..3 {
            let mut c = TcpStream::connect(proxy_addr).await.unwrap();
            c.write_all(
                format!(
                    "CONNECT blocked.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 "));
            assert!(resp.contains("egress_not_granted"));
        }

        // 3. Granted name resolving to non-public IP without exemption -> 403 egress_private_address
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(
            format!(
                "CONNECT private.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "));
        assert!(resp.contains("egress_private_address"));

        // 4. CONNECT tunnel works + trailing dot & uppercase normalized
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(
            format!(
                "CONNECT GRANTED.EXAMPLE.:{port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let n = c.read(&mut head).await.unwrap();
        assert!(
            std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 ")
        );
        c.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        drop(c);

        // 5. Forward HTTP proxy strips Proxy-Authorization and rewrites origin-form
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(
            format!(
                "GET http://granted.example:{http_port}/hello HTTP/1.1\r\n\
                 Host: granted.example:{http_port}\r\n\
                 Proxy-Authorization: {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut fwd_resp = String::new();
        c.read_to_string(&mut fwd_resp).await.unwrap();
        assert!(fwd_resp.ends_with("\r\n\r\nok"));
        http_server.await.unwrap();

        proxy.shutdown().await;
        echo_task.abort();

        // Check audit events: exactly one EgressDenied per (host, port, reason), followed by EgressSummary
        let session = sessions.get(&sid).unwrap();
        let guard = session.read().unwrap();
        let audit = guard.audit_events();
        let events: Vec<_> = audit.iter().map(|e| &e.kind).collect();
        let denied_count = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    AuditEventKind::EgressDenied { host, reason, .. }
                    if host == "blocked.example" && reason == "egress_not_granted"
                )
            })
            .count();
        assert_eq!(denied_count, 1);

        let summary = events.last().unwrap();
        match summary {
            AuditEventKind::EgressSummary {
                destinations,
                truncated,
                ..
            } => {
                assert!(!truncated);
                let blocked = destinations
                    .iter()
                    .find(|d| d.host == "blocked.example")
                    .unwrap();
                assert_eq!(blocked.denied, 3);
                let granted = destinations
                    .iter()
                    .find(|d| d.host == "granted.example" && d.port == port)
                    .unwrap();
                assert_eq!(granted.allowed, 1);
                assert_eq!(granted.bytes_up, 4);
                assert_eq!(granted.bytes_down, 4);
            }
            other => panic!("expected EgressSummary last, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn socks5_mapped_ipv6_sni_mismatch_and_server_first_ssh() {
        // Server-first SSH-style server
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();
        let ssh_task = tokio::spawn(async move {
            let (mut s, _) = ssh_listener.accept().await.unwrap();
            s.write_all(b"SSH-2.0-Test\r\n").await.unwrap();
            let mut client_line = [0u8; 16];
            s.read_exact(&mut client_line).await.unwrap();
            assert_eq!(&client_line, b"SSH-2.0-Client\r\n");
            s.write_all(b"OK").await.unwrap();
        });

        let (echo_addr, echo_task) = spawn_echo_server().await;
        let echo_port = echo_addr.port();

        let policy = EgressPolicy {
            egress_private_hosts: vec![NetConnectTarget::parse("ssh.example").unwrap()],
            egress_request_timeout_ms: 80,
            ..EgressPolicy::default()
        };
        let resolver = MockDns::fixed(vec![
            ("ssh.example", "127.0.0.1".parse().unwrap()),
            ("tls.example", "127.0.0.1".parse().unwrap()),
        ]);
        // Exemption for tls.example too so DNS passes
        let mut policy = policy;
        policy
            .egress_private_hosts
            .push(NetConnectTarget::parse("tls.example").unwrap());

        let (proxy, proxy_addr, sessions, sid) = spawn_proxy(
            vec![
                "127.0.0.1",
                &format!("ssh.example:{ssh_port}"),
                &format!("tls.example:{echo_port}"),
            ],
            policy,
            resolver,
        )
        .await;

        // 1. SOCKS5 IPv4-mapped IPv6 [::ffff:127.0.0.1] matches IPv4 grant 127.0.0.1
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        let rep = socks5_handshake_and_connect(
            &mut s,
            proxy.password(),
            0x04,
            &mapped.octets(),
            echo_port,
        )
        .await;
        assert_eq!(rep, SOCKS5_REP_SUCCEEDED);
        s.write_all(b"v6ok").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"v6ok");
        drop(s);

        // 2. SOCKS5 server-first SSH works past egress_request_timeout_ms (80ms)
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let rep =
            socks5_handshake_and_connect(&mut s, proxy.password(), 0x03, b"ssh.example", ssh_port)
                .await;
        assert_eq!(rep, SOCKS5_REP_SUCCEEDED);
        let mut banner = [0u8; 14];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-Test\r\n");
        tokio::time::sleep(Duration::from_millis(120)).await;
        s.write_all(b"SSH-2.0-Client\r\n").await.unwrap();
        let mut ok = [0u8; 2];
        s.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"OK");
        ssh_task.await.unwrap();
        drop(s);

        // 3. TLS ClientHello SNI mismatch closes tunnel with egress_tls_name_mismatch
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let rep =
            socks5_handshake_and_connect(&mut s, proxy.password(), 0x03, b"tls.example", echo_port)
                .await;
        assert_eq!(rep, SOCKS5_REP_SUCCEEDED);
        let bad_hello = build_tls_client_hello(Some("evil.example"));
        s.write_all(&bad_hello).await.unwrap();
        let mut eof = [0u8; 16];
        let n = s.read(&mut eof).await.unwrap_or(0);
        assert_eq!(n, 0, "mismatched SNI must close tunnel without echoing");

        // 4. SOCKS5 BIND -> reply 0x07
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        let mut auth = vec![0x01, 3];
        auth.extend_from_slice(b"axp");
        auth.push(proxy.password().len() as u8);
        auth.extend_from_slice(proxy.password().as_bytes());
        s.write_all(&auth).await.unwrap();
        let mut a = [0u8; 2];
        s.read_exact(&mut a).await.unwrap();
        s.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep_buf = [0u8; 10];
        s.read_exact(&mut rep_buf).await.unwrap();
        assert_eq!(rep_buf[1], SOCKS5_REP_CMD_NOT_SUPPORTED);

        proxy.shutdown().await;
        echo_task.abort();

        let session = sessions.get(&sid).unwrap();
        let guard = session.read().unwrap();
        assert!(guard.audit_events().iter().any(|e| matches!(
            &e.kind,
            AuditEventKind::EgressDenied { reason, .. } if reason == "egress_tls_name_mismatch"
        )));
    }

    #[tokio::test]
    async fn revoke_grants_closes_active_tunnel_and_lookup_pool_holds_slot_on_timeout() {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let port = echo_addr.port();

        // Part A: Grant revocation immediately closes open tunnel.
        let (proxy, proxy_addr, _, _) = spawn_proxy(
            vec!["127.0.0.1"],
            EgressPolicy::default(),
            MockDns::fixed(vec![]),
        )
        .await;
        let auth = basic_auth_header(proxy.password());

        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let _ = c.read(&mut head).await.unwrap();

        proxy.revoke_grants(&[NetConnectTarget::parse("127.0.0.1").unwrap()]);
        let mut buf = [0u8; 16];
        let n = c.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "revoking grant must close open tunnel");
        proxy.shutdown().await;

        // Part B: Slow DNS lookup times out with 502 egress_resolve_failed and holds slot until resolver returns.
        let slow_dns = Arc::new(MockDns {
            map: HashMap::new(),
            delay: Duration::from_millis(250),
            fail: false,
        });
        let policy = EgressPolicy {
            max_egress_lookups_total: 1,
            max_egress_lookups: 1,
            egress_resolve_timeout_ms: 40,
            ..EgressPolicy::default()
        };
        let (proxy2, proxy_addr2, _, _) = spawn_proxy(vec!["slow.example"], policy, slow_dns).await;
        let auth2 = basic_auth_header(proxy2.password());

        let mut c1 = TcpStream::connect(proxy_addr2).await.unwrap();
        c1.write_all(
            format!("CONNECT slow.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth2}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 502 "));
        assert!(resp1.contains("egress_resolve_failed"));

        // Immediately send second lookup while slow resolver thread still holds the 1 slot -> 429 egress_limit!
        let mut c2 = TcpStream::connect(proxy_addr2).await.unwrap();
        c2.write_all(
            format!("CONNECT slow.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth2}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 429 "));
        assert!(resp2.contains("egress_limit"));

        proxy2.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn at_accept_limits_and_300_destinations_summary_truncation() {
        let policy = EgressPolicy {
            max_egress_handshakes: 1,
            max_egress_connections_total: 16,
            ..EgressPolicy::default()
        };
        let (proxy, proxy_addr, sessions, sid) =
            spawn_proxy(vec![], policy, MockDns::fixed(vec![])).await;

        // 1. Stalled client fills max_egress_handshakes = 1; 2nd is closed silently at accept.
        let mut stalled = TcpStream::connect(proxy_addr).await.unwrap();
        stalled.write_all(b"CONNECT ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut rejected = TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = rejected.read(&mut buf).await.unwrap_or(0);
        assert_eq!(
            n, 0,
            "over-handshake client must be closed silently at accept"
        );
        drop(stalled);
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. 300 distinct denied destinations -> summary caps at 64 with truncated: true
        let auth = basic_auth_header(proxy.password());
        for i in 0..300u16 {
            let mut c = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "CONNECT host{i}.example:443 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut r = [0u8; 64];
            let _ = c.read(&mut r).await;
        }

        proxy.shutdown().await;

        let session = sessions.get(&sid).unwrap();
        let guard = session.read().unwrap();
        let audit = guard.audit_events();
        let summary = audit.back().unwrap();
        match &summary.kind {
            AuditEventKind::EgressSummary {
                destinations,
                truncated,
                ..
            } => {
                assert_eq!(destinations.len(), 64);
                assert!(*truncated);
            }
            other => panic!("expected EgressSummary, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shared_unix_proxy_authenticates_two_trees_and_routes_audits_separately() {
        use std::os::unix::fs::PermissionsExt;

        let (echo_addr, echo_task) = spawn_echo_server().await;
        let port = echo_addr.port();

        let sessions = SessionStore::new();
        let sid1 = SessionId("s_tree1".into());
        let sid2 = SessionId("s_tree2".into());
        sessions
            .open(
                sid1.clone(),
                None,
                EnforcementTier::Container,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();
        sessions
            .open(
                sid2.clone(),
                None,
                EnforcementTier::Container,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("egress.sock");
        let policy = EgressPolicy {
            egress_private_hosts: vec![NetConnectTarget::parse("allowed.example").unwrap()],
            ..EgressPolicy::default()
        };
        let resolver = MockDns::fixed(vec![("allowed.example", "127.0.0.1".parse().unwrap())]);
        let grants = vec![NetConnectTarget::parse(&format!("allowed.example:{port}")).unwrap()];
        let runtime_state = EgressRuntimeState::with_soft_nofile(&policy, None);

        let proxy = EgressProxyHandle::spawn_environment_unix(
            sock_path.clone(),
            grants,
            policy,
            runtime_state,
            resolver,
            None,
        )
        .unwrap();

        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);

        let (pw1, guard1) = proxy
            .register_tree(
                EgressOwner::Job(JobId("j_1".into())),
                sid1.clone(),
                sessions.clone(),
            )
            .unwrap();
        let (pw2, guard2) = proxy
            .register_tree(
                EgressOwner::Channel(ChannelId("ch_1".into())),
                sid2.clone(),
                sessions.clone(),
            )
            .unwrap();
        assert_ne!(pw1, pw2);

        let auth1 = basic_auth_header(&pw1);
        let auth2 = basic_auth_header(&pw2);

        // Tree 1 allowed CONNECT + echo
        let mut s1 = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        s1.write_all(
            format!(
                "CONNECT allowed.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth1}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let n = s1.read(&mut head).await.unwrap();
        assert!(
            std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 ")
        );
        s1.write_all(b"hi").await.unwrap();
        let mut echo = [0u8; 2];
        s1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hi");
        drop(s1);

        // Tree 1 denied host
        let mut s1_deny = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        s1_deny
            .write_all(
                format!(
                    "CONNECT tree1-bad.example:443 HTTP/1.1\r\nProxy-Authorization: {auth1}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp1 = String::new();
        s1_deny.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 403 "));

        // Tree 2 denied host
        let mut s2_deny = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        s2_deny
            .write_all(
                format!(
                    "CONNECT tree2-bad.example:443 HTTP/1.1\r\nProxy-Authorization: {auth2}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2_deny.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 403 "));

        // Finish tree 1 -> revokes pw1 and emits summary to sid1 only
        guard1.finish().await;

        let mut s1_revoked = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        s1_revoked
            .write_all(
                format!("CONNECT allowed.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth1}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp_rev = String::new();
        s1_revoked.read_to_string(&mut resp_rev).await.unwrap();
        assert!(resp_rev.starts_with("HTTP/1.1 407 "));

        // Tree 2 still works until guard2 finishes
        guard2.finish().await;

        // Audit logs are isolated per session
        {
            let h1 = sessions.get(&sid1).unwrap();
            let g1 = h1.read().unwrap();
            let a1 = g1.audit_events();
            let ev1: Vec<_> = a1.iter().map(|e| &e.kind).collect();
            assert!(ev1.iter().any(|e| matches!(
                e,
                AuditEventKind::EgressDenied { job_id: Some(j), channel_id: None, host, .. }
                if j.0 == "j_1" && host == "tree1-bad.example"
            )));
            assert!(!ev1.iter().any(|e| matches!(
                e,
                AuditEventKind::EgressDenied { host, .. } if host == "tree2-bad.example"
            )));
            assert!(matches!(
                ev1.last().unwrap(),
                AuditEventKind::EgressSummary { job_id: Some(j), channel_id: None, destinations, .. }
                if j.0 == "j_1" && destinations.iter().any(|d| d.host == "allowed.example" && d.bytes_up == 2 && d.bytes_down == 2)
            ));
        }
        {
            let h2 = sessions.get(&sid2).unwrap();
            let g2 = h2.read().unwrap();
            let a2 = g2.audit_events();
            let ev2: Vec<_> = a2.iter().map(|e| &e.kind).collect();
            assert!(ev2.iter().any(|e| matches!(
                e,
                AuditEventKind::EgressDenied { job_id: None, channel_id: Some(c), host, .. }
                if c.0 == "ch_1" && host == "tree2-bad.example"
            )));
            assert!(!ev2.iter().any(|e| matches!(
                e,
                AuditEventKind::EgressDenied { host, .. } if host == "tree1-bad.example"
            )));
            assert!(matches!(
                ev2.last().unwrap(),
                AuditEventKind::EgressSummary { job_id: None, channel_id: Some(c), destinations, .. }
                if c.0 == "ch_1" && destinations.len() == 1 && destinations[0].host == "tree2-bad.example"
            ));
        }

        proxy.shutdown().await;
        assert!(!sock_path.exists());
        echo_task.abort();
    }

    #[tokio::test]
    async fn in_process_proxy_serves_duplex_and_enforces_at_accept_limits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let policy = EgressPolicy {
            egress_private_hosts: vec![NetConnectTarget::parse("allowed.example").unwrap()],
            max_egress_handshakes: 1,
            max_egress_connections_total: 16,
            ..EgressPolicy::default()
        };
        let state = EgressRuntimeState::with_soft_nofile(&policy, None);
        let resolver = MockDns::fixed(vec![("allowed.example", "127.0.0.1".parse().unwrap())]);
        let grants = vec![NetConnectTarget::parse(&format!("allowed.example:{port}")).unwrap()];
        let proxy = EgressProxyHandle::spawn_in_process(grants, policy, state, resolver, None);

        let sessions = SessionStore::new();
        let sid = SessionId("s_inproc".into());
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::Container,
                CapabilitySet::default(),
                CapToken::generate().unwrap(),
            )
            .unwrap();
        let (pw, guard) = proxy
            .register_tree(EgressOwner::Job(JobId("j_inproc".into())), sid, sessions)
            .unwrap();
        let auth = basic_auth_header(&pw);

        let (mut client, server) = tokio::io::duplex(8192);
        assert!(proxy.serve_stream(server));
        client
            .write_all(
                format!(
                    "CONNECT allowed.example:{port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let mut head = vec![0u8; 128];
        let n = client.read(&mut head).await.unwrap();
        let head_str = std::str::from_utf8(&head[..n]).unwrap();
        assert!(head_str.starts_with("HTTP/1.1 200 "), "got: {head_str}");

        client.write_all(b"ping").await.unwrap();
        let mut echo_buf = [0u8; 4];
        client.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"ping");

        // Exhaust max_egress_handshakes (s2 holds the single handshake slot without sending bytes; s3 is rejected at accept)
        let (_c2, s2) = tokio::io::duplex(1024);
        assert!(proxy.serve_stream(s2));
        let (_c3, s3) = tokio::io::duplex(1024);
        assert!(!proxy.serve_stream(s3));

        drop(client);
        guard.finish().await;
        proxy.shutdown().await;
        echo_task.abort();
    }
}
