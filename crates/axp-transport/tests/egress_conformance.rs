#![cfg(unix)]
//! RFC 0005 (Outbound Network Egress) conformance test suite.
//!
//! Covers:
//! 1. Strict grant parsing vs `dev-none`, `0.1.0` compatibility, IPv4-mapped/IPv6
//!    canonicalization, tier availability, and `RLIMIT_NOFILE = 512` failure.
//! 2. End-to-end HTTP forward, HTTP `CONNECT`, and SOCKS5 `CONNECT` proxy
//!    decisions, zero-DNS-on-denial, private-IP blocking/exemptions, and auth.
//! 3. Strict HTTP framing rejections, TLS ClientHello SNI inspection across
//!    fragmented TCP/TLS records, and server-first protocol relay (SSH).
//! 4. Concurrency/rate/idle limits, denial deduplication, >64 destination
//!    summary truncation, and `max_egress_audit_events` truncation.
//! 5. Sandboxed spawn paths (`job.start`, `channel.open`, `dev-none`, `0.1.0`),
//!    proxy env injection/attenuation, and audit ordering (`EgressDenied` ->
//!    `EgressSummary` -> `SessionClosed`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use axp_core::{
    AuditEventKind, AxpRuntime, CapToken, CapabilitySet, DnsResolver, EgressAvailability,
    EgressOwner, EgressPolicy, EgressProxyHandle, EgressRuntimeState, NetConnectTarget,
    SessionStore, generate_proxy_password,
};
use axp_proto::{EnforcementTier, JobId, SessionId};
use axp_transport::{AppState, ServerPolicy, build_router};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// ── Shared helpers ─────────────────────────────────────────────────────────────

/// How long a wait helper polls before it fails the test. A loaded test host can
/// delay a child process by seconds, so the bound is generous: a passing run
/// never waits for it. The helpers serve the Linux-only spawn test.
#[cfg(target_os = "linux")]
const WAIT_DEADLINE: Duration = Duration::from_secs(60);
#[cfg(target_os = "linux")]
const WAIT_POLL: Duration = Duration::from_millis(25);

/// Polls until `path` exists, or fails the test at `WAIT_DEADLINE`.
#[cfg(target_os = "linux")]
async fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + WAIT_DEADLINE;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "`{}` did not appear within {WAIT_DEADLINE:?}",
            path.display()
        );
        tokio::time::sleep(WAIT_POLL).await;
    }
}

struct TestHttpServer {
    base: String,
    client: Client,
    runtime: AxpRuntime,
    shutdown_tx: Option<oneshot::Sender<()>>,
    workspace: tempfile::TempDir,
}

impl TestHttpServer {
    async fn start(runtime: AxpRuntime, policy: ServerPolicy) -> Self {
        let workspace = tempfile::tempdir().expect("create temp workspace");
        let state = AppState::with_runtime(runtime.clone())
            .try_with_policy(policy)
            .expect("valid test ServerPolicy");
        let router = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Self {
            base: format!("http://{addr}"),
            client: Client::new(),
            runtime,
            shutdown_tx: Some(shutdown_tx),
            workspace,
        }
    }

    fn workspace_path(&self) -> String {
        self.workspace.path().to_string_lossy().into_owned()
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        self.client
            .post(format!("{}/", self.base))
            .timeout(Duration::from_secs(10))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }))
            .send()
            .await
            .unwrap_or_else(|e| panic!("rpc POST `{method}`: {e}"))
            .json::<Value>()
            .await
            .unwrap_or_else(|e| panic!("rpc JSON decode `{method}`: {e}"))
    }

    /// Polls `job.status` until the job ends, or fails the test at `WAIT_DEADLINE`.
    #[cfg(target_os = "linux")]
    async fn wait_job_terminal(&self, sid: &str, tok: &str, jid: &str) {
        let deadline = Instant::now() + WAIT_DEADLINE;
        loop {
            let st = self
                .rpc(
                    "job.status",
                    json!({"session_id": sid, "cap_token": tok, "job_id": jid}),
                )
                .await;
            if matches!(
                st["result"]["status"]["status"].as_str(),
                Some("exited" | "killed" | "failed")
            ) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "job `{jid}` did not end within {WAIT_DEADLINE:?}: {st}"
            );
            tokio::time::sleep(WAIT_POLL).await;
        }
    }

    /// Polls `session.audit` until `done` accepts its events, or fails the test at
    /// `WAIT_DEADLINE`. Returns the accepted events.
    #[cfg(target_os = "linux")]
    async fn wait_audit(
        &self,
        sid: &str,
        tok: &str,
        done: impl Fn(&[Value]) -> bool,
    ) -> Vec<Value> {
        let deadline = Instant::now() + WAIT_DEADLINE;
        loop {
            let resp = self
                .rpc(
                    "session.audit",
                    json!({"session_id": sid, "cap_token": tok}),
                )
                .await;
            let events = resp["result"]["events"]
                .as_array()
                .unwrap_or_else(|| panic!("session.audit returned no events: {resp}"))
                .clone();
            if done(&events) {
                return events;
            }
            assert!(
                Instant::now() < deadline,
                "audit condition not met within {WAIT_DEADLINE:?}: {resp}"
            );
            tokio::time::sleep(WAIT_POLL).await;
        }
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct TrackingDns {
    map: HashMap<String, Vec<IpAddr>>,
    lookups: Mutex<HashMap<String, usize>>,
    delay: Duration,
}

impl TrackingDns {
    fn fixed(entries: Vec<(&str, IpAddr)>) -> Arc<Self> {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (host, ip) in entries {
            map.entry(host.to_owned()).or_default().push(ip);
        }
        Arc::new(Self {
            map,
            lookups: Mutex::new(HashMap::new()),
            delay: Duration::ZERO,
        })
    }

    fn with_delay(entries: Vec<(&str, IpAddr)>, delay: Duration) -> Arc<Self> {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (host, ip) in entries {
            map.entry(host.to_owned()).or_default().push(ip);
        }
        Arc::new(Self {
            map,
            lookups: Mutex::new(HashMap::new()),
            delay,
        })
    }

    fn lookup_count(&self, host: &str) -> usize {
        self.lookups
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(host)
            .copied()
            .unwrap_or(0)
    }
}

impl DnsResolver for TrackingDns {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        {
            let mut counts = self.lookups.lock().unwrap_or_else(|p| p.into_inner());
            *counts.entry(host.to_owned()).or_insert(0) += 1;
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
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

fn open_test_session_with_id(store: &SessionStore, id: &str) -> SessionId {
    let sid = SessionId(id.to_owned());
    let token = CapToken::generate().expect("generate cap token");
    store
        .open(
            sid.clone(),
            None,
            EnforcementTier::KernelLsm,
            CapabilitySet::default(),
            token,
        )
        .expect("open test session");
    sid
}

async fn spawn_proxy_with(
    grants: Vec<&str>,
    policy: EgressPolicy,
    runtime_state: EgressRuntimeState,
    resolver: Arc<dyn DnsResolver>,
    sessions: SessionStore,
    sid: SessionId,
) -> (EgressProxyHandle, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy listener");
    let addr = listener.local_addr().expect("proxy local_addr");
    let parsed_grants: Vec<NetConnectTarget> = grants
        .into_iter()
        .map(|g| NetConnectTarget::parse(g).expect("parse grant"))
        .collect();
    let password = generate_proxy_password().expect("generate proxy password");
    let proxy = EgressProxyHandle::spawn(
        vec![listener],
        EgressOwner::Job(JobId("j_conf".into())),
        sid,
        sessions,
        parsed_grants,
        password,
        policy,
        runtime_state,
        resolver,
        None,
    );
    (proxy, addr)
}

async fn spawn_proxy(
    grants: Vec<&str>,
    policy: EgressPolicy,
    resolver: Arc<dyn DnsResolver>,
) -> (EgressProxyHandle, SocketAddr, SessionStore, SessionId) {
    let sessions = SessionStore::new();
    let sid = open_test_session_with_id(&sessions, "s_egress_conf");
    let runtime_state = EgressRuntimeState::with_soft_nofile(&policy, None);
    let (proxy, addr) = spawn_proxy_with(
        grants,
        policy,
        runtime_state,
        resolver,
        sessions.clone(),
        sid.clone(),
    )
    .await;
    (proxy, addr, sessions, sid)
}

fn basic_auth(password: &str) -> String {
    let encoded = BASE64.encode(format!("axp:{password}"));
    format!("Basic {encoded}")
}

async fn spawn_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo server");
    let addr = listener.local_addr().expect("echo local_addr");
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

async fn send_http_raw(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    let _ = stream.write_all(req).await;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn socks5_handshake(stream: &mut TcpStream, user: &str, pass: &str) -> u8 {
    stream
        .write_all(&[0x05, 0x01, 0x02])
        .await
        .expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x02]);

    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
    auth.push(0x01);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    stream.write_all(&auth).await.expect("send auth");

    let mut auth_rep = [0u8; 2];
    stream.read_exact(&mut auth_rep).await.expect("auth reply");
    auth_rep[1]
}

async fn socks5_connect(
    stream: &mut TcpStream,
    password: &str,
    atyp: u8,
    addr_bytes: &[u8],
    port: u16,
) -> u8 {
    let auth_status = socks5_handshake(stream, "axp", password).await;
    assert_eq!(auth_status, 0x00, "socks5 auth must succeed");

    let mut req = vec![0x05, 0x01, 0x00, atyp];
    if atyp == 0x03 {
        req.push(addr_bytes.len() as u8);
    }
    req.extend_from_slice(addr_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.expect("socks5 connect req");

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .expect("socks5 reply head");
    let tail_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        other => panic!("unexpected socks5 reply atyp: {other}"),
    };
    let mut tail = vec![0u8; tail_len];
    stream
        .read_exact(&mut tail)
        .await
        .expect("socks5 reply tail");
    head[1]
}

fn build_tls_client_hello_records(sni: Option<&str>, split_into_two_records: bool) -> Vec<u8> {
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

    if split_into_two_records && hs.len() > 20 {
        let (left, right) = hs.split_at(hs.len() / 2);
        let mut out = Vec::new();
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(left.len() as u16).to_be_bytes());
        out.extend_from_slice(left);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(right.len() as u16).to_be_bytes());
        out.extend_from_slice(right);
        out
    } else {
        let mut out = vec![0x16, 0x03, 0x01];
        out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        out.extend_from_slice(&hs);
        out
    }
}

// ── 1. Grant parsing, strict vs dev-none, 0.1.0, canonicalization, RLIMIT_NOFILE ─

#[tokio::test]
async fn rfc0005_01_grant_parsing_strict_vs_dev_none_and_v01() {
    let srv = TestHttpServer::start(
        AxpRuntime::new(),
        ServerPolicy::default().with_allow_dev_none(true),
    )
    .await;
    let ws = srv.workspace_path();

    // Sandboxed 0.2.0 rejects legacy/ambiguous net.connect targets with invalid_params (-32602).
    for bad in [
        "net.connect(localhost)",
        "net.connect(*)",
        "net.connect(münchen.example)",
        "net.connect(example.com:0)",
        "net.connect(github.io)",
        "net.connect(10.0.0)",
    ] {
        let resp = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "kernel-lsm",
                    "resources": [{ "kind": "workspace", "id": ws }],
                    "capabilities": [bad],
                }),
            )
            .await;
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected invalid_params (-32602) for `{bad}` on kernel-lsm, got: {resp}"
        );
    }

    // 0.1.0 sandboxed also rejects localhost with invalid_params (-32602).
    let v01_localhost = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.1.0",
                "sandbox_tier": "kernel-lsm",
                "workspace": ws,
                "capabilities": ["net.connect(localhost)"],
            }),
        )
        .await;
    assert_eq!(
        v01_localhost["error"]["code"], -32602,
        "0.1.0 kernel-lsm must reject localhost: {v01_localhost}"
    );

    // dev-none accepts localhost and =index.crates.io:443 with enforced_by: "none".
    let dev_resp = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": [
                    "net.connect(localhost)",
                    "net.connect(=index.crates.io:443)",
                    "net.connect([::ffff:10.0.4.20])",
                    "net.connect([2001:DB8::0:1])"
                ],
            }),
        )
        .await;
    assert!(
        dev_resp.get("error").is_none(),
        "dev-none session.open failed: {dev_resp}"
    );
    let grants = dev_resp["result"]["grants"]
        .as_array()
        .expect("grants array");
    assert_eq!(grants.len(), 4);
    for g in grants {
        assert_eq!(g["enforced_by"], "none");
    }
    assert_eq!(grants[2]["grant"], "net.connect(10.0.4.20)");
    assert_eq!(grants[3]["grant"], "net.connect([2001:db8::1])");

    // =github.io on kernel-lsm: granted when backend available, or grant_unenforced otherwise.
    let exact_psl = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lsm",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["net.connect(=github.io)"],
            }),
        )
        .await;
    if srv
        .runtime
        .egress_availability(EnforcementTier::KernelLsm)
        .await
        == EgressAvailability::Available
    {
        assert!(
            exact_psl.get("error").is_none(),
            "=github.io failed: {exact_psl}"
        );
        let g = &exact_psl["result"]["grants"][0];
        assert_eq!(g["enforced_by"], "runtime");
        assert_eq!(g["guarantees"], json!(["net.egress_scope"]));
    } else {
        assert_eq!(exact_psl["error"]["code"], -32002);
        assert_eq!(
            exact_psl["error"]["data"]["details"]["reason"],
            "grant_unenforced"
        );
        assert_eq!(
            exact_psl["error"]["data"]["details"]["cause"],
            "egress_backend_unavailable"
        );
    }

    // container tier always fails with grant_unenforced (egress_backend_unavailable).
    let container_resp = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "container",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["net.connect(example.com)"],
            }),
        )
        .await;
    assert_eq!(container_resp["error"]["code"], -32002);
    assert_eq!(
        container_resp["error"]["data"]["details"]["reason"],
        "grant_unenforced"
    );
    assert_eq!(
        container_resp["error"]["data"]["details"]["cause"],
        "egress_backend_unavailable"
    );

    // RLIMIT_NOFILE = 512 fails grant_unenforced with details.cause: "egress_limit".
    let low_nofile_state =
        EgressRuntimeState::with_soft_nofile(&EgressPolicy::default(), Some(512));
    assert!(low_nofile_state.is_unavailable());
    let low_rt = AxpRuntime::new().with_egress_state(Arc::new(low_nofile_state));
    let low_srv = TestHttpServer::start(low_rt, ServerPolicy::default()).await;
    let low_resp = low_srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lsm",
                "resources": [{ "kind": "workspace", "id": low_srv.workspace_path() }],
                "capabilities": ["net.connect(example.com)"],
            }),
        )
        .await;
    assert_eq!(low_resp["error"]["code"], -32002);
    assert_eq!(
        low_resp["error"]["data"]["details"]["reason"],
        "grant_unenforced"
    );
    assert_eq!(
        low_resp["error"]["data"]["details"]["cause"],
        "egress_limit"
    );
}

// ── 2. Proxy decisions: HTTP forward, HTTP CONNECT, SOCKS5, private hosts ──────

#[tokio::test]
async fn rfc0005_02_proxy_decisions_http_socks5_and_private_hosts() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let echo_port = echo_addr.port();

    // Local HTTP server verifying Proxy-Authorization is stripped and default port 80 works.
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http server");
    let http_port = http_listener.local_addr().expect("http addr").port();
    let http_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    !req.to_ascii_lowercase().contains("proxy-authorization"),
                    "Proxy-Authorization must be stripped: {req}"
                );
                assert!(req.starts_with("GET /ok HTTP/1.1\r\n"));
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });

    let policy = EgressPolicy {
        egress_private_hosts: vec![
            NetConnectTarget::parse("granted.example").unwrap(),
            NetConnectTarget::parse("=registry.npmjs.org").unwrap(),
            NetConnectTarget::parse("github.com").unwrap(),
            NetConnectTarget::parse("127.0.0.1").unwrap(),
            NetConnectTarget::parse("10.0.4.20").unwrap(),
        ],
        ..EgressPolicy::default()
    };

    let resolver = TrackingDns::fixed(vec![
        ("granted.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("api.granted.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("registry.npmjs.org", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("github.com", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (
            "private-dns.example",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        ("mapped.example", "::ffff:127.0.0.1".parse().unwrap()),
        ("sixtofour.example", "2002:7f00:0001::1".parse().unwrap()),
        (
            "teredo.example",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap(),
        ),
    ]);

    let (proxy, proxy_addr, _sessions, _sid) = spawn_proxy(
        vec![
            "granted.example",
            "=registry.npmjs.org",
            "portonly.example:443",
            "github.com",
            "10.0.4.20",
            "private-dns.example",
            "mapped.example",
            "sixtofour.example",
            "teredo.example",
            "127.0.0.1",
        ],
        policy,
        resolver.clone(),
    )
    .await;
    let auth = basic_auth(proxy.password());

    // Missing Proxy-Authorization -> 407
    let resp = send_http_raw(
        proxy_addr,
        format!("CONNECT granted.example:{echo_port} HTTP/1.1\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 407 "),
        "expected 407, got {resp}"
    );

    // Denied host -> 403 egress_not_granted and ZERO DNS lookups
    let resp = send_http_raw(
        proxy_addr,
        format!(
            "CONNECT denied.example:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 "));
    assert!(resp.contains("egress_not_granted"));
    assert_eq!(resolver.lookup_count("denied.example"), 0);

    // Exact grant =registry.npmjs.org permits exact host and rejects subdomain with zero DNS lookup
    let resp = send_http_raw(
        proxy_addr,
        format!(
            "CONNECT sub.registry.npmjs.org:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 "));
    assert!(resp.contains("egress_not_granted"));
    assert_eq!(resolver.lookup_count("sub.registry.npmjs.org"), 0);

    // Port mismatch (:443 granted vs :80 requested) -> 403 egress_not_granted
    let resp = send_http_raw(
        proxy_addr,
        format!("CONNECT portonly.example:80 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 "));
    assert!(resp.contains("egress_not_granted"));

    // Granted subdomain + trailing dot + uppercase (API.GRANTED.EXAMPLE., GITHUB.COM.)
    for host in ["API.GRANTED.EXAMPLE.", "GITHUB.COM.", "registry.npmjs.org"] {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(
            format!("CONNECT {host}:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let n = c.read(&mut head).await.unwrap();
        assert!(
            std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 "),
            "CONNECT {host} failed"
        );
        c.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
    }

    // HTTP forward with Proxy-Authorization stripped
    let fwd_resp = send_http_raw(
        proxy_addr,
        format!(
            "GET http://granted.example:{http_port}/ok HTTP/1.1\r\n\
             Host: granted.example:{http_port}\r\n\
             Proxy-Authorization: {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(fwd_resp.ends_with("\r\n\r\nok"), "fwd_resp: {fwd_resp}");

    // Default port 80 in forward HTTP request matches granted.example grant
    let default_port_resp = send_http_raw(
        proxy_addr,
        format!(
            "GET http://denied-port80.example/ok HTTP/1.1\r\n\
             Host: denied-port80.example\r\n\
             Proxy-Authorization: {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(default_port_resp.starts_with("HTTP/1.1 403 "));

    // Invalid hosts: userinfo, zone-id, non-ASCII -> 400 invalid_host
    for bad_target in [
        "user@granted.example:443",
        "[fe80::1%eth0]:443",
        "münchen.example:443",
    ] {
        let resp = send_http_raw(
            proxy_addr,
            format!("CONNECT {bad_target} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "expected 400 for `{bad_target}`, got: {resp}"
        );
    }

    // Private / IPv4-mapped / 6to4 / Teredo addresses without exemption -> 403 egress_private_address
    for priv_host in [
        "private-dns.example",
        "mapped.example",
        "sixtofour.example",
        "teredo.example",
    ] {
        let resp = send_http_raw(
            proxy_addr,
            format!(
                "CONNECT {priv_host}:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 ") && resp.contains("egress_private_address"),
            "expected 403 egress_private_address for `{priv_host}`, got: {resp}"
        );
    }

    // [::ffff:10.0.4.20] matches 10.0.4.20 grant (passes policy; fails connect to unreachable or
    // via SOCKS5 [::ffff:127.0.0.1] matching 127.0.0.1).
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let mapped_v4: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
    let rep = socks5_connect(
        &mut s,
        proxy.password(),
        0x04,
        &mapped_v4.octets(),
        echo_port,
    )
    .await;
    assert_eq!(
        rep, 0x00,
        "SOCKS5 [::ffff:127.0.0.1] should match 127.0.0.1"
    );

    // SOCKS5 wrong password -> [0x01, 0x01] and closed
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let auth_rep = socks5_handshake(&mut s, "axp", "wrong-password").await;
    assert_eq!(auth_rep, 0x01);
    let mut eof = [0u8; 8];
    assert_eq!(s.read(&mut eof).await.unwrap_or(0), 0);

    // SOCKS4 -> closed immediately
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0])
        .await
        .unwrap();
    assert_eq!(s.read(&mut eof).await.unwrap_or(0), 0);

    // SOCKS5 BIND (0x02) and UDP ASSOCIATE (0x03) -> reply 0x07
    for cmd in [0x02u8, 0x03u8] {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        assert_eq!(
            socks5_handshake(&mut s, "axp", proxy.password()).await,
            0x00
        );
        s.write_all(&[0x05, cmd, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep_buf = [0u8; 10];
        s.read_exact(&mut rep_buf).await.unwrap();
        assert_eq!(rep_buf[1], 0x07, "cmd {cmd:#x} must reply 0x07");
    }

    proxy.shutdown().await;
    echo_task.abort();
    http_task.abort();
}

// ── 3. HTTP framing, TLS ClientHello SNI, and server-first SSH ─────────────────

#[tokio::test]
async fn rfc0005_03_framing_and_tls_sni_and_server_first() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let echo_port = echo_addr.port();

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

    let policy = EgressPolicy {
        egress_private_hosts: vec![
            NetConnectTarget::parse("tls.example").unwrap(),
            NetConnectTarget::parse("ssh.example").unwrap(),
        ],
        egress_request_timeout_ms: 80,
        ..EgressPolicy::default()
    };
    let resolver = TrackingDns::fixed(vec![
        ("tls.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("ssh.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ]);

    let (proxy, proxy_addr, sessions, sid) =
        spawn_proxy(vec!["tls.example", "ssh.example"], policy, resolver).await;
    let auth = basic_auth(proxy.password());

    // Malformed HTTP heads -> 400
    let huge_header = "X-Pad: ".to_owned() + &"a".repeat(16 * 1024) + "\r\n";
    let bad_requests: Vec<String> = vec![
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: tls.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: tls.example\r\nHost: tls.example\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: other.example\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        format!(
            "CONNECT tls.example:{echo_port} HTTP/1.1\r\nContent-Length: 5\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: tls.example\r\n{huge_header}Proxy-Authorization: {auth}\r\n\r\n"
        ),
        "GET http://tls.example/ HTTP/1.1\nHost: tls.example\r\n\r\n".to_owned(),
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: tls.example\r\n obs-fold: 1\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        format!(
            "GET http://tls.example/ HTTP/1.1\r\nHost: tls.example\r\nTransfer-Encoding: gzip\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
        "GET http://tls.example/ HTTP/2.0\r\nHost: tls.example\r\n\r\n".to_owned(),
    ];

    for bad in bad_requests {
        let resp = send_http_raw(proxy_addr, bad.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "expected 400 for malformed request, got: {resp}"
        );
    }

    // TLS ClientHello absent SNI passes through to echo server
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(
        socks5_connect(&mut c, proxy.password(), 0x03, b"tls.example", echo_port).await,
        0x00
    );
    let no_sni = build_tls_client_hello_records(None, false);
    c.write_all(&no_sni).await.unwrap();
    let mut echoed = vec![0u8; no_sni.len()];
    c.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, no_sni);
    drop(c);

    // TLS ClientHello with matching SNI split across 2 TLS records and 3 TCP segments passes
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(
        socks5_connect(&mut c, proxy.password(), 0x03, b"tls.example", echo_port).await,
        0x00
    );
    let matching = build_tls_client_hello_records(Some("TLS.EXAMPLE."), true);
    let seg1 = matching.len() / 3;
    let seg2 = (matching.len() * 2) / 3;
    c.write_all(&matching[..seg1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    c.write_all(&matching[seg1..seg2]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    c.write_all(&matching[seg2..]).await.unwrap();
    let mut echoed = vec![0u8; matching.len()];
    c.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, matching);
    drop(c);

    // TLS ClientHello SNI mismatch closes tunnel with egress_tls_name_mismatch
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(
        socks5_connect(&mut c, proxy.password(), 0x03, b"tls.example", echo_port).await,
        0x00
    );
    let mismatch = build_tls_client_hello_records(Some("evil.example"), false);
    c.write_all(&mismatch).await.unwrap();
    let mut eof = [0u8; 8];
    assert_eq!(c.read(&mut eof).await.unwrap_or(0), 0);

    // 0x16 + garbage closes tunnel with egress_tls_invalid
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(
        socks5_connect(&mut c, proxy.password(), 0x03, b"tls.example", echo_port).await,
        0x00
    );
    c.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0xff, 0xff, 0xff, 0xff, 0xff])
        .await
        .unwrap();
    assert_eq!(c.read(&mut eof).await.unwrap_or(0), 0);

    // Server-first SSH banner relays cleanly past egress_request_timeout_ms (80ms)
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(
        socks5_connect(&mut c, proxy.password(), 0x03, b"ssh.example", ssh_port).await,
        0x00
    );
    let mut banner = [0u8; 14];
    c.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-Test\r\n");
    tokio::time::sleep(Duration::from_millis(120)).await;
    c.write_all(b"SSH-2.0-Client\r\n").await.unwrap();
    let mut ok = [0u8; 2];
    c.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"OK");
    ssh_task.await.unwrap();
    drop(c);

    proxy.shutdown().await;
    echo_task.abort();

    let session = sessions.get(&sid).unwrap();
    let guard = session.read().unwrap();
    let events = guard.audit_events();
    let reasons: Vec<&str> = events
        .iter()
        .filter_map(|e| match &e.kind {
            AuditEventKind::EgressDenied { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert!(reasons.contains(&"egress_tls_name_mismatch"));
    assert!(reasons.contains(&"egress_tls_invalid"));
}

// ── 4. Limits, audit dedup, >64 truncation, and max_egress_audit_events ───────

#[tokio::test]
async fn rfc0005_04_limits_audit_dedup_truncation_and_session_cap() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let echo_port = echo_addr.port();

    // A. Per-tree max_egress_connections = 1, max_egress_handshakes = 1, idle timeout = 60ms
    let policy_a = EgressPolicy {
        max_egress_connections: 1,
        max_egress_handshakes: 1,
        egress_idle_timeout_ms: 60,
        ..EgressPolicy::default()
    };
    let (proxy_a, addr_a, _, _) =
        spawn_proxy(vec!["127.0.0.1"], policy_a, TrackingDns::fixed(vec![])).await;
    let auth_a = basic_auth(proxy_a.password());

    // Handshake limit = 1: stalled client blocks 2nd at accept
    let mut stalled = TcpStream::connect(addr_a).await.unwrap();
    stalled.write_all(b"CONNECT ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut rejected = TcpStream::connect(addr_a).await.unwrap();
    let mut eof = [0u8; 8];
    assert_eq!(rejected.read(&mut eof).await.unwrap_or(0), 0);
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Per-tree connection limit = 1: 1st active tunnel succeeds, 2nd gets 429 egress_limit
    let mut open_tunnel = TcpStream::connect(addr_a).await.unwrap();
    open_tunnel
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_a}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = open_tunnel.read(&mut head).await.unwrap();
    assert!(
        std::str::from_utf8(&head[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200 ")
    );

    let over_conn = send_http_raw(
        addr_a,
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_a}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(over_conn.starts_with("HTTP/1.1 429 "));
    assert!(over_conn.contains("egress_limit"));

    // Idle timeout = 60ms closes idle open_tunnel
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(open_tunnel.read(&mut eof).await.unwrap_or(0), 0);
    proxy_a.shutdown().await;

    // B. Per-session & total connection limits + rate limit
    let policy_b = EgressPolicy {
        max_egress_connections: 20,
        max_egress_connections_per_session: 2,
        max_egress_connections_total: 16,
        egress_connect_rate_per_second: 100,
        ..EgressPolicy::default()
    };
    let sessions_b = SessionStore::new();
    let sid_b1 = open_test_session_with_id(&sessions_b, "s_b1");
    let runtime_b = EgressRuntimeState::with_soft_nofile(&policy_b, None);
    let (p_b1, addr_b1) = spawn_proxy_with(
        vec!["127.0.0.1"],
        policy_b.clone(),
        runtime_b.clone(),
        TrackingDns::fixed(vec![]),
        sessions_b.clone(),
        sid_b1.clone(),
    )
    .await;
    let (p_b2, addr_b2) = spawn_proxy_with(
        vec!["127.0.0.1"],
        policy_b.clone(),
        runtime_b.clone(),
        TrackingDns::fixed(vec![]),
        sessions_b.clone(),
        sid_b1,
    )
    .await;
    let auth_b1 = basic_auth(p_b1.password());
    let auth_b2 = basic_auth(p_b2.password());

    let mut held = Vec::new();
    for (addr, auth) in [(addr_b1, &auth_b1), (addr_b2, &auth_b2)] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut h = [0u8; 64];
        let _ = c.read(&mut h).await.unwrap();
        held.push(c);
    }
    let over_sess = send_http_raw(
        addr_b2,
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_b2}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(over_sess.starts_with("HTTP/1.1 429 "));
    assert!(over_sess.contains("egress_limit"));
    held.clear();
    p_b1.shutdown().await;
    p_b2.shutdown().await;

    // Total connection cap = 16 across sessions
    let policy_tot = EgressPolicy {
        max_egress_connections: 20,
        max_egress_connections_per_session: 20,
        max_egress_connections_total: 16,
        egress_connect_rate_per_second: 100,
        ..EgressPolicy::default()
    };
    let sessions_tot = SessionStore::new();
    let sid_t1 = open_test_session_with_id(&sessions_tot, "s_t1");
    let sid_t2 = open_test_session_with_id(&sessions_tot, "s_t2");
    let rt_tot = EgressRuntimeState::with_soft_nofile(&policy_tot, None);
    let (p_t1, addr_t1) = spawn_proxy_with(
        vec!["127.0.0.1"],
        policy_tot.clone(),
        rt_tot.clone(),
        TrackingDns::fixed(vec![]),
        sessions_tot.clone(),
        sid_t1,
    )
    .await;
    let (p_t2, addr_t2) = spawn_proxy_with(
        vec!["127.0.0.1"],
        policy_tot,
        rt_tot,
        TrackingDns::fixed(vec![]),
        sessions_tot,
        sid_t2,
    )
    .await;
    let auth_t1 = basic_auth(p_t1.password());
    let auth_t2 = basic_auth(p_t2.password());
    let mut tot_held = Vec::with_capacity(16);
    for _ in 0..16 {
        let mut c = TcpStream::connect(addr_t1).await.unwrap();
        c.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_t1}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut h = [0u8; 64];
        let _ = c.read(&mut h).await.unwrap();
        tot_held.push(c);
    }
    let over_tot = send_http_raw(
        addr_t2,
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_t2}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(
        over_tot.is_empty(),
        "over max_egress_connections_total must close silently at accept, got: {over_tot}"
    );
    tot_held.clear();
    p_t1.shutdown().await;
    p_t2.shutdown().await;

    // C. Lookup limit + rate limit
    let policy_c = EgressPolicy {
        max_egress_lookups: 1,
        max_egress_lookups_total: 1,
        egress_resolve_timeout_ms: 35,
        egress_connect_rate_per_second: 2,
        ..EgressPolicy::default()
    };
    let slow_dns = TrackingDns::with_delay(vec![], Duration::from_millis(200));
    let (p_c, addr_c, _, _) = spawn_proxy(vec!["slow.example"], policy_c, slow_dns).await;
    let auth_c = basic_auth(p_c.password());

    let r1 = send_http_raw(
        addr_c,
        format!("CONNECT slow.example:443 HTTP/1.1\r\nProxy-Authorization: {auth_c}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 502 "));

    let r2 = send_http_raw(
        addr_c,
        format!("CONNECT slow.example:443 HTTP/1.1\r\nProxy-Authorization: {auth_c}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 429 "));
    assert!(r2.contains("egress_limit"));

    p_c.shutdown().await;

    // C2. Connect rate limit: burst of 2 succeeds, 3rd rapid granted request gets 429 egress_limit
    let policy_rate = EgressPolicy {
        egress_connect_rate_per_second: 2,
        ..EgressPolicy::default()
    };
    let (p_rate, addr_rate, _, _) =
        spawn_proxy(vec!["127.0.0.1"], policy_rate, TrackingDns::fixed(vec![])).await;
    let auth_rate = basic_auth(p_rate.password());
    for i in 0..2 {
        let mut c = TcpStream::connect(addr_rate).await.unwrap();
        c.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_rate}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut h = [0u8; 64];
        let n = c.read(&mut h).await.unwrap();
        assert!(
            std::str::from_utf8(&h[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 "),
            "rate burst request {i} should succeed"
        );
    }
    let over_rate = send_http_raw(
        addr_rate,
        format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth_rate}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        over_rate.starts_with("HTTP/1.1 429 ") && over_rate.contains("egress_limit"),
        "3rd rapid granted request must hit rate limit, got: {over_rate}"
    );
    p_rate.shutdown().await;

    // D. Denial dedup (10 identical -> 1 EgressDenied, summary denied: 10) + >64 destinations -> truncated: true
    let (p_d, addr_d, sessions_d, sid_d) = spawn_proxy(
        vec![],
        EgressPolicy {
            egress_connect_rate_per_second: 500,
            ..EgressPolicy::default()
        },
        TrackingDns::fixed(vec![]),
    )
    .await;
    let auth_d = basic_auth(p_d.password());

    for _ in 0..10 {
        let resp = send_http_raw(
            addr_d,
            format!("CONNECT dup.example:443 HTTP/1.1\r\nProxy-Authorization: {auth_d}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 "));
    }
    for i in 0..70u16 {
        let _ = send_http_raw(
            addr_d,
            format!("CONNECT d{i}.example:443 HTTP/1.1\r\nProxy-Authorization: {auth_d}\r\n\r\n")
                .as_bytes(),
        )
        .await;
    }
    p_d.shutdown().await;

    let sess_d = sessions_d.get(&sid_d).unwrap();
    let guard_d = sess_d.read().unwrap();
    let dup_denied_count = guard_d
        .audit_events()
        .iter()
        .filter(|e| {
            matches!(
                &e.kind,
                AuditEventKind::EgressDenied { host, .. } if host == "dup.example"
            )
        })
        .count();
    assert_eq!(dup_denied_count, 1);

    let events_d = guard_d.audit_events();
    let summary = events_d.back().unwrap();
    match &summary.kind {
        AuditEventKind::EgressSummary {
            destinations,
            truncated,
            ..
        } => {
            assert_eq!(destinations.len(), 64);
            assert!(*truncated);
            let dup = destinations
                .iter()
                .find(|d| d.host == "dup.example")
                .unwrap();
            assert_eq!(dup.denied, 10);
        }
        other => panic!("expected EgressSummary, got {other:?}"),
    }

    // E. max_egress_audit_events -> single EgressAuditTruncated while lifecycle events stay recorded
    let sessions_e = SessionStore::new();
    let sid_e = open_test_session_with_id(&sessions_e, "s_audit_cap");
    {
        let sess_h = sessions_e.get(&sid_e).unwrap();
        let s = sess_h.read().unwrap();
        s.set_max_egress_audit_events(2);
        for i in 0..5 {
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: None,
                channel_id: None,
                host: format!("h{i}.example"),
                port: 443,
                reason: "egress_not_granted".into(),
            });
        }
        s.record_audit(AuditEventKind::SessionClosed);
    }
    let sess_h = sessions_e.get(&sid_e).unwrap();
    let s = sess_h.read().unwrap();
    let trunc_count = s
        .audit_events()
        .iter()
        .filter(|e| matches!(e.kind, AuditEventKind::EgressAuditTruncated))
        .count();
    assert_eq!(trunc_count, 1);
    assert!(
        s.audit_events()
            .iter()
            .any(|e| matches!(e.kind, AuditEventKind::SessionClosed)),
        "lifecycle events must still be recorded after egress audit truncation"
    );

    echo_task.abort();
}

// ── 5. Spawn paths, env attenuation, and audit ordering (Linux KernelLsm) ─────

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rfc0005_05_spawn_paths_env_attenuation_and_audit_ordering() {
    let policy = EgressPolicy {
        egress_private_hosts: vec![
            NetConnectTarget::parse("a.example").unwrap(),
            NetConnectTarget::parse("b.example").unwrap(),
        ],
        ..EgressPolicy::default()
    };
    let resolver = TrackingDns::fixed(vec![
        ("a.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("b.example", IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ]);
    let egress_state = Arc::new(EgressRuntimeState::new(&policy).with_resolver(resolver));
    let runtime = AxpRuntime::new()
        .with_egress_policy(policy)
        .with_egress_state(egress_state);

    if runtime
        .egress_availability(EnforcementTier::KernelLsm)
        .await
        != EgressAvailability::Available
    {
        if std::env::var("AXP_LINUX_SANDBOX_REQUIRED").ok().as_deref() == Some("1") {
            panic!("rfc0005_05: egress backend unavailable with AXP_LINUX_SANDBOX_REQUIRED=1");
        }
        eprintln!("SKIP rfc0005_05: egress backend unavailable on this host");
        return;
    }

    let srv =
        TestHttpServer::start(runtime, ServerPolicy::default().with_allow_dev_none(true)).await;
    let ws = srv.workspace_path();

    // Open sandboxed 0.2.0 session with a.example:443 and b.example:443
    let open_resp = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lsm",
                "resources": [{ "kind": "workspace", "id": ws }],
                "profiles": {
                    "axp.core": ["0.2"],
                    "axp.execution": ["0.2"],
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                },
                "capabilities": [
                    "fs.read($workspace)",
                    "fs.write($workspace)",
                    "proc.spawn",
                    "channel.open(terminal)",
                    "channel.control(terminal)",
                    "net.connect(a.example:443)",
                    "net.connect(b.example:443)"
                ],
            }),
        )
        .await;
    assert!(
        open_resp.get("error").is_none(),
        "session.open: {open_resp}"
    );
    let sid = open_resp["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let tok = open_resp["result"]["cap_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Terminal channel.open drops user-supplied HTTPS_PROXY & no_proxy and sets host proxy values.
    let ch_resp = srv
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": {
                    "argv": ["/bin/sh", "-c", "env > ch_env.txt; sleep 0.3"],
                    "env": {
                        "HTTPS_PROXY": "http://attacker.invalid:9999",
                        "no_proxy": "*"
                    }
                }
            }),
        )
        .await;
    assert!(ch_resp.get("error").is_none(), "channel.open: {ch_resp}");

    // Job with net.connect attenuation (only a.example:443, dropping b.example:443):
    // checks all 8 proxy env vars, /etc/resolv.conf unreadable, /etc/ssl readable (if present),
    // and direct-connect to 192.0.2.1:9 + proxy denial for blocked.example:443 (if python3 present).
    let has_python3 = std::path::Path::new("/usr/bin/python3").exists();
    let has_etc_ssl = std::path::Path::new("/etc/ssl").exists();
    let job_script = r#"
set +e
env > job_env.txt
cat /etc/resolv.conf >/dev/null 2>&1
echo "RESOLV=$?" > checks.txt
ls /etc/ssl >/dev/null 2>&1
echo "SSL=$?" >> checks.txt
if [ -x /usr/bin/python3 ]; then
  /usr/bin/python3 -c "
import os, socket, urllib.parse, base64
try:
    s = socket.socket()
    s.settimeout(1)
    s.connect(('192.0.2.1', 9))
    direct = 'ok'
except Exception as e:
    direct = type(e).__name__
u = urllib.parse.urlparse(os.environ['HTTP_PROXY'])
p = socket.create_connection((u.hostname, u.port), timeout=2)
auth = base64.b64encode(f'{u.username}:{u.password}'.encode()).decode()
p.sendall(f'CONNECT b.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode())
resp = p.recv(256).decode(errors='replace').splitlines()[0]
p.close()
with open('py_checks.txt', 'w') as f:
    f.write(f'DIRECT={direct}\nPROXY={resp}\n')
"
fi
"#;
    let job_resp = srv
        .rpc(
            "job.start",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": job_script,
                "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn", "net.connect(a.example:443)"],
            }),
        )
        .await;
    assert!(job_resp.get("error").is_none(), "job.start: {job_resp}");
    let jid = job_resp["result"]["job_id"].as_str().unwrap().to_owned();

    srv.wait_job_terminal(&sid, &tok, &jid).await;

    let job_env = std::fs::read_to_string(srv.workspace.path().join("job_env.txt"))
        .expect("read job_env.txt");
    for key in [
        "HTTP_PROXY=http://axp:",
        "http_proxy=http://axp:",
        "HTTPS_PROXY=http://axp:",
        "https_proxy=http://axp:",
        "ALL_PROXY=socks5h://axp:",
        "all_proxy=socks5h://axp:",
        "NO_PROXY=\n",
        "no_proxy=\n",
    ] {
        assert!(job_env.contains(key), "job env missing `{key}`:\n{job_env}");
    }

    let checks =
        std::fs::read_to_string(srv.workspace.path().join("checks.txt")).expect("read checks.txt");
    assert!(
        !checks.contains("RESOLV=0"),
        "/etc/resolv.conf must not be readable: {checks}"
    );
    if has_etc_ssl {
        assert!(
            checks.contains("SSL=0"),
            "/etc/ssl must remain readable: {checks}"
        );
    }

    if has_python3 {
        let py_checks = std::fs::read_to_string(srv.workspace.path().join("py_checks.txt"))
            .expect("read py_checks.txt");
        assert!(
            !py_checks.contains("DIRECT=ok"),
            "direct connect to 192.0.2.1:9 must be blocked: {py_checks}"
        );
        assert!(
            py_checks.contains("PROXY=HTTP/1.1 403"),
            "attenuated job must deny b.example:443 with 403: {py_checks}"
        );
    }

    // Verify terminal channel env dropped user HTTPS_PROXY and no_proxy
    wait_for_file(&srv.workspace.path().join("ch_env.txt")).await;
    let ch_env =
        std::fs::read_to_string(srv.workspace.path().join("ch_env.txt")).expect("read ch_env.txt");
    assert!(!ch_env.contains("attacker.invalid"));
    assert!(ch_env.contains("HTTPS_PROXY=http://axp:"));
    assert!(ch_env.contains("no_proxy=\n"));

    // The job's EgressSummary lands after the job ends. Wait for it, then check its order.
    if has_python3 {
        let is_summary = |e: &Value| e["event"] == "egress_summary" && e["job_id"] == jid;
        let events = srv
            .wait_audit(&sid, &tok, |events| events.iter().any(is_summary))
            .await;
        let denied_idx = events
            .iter()
            .position(|e| e["event"] == "egress_denied" && e["job_id"] == jid)
            .expect("egress_denied event");
        let summary_idx = events
            .iter()
            .position(|e| e["event"] == "egress_summary" && e["job_id"] == jid)
            .expect("egress_summary event");
        assert!(denied_idx < summary_idx);
    }

    // Misspelled program on a proxied tree must NOT be reported as egress_setup_failed / grant_unenforced.
    let bad_ch = srv
        .rpc(
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": {
                    "argv": ["/nonexistent-axp-binary-rfc0005"],
                    "cols": 80,
                    "rows": 24,
                },
            }),
        )
        .await;
    assert!(bad_ch.get("error").is_some(), "expected error: {bad_ch}");
    let bad_kind = bad_ch["error"]["data"]["kind"].as_str().unwrap_or("");
    let bad_msg = bad_ch["error"]["message"].as_str().unwrap_or("");
    assert_eq!(
        bad_kind, "internal",
        "misspelled program on proxied terminal must report internal spawn error, not forbidden/grant_unenforced: {bad_ch}"
    );
    assert!(
        bad_msg.contains("No such file") || bad_msg.contains("os error 2"),
        "misspelled program error must preserve ENOENT spawn message: {bad_ch}"
    );

    // dev-none job with net.connect receives NO proxy env vars
    let dev_open = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws }],
                "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn", "net.connect(example.com)"],
            }),
        )
        .await;
    let dev_sid = dev_open["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let dev_tok = dev_open["result"]["cap_token"].as_str().unwrap().to_owned();
    let dev_job = srv
        .rpc(
            "job.start",
            json!({
                "session_id": dev_sid,
                "cap_token": dev_tok,
                "kind": "command",
                "command": "env > dev_env.txt",
            }),
        )
        .await;
    let dev_jid = dev_job["result"]["job_id"].as_str().unwrap().to_owned();
    srv.wait_job_terminal(&dev_sid, &dev_tok, &dev_jid).await;
    let dev_env = std::fs::read_to_string(srv.workspace.path().join("dev_env.txt"))
        .expect("read dev_env.txt");
    assert!(!dev_env.contains("HTTP_PROXY=http://axp:"));
    assert!(!dev_env.contains("ALL_PROXY=socks5h://axp:"));

    // 0.1.0 sandboxed session with net.connect receives proxy env vars
    let v01_open = srv
        .rpc(
            "session.open",
            json!({
                "protocol_version": "0.1.0",
                "sandbox_tier": "kernel-lsm",
                "workspace": ws,
                "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn", "net.connect(a.example:443)"],
            }),
        )
        .await;
    assert!(v01_open.get("error").is_none(), "0.1.0 open: {v01_open}");
    let v01_sid = v01_open["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v01_tok = v01_open["result"]["cap_token"].as_str().unwrap().to_owned();
    let v01_job = srv
        .rpc(
            "job.start",
            json!({
                "session_id": v01_sid,
                "cap_token": v01_tok,
                "kind": "command",
                "command": "env > v01_env.txt",
            }),
        )
        .await;
    let v01_jid = v01_job["result"]["job_id"].as_str().unwrap().to_owned();
    srv.wait_job_terminal(&v01_sid, &v01_tok, &v01_jid).await;
    let v01_env = std::fs::read_to_string(srv.workspace.path().join("v01_env.txt"))
        .expect("read v01_env.txt");
    assert!(v01_env.contains("HTTP_PROXY=http://axp:"));

    // Closing a session with a running proxied tree emits EgressDenied -> EgressSummary -> SessionClosed
    if has_python3 {
        let close_open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "sandbox_tier": "kernel-lsm",
                    "resources": [{ "kind": "workspace", "id": ws }],
                    "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn", "net.connect(a.example:443)"],
                }),
            )
            .await;
        let c_sid = close_open["result"]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let c_tok = close_open["result"]["cap_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let close_script = r#"
/usr/bin/python3 -c "
import os, socket, urllib.parse, base64, time
u = urllib.parse.urlparse(os.environ['HTTP_PROXY'])
p = socket.create_connection((u.hostname, u.port), timeout=2)
auth = base64.b64encode(f'{u.username}:{u.password}'.encode()).decode()
p.sendall(f'CONNECT blocked.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode())
p.recv(256)
p.close()
with open('ready.txt', 'w') as f: f.write('1')
time.sleep(30)
"
"#;
        let _ = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": c_sid,
                    "cap_token": c_tok,
                    "kind": "command",
                    "command": close_script,
                }),
            )
            .await;
        wait_for_file(&srv.workspace.path().join("ready.txt")).await;
        let sess_handle = srv
            .runtime
            .sessions()
            .get(&SessionId(c_sid.clone()))
            .expect("live session handle");
        let close_resp = srv
            .rpc(
                "session.close",
                json!({"session_id": c_sid, "cap_token": c_tok}),
            )
            .await;
        assert!(
            close_resp.get("error").is_none(),
            "session.close: {close_resp}"
        );

        let guard = sess_handle.read().unwrap();
        let events = guard.audit_events();
        let denied_i = events
            .iter()
            .position(|e| matches!(e.kind, AuditEventKind::EgressDenied { .. }))
            .expect("EgressDenied");
        let summary_i = events
            .iter()
            .position(|e| matches!(e.kind, AuditEventKind::EgressSummary { .. }))
            .expect("EgressSummary");
        let closed_i = events
            .iter()
            .position(|e| matches!(e.kind, AuditEventKind::SessionClosed))
            .expect("SessionClosed");
        assert!(denied_i < summary_i && summary_i < closed_i);
    }
}

// ── 6. Proxy crash / abrupt drop closes active tunnels and refuses new ones ───

#[tokio::test]
async fn rfc0005_06_proxy_crash_closes_active_tunnel_and_refuses_new_connections() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let echo_port = echo_addr.port();

    let (proxy, proxy_addr, _sessions, _sid) = spawn_proxy(
        vec!["127.0.0.1"],
        EgressPolicy::default(),
        TrackingDns::fixed(vec![]),
    )
    .await;
    let auth = basic_auth(proxy.password());

    // Open an HTTP CONNECT tunnel and verify traffic flows.
    let mut tunnel = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let connect_req =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n");
    tunnel
        .write_all(connect_req.as_bytes())
        .await
        .expect("write CONNECT");
    let mut header_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut header_buf))
        .await
        .expect("CONNECT response timed out")
        .expect("read CONNECT response");
    let resp = String::from_utf8_lossy(&header_buf[..n]);
    assert!(
        resp.starts_with("HTTP/1.1 200 "),
        "expected 200 Connection Established, got: {resp}"
    );

    tunnel.write_all(b"ping").await.expect("write ping");
    let mut echo_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), tunnel.read_exact(&mut echo_buf))
        .await
        .expect("echo timed out")
        .expect("read echo");
    assert_eq!(&echo_buf, b"ping");

    // Simulate proxy crash/loss without graceful shutdown().
    drop(proxy);

    // Active tunnel must close promptly (EOF or error within 2s, no hang).
    let mut after_drop = [0u8; 64];
    let read_res = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut after_drop))
        .await
        .expect("active tunnel did not close within 2s after proxy drop");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or error on active tunnel after proxy drop, got: {read_res:?}"
    );

    // New connections must either fail to connect or close immediately on CONNECT.
    let connect_outcome = tokio::time::timeout(Duration::from_secs(2), async {
        match TcpStream::connect(proxy_addr).await {
            Err(_) => true,
            Ok(mut stream) => {
                if stream.write_all(connect_req.as_bytes()).await.is_err() {
                    return true;
                }
                let mut buf = [0u8; 256];
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => true,
                    Ok(m) => {
                        let s = String::from_utf8_lossy(&buf[..m]);
                        !s.starts_with("HTTP/1.1 200 ")
                    }
                }
            }
        }
    })
    .await
    .expect("new connection probe timed out after proxy drop");
    assert!(
        connect_outcome,
        "new connection after proxy drop must not establish a tunnel"
    );

    echo_task.abort();
}
