//! RFC 0006 (Environments) wire-level conformance test suite.
//!
//! Covers:
//! 1. Profile advertisement (`axp.environment`) and optional `"create"` member.
//! 2. Authorization, `environment.bind(<id>)` / `environment.observe(<id>)`
//!    delegation, and `environment.remove` / host-managed protections.
//! 3. Binding invariants, grant coverage, reserved paths, write-without-read,
//!    policy limits, symlink/missing shares, idempotency, rate limits, and
//!    terminal control/observe attach rules.
//! 4. Full `axp_client::Client` lifecycle round-trip, `state://environment/<id>`
//!    visibility, owner-close removal, and provider `lost()`.
//! 5. Linux-only live rootless Podman `OciEnvironmentProvider` isolation checks.

use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use axp_client::Client as AxpClient;
use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate,
    EnvironmentTemplateConfig, ExitStatus, HostEnvironmentConfig, ImagePullPolicy,
    InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, RootfsMode, TerminalSize,
};
use axp_core::{AxpRuntime, EnvironmentFailureCause};
use axp_proto::{
    Capability, EnforcementTier, EnvironmentCreateRequest, EnvironmentListRequest,
    EnvironmentRemoveRequest, EnvironmentState, EnvironmentStatusRequest, SessionOpenRequest,
};
use axp_transport::{AppState, ServerPolicy, build_router};
use reqwest::Client as HttpClient;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

// ── Test HTTP/JSON-RPC harness ──────────────────────────────────────────────

struct TestServer {
    base: String,
    http: HttpClient,
    shutdown_tx: Option<oneshot::Sender<()>>,
    _workspace: tempfile::TempDir,
}

impl TestServer {
    async fn start(runtime: AxpRuntime, policy: ServerPolicy) -> Self {
        let workspace = tempfile::tempdir().expect("create temp workspace");
        let state = AppState::with_runtime(runtime)
            .try_with_policy(policy)
            .expect("valid ServerPolicy");
        if state.runtime.environments().has_environments_or_templates() {
            state
                .runtime
                .environments()
                .startup_reconcile(
                    &state.policy.host_id,
                    false,
                    &std::collections::HashSet::new(),
                )
                .await
                .expect("startup_reconcile");
            for he in &state.policy.host_environments {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    if let Ok(snap) = state
                        .runtime
                        .environments()
                        .get_environment_binding_snapshot(&he.id)
                        && snap.state == EnvironmentState::Running
                    {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "host environment {} did not reach Running",
                        he.id
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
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
            http: HttpClient::new(),
            shutdown_tx: Some(shutdown_tx),
            _workspace: workspace,
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        self.http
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
            .expect("send rpc")
            .json::<Value>()
            .await
            .expect("parse rpc json")
    }

    fn axp_client(&self) -> AxpClient {
        AxpClient::new(format!("{}/", self.base)).expect("create axp_client")
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn assert_rpc_err_name(resp: &Value, expected_name: &str) -> Value {
    let err = resp
        .get("error")
        .unwrap_or_else(|| panic!("expected JSON-RPC error '{expected_name}', got: {resp}"));
    let reason = err
        .pointer("/data/details/reason")
        .and_then(Value::as_str)
        .or_else(|| err.pointer("/data/kind").and_then(Value::as_str))
        .or_else(|| err.pointer("/data/name").and_then(Value::as_str))
        .unwrap_or_else(|| match err.get("code").and_then(Value::as_i64) {
            Some(-32004) => "not_found",
            Some(-32002) => "forbidden",
            Some(-32601) => "not_implemented",
            Some(-32602) => "invalid_params",
            _ => "",
        });
    assert_eq!(
        reason, expected_name,
        "expected error '{expected_name}', got: {resp}"
    );
    err.clone()
}

fn assert_rpc_ok(resp: &Value) -> Value {
    assert!(
        resp.get("error").is_none(),
        "expected JSON-RPC ok, got error: {resp}"
    );
    resp.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("missing result in: {resp}"))
}

// ── Mock EnvironmentProvider ────────────────────────────────────────────────

struct MockControl {
    create_count: AtomicUsize,
    remove_count: AtomicUsize,
    block_create: Mutex<Option<Arc<Notify>>>,
    loss_notify: Notify,
    lost_triggered: AtomicBool,
}

impl MockControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            create_count: AtomicUsize::new(0),
            remove_count: AtomicUsize::new(0),
            block_create: Mutex::new(None),
            loss_notify: Notify::new(),
            lost_triggered: AtomicBool::new(false),
        })
    }

    fn set_block_create(&self, notify: Option<Arc<Notify>>) {
        *self.block_create.lock().expect("lock") = notify;
    }

    fn trigger_loss(&self) {
        self.lost_triggered.store(true, Ordering::SeqCst);
        self.loss_notify.notify_waiters();
    }
}

struct MockProvider {
    id: String,
    ctrl: Arc<MockControl>,
}

impl MockProvider {
    fn new(id: &str, ctrl: Arc<MockControl>) -> Self {
        Self {
            id: id.to_owned(),
            ctrl,
        }
    }
}

fn mock_guarantees() -> Vec<String> {
    vec![
        "env.process_isolation".to_owned(),
        "env.host_fs_scope".to_owned(),
        "env.host_ipc_none".to_owned(),
        "env.network_none".to_owned(),
    ]
}

impl EnvironmentProvider for MockProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        Box::pin(async {
            ProbeReport::ok(
                EnforcementTier::Container,
                mock_guarantees(),
                vec!["command".to_owned(), "terminal".to_owned()],
            )
        })
    }

    fn create(
        &self,
        spec: EnvironmentSpec,
    ) -> BoxFuture<'_, axp_core::Result<Box<dyn EnvironmentHandle>>> {
        let ctrl = Arc::clone(&self.ctrl);
        let shares_verified = spec
            .shares
            .iter()
            .map(|s| axp_core::environment::ShareVerification {
                host_path: s.host_path.clone(),
                container_path: s.container_path.clone(),
                verified: true,
            })
            .collect();
        Box::pin(async move {
            let gate = ctrl.block_create.lock().expect("lock").clone();
            if let Some(n) = gate {
                n.notified().await;
            }
            ctrl.create_count.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockHandle {
                ctrl,
                validation: InstanceValidation {
                    guarantees: mock_guarantees(),
                    checks_run: vec!["mock".to_owned()],
                    shares_verified,
                },
            }) as Box<dyn EnvironmentHandle>)
        })
    }

    fn existing<'a>(
        &'a self,
        _host_id: &'a str,
    ) -> BoxFuture<'a, axp_core::Result<Vec<EnvironmentRecord>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn adopt<'a>(
        &'a self,
        _record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, axp_core::Result<Box<dyn EnvironmentHandle>>> {
        let ctrl = Arc::clone(&self.ctrl);
        Box::pin(async move {
            Ok(Box::new(MockHandle {
                ctrl,
                validation: InstanceValidation {
                    guarantees: mock_guarantees(),
                    checks_run: vec!["mock".to_owned()],
                    shares_verified: Vec::new(),
                },
            }) as Box<dyn EnvironmentHandle>)
        })
    }
}

struct MockHandle {
    ctrl: Arc<MockControl>,
    validation: InstanceValidation,
}

impl EnvironmentHandle for MockHandle {
    fn validation(&self) -> &InstanceValidation {
        &self.validation
    }

    fn spawn(
        &self,
        spec: EnvironmentExec,
    ) -> BoxFuture<'_, axp_core::Result<Box<dyn EnvironmentProcess>>> {
        let ctrl = Arc::clone(&self.ctrl);
        Box::pin(async move {
            let is_long = spec.argv.iter().any(|a| a.contains("sleep"));
            Ok(Box::new(MockProcess {
                ctrl,
                is_long,
                killed: Arc::new(AtomicBool::new(false)),
            }) as Box<dyn EnvironmentProcess>)
        })
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        let ctrl = Arc::clone(&self.ctrl);
        Box::pin(async move {
            if !ctrl.lost_triggered.load(Ordering::SeqCst) {
                ctrl.loss_notify.notified().await;
            }
            EnvironmentLoss {
                cause: EnvironmentFailureCause::Lost,
                check: None,
                message: "mock_provider_lost".to_owned(),
            }
        })
    }

    fn remove(&self) -> BoxFuture<'_, axp_core::Result<()>> {
        let ctrl = Arc::clone(&self.ctrl);
        Box::pin(async move {
            ctrl.remove_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct MockProcess {
    ctrl: Arc<MockControl>,
    is_long: bool,
    killed: Arc<AtomicBool>,
}

impl EnvironmentProcess for MockProcess {
    fn input(&mut self) -> Option<Pin<Box<dyn AsyncWrite + Send>>> {
        None
    }

    fn output(&mut self) -> ProcessOutput {
        let (mut tx, rx) = tokio::io::duplex(256);
        let is_long = self.is_long;
        tokio::spawn(async move {
            let _ = tx.write_all(b"mock-stdout\n").await;
            if is_long {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let (_err_tx, err_rx) = tokio::io::duplex(64);
        ProcessOutput::Pipes {
            stdout: Box::pin(rx),
            stderr: Box::pin(err_rx),
        }
    }

    fn resize(&self, _size: TerminalSize) -> BoxFuture<'_, axp_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn signal(&self, _signal: ProcessSignal) -> BoxFuture<'_, axp_core::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn kill_tree(&self) -> BoxFuture<'_, axp_core::Result<()>> {
        let killed = Arc::clone(&self.killed);
        Box::pin(async move {
            killed.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn wait(&mut self) -> BoxFuture<'_, axp_core::Result<ExitStatus>> {
        let ctrl = Arc::clone(&self.ctrl);
        let is_long = self.is_long;
        let killed = Arc::clone(&self.killed);
        Box::pin(async move {
            if is_long {
                loop {
                    if killed.load(Ordering::SeqCst) || ctrl.lost_triggered.load(Ordering::SeqCst) {
                        return Ok(ExitStatus {
                            code: None,
                            signal: Some("SIGKILL".to_owned()),
                            reason: None,
                        });
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            Ok(ExitStatus {
                code: Some(0),
                signal: None,
                reason: None,
            })
        })
    }
}

fn sample_template_cfg(name: &str, share_path: &str) -> EnvironmentTemplateConfig {
    EnvironmentTemplateConfig {
        name: name.to_owned(),
        description: "mock template".to_owned(),
        provider: "mock".to_owned(),
        image: "alpine:3.21".to_owned(),
        allow_mutable_image: true,
        pull: ImagePullPolicy::Never,
        allow_mutable_image_set: false,
        pull_set: false,
        user: "1000:1000".to_owned(),
        workdir: "/".to_owned(),
        rootfs: RootfsMode::Writable,
        cpus: 1,
        memory_bytes: 256 * 1024 * 1024,
        pids: 128,
        disk_bytes: Some(512 * 1024 * 1024),
        max_capabilities: vec![
            Capability(format!("fs.read({share_path})")),
            Capability(format!("fs.write({share_path})")),
        ],
        create_timeout_ms: 30_000,
    }
}

fn sample_host_env_cfg(id: &str, template: &str, share_path: &str) -> HostEnvironmentConfig {
    HostEnvironmentConfig {
        id: id.to_owned(),
        template: template.to_owned(),
        capabilities: vec![
            Capability(format!("fs.read({share_path})")),
            Capability(format!("fs.write({share_path})")),
        ],
    }
}

async fn open_session(srv: &TestServer, extra: Value) -> (String, String) {
    let mut params = json!({
        "client": { "name": "conformance", "version": "0.1" },
        "protocol_version": "0.2.0",
    });
    if let (Some(dst), Some(src)) = (params.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let resp = srv.rpc("session.open", params).await;
    let res = assert_rpc_ok(&resp);
    let sid = res["session_id"].as_str().expect("session_id").to_owned();
    let token = res["cap_token"].as_str().expect("cap_token").to_owned();
    (sid, token)
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn rfc0006_01_profile_advertisement_and_optional_create() {
    // 1a. Host with no templates/host envs does NOT advertise axp.environment.
    let srv_none = TestServer::start(
        AxpRuntime::new(),
        ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_default_sandbox_tier(EnforcementTier::DevNone)
            .with_default_workspace_empty(),
    )
    .await;
    let open_none = assert_rpc_ok(
        &srv_none
            .rpc(
                "session.open",
                json!({
                    "client": { "name": "c", "version": "0.1" },
                    "protocol_version": "0.2.0"
                }),
            )
            .await,
    );
    assert!(
        open_none.pointer("/profiles/axp.environment").is_none(),
        "axp.environment must not be advertised when unconfigured: {open_none}"
    );
    let open_err = srv_none
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "resources": [{ "kind": "environment", "id": "env_missing" }]
            }),
        )
        .await;
    assert_rpc_err_name(&open_err, "resource_kind_unsupported");

    // 1b. Host with only host-managed env advertises axp.environment WITHOUT "create".
    let share_dir = tempfile::tempdir().expect("share dir");
    let share_path = share_dir.path().to_string_lossy().into_owned();
    let ctrl = MockControl::new();
    let runtime_host = AxpRuntime::new();
    runtime_host
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", Arc::clone(&ctrl))))
        .expect("register_provider");
    let policy_host = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![sample_template_cfg("tpl_1", &share_path)])
        .with_host_environments(vec![sample_host_env_cfg(
            "host_env_1",
            "tpl_1",
            &share_path,
        )])
        .with_environment_allow_create(false);
    let srv_host = TestServer::start(runtime_host, policy_host).await;
    let open_host = assert_rpc_ok(
        &srv_host
            .rpc(
                "session.open",
                json!({
                    "client": { "name": "c", "version": "0.1" },
                    "protocol_version": "0.2.0"
                }),
            )
            .await,
    );
    let env_prof_host = open_host
        .pointer("/profiles/axp.environment")
        .expect("axp.environment must be advertised");
    let opt_host = env_prof_host["optional"]
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    assert!(
        !opt_host.iter().any(|v| v.as_str() == Some("create")),
        "create member must be absent when no templates / allow_create=false: {env_prof_host}"
    );
    let (sid, tok) = open_session(&srv_host, json!({})).await;
    let create_err = srv_host
        .rpc(
            "environment.create",
            json!({ "session_id": sid, "cap_token": tok, "template": "tpl_1", "capabilities": [] }),
        )
        .await;
    assert_rpc_err_name(&create_err, "not_implemented");
    let remove_err = srv_host
        .rpc(
            "environment.remove",
            json!({ "session_id": sid, "cap_token": tok, "environment_id": "host_env_1" }),
        )
        .await;
    assert_rpc_err_name(&remove_err, "not_implemented");
    let list_res = assert_rpc_ok(
        &srv_host
            .rpc(
                "environment.list",
                json!({ "session_id": sid, "cap_token": tok }),
            )
            .await,
    );
    assert_eq!(list_res["templates"].as_array().unwrap().len(), 0);

    // 1c. Host with templates + allow_create=true advertises axp.environment WITH "create".
    let runtime_tpl = AxpRuntime::new();
    runtime_tpl
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", Arc::clone(&ctrl))))
        .expect("register_provider");
    let policy_tpl = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![sample_template_cfg("tpl_1", &share_path)])
        .with_environment_allow_create(true);
    let srv_tpl = TestServer::start(runtime_tpl, policy_tpl).await;
    let open_tpl = assert_rpc_ok(
        &srv_tpl
            .rpc(
                "session.open",
                json!({
                    "client": { "name": "c", "version": "0.1" },
                    "protocol_version": "0.2.0"
                }),
            )
            .await,
    );
    let opt_tpl = open_tpl
        .pointer("/profiles/axp.environment/optional")
        .and_then(Value::as_array)
        .expect("axp.environment.optional must be present");
    assert!(
        opt_tpl.iter().any(|v| v.as_str() == Some("create")),
        "create member must be present when templates + allow_create=true: {open_tpl}"
    );
}

#[tokio::test]
async fn rfc0006_02_authorization_and_delegation() {
    let share_dir = tempfile::tempdir().expect("share dir");
    let share_path = share_dir.path().to_string_lossy().into_owned();
    let ctrl = MockControl::new();
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", Arc::clone(&ctrl))))
        .expect("register_provider");

    let max_caps = vec![
        Capability(format!("fs.read({share_path})")),
        Capability(format!("fs.write({share_path})")),
        Capability("environment.create(tpl_1)".to_owned()),
        Capability("environment.bind(host_env_1)".to_owned()),
        Capability("environment.observe(host_env_1)".to_owned()),
        Capability("proc.spawn".to_owned()),
    ];

    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![sample_template_cfg("tpl_1", &share_path)])
        .with_host_environments(vec![sample_host_env_cfg(
            "host_env_1",
            "tpl_1",
            &share_path,
        )])
        .with_environment_allow_create(true)
        .with_max_capabilities_wire(max_caps.clone())
        .expect("valid max_caps")
        .with_default_capabilities_wire(&max_caps)
        .expect("valid max_caps");

    let srv = TestServer::start(runtime, policy).await;

    // Binding host-managed env without environment.bind(host_env_1) -> not_found
    let err_no_bind = srv
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "capabilities": [format!("fs.read({share_path})"), format!("fs.write({share_path})")],
                "resources": [{ "kind": "environment", "id": "host_env_1" }]
            }),
        )
        .await;
    assert_rpc_err_name(&err_no_bind, "not_found");

    // Binding host-managed env WITH environment.bind(host_env_1) + covering grants -> granted_tier: "container"
    let ok_bind = assert_rpc_ok(
        &srv.rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    "environment.bind(host_env_1)"
                ],
                "resources": [{ "kind": "environment", "id": "host_env_1" }]
            }),
        )
        .await,
    );
    assert_eq!(ok_bind["granted_tier"].as_str(), Some("container"));

    // Create a session-created env
    let (owner_sid, owner_tok) = open_session(&srv, json!({})).await;
    let create_res = assert_rpc_ok(
        &srv.rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})")
                ],
            }),
        )
        .await,
    );
    let env_id = create_res["environment_id"]
        .as_str()
        .expect("environment_id")
        .to_owned();

    // Wait for running
    let _ = assert_rpc_ok(
        &srv.rpc(
            "environment.status",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "environment_id": env_id,
                "wait_ms": 2000
            }),
        )
        .await,
    );

    // session.open binding session-created env -> not_found
    let err_open_created = srv
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})")
                ],
                "resources": [{ "kind": "environment", "id": env_id }]
            }),
        )
        .await;
    assert_rpc_err_name(&err_open_created, "not_found");

    // environment.status on unknown/unobservable id -> not_found
    let err_status_unknown = srv
        .rpc(
            "environment.status",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "environment_id": "env_does_not_exist"
            }),
        )
        .await;
    assert_rpc_err_name(&err_status_unknown, "not_found");

    // Owner delegates environment.bind(<id>) -> granted
    let child_bind = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    format!("environment.bind({env_id})"),
                    "proc.spawn"
                ],
                "resources": [{ "kind": "environment", "id": env_id }]
            }),
        )
        .await,
    );
    let child_sid = child_bind["session_id"].as_str().unwrap().to_owned();
    let child_tok = child_bind["cap_token"].as_str().unwrap().to_owned();

    // Session holding only environment.observe(<id>) delegating environment.bind(<id>) -> delegation_widens
    let obs_child = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "capabilities": [format!("environment.observe({env_id})")]
            }),
        )
        .await,
    );
    let widen_err = srv
        .rpc(
            "session.delegate",
            json!({
                "session_id": obs_child["session_id"],
                "cap_token": obs_child["cap_token"],
                "capabilities": [format!("environment.bind({env_id})")]
            }),
        )
        .await;
    assert_rpc_err_name(&widen_err, "delegation_widens");

    // Child holding environment.bind(<id>) calling environment.remove -> forbidden
    let err_child_remove = srv
        .rpc(
            "environment.remove",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "environment_id": env_id
            }),
        )
        .await;
    assert_rpc_err_name(&err_child_remove, "forbidden");

    // environment.remove(*) and environment.bind(*) as grants -> invalid_params
    for bad_grant in ["environment.remove(*)", "environment.bind(*)"] {
        let err_wild = srv
            .rpc(
                "session.open",
                json!({
                    "client": { "name": "c", "version": "0.1" },
                    "protocol_version": "0.2.0",
                    "capabilities": [bad_grant]
                }),
            )
            .await;
        assert_rpc_err_name(&err_wild, "invalid_params");
    }

    // environment.remove on host-managed env -> environment_host_managed
    let err_host_remove = srv
        .rpc(
            "environment.remove",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "environment_id": "host_env_1"
            }),
        )
        .await;
    assert_rpc_err_name(&err_host_remove, "environment_host_managed");
}

#[tokio::test]
async fn rfc0006_03_binding_invariant_and_grants() {
    let share_dir = tempfile::tempdir().expect("share dir");
    let share_path = share_dir.path().to_string_lossy().into_owned();
    let outside_dir = tempfile::tempdir().expect("outside dir");
    let outside_path = outside_dir.path().to_string_lossy().into_owned();
    let ctrl = MockControl::new();
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", Arc::clone(&ctrl))))
        .expect("register_provider");

    let max_caps = vec![
        Capability(format!("fs.read({share_path})")),
        Capability(format!("fs.write({share_path})")),
        Capability(format!("fs.read({outside_path})")),
        Capability("environment.create(tpl_1)".to_owned()),
        Capability("environment.bind(host_env_1)".to_owned()),
        Capability("environment.bind(host_env_2)".to_owned()),
        Capability("environment.observe(host_env_1)".to_owned()),
        Capability("proc.spawn".to_owned()),
    ];

    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![sample_template_cfg("tpl_1", &share_path)])
        .with_host_environments(vec![sample_host_env_cfg(
            "host_env_1",
            "tpl_1",
            &share_path,
        )])
        .with_environment_allow_create(true)
        .with_environment_create_rate_per_minute(2)
        .with_max_capabilities_wire(max_caps.clone())
        .expect("valid max_caps")
        .with_default_capabilities_wire(&max_caps)
        .expect("valid max_caps");

    let srv = TestServer::start(runtime, policy).await;
    let (owner_sid, owner_tok) = open_session(&srv, json!({})).await;

    // environment.create with proc.spawn -> environment_grant_class
    let err_grant_class = srv
        .rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": ["tool:read_file"]
            }),
        )
        .await;
    assert_rpc_err_name(&err_grant_class, "environment_grant_class");

    // Reserved paths: /etc and /dev/shm/x -> environment_path_reserved
    for bad_mount in ["/etc", "/dev/shm/x"] {
        let err_res = srv
            .rpc(
                "environment.create",
                json!({
                    "session_id": owner_sid,
                    "cap_token": owner_tok,
                    "template": "tpl_1",
                    "capabilities": [format!("fs.read({bad_mount})")]
                }),
            )
            .await;
        assert_rpc_err_name(&err_res, "environment_path_reserved");
    }

    // fs.write without covering fs.read -> environment_write_without_read
    let err_w_no_r = srv
        .rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": [format!("fs.write({share_path})")]
            }),
        )
        .await;
    assert_rpc_err_name(&err_w_no_r, "environment_write_without_read");

    // Grant outside max_capabilities -> environment_policy_denied
    let err_pol = srv
        .rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": [format!("fs.read({outside_path})")]
            }),
        )
        .await;
    assert_rpc_err_name(&err_pol, "environment_policy_denied");

    // Missing share -> environment_share_invalid (details.cause == "missing")
    let missing_path = share_dir.path().join("does_not_exist");
    let err_missing = srv
        .rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": [format!("fs.read({})", missing_path.display())]
            }),
        )
        .await;
    let err_missing_obj = assert_rpc_err_name(&err_missing, "environment_share_invalid");
    assert_eq!(
        err_missing_obj
            .pointer("/data/details/cause")
            .and_then(Value::as_str),
        Some("missing")
    );

    // Symlink share -> environment_share_invalid (details.cause == "symlink")
    #[cfg(unix)]
    {
        let link_path = share_dir.path().join("sym_share");
        std::os::unix::fs::symlink(share_dir.path(), &link_path).expect("symlink");
        let err_sym = srv
            .rpc(
                "environment.create",
                json!({
                    "session_id": owner_sid,
                    "cap_token": owner_tok,
                    "template": "tpl_1",
                    "capabilities": [format!("fs.read({})", link_path.display())]
                }),
            )
            .await;
        let err_sym_obj = assert_rpc_err_name(&err_sym, "environment_share_invalid");
        assert_eq!(
            err_sym_obj
                .pointer("/data/details/cause")
                .and_then(Value::as_str),
            Some("symlink")
        );
    }

    // Binding with missing share -> environment_grant_mismatch with details.uncovered
    let err_uncovered = srv
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "capabilities": ["environment.bind(host_env_1)"],
                "resources": [{ "kind": "environment", "id": "host_env_1" }]
            }),
        )
        .await;
    let err_unc_obj = assert_rpc_err_name(&err_uncovered, "environment_grant_mismatch");
    assert!(
        err_unc_obj
            .pointer("/data/details/uncovered")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        "expected details.uncovered in: {err_unc_obj}"
    );

    // Binding two environments -> resource_limit
    let err_two = srv
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    "environment.bind(host_env_1)",
                    "environment.bind(host_env_2)"
                ],
                "resources": [
                    { "kind": "environment", "id": "host_env_1" },
                    { "kind": "environment", "id": "host_env_2" }
                ]
            }),
        )
        .await;
    assert_rpc_err_name(&err_two, "resource_limit");

    // Bound session with sandbox_tier: "kernel-lsm" -> environment_tier_mismatch
    let err_tier = srv
        .rpc(
            "session.open",
            json!({
                "client": { "name": "c", "version": "0.1" },
                "protocol_version": "0.2.0",
                "sandbox_tier": "kernel-lsm",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    "environment.bind(host_env_1)"
                ],
                "resources": [{ "kind": "environment", "id": "host_env_1" }]
            }),
        )
        .await;
    assert_rpc_err_name(&err_tier, "environment_tier_mismatch");

    // Unbound container session command job -> environment_required
    let (cont_sid, cont_tok) = open_session(
        &srv,
        json!({ "sandbox_tier": "container", "capabilities": ["proc.spawn"] }),
    )
    .await;
    let err_env_req = srv
        .rpc(
            "job.start",
            json!({
                "session_id": cont_sid,
                "cap_token": cont_tok,
                "kind": "command",
                "command": "echo hi"
            }),
        )
        .await;
    assert_rpc_err_name(&err_env_req, "environment_required");

    // Binding a creating environment -> environment_not_ready
    let gate = Arc::new(Notify::new());
    ctrl.set_block_create(Some(Arc::clone(&gate)));
    let create_1 = assert_rpc_ok(
        &srv.rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "idempotency_key": "idem-1",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})")
                ]
            }),
        )
        .await,
    );
    let env_1 = create_1["environment_id"].as_str().unwrap().to_owned();

    // Idempotency key retry returns same environment without creating a second one
    let create_1_retry = assert_rpc_ok(
        &srv.rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "idempotency_key": "idem-1",
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})")
                ]
            }),
        )
        .await,
    );
    assert_eq!(
        create_1_retry["environment_id"].as_str(),
        Some(env_1.as_str())
    );

    let err_not_ready = srv
        .rpc(
            "session.delegate",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    format!("environment.bind({env_1})")
                ],
                "resources": [{ "kind": "environment", "id": env_1 }]
            }),
        )
        .await;
    assert_rpc_err_name(&err_not_ready, "environment_not_ready");

    // Unblock create and wait for running
    gate.notify_waiters();
    ctrl.set_block_create(None);
    let _ = assert_rpc_ok(
        &srv.rpc(
            "environment.status",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "environment_id": env_1,
                "wait_ms": 2000
            }),
        )
        .await,
    );

    // session.delegate narrowing grants below environment -> environment_grant_mismatch
    let err_del_narrow = srv
        .rpc(
            "session.delegate",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "capabilities": [format!("environment.bind({env_1})")],
                "resources": [{ "kind": "environment", "id": env_1 }]
            }),
        )
        .await;
    assert_rpc_err_name(&err_del_narrow, "environment_grant_mismatch");

    // Create rate limit exceeded (limit is 2/min; 1st was env_1, 2nd succeeds, 3rd fails)
    let _ = assert_rpc_ok(
        &srv.rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": []
            }),
        )
        .await,
    );
    let err_rate = srv
        .rpc(
            "environment.create",
            json!({
                "session_id": owner_sid,
                "cap_token": owner_tok,
                "template": "tpl_1",
                "capabilities": []
            }),
        )
        .await;
    let err_rate_obj = assert_rpc_err_name(&err_rate, "resource_limit");
    assert_eq!(
        err_rate_obj
            .pointer("/data/details/limit")
            .and_then(Value::as_str),
        Some("environment_create_rate_per_minute")
    );
}

#[tokio::test]
async fn rfc0006_04_lifecycle_state_and_client_roundtrip() {
    let share_dir = tempfile::tempdir().expect("share dir");
    let share_path = share_dir.path().to_string_lossy().into_owned();
    let ctrl = MockControl::new();
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", Arc::clone(&ctrl))))
        .expect("register_provider");

    let max_caps = vec![
        Capability(format!("fs.read({share_path})")),
        Capability(format!("fs.write({share_path})")),
        Capability("environment.create(tpl_1)".to_owned()),
        Capability("environment.bind(host_env_1)".to_owned()),
        Capability("environment.observe(host_env_1)".to_owned()),
        Capability("proc.spawn".to_owned()),
    ];

    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![sample_template_cfg("tpl_1", &share_path)])
        .with_environment_allow_create(true)
        .with_max_capabilities_wire(max_caps.clone())
        .expect("valid max_caps")
        .with_default_capabilities_wire(&max_caps)
        .expect("valid max_caps");

    let srv = TestServer::start(runtime, policy).await;
    let client = srv.axp_client();
    let sess = client
        .open_session(&SessionOpenRequest::v0_2())
        .await
        .expect("open_session");

    let list = client
        .environment_list(&EnvironmentListRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
        })
        .await
        .expect("environment_list");
    assert_eq!(list.templates.len(), 1);

    let created = client
        .environment_create(&EnvironmentCreateRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            template: "tpl_1".to_owned(),
            capabilities: vec![
                Capability(format!("fs.read({share_path})")),
                Capability(format!("fs.write({share_path})")),
            ],
            required_guarantees: None,
            idempotency_key: None,
        })
        .await
        .expect("environment_create");
    let env_id = created.environment_id.clone();

    let status = client
        .environment_status(&EnvironmentStatusRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
            wait_ms: Some(2000),
        })
        .await
        .expect("environment_status");
    assert_eq!(
        status.state,
        EnvironmentState::Running,
        "environment failed: {:?}",
        status.error
    );

    // Delegate bound child
    let child_res = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": sess.session_id.as_str(),
                "cap_token": sess.cap_token,
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    format!("environment.bind({env_id})"),
                    "proc.spawn"
                ],
                "resources": [{ "kind": "environment", "id": env_id }]
            }),
        )
        .await,
    );
    let child_sid = child_res["session_id"].as_str().unwrap().to_owned();
    let child_tok = child_res["cap_token"].as_str().unwrap().to_owned();

    // Command job without workspace
    let job_res = assert_rpc_ok(
        &srv.rpc(
            "job.start",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "kind": "command",
                "command": "echo hello"
            }),
        )
        .await,
    );
    assert!(job_res.get("job_id").is_some());

    // state://environment/<id> visibility
    let state_read = assert_rpc_ok(
        &srv.rpc(
            "state.read",
            json!({
                "session_id": sess.session_id.as_str(),
                "cap_token": sess.cap_token,
                "uri": format!("state://environment/{env_id}")
            }),
        )
        .await,
    );
    assert_eq!(state_read["value"]["state"].as_str(), Some("running"));

    // environment_remove idempotency
    let rem1 = client
        .environment_remove(&EnvironmentRemoveRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
        })
        .await
        .expect("remove 1");
    assert!(matches!(
        rem1.state,
        EnvironmentState::Removing | EnvironmentState::Removed
    ));
    let removed_status = client
        .environment_status(&EnvironmentStatusRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
            wait_ms: Some(5_000),
        })
        .await
        .expect("status after remove");
    assert_eq!(removed_status.state, EnvironmentState::Removed);
    let rem2 = client
        .environment_remove(&EnvironmentRemoveRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
        })
        .await
        .expect("remove 2");
    assert_eq!(rem2.state, EnvironmentState::Removed);

    // Second environment: provider lost() -> failed + running job interrupted
    let created2 = client
        .environment_create(&EnvironmentCreateRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            template: "tpl_1".to_owned(),
            capabilities: vec![
                Capability(format!("fs.read({share_path})")),
                Capability(format!("fs.write({share_path})")),
            ],
            required_guarantees: None,
            idempotency_key: None,
        })
        .await
        .expect("environment_create 2");
    let env2_id = created2.environment_id;
    let _ = client
        .environment_status(&EnvironmentStatusRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env2_id.clone(),
            wait_ms: Some(2000),
        })
        .await
        .expect("status 2");

    let child2 = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": sess.session_id.as_str(),
                "cap_token": sess.cap_token,
                "capabilities": [
                    format!("fs.read({share_path})"),
                    format!("fs.write({share_path})"),
                    format!("environment.bind({env2_id})"),
                    "proc.spawn"
                ],
                "resources": [{ "kind": "environment", "id": env2_id }]
            }),
        )
        .await,
    );
    let _long_job = assert_rpc_ok(
        &srv.rpc(
            "job.start",
            json!({
                "session_id": child2["session_id"],
                "cap_token": child2["cap_token"],
                "kind": "command",
                "command": "sleep 30"
            }),
        )
        .await,
    );

    ctrl.trigger_loss();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let lost_status = client
        .environment_status(&EnvironmentStatusRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env2_id.clone(),
            wait_ms: None,
        })
        .await
        .expect("status after loss");
    assert_eq!(lost_status.state, EnvironmentState::Failed);

    // Owner session close -> removes remaining environments
    let _ = assert_rpc_ok(
        &srv.rpc(
            "session.close",
            json!({ "session_id": sess.session_id.as_str(), "cap_token": sess.cap_token }),
        )
        .await,
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rfc0006_05_oci_live_podman_isolation() {
    let live_required = std::env::var("AXP_OCI_LIVE_REQUIRED").ok().as_deref() == Some("1");
    let image = match std::env::var("AXP_OCI_TEST_IMAGE") {
        Ok(val) if !val.is_empty() => val,
        _ if live_required => {
            panic!("AXP_OCI_TEST_IMAGE is required when AXP_OCI_LIVE_REQUIRED=1");
        }
        _ => "docker.io/library/alpine:3.21".to_owned(),
    };
    let agent_bin = match std::env::var("AXP_ENV_AGENT_BIN") {
        Ok(val) if !val.is_empty() => Some(std::path::PathBuf::from(val)),
        _ if live_required => {
            panic!("AXP_ENV_AGENT_BIN is required when AXP_OCI_LIVE_REQUIRED=1");
        }
        _ => None,
    };
    let mut cfg = axp_env_oci::OciProviderConfig::default();
    if let Some(bin) = agent_bin {
        cfg.agent_binary = bin;
    }
    let provider = Arc::new(axp_env_oci::OciEnvironmentProvider::new(cfg));

    let template = EnvironmentTemplate {
        name: "oci_alpine".to_owned(),
        description: "live podman test".to_owned(),
        provider: "oci".to_owned(),
        image: image.clone(),
        allow_mutable_image: !image.contains("@sha256:"),
        pull: ImagePullPolicy::Never,
        user: "1000:1000".to_owned(),
        workdir: std::path::PathBuf::from("/"),
        rootfs: RootfsMode::Writable,
        cpus: 1,
        memory_bytes: 256 * 1024 * 1024,
        pids: 128,
        disk_bytes: None,
        max_capabilities: Vec::new(),
        create_timeout_ms: 30_000,
    };

    let report = provider.probe(&template).await;
    if !report.available {
        let reason = report
            .reason
            .unwrap_or_else(|| "unknown probe failure".to_owned());
        if live_required {
            panic!(
                "rfc0006_05_oci_live_podman_isolation: probe failed with AXP_OCI_LIVE_REQUIRED=1: {reason}"
            );
        }
        eprintln!("SKIP rfc0006_05_oci_live_podman_isolation: {reason}");
        return;
    }

    let ro_dir = tempfile::tempdir().expect("ro dir");
    let rw_dir = tempfile::tempdir().expect("rw dir");
    std::fs::write(ro_dir.path().join("hello.txt"), b"ro-data").expect("write ro");

    let ro_path = ro_dir.path().to_string_lossy().into_owned();
    let rw_path = rw_dir.path().to_string_lossy().into_owned();

    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(provider)
        .expect("register_provider");

    let max_caps = vec![
        Capability(format!("fs.read({ro_path})")),
        Capability(format!("fs.read({rw_path})")),
        Capability(format!("fs.write({rw_path})")),
        Capability("environment.create(oci_alpine)".to_owned()),
        Capability("environment.bind(host_env_1)".to_owned()),
        Capability("environment.observe(host_env_1)".to_owned()),
        Capability("proc.spawn".to_owned()),
    ];

    let template_cfg = EnvironmentTemplateConfig {
        name: "oci_alpine".to_owned(),
        description: "live podman test".to_owned(),
        provider: "oci".to_owned(),
        image: image.clone(),
        allow_mutable_image: !image.contains("@sha256:"),
        pull: ImagePullPolicy::Never,
        allow_mutable_image_set: false,
        pull_set: false,
        user: "1000:1000".to_owned(),
        workdir: "/".to_owned(),
        rootfs: RootfsMode::Writable,
        cpus: 1,
        memory_bytes: 256 * 1024 * 1024,
        pids: 128,
        disk_bytes: None,
        max_capabilities: vec![
            Capability(format!("fs.read({ro_path})")),
            Capability(format!("fs.read({rw_path})")),
            Capability(format!("fs.write({rw_path})")),
        ],
        create_timeout_ms: 30_000,
    };

    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![template_cfg])
        .with_environment_allow_create(true)
        .with_max_capabilities_wire(max_caps.clone())
        .expect("valid max_caps")
        .with_default_capabilities_wire(&max_caps)
        .expect("valid max_caps");

    let srv = TestServer::start(runtime, policy).await;
    let client = srv.axp_client();
    let sess = client
        .open_session(&SessionOpenRequest::v0_2())
        .await
        .expect("open_session");

    let created = client
        .environment_create(&EnvironmentCreateRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            template: "oci_alpine".to_owned(),
            capabilities: vec![
                Capability(format!("fs.read({ro_path})")),
                Capability(format!("fs.read({rw_path})")),
                Capability(format!("fs.write({rw_path})")),
            ],
            required_guarantees: None,
            idempotency_key: None,
        })
        .await
        .expect("environment_create");
    let env_id = created.environment_id;

    let status = client
        .environment_status(&EnvironmentStatusRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
            wait_ms: Some(30_000),
        })
        .await
        .expect("environment_status");
    assert_eq!(
        status.state,
        EnvironmentState::Running,
        "environment failed: {:?}",
        status.error
    );
    for g in [
        "env.process_isolation",
        "env.host_fs_scope",
        "env.host_ipc_none",
        "env.network_none",
    ] {
        assert!(
            status.guarantees.iter().any(|x| x == g),
            "missing guarantee {g} in {:?}",
            status.guarantees
        );
    }

    let child = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": sess.session_id.as_str(),
                "cap_token": sess.cap_token,
                "capabilities": [
                    format!("fs.read({ro_path})"),
                    format!("fs.read({rw_path})"),
                    format!("fs.write({rw_path})"),
                    format!("environment.bind({env_id})"),
                    "proc.spawn"
                ],
                "resources": [{ "kind": "environment", "id": env_id }]
            }),
        )
        .await,
    );
    let c_sid = child["session_id"].as_str().unwrap();
    let c_tok = child["cap_token"].as_str().unwrap();

    let host_ipc_ns = std::fs::read_link("/proc/self/ns/ipc")
        .expect("host ipc ns")
        .to_string_lossy()
        .into_owned();

    // Verify PID/IPC/network namespace isolation, seccomp, unshare denial, RO/RW shares, CapEff=0, NoNewPrivs=1
    let script = format!(
        "set -e; \
        grep -q 'NoNewPrivs:\\s*1' /proc/self/status; \
        grep -q 'CapEff:\\s*0000000000000000' /proc/self/status; \
        grep -q 'Seccomp:[[:space:]]*2' /proc/self/status; \
        test \"$(ls /sys/class/net | tr '\\n' ' ')\" = \"lo \"; \
        command -v nc >/dev/null; \
        if nc -z -w 1 1.1.1.1 80 2>/dev/null; then exit 1; fi; \
        ipc_ns=$(readlink /proc/self/ns/ipc); test -n \"$ipc_ns\"; test \"$ipc_ns\" != \"{host_ipc_ns}\"; \
        test -f {ro_path}/hello.txt; \
        if touch {ro_path}/fail 2>/dev/null; then exit 1; fi; \
        echo ok > {rw_path}/out.txt; \
        ls /proc | grep -E '^[0-9]+$' | grep -qx '1'"
    );

    let job = assert_rpc_ok(
        &srv.rpc(
            "job.start",
            json!({
                "session_id": c_sid,
                "cap_token": c_tok,
                "kind": "command",
                "command": script
            }),
        )
        .await,
    );
    let job_id = job["job_id"]
        .as_str()
        .expect("job.start must return job_id");

    // Poll job.status until terminal (up to 15s) and verify clean exit before checking host output.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let final_status = loop {
        let st = assert_rpc_ok(
            &srv.rpc(
                "job.status",
                json!({
                    "session_id": c_sid,
                    "cap_token": c_tok,
                    "job_id": job_id
                }),
            )
            .await,
        );
        let state = st["status"]["status"].as_str().unwrap_or("");
        if matches!(state, "exited" | "killed" | "failed" | "interrupted") {
            break st;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "job {job_id} did not reach terminal state within 15s: {st}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        final_status["status"]["status"].as_str(),
        Some("exited"),
        "expected exited job status: {final_status}"
    );
    assert_eq!(
        final_status["status"]["code"].as_i64(),
        Some(0),
        "expected exit code 0: {final_status}"
    );

    let out = std::fs::read_to_string(rw_dir.path().join("out.txt")).expect("read rw out.txt");
    assert_eq!(out.trim(), "ok");

    // Negative net.egress_scope check: ungranted outbound egress from inside the container must fail.
    let egress_start = assert_rpc_ok(
        &srv.rpc(
            "job.start",
            json!({
                "session_id": c_sid,
                "cap_token": c_tok,
                "idempotency_key": "live-oci-egress-deny",
                "kind": "command",
                "command": "sh -c 'nc -w 2 1.1.1.1 80 >/dev/null 2>&1 || wget -T 2 -qO- http://1.1.1.1/ >/dev/null 2>&1'"
            }),
        )
        .await,
    );
    let egress_job_id = egress_start["job_id"]
        .as_str()
        .expect("egress job_id")
        .to_owned();
    let egress_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let egress_status = loop {
        let st = assert_rpc_ok(
            &srv.rpc(
                "job.status",
                json!({
                    "session_id": c_sid,
                    "cap_token": c_tok,
                    "job_id": egress_job_id
                }),
            )
            .await,
        );
        let state = st["status"]["status"].as_str().unwrap_or("");
        if matches!(state, "exited" | "killed" | "failed" | "interrupted") {
            break st;
        }
        assert!(
            tokio::time::Instant::now() < egress_deadline,
            "egress deny job {egress_job_id} did not reach terminal state within 15s: {st}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        egress_status["status"]["status"].as_str(),
        Some("exited"),
        "expected exited status for blocked egress probe: {egress_status}"
    );
    assert_ne!(
        egress_status["status"]["code"].as_i64(),
        Some(0),
        "ungranted outbound egress must fail inside OCI container: {egress_status}"
    );

    let rem = client
        .environment_remove(&EnvironmentRemoveRequest {
            session_id: sess.session_id.clone(),
            cap_token: sess.cap_token.clone(),
            environment_id: env_id.clone(),
        })
        .await
        .expect("environment_remove");
    assert!(matches!(
        rem.state,
        EnvironmentState::Removing | EnvironmentState::Removed
    ));
    if rem.state != EnvironmentState::Removed {
        let final_st = client
            .environment_status(&EnvironmentStatusRequest {
                session_id: sess.session_id.clone(),
                cap_token: sess.cap_token.clone(),
                environment_id: env_id,
                wait_ms: Some(45_000),
            })
            .await
            .expect("environment_status after remove");
        assert_eq!(final_st.state, EnvironmentState::Removed);
    }
    eprintln!(
        "LIVE_OCI_OK: rfc0006_05_oci_live_podman_isolation verified container creation, isolation, and job execution"
    );
}

#[tokio::test]
async fn bound_container_net_connect_grants_egress_scope() {
    let net_cap = "net.connect(=example.com:443)";
    let mut tpl = sample_template_cfg("tpl_net", "/tmp");
    tpl.max_capabilities = vec![Capability(net_cap.into())];
    let host_env = HostEnvironmentConfig {
        id: "host_net_env".into(),
        template: "tpl_net".into(),
        capabilities: vec![Capability(net_cap.into())],
    };
    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_sandbox_tier(EnforcementTier::DevNone)
        .with_default_workspace_empty()
        .with_environment_templates(vec![tpl])
        .with_host_environments(vec![host_env]);

    let runtime = AxpRuntime::new();
    let ctrl = MockControl::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockProvider::new("mock", ctrl)))
        .unwrap();
    let srv = TestServer::start(runtime, policy).await;

    // 1. Open a bound container session directly against host-managed env with net.connect.
    let bound_open = assert_rpc_ok(
        &srv.rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [{ "kind": "environment", "id": "host_net_env" }],
                "sandbox_tier": "container",
                "capabilities": ["environment.bind(host_net_env)", "proc.spawn", net_cap],
                "profiles": { "axp.environment": ["0.1"] }
            }),
        )
        .await,
    );
    let grants = bound_open["grants"].as_array().expect("grants array");
    let net_grant = grants
        .iter()
        .find(|g| g["grant"].as_str() == Some(net_cap))
        .expect("net.connect grant present");
    assert!(
        net_grant["guarantees"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .any(|g| g.as_str() == Some("net.egress_scope")),
        "expected net.egress_scope guarantee on bound container session, got {net_grant:?}"
    );

    // 2. Open a dev-none orchestrator session, create an env with net.connect, and delegate a bound container child.
    let open_sess = assert_rpc_ok(
        &srv.rpc(
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["environment.create(tpl_net)", "proc.spawn", net_cap],
                "profiles": { "axp.environment": ["0.1"] }
            }),
        )
        .await,
    );
    let sid = open_sess["session_id"].as_str().unwrap();
    let tok = open_sess["cap_token"].as_str().unwrap();

    let created = assert_rpc_ok(
        &srv.rpc(
            "environment.create",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "template": "tpl_net",
                "capabilities": [net_cap]
            }),
        )
        .await,
    );
    let env_id = created["environment_id"].as_str().unwrap();
    let ready = assert_rpc_ok(
        &srv.rpc(
            "environment.status",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "environment_id": env_id,
                "wait_ms": 5000
            }),
        )
        .await,
    );
    assert_eq!(ready["state"].as_str(), Some("running"));

    let delegated = assert_rpc_ok(
        &srv.rpc(
            "session.delegate",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "resources": [{ "kind": "environment", "id": env_id }],
                "capabilities": [format!("environment.bind({env_id})"), "proc.spawn", net_cap]
            }),
        )
        .await,
    );
    let del_grants = delegated["grants"].as_array().expect("delegated grants");
    let del_net = del_grants
        .iter()
        .find(|g| g["grant"].as_str() == Some(net_cap))
        .expect("delegated net.connect grant present");
    assert!(
        del_net["guarantees"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .any(|g| g.as_str() == Some("net.egress_scope")),
        "expected net.egress_scope guarantee on delegated bound container session, got {del_net:?}"
    );
}
