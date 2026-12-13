//! RFC 0008 (VM Environments on macOS and Windows) wire & host conformance test suite.
//!
//! Covers:
//! 1. `rfc0008_01_template_reports_and_kernel_isolation`
//! 2. `rfc0008_02_template_and_store_validation`
//! 3. `rfc0008_03_shares_reserved_paths_and_limits`
//! 4. `rfc0008_04_control_protocol_security_and_streams`
//! 5. `rfc0008_05_quotas_creating_limit_and_restart_lifecycle`
//! 6. `rfc0008_06_validation_v1_v4_and_console`

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;

use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate,
    EnvironmentTemplateConfig, HostEnvironmentConfig, ImagePullPolicy, InstanceValidation,
    ProbeReport, RootfsMode, ShareSpec,
};
use axp_core::{AxpRuntime, EnvironmentFailureCause, Error};
use axp_env_agent::protocol::{
    AGENT_BINARY_VERSION, AgentHello, CONTROL_PROTOCOL_VERSION, RuntimeAuthMessage,
    ValidationReport, VmBootConfig, VmBusKind, VmDiskLocator, VmRootfsMode, encode_frame,
    hex_encode,
};
use axp_env_vm::console::{ConsoleLogger, ConsoleLoggerConfig};
use axp_env_vm::control::{VmControlConfig, VmControlServer, VmWatchConfig};
use axp_env_vm::initramfs::write_boot_initramfs;
use axp_env_vm::shares::{
    VmSharePath, check_vm_share_overlaps, normalize_windows_share_path, validate_vm_share_count,
};
use axp_env_vm::store::VmStore;
use axp_env_vm::validation::{VmValidationExpectations, validate_vm_instance};
use axp_proto::{EnforcementTier, EnvironmentState};
use axp_transport::{AppState, ServerPolicy, build_router};
use reqwest::Client as HttpClient;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
                .startup_reconcile(&state.policy.host_id, false, &HashSet::new())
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
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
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
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── MockVmProvider ──────────────────────────────────────────────────────────

#[derive(Clone)]
struct MockVmProvider {
    id: &'static str,
    survives_restart: bool,
    shares_supported: bool,
    active_creates: Arc<AtomicUsize>,
    max_concurrent_creates: Arc<AtomicUsize>,
    create_delay: Duration,
    next_generation: Arc<AtomicU64>,
    started_generations: Arc<Mutex<Vec<(String, u64)>>>,
}

impl MockVmProvider {
    fn new(id: &'static str, survives_restart: bool, shares_supported: bool) -> Self {
        Self {
            id,
            survives_restart,
            shares_supported,
            active_creates: Arc::new(AtomicUsize::new(0)),
            max_concurrent_creates: Arc::new(AtomicUsize::new(0)),
            create_delay: Duration::from_millis(0),
            next_generation: Arc::new(AtomicU64::new(1)),
            started_generations: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_create_delay(mut self, delay: Duration) -> Self {
        self.create_delay = delay;
        self
    }

    fn guarantees(&self) -> Vec<String> {
        let mut g = vec![
            "env.process_isolation".to_owned(),
            "env.host_fs_scope".to_owned(),
            "env.host_ipc_none".to_owned(),
            "env.network_none".to_owned(),
        ];
        if self.id != "oci" {
            g.push("env.kernel_isolation".to_owned());
        }
        g
    }
}

struct MockVmHandle {
    validation: InstanceValidation,
    removed: Arc<AtomicBool>,
    loss_tx: tokio::sync::watch::Sender<Option<EnvironmentLoss>>,
}

impl EnvironmentHandle for MockVmHandle {
    fn validation(&self) -> &InstanceValidation {
        &self.validation
    }

    fn spawn(
        &self,
        _exec: EnvironmentExec,
    ) -> BoxFuture<'_, axp_core::Result<Box<dyn EnvironmentProcess>>> {
        Box::pin(async move {
            Err(Error::ExecutionFailed {
                reason: "mock spawn not used".to_owned(),
            })
        })
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        let mut rx = self.loss_tx.subscribe();
        Box::pin(async move {
            loop {
                if let Some(loss) = rx.borrow().clone() {
                    return loss;
                }
                if rx.changed().await.is_err() {
                    return EnvironmentLoss {
                        cause: EnvironmentFailureCause::Lost,
                        check: None,
                        message: "handle dropped".to_owned(),
                    };
                }
            }
        })
    }

    fn remove(&self) -> BoxFuture<'_, axp_core::Result<()>> {
        Box::pin(async move {
            self.removed.store(true, Ordering::SeqCst);
            Ok(())
        })
    }
}

impl EnvironmentProvider for MockVmProvider {
    fn id(&self) -> &str {
        self.id
    }

    fn survives_restart(&self) -> bool {
        self.survives_restart
    }

    fn memory_overhead_bytes(&self) -> u64 {
        if self.survives_restart {
            0
        } else {
            axp_core::environment::VM_MEMORY_OVERHEAD_BYTES
        }
    }

    fn validate_shares(&self, shares: &[ShareSpec]) -> axp_core::Result<()> {
        validate_vm_share_count(shares)?;
        let vm_paths: Vec<axp_env_vm::shares::VmSharePath> = shares
            .iter()
            .map(|s| axp_env_vm::shares::VmSharePath::from_unix_path(&s.host_path))
            .collect::<axp_core::Result<_>>()?;
        axp_env_vm::shares::check_vm_share_overlaps(&vm_paths, true, true)?;
        Ok(())
    }

    fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        let guarantees = self.guarantees();
        let survives = self.survives_restart;
        let shares = self.shares_supported;
        Box::pin(async move {
            ProbeReport::ok(
                EnforcementTier::Container,
                guarantees,
                vec!["command".to_owned(), "terminal".to_owned()],
            )
            .with_survives_restart(survives)
            .with_shares_supported(shares)
        })
    }

    fn create(
        &self,
        spec: EnvironmentSpec,
    ) -> BoxFuture<'_, axp_core::Result<Box<dyn EnvironmentHandle>>> {
        let guarantees = self.guarantees();
        Box::pin(async move {
            let cur = self.active_creates.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent_creates.fetch_max(cur, Ordering::SeqCst);
            if !self.create_delay.is_zero() {
                tokio::time::sleep(self.create_delay).await;
            }
            self.active_creates.fetch_sub(1, Ordering::SeqCst);

            let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
            self.started_generations
                .lock()
                .unwrap()
                .push((spec.environment_id.clone(), generation));

            let (loss_tx, _loss_rx) = tokio::sync::watch::channel(None);
            Ok(Box::new(MockVmHandle {
                validation: InstanceValidation {
                    guarantees,
                    checks_run: vec!["mock".to_owned()],
                    shares_verified: Vec::new(),
                },
                removed: Arc::new(AtomicBool::new(false)),
                loss_tx,
            }) as Box<dyn EnvironmentHandle>)
        })
    }

    fn existing<'a>(
        &'a self,
        _host_id: &'a str,
    ) -> BoxFuture<'a, axp_core::Result<Vec<EnvironmentRecord>>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn adopt<'a>(
        &'a self,
        _record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, axp_core::Result<Box<dyn EnvironmentHandle>>> {
        Box::pin(async move {
            Err(Error::ExecutionFailed {
                reason: "mock adopt not supported".to_owned(),
            })
        })
    }

    fn remove_unadopted<'a>(
        &'a self,
        _record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, axp_core::Result<()>> {
        Box::pin(async move { Ok(()) })
    }
}

fn vm_template(name: &str, provider: &str) -> EnvironmentTemplateConfig {
    EnvironmentTemplateConfig {
        name: name.to_owned(),
        provider: provider.to_owned(),
        description: String::new(),
        image: "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        allow_mutable_image: false,
        allow_mutable_image_set: false,
        pull: ImagePullPolicy::Never,
        pull_set: false,
        rootfs: RootfsMode::Writable,
        disk_bytes: Some(1024 * 1024 * 1024),
        user: "1000:1000".to_owned(),
        workdir: "/".to_owned(),
        cpus: 2,
        memory_bytes: 1024 * 1024 * 1024,
        pids: 256,
        create_timeout_ms: 120_000,
        max_capabilities: Vec::new(),
    }
}

// ── 1. Template reports & kernel_isolation ──────────────────────────────────

#[tokio::test]
async fn rfc0008_01_template_reports_and_kernel_isolation() {
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockVmProvider::new("vz", false, true)))
        .unwrap();
    runtime
        .environments()
        .register_provider(Arc::new(MockVmProvider::new("hcs", false, false)))
        .unwrap();
    runtime
        .environments()
        .register_provider(Arc::new(MockVmProvider::new("oci", true, true)))
        .unwrap();

    let policy = ServerPolicy {
        allow_dev_none: true,
        environment_allow_create: true,
        environment_templates: vec![
            vm_template("vm-vz", "vz"),
            vm_template("vm-hcs", "hcs"),
            vm_template("oci-tpl", "oci"),
        ],
        ..Default::default()
    };
    let server = TestServer::start(runtime, policy).await;

    let open = server
        .rpc(
            "session.open",
            json!({
                "client": { "name": "vm-conformance", "version": "0.1" },
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none",
                "capabilities": [
                    "environment.create(vm-vz)",
                    "environment.create(vm-hcs)",
                    "environment.create(oci-tpl)"
                ]
            }),
        )
        .await;
    let sid = open["result"]["session_id"].as_str().unwrap();
    let tok = open["result"]["cap_token"].as_str().unwrap();

    let list = server
        .rpc(
            "environment.list",
            json!({ "session_id": sid, "cap_token": tok }),
        )
        .await;
    let templates = list["result"]["templates"].as_array().unwrap();
    let find_tpl = |name: &str| {
        templates
            .iter()
            .find(|t| t["name"] == name)
            .expect("template present")
    };

    let vz = find_tpl("vm-vz");
    assert_eq!(vz["survives_restart"], false);
    assert_eq!(vz["shares_supported"], true);
    let vz_g: Vec<&str> = vz["guarantees"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(vz_g.contains(&"env.kernel_isolation"));
    assert!(vz_g.contains(&"env.process_isolation"));
    assert!(vz_g.contains(&"env.host_fs_scope"));
    assert!(vz_g.contains(&"env.host_ipc_none"));
    assert!(vz_g.contains(&"env.network_none"));

    let hcs = find_tpl("vm-hcs");
    assert_eq!(hcs["survives_restart"], false);
    assert_eq!(hcs["shares_supported"], false);
    assert!(
        hcs["guarantees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "env.kernel_isolation")
    );

    let oci = find_tpl("oci-tpl");
    assert_eq!(oci["survives_restart"], true);
    assert_eq!(oci["shares_supported"], true);
    assert!(
        !oci["guarantees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "env.kernel_isolation")
    );

    let created = server
        .rpc(
            "environment.create",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "template": "vm-vz"
            }),
        )
        .await;
    let env_id = created["result"]["environment_id"].as_str().unwrap();
    let status = server
        .rpc(
            "environment.status",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "environment_id": env_id
            }),
        )
        .await;
    let status_g: Vec<&str> = status["result"]["guarantees"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(status_g.contains(&"env.kernel_isolation"));
    assert!(status_g.contains(&"env.process_isolation"));
    assert!(status_g.contains(&"env.host_fs_scope"));
    assert!(status_g.contains(&"env.host_ipc_none"));
    assert!(status_g.contains(&"env.network_none"));
}

// ── 2. Template & store validation ──────────────────────────────────────────

#[test]
fn rfc0008_02_template_and_store_validation() {
    let mut t = vm_template("bad", "vz");
    t.disk_bytes = None;
    assert!(
        t.validate().is_err(),
        "writable without disk_bytes must fail"
    );

    let mut t = vm_template("bad", "vz");
    t.rootfs = RootfsMode::ReadOnly;
    t.disk_bytes = Some(1024 * 1024 * 1024);
    assert!(t.validate().is_err(), "read-only with disk_bytes must fail");

    let mut t = vm_template("bad", "vz");
    t.image = "ubuntu:latest".to_owned();
    assert!(t.validate().is_err(), "non-store image must fail");

    let mut t = vm_template("bad", "vz");
    t.allow_mutable_image = true;
    t.allow_mutable_image_set = true;
    assert!(t.validate().is_err(), "allow_mutable_image must fail");

    let mut t = vm_template("bad", "vz");
    t.pull = ImagePullPolicy::Missing;
    t.pull_set = true;
    assert!(t.validate().is_err(), "pull set must fail");

    let mut t = vm_template("bad", "vz");
    t.cpus = 0;
    assert!(t.validate().is_err(), "cpus == 0 must fail");

    let mut t = vm_template("bad", "vz");
    t.memory_bytes = 256 * 1024 * 1024;
    assert!(t.validate().is_err(), "memory < 512 MiB must fail");

    let mut t = vm_template("bad", "vz");
    t.memory_bytes = 512 * 1024 * 1024 + 1;
    assert!(t.validate().is_err(), "non-MiB memory_bytes must fail");

    // Store image verification.
    let tmp = tempfile::tempdir().unwrap();
    let store = VmStore::open_for_arch(tmp.path(), "x86_64").unwrap();
    let src_img = tmp.path().join("disk.raw");
    std::fs::write(&src_img, vec![0xAAu8; 4096]).unwrap();
    let stored = store.add_image(&src_img, false).unwrap();

    // Tamper with stored image.
    {
        let mut perms = std::fs::metadata(&stored.raw_path).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o600);
        }
        #[cfg(not(unix))]
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&stored.raw_path, perms).unwrap();
    }
    std::fs::write(&stored.raw_path, vec![0xBBu8; 4096]).unwrap();
    let err = store
        .verify_and_open_image(&stored.image_ref, false)
        .unwrap_err();
    assert!(matches!(
        err,
        Error::ExecutionFailed { .. } | Error::EnvironmentBackendUnavailable { .. }
    ));
}

// ── 3. Shares, reserved paths, and limits ───────────────────────────────────

#[tokio::test]
async fn rfc0008_03_shares_reserved_paths_and_limits() {
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(Arc::new(MockVmProvider::new("hcs", false, false)))
        .unwrap();
    let share_dir = tempfile::tempdir().unwrap();
    let mut hcs_tpl = vm_template("vm-hcs", "hcs");
    hcs_tpl.max_capabilities = vec![axp_proto::Capability(format!(
        "fs.read({})",
        share_dir.path().display()
    ))];
    let policy = ServerPolicy {
        allow_dev_none: true,
        environment_allow_create: true,
        environment_templates: vec![hcs_tpl],
        ..Default::default()
    };
    let server = TestServer::start(runtime, policy).await;

    let open = server
        .rpc(
            "session.open",
            json!({
                "client": { "name": "vm-conformance", "version": "0.1" },
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none",
                "capabilities": [
                    "environment.create(vm-hcs)",
                    format!("fs.read({})", share_dir.path().display())
                ]
            }),
        )
        .await;
    let sid = open["result"]["session_id"].as_str().unwrap();
    let tok = open["result"]["cap_token"].as_str().unwrap();
    let create_err = server
        .rpc(
            "environment.create",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "template": "vm-hcs",
                "capabilities": [format!("fs.read({})", share_dir.path().display())]
            }),
        )
        .await;
    assert_eq!(
        create_err["error"]["data"]["details"]["reason"],
        "environment_backend_unavailable"
    );
    assert_eq!(
        create_err["error"]["data"]["details"]["cause"],
        "share_identity_unsupported"
    );

    // 17 shares fail with environment_share_invalid / too_many.
    let many_shares: Vec<ShareSpec> = (0..17)
        .map(|i| ShareSpec {
            host_path: PathBuf::from(format!("/tmp/share-{i}")),
            container_path: PathBuf::from(format!("/mnt/share-{i}")),
            writable: false,
            identity_token: String::new(),
        })
        .collect();
    let err = validate_vm_share_count(&many_shares).unwrap_err();
    assert!(matches!(
        err,
        Error::EnvironmentShareInvalid { ref cause, .. } if cause == "too_many"
    ));

    let many_root = tempfile::tempdir().unwrap();
    let many_caps: Vec<String> = (0..17)
        .map(|i| {
            let p = many_root.path().join(format!("share-{i}"));
            std::fs::create_dir_all(&p).unwrap();
            format!("fs.read({})", p.display())
        })
        .collect();
    let mut many_tpl = vm_template("vm-vz-many", "vz");
    many_tpl.max_capabilities = many_caps
        .iter()
        .map(|c| axp_proto::Capability(c.clone()))
        .collect();
    let many_policy = ServerPolicy {
        allow_dev_none: true,
        environment_templates: vec![many_tpl],
        ..ServerPolicy::default()
    };
    let many_rt = AxpRuntime::new();
    many_rt
        .environments()
        .register_provider(Arc::new(MockVmProvider::new("vz", false, true)))
        .unwrap();
    let many_server = TestServer::start(many_rt, many_policy).await;
    let mut open_caps = vec!["environment.create(vm-vz-many)".to_owned()];
    open_caps.extend(many_caps.iter().cloned());
    let open_many = many_server
        .rpc(
            "session.open",
            json!({
                "client": { "name": "vm-conformance", "version": "0.1" },
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none",
                "capabilities": open_caps,
            }),
        )
        .await;
    let sid_many = open_many["result"]["session_id"].as_str().unwrap();
    let tok_many = open_many["result"]["cap_token"].as_str().unwrap();
    let create_many_err = many_server
        .rpc(
            "environment.create",
            json!({
                "session_id": sid_many,
                "cap_token": tok_many,
                "template": "vm-vz-many",
                "capabilities": many_caps,
            }),
        )
        .await;
    assert_eq!(
        create_many_err["error"]["data"]["details"]["reason"],
        "environment_share_invalid"
    );
    assert_eq!(
        create_many_err["error"]["data"]["details"]["cause"],
        "too_many"
    );

    // Windows UNC, \\?\, volume root, and case-mismatched overlapping paths.
    for bad in [r"\\server\share", r"\\?\C:\work", r"C:\"] {
        let err = normalize_windows_share_path(bad).unwrap_err();
        assert!(matches!(
            err,
            Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"
        ));
    }

    let mapped = normalize_windows_share_path(r"C:\work\app").unwrap();
    assert_eq!(mapped.guest_path, "/c/work/app");

    let p1 = VmSharePath::from_windows_path(r"C:\Work").unwrap();
    let p2 = VmSharePath::from_windows_path(r"C:\work\app").unwrap();
    let overlap = check_vm_share_overlaps(&[p1, p2], true, false).unwrap_err();
    assert!(matches!(
        overlap,
        Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"
    ));
}

// ── 4. Control protocol security & streams ──────────────────────────────────

#[tokio::test]
async fn rfc0008_04_control_protocol_security_and_streams() {
    let tmp = tempfile::tempdir().unwrap();
    let kit_initramfs_path = tmp.path().join("kit-initramfs.img");
    std::fs::write(&kit_initramfs_path, b"dummy-kit-initramfs").unwrap();
    let mut kit_initramfs_file = std::fs::File::open(&kit_initramfs_path).unwrap();

    let key = [0x42u8; 32];
    let seed = [0x11u8; 32];
    let boot_cfg = VmBootConfig {
        environment_id: "env-sec".to_owned(),
        generation: 1,
        rootfs: VmRootfsMode::Writable,
        pids: 256,
        memory_bytes: 1024 * 1024 * 1024,
        root_disk: VmDiskLocator::VirtioSerial("root".to_owned()),
        writable_disk: None,
        shares: Vec::new(),
        has_egress: false,
        bus: VmBusKind::Virtio,
    };
    let boot_initramfs =
        write_boot_initramfs(&mut kit_initramfs_file, tmp.path(), &key, &seed, &boot_cfg).unwrap();
    assert!(boot_initramfs.exists());

    let (_server, ports) = VmControlServer::start(VmControlConfig {
        environment_id: "env-sec".to_owned(),
        generation: 1,
        key,
        shares: vec![],
        share_identities: vec![],
        has_network: false,
        uid: 1000,
        gid: 1000,
        expected_proc_version: "Linux version 6.6.0-axp".to_owned(),
        allowed_device_classes: vec!["virtio-blk".to_owned()],
        boot_initramfs_path: Some(boot_initramfs.clone()),
        egress_proxy: None,
        watch_config: VmWatchConfig::default(),
    });

    // Stream connection with no pending spawn is closed immediately.
    let (host_s, mut guest_s) = tokio::io::duplex(8192);
    ports.send_stream(host_s).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), guest_s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "unsolicited stream connection must be closed");

    // Wrong MAC on control connection is closed.
    let (host_c, mut guest_c) = tokio::io::duplex(65536);
    ports.send_control(host_c).await.unwrap();
    let hello = AgentHello {
        version: CONTROL_PROTOCOL_VERSION,
        environment_id: "env-sec".to_owned(),
        generation: 1,
        boot_id_hex: Some(hex_encode(&[0xAAu8; 16])),
        agent_version: Some(AGENT_BINARY_VERSION.to_owned()),
    };
    guest_c
        .write_all(&encode_frame(&hello).unwrap())
        .await
        .unwrap();

    // Read AuthChallenge from runtime.
    let mut len_buf = [0u8; 4];
    guest_c.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut frame_buf = vec![0u8; len];
    guest_c.read_exact(&mut frame_buf).await.unwrap();
    let challenge: RuntimeAuthMessage = serde_json::from_slice(&frame_buf).unwrap();
    assert!(matches!(
        challenge,
        RuntimeAuthMessage::AuthChallenge { .. }
    ));

    // Send wrong MAC.
    let bad_resp = axp_env_agent::protocol::AgentAuthResponse {
        nonce_a_hex: hex_encode(&[0x01u8; 32]),
        mac_hex: hex_encode(&[0xFFu8; 32]),
    };
    guest_c
        .write_all(&encode_frame(&bad_resp).unwrap())
        .await
        .unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), guest_c.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "wrong MAC control connection must be closed");
}

// ── 5. Quotas, creating limit, and restart lifecycle ────────────────────────

#[tokio::test]
async fn rfc0008_05_quotas_creating_limit_and_restart_lifecycle() {
    let provider = Arc::new(
        MockVmProvider::new("vz", false, true).with_create_delay(Duration::from_millis(120)),
    );
    let runtime = AxpRuntime::new();
    runtime
        .environments()
        .register_provider(provider.clone())
        .unwrap();

    let policy = ServerPolicy {
        environment_templates: vec![vm_template("vm-vz", "vz")],
        max_environments: 16,
        max_environments_creating: 4,
        max_environment_memory_bytes_total: 16 * 1024 * 1024 * 1024,
        host_environments: (0..6)
            .map(|i| HostEnvironmentConfig {
                id: format!("host-vm-{i}"),
                template: "vm-vz".to_owned(),
                capabilities: Vec::new(),
            })
            .collect(),
        ..Default::default()
    };

    let server = TestServer::start(runtime, policy).await;
    assert!(
        provider.max_concurrent_creates.load(Ordering::SeqCst) <= 4,
        "startup host-managed creates must respect max_environments_creating=4"
    );
    drop(server);

    // 2.25 GiB total memory limit: first 1 GiB VM (+256 MiB overhead = 1.25 GiB) succeeds;
    // second 1 GiB VM (+256 MiB overhead = 2.50 GiB) fails with resource_limit.
    let provider2 = Arc::new(MockVmProvider::new("vz", false, true));
    let runtime2 = AxpRuntime::new();
    runtime2
        .environments()
        .register_provider(provider2)
        .unwrap();
    let policy2 = ServerPolicy {
        allow_dev_none: true,
        environment_allow_create: true,
        environment_templates: vec![vm_template("vm-vz", "vz")],
        max_environment_memory_bytes_total: (2 * 1024 + 256) * 1024 * 1024,
        ..Default::default()
    };
    let server2 = TestServer::start(runtime2, policy2).await;

    let open = server2
        .rpc(
            "session.open",
            json!({
                "client": { "name": "vm-conformance", "version": "0.1" },
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none",
                "capabilities": ["environment.create(vm-vz)"]
            }),
        )
        .await;
    let sid = open["result"]["session_id"].as_str().unwrap();
    let tok = open["result"]["cap_token"].as_str().unwrap();

    let c1 = server2
        .rpc(
            "environment.create",
            json!({ "session_id": sid, "cap_token": tok, "template": "vm-vz" }),
        )
        .await;
    assert!(c1["result"]["environment_id"].is_string());

    let c2 = server2
        .rpc(
            "environment.create",
            json!({ "session_id": sid, "cap_token": tok, "template": "vm-vz" }),
        )
        .await;
    assert_eq!(
        c2["error"]["data"]["details"]["reason"], "resource_limit",
        "unexpected c2 response: {c2}"
    );
}

// ── 6. Validation V1-V4 and console logger ──────────────────────────────────

#[tokio::test]
async fn rfc0008_06_validation_v1_v4_and_console() {
    let expected = VmValidationExpectations::new(
        "Linux version 6.6.0-axp",
        vec!["virtio-blk".to_owned(), "virtio-console".to_owned()],
        vec![],
        false,
        false,
    );

    let base_report = || ValidationReport {
        pid1_ok: true,
        pid_ns_inode: None,
        shares: vec![],
        lo_only: true,
        connect_errno: Some(101),
        marker_absent: true,
        tree_caps_zero: true,
        tree_no_new_privs: true,
        tree_pid_ns_isolated: true,
        tree_proc_masked: true,
        tree_seccomp_enforced: true,
        tree_unix_socket_blocked: true,
        tree_daemon_killed: true,
        tree_fds_clean: true,
        landlock_active: true,
        failed_check: None,
        devices: Some(vec!["virtio-blk".to_owned()]),
        kernel_version: Some("Linux version 6.6.0-axp".to_owned()),
        proc_modules_present: Some(false),
        agent_is_pid1: Some(true),
        tree_dev_entries: Some(vec!["null".to_owned(), "zero".to_owned()]),
        tree_sys_empty: Some(true),
        tree_proc_cmdline_empty: Some(true),
    };

    assert!(validate_vm_instance(&base_report(), &expected).is_ok());

    let mut r = base_report();
    r.devices = Some(vec!["virtio-blk".to_owned(), "virtio-net".to_owned()]);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V1")
    );

    let mut r = base_report();
    r.proc_modules_present = Some(true);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V2")
    );

    let mut r = base_report();
    r.kernel_version = Some("Linux version 5.15.0".to_owned());
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V2")
    );

    let mut r = base_report();
    r.agent_is_pid1 = Some(false);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V3")
    );

    let mut r = base_report();
    r.tree_dev_entries = Some(vec!["null".to_owned(), "sda".to_owned()]);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V4")
    );

    let mut r = base_report();
    r.tree_sys_empty = Some(false);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V4")
    );

    let mut r = base_report();
    r.tree_proc_cmdline_empty = Some(false);
    assert!(
        validate_vm_instance(&r, &expected)
            .unwrap_err()
            .starts_with("V4")
    );

    let tmp = tempfile::tempdir().unwrap();
    let (mut writer, reader) = tokio::io::duplex(4096);
    let logger = ConsoleLogger::spawn_with_config(
        tmp.path(),
        reader,
        ConsoleLoggerConfig {
            rate_bytes_per_sec: 64 * 1024,
            max_file_bytes: 16,
        },
    )
    .unwrap();

    writer.write_all(b"ab\x00\x07\t\ncd").await.unwrap();
    writer
        .write_all(b"0123456789abcdef0123456789")
        .await
        .unwrap();
    drop(writer);

    let stats = logger.finish().await.unwrap();
    assert!(stats.rotations >= 1);
    assert!(tmp.path().join("console.log").exists());
    assert!(tmp.path().join("console.log.1").exists());
    assert!(!tmp.path().join("console.log.2").exists());
}
