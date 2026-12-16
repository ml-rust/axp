#![cfg(unix)]
#![allow(deprecated)]
//! RFC 0009 §11 conformance: process trees in an environment across a runtime
//! restart. The provider here stands in for the `oci` agent. It keeps its trees
//! and their exits while no runtime is connected, and takes no part in their
//! output.

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axp_core::durable::DurableStore;
use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate,
    EnvironmentTemplateConfig, ExitStatus, HostEnvironmentConfig, ImagePullPolicy,
    InstanceValidation, KeptTree, ProbeReport, ProcessSignal, RootfsMode, TreeReattachSpec,
};
use axp_core::{
    ArtifactStore, AxpRuntime, CapabilitySet, DEFAULT_ARTIFACT_MAX_BYTES, Error, Result,
};
use axp_proto::{Capability, EnforcementTier, EnvironmentState, PROTOCOL_VERSION};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};

const ENV_ID: &str = "kept_env";
const NET_GRANT: &str = "net.connect(allowed.example:443)";

// ── The stand-in agent ──────────────────────────────────────────────────────

struct Tree {
    pid: u32,
    exit: watch::Receiver<Option<ExitStatus>>,
    proxy_password: Option<String>,
}

#[derive(Default)]
struct Agent {
    trees: Mutex<HashMap<String, Tree>>,
    record: Mutex<Option<EnvironmentRecord>>,
    /// The tree ids the runtime asked to keep at each adoption.
    adopted: Mutex<Vec<HashSet<String>>>,
    killed: Mutex<Vec<String>>,
}

impl Agent {
    fn start(&self, exec: EnvironmentExec, reattach: &TreeReattachSpec) -> Result<KeptTree> {
        let fail = |e: std::io::Error| Error::ExecutionFailed {
            reason: e.to_string(),
        };
        let mut cmd = std::process::Command::new(&exec.argv[0]);
        cmd.args(&exec.argv[1..]);
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut streams: Vec<OwnedFd> = Vec::new();
        if exec.tty {
            // A socket pair carries the bytes a PTY would.
            let (master, slave) = std::os::unix::net::UnixStream::pair().map_err(fail)?;
            let slave = OwnedFd::from(slave);
            cmd.stdin(Stdio::from(slave.try_clone().map_err(fail)?))
                .stdout(Stdio::from(slave.try_clone().map_err(fail)?))
                .stderr(Stdio::from(slave));
            streams.push(master.into());
        } else {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
        let mut child = cmd.spawn().map_err(fail)?;
        drop(cmd);
        streams.extend(child.stdout.take().map(OwnedFd::from));
        streams.extend(child.stderr.take().map(OwnedFd::from));

        let pid = child.id();
        let timeout = reattach.job_timeout_ms.map(Duration::from_millis);
        let (tx, exit) = watch::channel(None);
        // A plain thread: the agent outlives every runtime of the test.
        std::thread::spawn(move || {
            let started = Instant::now();
            let mut reason = None;
            let status = loop {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    break status;
                }
                if reason.is_none() && timeout.is_some_and(|t| started.elapsed() >= t) {
                    reason = Some("timed_out".to_owned());
                    kill("-KILL", pid);
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let signal = std::os::unix::process::ExitStatusExt::signal(&status);
            let _ = tx.send(Some(ExitStatus {
                code: status.code(),
                signal: signal.map(|s| s.to_string()),
                reason,
            }));
        });

        let mut trees = self.trees.lock().expect("trees");
        let tree_id = format!("t-{}", trees.len());
        trees.insert(
            tree_id.clone(),
            Tree {
                pid,
                exit,
                proxy_password: exec.proxy_password,
            },
        );
        Ok(KeptTree { tree_id, streams })
    }

    fn pid(&self, tree_id: &str) -> Option<u32> {
        self.trees
            .lock()
            .expect("trees")
            .get(tree_id)
            .map(|t| t.pid)
    }
}

fn kill(signal: &str, pgid: u32) {
    let _ = std::process::Command::new("kill")
        .args([signal, "--", &format!("-{pgid}")])
        .stderr(Stdio::null())
        .status();
}

struct Provider(Arc<Agent>);

fn guarantees() -> Vec<String> {
    vec![
        "env.process_isolation".to_owned(),
        "env.host_fs_scope".to_owned(),
        "env.host_ipc_none".to_owned(),
    ]
}

impl Provider {
    fn handle(&self) -> Box<dyn EnvironmentHandle> {
        Box::new(Handle {
            agent: Arc::clone(&self.0),
            validation: InstanceValidation {
                guarantees: guarantees(),
                checks_run: vec!["stand-in".to_owned()],
                shares_verified: Vec::new(),
            },
        })
    }
}

impl EnvironmentProvider for Provider {
    fn id(&self) -> &str {
        "kept"
    }

    fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        Box::pin(async {
            ProbeReport::ok(
                EnforcementTier::Container,
                guarantees(),
                vec!["command".to_owned(), "terminal".to_owned()],
            )
        })
    }

    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
        Box::pin(async move {
            *self.0.record.lock().expect("record") = Some(EnvironmentRecord {
                environment_id: spec.environment_id,
                generation: spec.generation,
                template: spec.template.name,
                config_hash: spec.config_hash,
                host_managed: spec.host_managed,
                owner_session_id: spec.owner_session_id,
                egress_socket_path: spec.egress_socket_path,
            });
            Ok(self.handle())
        })
    }

    fn existing<'a>(&'a self, _host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
        Box::pin(async {
            Ok(self
                .0
                .record
                .lock()
                .expect("record")
                .clone()
                .into_iter()
                .collect())
        })
    }

    fn adopt<'a>(
        &'a self,
        _record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        Box::pin(async { panic!("the runtime must name the trees it restored") })
    }

    fn adopt_with_restored_trees<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
        restored: &'a HashSet<String>,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        Box::pin(async move {
            *self.0.record.lock().expect("record") = Some(record.clone());
            self.0
                .adopted
                .lock()
                .expect("adopted")
                .push(restored.clone());
            Ok(self.handle())
        })
    }
}

struct Handle {
    agent: Arc<Agent>,
    validation: InstanceValidation,
}

impl EnvironmentHandle for Handle {
    fn validation(&self) -> &InstanceValidation {
        &self.validation
    }

    fn spawn(&self, _spec: EnvironmentExec) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>> {
        Box::pin(async { panic!("every tree of this suite is kept") })
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        Box::pin(std::future::pending())
    }

    fn remove(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn supports_reattach_trees(&self) -> bool {
        true
    }

    fn spawn_kept(
        &self,
        spec: EnvironmentExec,
        reattach: TreeReattachSpec,
    ) -> BoxFuture<'_, Result<KeptTree>> {
        Box::pin(async move { self.agent.start(spec, &reattach) })
    }

    fn signal_kept_tree(
        &self,
        tree_id: String,
        signal: ProcessSignal,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let name = match signal {
                ProcessSignal::Interrupt => "-INT",
                ProcessSignal::Terminate => "-TERM",
                ProcessSignal::Hangup => "-HUP",
                ProcessSignal::Quit => "-QUIT",
                ProcessSignal::Kill => "-KILL",
            };
            if let Some(pid) = self.agent.pid(&tree_id) {
                kill(name, pid);
            }
            Ok(())
        })
    }

    fn update_kept_tree_deadlines(
        &self,
        _tree_id: String,
        _session_expires_at_ms: Option<u64>,
        _session_idle_deadline_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn wait_kept_tree_exit(&self, tree_id: String) -> BoxFuture<'_, Result<ExitStatus>> {
        let exit = self
            .agent
            .trees
            .lock()
            .expect("trees")
            .get(&tree_id)
            .map(|t| t.exit.clone());
        Box::pin(async move {
            let mut exit = exit.ok_or_else(|| Error::ResourceUnavailable {
                reason: format!("no tree `{tree_id}`"),
            })?;
            let status = exit.wait_for(Option::is_some).await.expect("agent").clone();
            Ok(status.expect("an exit"))
        })
    }

    fn kill_kept_tree(&self, tree_id: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if let Some(pid) = self.agent.pid(&tree_id) {
                kill("-KILL", pid);
            }
            self.agent.killed.lock().expect("killed").push(tree_id);
            Ok(())
        })
    }
}

// ── Keeper subprocess ───────────────────────────────────────────────────────

#[test]
fn keeper_subprocess_entry() {
    let Some(arg1) = std::env::var_os("AXP_TEST_KEEPER_ARG1") else {
        return;
    };
    let mut args = vec![std::ffi::OsString::from("axp-keeper-test"), arg1];
    for name in [
        "AXP_TEST_KEEPER_ARG2",
        "AXP_TEST_KEEPER_ARG3",
        "AXP_TEST_KEEPER_ARG4",
    ] {
        args.push(std::env::var_os(name).unwrap_or_default());
    }
    if let Some(arg5) = std::env::var_os("AXP_TEST_KEEPER_ARG5").filter(|a| !a.is_empty()) {
        args.push(arg5);
    }
    std::process::exit(axp_core::keeper::job_runner::run_keeper_with_args(args));
}

fn write_keeper_wrapper(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().expect("current_exe");
    let script = dir.join("keeper-wrapper.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n\
             export AXP_TEST_KEEPER_ARG1=\"$1\" AXP_TEST_KEEPER_ARG2=\"$2\"\n\
             export AXP_TEST_KEEPER_ARG3=\"$3\" AXP_TEST_KEEPER_ARG4=\"$4\"\n\
             export AXP_TEST_KEEPER_ARG5=\"$5\"\n\
             exec '{}' --exact keeper_subprocess_entry\n",
            exe.display()
        ),
    )
    .expect("write keeper wrapper");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    script
}

// ── Host ────────────────────────────────────────────────────────────────────

struct Host {
    dir: tempfile::TempDir,
    wrapper: PathBuf,
    agent: Arc<Agent>,
    job_timeout: Option<Duration>,
    /// Run the environment in a real container instead of the stand-in.
    live: Option<Live>,
}

/// The real `oci` provider's inputs.
struct Live {
    image: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    agent_binary: PathBuf,
}

struct Server {
    base: String,
    http: reqwest::Client,
    /// The environment has network grants.
    net: bool,
    stop: oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
    /// The server's own runtime. Dropping it ends every task of the server,
    /// as the end of its process does.
    rt: tokio::runtime::Runtime,
}

impl Drop for Host {
    /// A host environment outlives its server, so remove this test's container.
    fn drop(&mut self) {
        if self.live.is_none() {
            return;
        }
        let podman = |args: &[&str]| std::process::Command::new("podman").args(args).output();
        let label = format!("label=axp.host_id={}", self.host_id());
        if let Ok(listed) = podman(&["ps", "-aq", "--filter", &label]) {
            for id in String::from_utf8_lossy(&listed.stdout).split_whitespace() {
                let _ = podman(&["rm", "-f", "-t", "0", id]);
            }
        }
    }
}

impl Host {
    /// Unique per test process: containers carry it as a label.
    fn host_id(&self) -> String {
        format!("env-host-{}", std::process::id())
    }

    fn new(job_timeout: Option<Duration>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let wrapper = write_keeper_wrapper(dir.path());
        Self {
            dir,
            wrapper,
            agent: Arc::default(),
            job_timeout,
            live: None,
        }
    }

    fn provider(&self) -> Arc<dyn EnvironmentProvider> {
        #[cfg(target_os = "linux")]
        if let Some(live) = &self.live {
            return Arc::new(axp_env_oci::OciEnvironmentProvider::new(
                axp_env_oci::OciProviderConfig {
                    agent_binary: live.agent_binary.clone(),
                    // Apart from any environment of the user.
                    state_root: self.path("oci"),
                    ..axp_env_oci::OciProviderConfig::default()
                },
            ));
        }
        Arc::new(Provider(Arc::clone(&self.agent)))
    }

    /// The network grant of the stand-in. The container gets no network.
    fn net_grants(&self) -> Vec<Capability> {
        match self.live {
            Some(_) => Vec::new(),
            None => vec![Capability(NET_GRANT.to_owned())],
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Start a server over the host's state directory and wait for its
    /// environment.
    async fn start(&self) -> (Server, axp_core::RestoredState) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("server runtime");
        let in_server = rt.enter();
        let window = Duration::from_secs(60);
        let state_dir = self.path("state");
        // A stopped server's last tasks close the store.
        let deadline = Instant::now() + Duration::from_secs(5);
        let store = loop {
            match DurableStore::open(&state_dir, &self.host_id()) {
                Ok(store) => break store,
                Err(err) => assert!(Instant::now() < deadline, "open store: {err}"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let artifacts =
            ArtifactStore::on_disk(state_dir.join("artifacts"), DEFAULT_ARTIFACT_MAX_BYTES)
                .expect("artifacts");
        let runtime = AxpRuntime::new()
            .with_job_timeout(self.job_timeout)
            .with_artifacts(artifacts);
        runtime
            .environments()
            .register_provider(self.provider())
            .expect("register provider");
        let restored = runtime
            .enable_durable_with_reattach(store, window, 16, Some(self.wrapper.clone()))
            .expect("enable durable");
        let mut wire = vec![
            Capability("proc.spawn".to_owned()),
            Capability("channel.open(terminal)".to_owned()),
            Capability("channel.control(terminal)".to_owned()),
            Capability("channel.observe(terminal)".to_owned()),
            Capability(format!("environment.bind({ENV_ID})")),
        ];
        wire.extend(self.net_grants());
        let caps = CapabilitySet::from_wire(&wire).expect("capabilities");
        let (provider, image) = match &self.live {
            Some(live) => ("oci", live.image.as_str()),
            None => ("kept", "none"),
        };
        let policy = ServerPolicy::default()
            .with_host_id(self.host_id())
            .with_allow_dev_none(true)
            .with_default_sandbox_tier(EnforcementTier::DevNone)
            .with_default_workspace_empty()
            .with_max_capabilities(caps.clone())
            .with_default_capabilities(caps)
            .with_state_dir(Some(state_dir.clone()))
            .with_reattach_window(window)
            .with_max_keepers(16)
            .with_reserved_config_dirs(vec![state_dir])
            .with_environment_templates(vec![EnvironmentTemplateConfig {
                name: "kept_tpl".to_owned(),
                description: "stand-in".to_owned(),
                provider: provider.to_owned(),
                image: image.to_owned(),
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
                disk_bytes: None,
                max_capabilities: self.net_grants(),
                create_timeout_ms: 30_000,
            }])
            .with_host_environments(vec![HostEnvironmentConfig {
                id: ENV_ID.to_owned(),
                template: "kept_tpl".to_owned(),
                capabilities: self.net_grants(),
            }]);
        let state = AppState::with_runtime(runtime)
            .with_policy(policy)
            .with_restored_state(restored.clone());
        let environments = state.runtime.environments().clone();
        drop(in_server);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let base = format!("http://{}", listener.local_addr().expect("local_addr"));
        let (stop, stopped) = oneshot::channel();
        let join = rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
            let _ = serve_with_shutdown(listener, state, async move {
                let _ = stopped.await;
            })
            .await;
        });
        eventually("the environment runs", || {
            environments
                .get_environment_binding_snapshot(ENV_ID)
                .is_ok_and(|s| s.state == EnvironmentState::Running)
        })
        .await;
        (
            Server {
                base,
                http: reqwest::Client::new(),
                net: self.live.is_none(),
                stop,
                join,
                rt,
            },
            restored,
        )
    }
}

impl Server {
    async fn rpc(&self, method: &str, params: Value) -> Value {
        let resp: Value = self
            .http
            .post(&self.base)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("decode");
        assert!(resp.get("error").is_none(), "{method}: {resp}");
        resp["result"].clone()
    }

    async fn open(&self) -> Value {
        let mut capabilities = vec![
            "proc.spawn".to_owned(),
            "channel.open(terminal)".to_owned(),
            "channel.control(terminal)".to_owned(),
            "channel.observe(terminal)".to_owned(),
            format!("environment.bind({ENV_ID})"),
        ];
        if self.net {
            capabilities.push(NET_GRANT.to_owned());
        }
        let open = self
            .rpc(
                "session.open",
                json!({
                    "protocol_version": PROTOCOL_VERSION,
                    "capabilities": capabilities,
                    "resources": [{ "kind": "environment", "id": ENV_ID }],
                    "profiles": {
                        "axp.execution": ["1.0"],
                        "axp.state": ["1.0"],
                        "axp.artifact": ["1.0"],
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"],
                        "axp.lease": ["0.1"],
                        "axp.environment": ["0.1"],
                    },
                }),
            )
            .await;
        assert_eq!(open["lifecycle"]["reattach_running"], true, "{open}");
        json!({ "session_id": open["session_id"], "cap_token": open["cap_token"] })
    }

    async fn start_job(&self, auth: &Value, command: &str) -> String {
        let job = self
            .rpc(
                "job.start",
                with(auth, json!({ "kind": "command", "command": command })),
            )
            .await;
        job["job_id"].as_str().expect("job_id").to_owned()
    }

    async fn job_status(&self, auth: &Value, job_id: &str) -> Value {
        self.rpc("job.status", with(auth, json!({ "job_id": job_id })))
            .await
    }

    async fn job_end(&self, auth: &Value, job_id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = self.job_status(auth, job_id).await["status"].clone();
            if status["status"] != "running" {
                return status;
            }
            assert!(Instant::now() < deadline, "job {job_id} still runs");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stop the runtime as a clean server shutdown does. Its trees stay.
    async fn shutdown(self) {
        drop(self.http);
        let _ = self.stop.send(());
        let _ = self.join.await;
        self.rt.shutdown_background();
    }
}

fn with(auth: &Value, extra: Value) -> Value {
    let mut params = auth.clone();
    for (k, v) in extra.as_object().expect("object") {
        params[k] = v.clone();
    }
    params
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The status code the environment's proxy gives `password` for a host no
/// grant covers: `403` for a known credential, `407` for an unknown one.
async fn proxy_status(socket: &Path, password: &str) -> String {
    use base64::Engine as _;

    let auth = base64::engine::general_purpose::STANDARD.encode(format!("axp:{password}"));
    let mut conn = tokio::net::UnixStream::connect(socket)
        .await
        .expect("connect to the proxy");
    conn.write_all(
        format!("CONNECT denied.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("send CONNECT");
    let mut reply = String::new();
    conn.read_to_string(&mut reply).await.expect("read reply");
    reply.split(' ').nth(1).unwrap_or_default().to_owned()
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_01_job_keeps_output_exit_and_egress_across_a_restart() {
    let host = Host::new(None);
    let go = host.path("go");
    let wrote = host.path("wrote");

    let (server, _) = host.start().await;
    let auth = server.open().await;
    // 300 KiB is more than a pipe holds, so the job blocks with no reader.
    let job = server
        .start_job(
            &auth,
            &format!(
                "echo first; while [ ! -e '{go}' ]; do sleep 0.02; done; \
                 head -c 300000 /dev/zero | tr '\\0' x; touch '{wrote}'; \
                 while [ ! -e '{go}2' ]; do sleep 0.02; done; echo last; exit 7",
                go = go.display(),
                wrote = wrote.display(),
            ),
        )
        .await;
    assert_eq!(server.job_status(&auth, &job).await["reattachable"], true);
    server.shutdown().await;

    std::fs::write(&go, b"").expect("go");
    eventually("the job writes while no server runs", || wrote.exists()).await;

    let (server, restored) = host.start().await;
    assert_eq!(restored.reattached_jobs, 1);
    {
        let adopted = host.agent.adopted.lock().expect("adopted");
        assert_eq!(adopted.len(), 1);
        assert!(adopted[0].contains("t-0"), "{adopted:?}");
    }
    assert_eq!(
        server.job_status(&auth, &job).await["status"]["status"],
        "running"
    );

    // The tree's old credential works on the new server's proxy.
    let socket = host
        .agent
        .record
        .lock()
        .expect("record")
        .as_ref()
        .and_then(|r| r.egress_socket_path.clone())
        .expect("egress socket");
    let password = host.agent.trees.lock().expect("trees")["t-0"]
        .proxy_password
        .clone()
        .expect("proxy credential");
    let deadline = Instant::now() + Duration::from_secs(15);
    while proxy_status(&socket, &password).await != "403" {
        assert!(Instant::now() < deadline, "the credential is not restored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    std::fs::write(host.path("go2"), b"").expect("go2");
    let status = server.job_end(&auth, &job).await;
    assert_eq!(status, json!({ "status": "exited", "code": 7 }));
    // The runtime withdraws the credential right after it reports the exit.
    let deadline = Instant::now() + Duration::from_secs(15);
    while proxy_status(&socket, &password).await != "407" {
        assert!(
            Instant::now() < deadline,
            "the credential outlives the tree"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let log = axp_core::keeper::tail_reader::JobLogTailReader::open(
        host.path("state").join("jobs").join(format!("{job}.log")),
        16 << 20,
    )
    .expect("open job log")
    .poll()
    .expect("read job log");
    let output: Vec<u8> = log.iter().flat_map(|e| e.data.to_vec()).collect();
    assert_eq!(output.len(), "first\n".len() + 300_000 + "last\n".len());
    assert!(output.ends_with(b"last\n"));
    assert!(host.agent.killed.lock().expect("killed").is_empty());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_02_job_timeout_that_passes_while_no_server_runs() {
    let host = Host::new(Some(Duration::from_secs(2)));
    let (server, _) = host.start().await;
    let auth = server.open().await;
    let job = server.start_job(&auth, "sleep 60").await;
    server.shutdown().await;
    let exit = host.agent.trees.lock().expect("trees")["t-0"].exit.clone();
    eventually("the agent enforces the timeout", || exit.borrow().is_some()).await;

    let (server, _) = host.start().await;
    let status = server.job_end(&auth, &job).await;
    assert_eq!(status["status"], "failed", "{status}");
    assert_eq!(status["detail"]["kind"], "timeout", "{status}");
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_03_cancel_after_a_restart_kills_the_tree() {
    let host = Host::new(None);
    let (server, _) = host.start().await;
    let auth = server.open().await;
    let job = server.start_job(&auth, "sleep 60").await;
    server.shutdown().await;

    let (server, _) = host.start().await;
    server
        .rpc("job.cancel", with(&auth, json!({ "job_id": job })))
        .await;
    let status = server.job_end(&auth, &job).await;
    assert_eq!(status["status"], "killed", "{status}");
    let exit = host.agent.trees.lock().expect("trees")["t-0"].exit.clone();
    eventually("the tree is gone", || exit.borrow().is_some()).await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_04_lost_keeper_stops_the_tree() {
    let host = Host::new(None);
    let (server, _) = host.start().await;
    let auth = server.open().await;
    let job = server.start_job(&auth, "sleep 60").await;
    let identity =
        axp_core::keeper::records::read_identity(&host.path("state").join("keepers").join(&job))
            .expect("read identity")
            .expect("keeper identity");
    let killed = std::process::Command::new("kill")
        .args(["-KILL", &identity.pid.to_string()])
        .status()
        .expect("kill the keeper");
    assert!(killed.success());

    let status = server.job_end(&auth, &job).await;
    assert_eq!(status["status"], "interrupted", "{status}");
    let exit = host.agent.trees.lock().expect("trees")["t-0"].exit.clone();
    eventually("the tree is gone", || exit.borrow().is_some()).await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_05_terminal_reattaches_and_closes_with_its_tree() {
    let host = Host::new(None);
    let (server, _) = host.start().await;
    let auth = server.open().await;
    let opened = server
        .rpc(
            "channel.open",
            with(
                &auth,
                json!({
                    "kind": "terminal",
                    "params": { "argv": ["/bin/sh", "-c", "echo TERM_MARKER; exec cat"] },
                }),
            ),
        )
        .await;
    let channel = opened["channel_id"].clone();
    let screen_of = |value: &Value| value["value"].to_string().contains("TERM_MARKER");
    let screen = with(
        &auth,
        json!({ "uri": format!("state://channel/{}/screen", channel.as_str().expect("id")) }),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !screen_of(&server.rpc("state.read", screen.clone()).await) {
        assert!(Instant::now() < deadline, "no terminal output");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.shutdown().await;

    let (server, restored) = host.start().await;
    assert_eq!(restored.reattached_channels, 1);
    let params = with(&auth, json!({ "channel_id": channel }));
    let status = server.rpc("channel.status", params.clone()).await;
    assert_eq!(status["state"], "open", "{status}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !screen_of(&server.rpc("state.read", screen.clone()).await) {
        assert!(Instant::now() < deadline, "the screen was not restored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let exit = host.agent.trees.lock().expect("trees")["t-0"].exit.clone();
    assert!(exit.borrow().is_none(), "the tree runs across the restart");

    server.rpc("channel.close", params).await;
    eventually("the close ends the tree", || exit.borrow().is_some()).await;
    server.shutdown().await;
}

/// The same restart with the real agent in a rootless Podman container. Runs
/// when `AXP_OCI_LIVE_REQUIRED=1`, with the inputs of `rfc0006_05`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_env_06_live_podman_restart() {
    use axp_client::{ChannelFrame, Client};
    use axp_proto::{ChannelRole, TerminalSignal};

    if std::env::var("AXP_OCI_LIVE_REQUIRED").as_deref() != Ok("1") {
        eprintln!("SKIP rfc0009_env_06_live_podman_restart: AXP_OCI_LIVE_REQUIRED is not 1");
        return;
    }
    let input = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is required"));
    let mut host = Host::new(None);
    host.live = Some(Live {
        image: input("AXP_OCI_TEST_IMAGE"),
        agent_binary: PathBuf::from(input("AXP_ENV_AGENT_BIN")),
    });

    let (server, _) = host.start().await;
    let auth = server.open().await;
    // Ends while no server runs, after more output than a pipe holds.
    let ended = server
        .start_job(
            &auth,
            "echo first; sleep 3; head -c 300000 /dev/zero | tr '\\0' x; echo last; exit 7",
        )
        .await;
    // Runs across the restart.
    let running = server
        .start_job(&auth, "sleep 20; echo survived; exit 4")
        .await;
    let cancelled = server.start_job(&auth, "sleep 300").await;
    for job in [&ended, &running, &cancelled] {
        assert_eq!(server.job_status(&auth, job).await["reattachable"], true);
    }
    let channel: axp_proto::ChannelId = serde_json::from_value(
        server
            .rpc(
                "channel.open",
                with(
                    &auth,
                    json!({
                        "kind": "terminal",
                        "params": { "argv": ["/bin/sh", "-c", "echo TERM_MARKER; exec cat"] },
                    }),
                ),
            )
            .await["channel_id"]
            .clone(),
    )
    .expect("channel id");
    server.shutdown().await;
    tokio::time::sleep(Duration::from_secs(6)).await;

    let (server, restored) = host.start().await;
    assert_eq!(restored.reattached_jobs, 3);
    assert_eq!(restored.reattached_channels, 1);
    assert_eq!(
        server.job_status(&auth, &running).await["status"]["status"],
        "running"
    );
    assert_eq!(
        server.job_end(&auth, &ended).await,
        json!({ "status": "exited", "code": 7 })
    );
    let log = axp_core::keeper::tail_reader::JobLogTailReader::open(
        host.path("state").join("jobs").join(format!("{ended}.log")),
        16 << 20,
    )
    .expect("open job log")
    .poll()
    .expect("read job log");
    let output: Vec<u8> = log.iter().flat_map(|e| e.data.to_vec()).collect();
    assert_eq!(output.len(), "first\n".len() + 300_000 + "last\n".len());

    server
        .rpc("job.cancel", with(&auth, json!({ "job_id": cancelled })))
        .await;
    assert_eq!(server.job_end(&auth, &cancelled).await["status"], "killed");

    // The terminal replays, takes input, and gets its signal from the agent.
    let client = Client::new(&server.base).expect("client");
    let sid = serde_json::from_value(auth["session_id"].clone()).expect("session id");
    let token = auth["cap_token"].as_str().expect("token").to_owned();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut terminal = loop {
        match client
            .channel_attach(&sid, &token, &channel, ChannelRole::Control, Some(0))
            .await
        {
            Ok(conn) => break conn,
            Err(err) => assert!(Instant::now() < deadline, "attach: {err}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    terminal.send_resize(0, 100, 40).await.expect("resize");
    terminal
        .send_data(1, b"typed after restart\n")
        .await
        .expect("input");
    let mut text = String::new();
    // Once from the terminal's echo and once from `cat`.
    while text.matches("typed after restart").count() < 2 {
        let frame = tokio::time::timeout(Duration::from_secs(15), terminal.recv())
            .await
            .unwrap_or_else(|_| panic!("no terminal frame after {text:?}"))
            .expect("terminal frame");
        match frame {
            Some(ChannelFrame::Data { payload, .. }) => {
                text.push_str(&String::from_utf8_lossy(&payload));
            }
            Some(_) => {}
            None => panic!("the terminal ended after {text:?}"),
        }
    }
    assert!(text.contains("TERM_MARKER"), "{text:?}");
    terminal
        .send_signal(2, TerminalSignal::Int)
        .await
        .expect("signal");
    let deadline = Instant::now() + Duration::from_secs(15);
    while server
        .rpc(
            "channel.status",
            with(&auth, json!({ "channel_id": channel })),
        )
        .await["state"]
        != "closed"
    {
        assert!(Instant::now() < deadline, "SIGINT did not end the terminal");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        server.job_end(&auth, &running).await,
        json!({ "status": "exited", "code": 4 })
    );
    server.shutdown().await;
}
