#![allow(deprecated)]
//! Conformance suite for RFC 0009 (Reattach Running Jobs and Terminals Across
//! Server Restarts).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axp_core::durable::{DurableStore, SessionRecord};
#[cfg(unix)]
use axp_core::keeper::records::{is_keeper_identity_alive, read_identity};
use axp_core::keeper::{check_macos_socket_path_len, probe_keeper_binary};
use axp_core::{
    ArtifactStore, AxpRuntime, CapToken, DEFAULT_ARTIFACT_MAX_BYTES, TokenDigest, Workspace,
};
use axp_proto::{EnforcementTier, PROTOCOL_VERSION, SessionId};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::sync::oneshot;

const TERMINAL_STATUSES: &[&str] = &["exited", "killed", "failed", "interrupted"];

struct TestServer {
    base: String,
    client: Client,
    shutdown_tx: Option<oneshot::Sender<()>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    join: Option<tokio::task::JoinHandle<()>>,
}

impl TestServer {
    async fn start(state: AppState) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral TCP listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, state, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });
        Self {
            base: format!("http://{addr}"),
            client: Client::new(),
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        let resp = self
            .client
            .post(&self.base)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }))
            .send()
            .await
            .expect("send JSON-RPC request");
        resp.json().await.expect("decode JSON-RPC response")
    }

    fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    async fn shutdown_and_wait(mut self) {
        let client = std::mem::replace(&mut self.client, Client::new());
        drop(client);
        self.shutdown();
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
        // Let Tokio poll and drop any tasks aborted during `AxpRuntime::shutdown()`.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn open_dev_session(server: &TestServer, ws: &Path) -> (String, String, Value) {
    let open = server
        .rpc(
            "session.open",
            json!({
                "protocol_version": PROTOCOL_VERSION,
                "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": [
                    "fs.read($workspace)",
                    "fs.write($workspace)",
                    "proc.spawn",
                ],
            }),
        )
        .await;
    assert!(
        open.get("error").is_none(),
        "session.open returned error: {open}"
    );
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();
    (sid, token, open["result"].clone())
}

async fn poll_job_until_terminal(
    server: &TestServer,
    sid: &str,
    token: &str,
    job_id: &str,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = server
            .rpc(
                "job.status",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "job_id": job_id,
                }),
            )
            .await;
        assert!(
            status.get("error").is_none(),
            "job.status returned error: {status}"
        );
        let disc = status["result"]["status"]["status"].as_str().unwrap_or("");
        if TERMINAL_STATUSES.contains(&disc) {
            return status["result"].clone();
        }
        assert!(
            Instant::now() < deadline,
            "job {job_id} did not reach terminal state: {status}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_01_config_and_startup_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).expect("create workspace");

    // 1. window == 0 -> lifecycle.reattach_running == false and job.status omits reattachable.
    let state = AppState::with_runtime(AxpRuntime::new())
        .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
        .expect("try_with_policy");
    let mut server = TestServer::start(state).await;
    let (sid, token, open_result) = open_dev_session(&server, &ws).await;
    assert_eq!(open_result["lifecycle"]["reattach_running"], false);

    let start = server
        .rpc(
            "job.start",
            json!({
                "session_id": sid,
                "cap_token": token,
                "kind": "command",
                "command": "printf 'ok\\n'",
            }),
        )
        .await;
    assert!(start.get("error").is_none(), "job.start: {start}");
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();
    let status = poll_job_until_terminal(&server, &sid, &token, &jid).await;
    assert!(
        status.get("reattachable").is_none(),
        "reattachable must be omitted when reattach_window == 0: {status}"
    );
    server.shutdown();

    // 2. window > 0 without state_dir fails naming both --reattach-window-secs and --state-dir.
    let err = ServerPolicy::default()
        .with_reattach_window(Duration::from_secs(60))
        .validate_startup()
        .expect_err("reattach_window > 0 without state_dir must fail");
    assert!(
        err.contains("--reattach-window-secs") && err.contains("--state-dir"),
        "error must name --reattach-window-secs and --state-dir: {err}"
    );

    // 3. probe_keeper_binary on a non-keeper binary fails naming run_helper_if_requested.
    #[cfg(unix)]
    let probe_err = {
        use std::os::unix::fs::PermissionsExt;
        let non_keeper = dir.path().join("not-a-keeper.sh");
        std::fs::write(&non_keeper, "#!/bin/sh\nexit 0\n").expect("write non-keeper");
        std::fs::set_permissions(&non_keeper, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        probe_keeper_binary(&non_keeper).expect_err("non-keeper binary must fail probe")
    };
    #[cfg(not(unix))]
    let probe_err = probe_keeper_binary(&dir.path().join("missing-keeper.exe"))
        .expect_err("missing keeper binary must fail probe");
    assert!(
        probe_err.contains("run_helper_if_requested"),
        "probe error must name run_helper_if_requested: {probe_err}"
    );

    // 4. check_macos_socket_path_len rejects > 103 bytes with the exact byte length.
    check_macos_socket_path_len(Path::new("/tmp/axp")).expect("short path must pass");
    let long_dir = PathBuf::from(format!("/tmp/{}", "a".repeat(80)));
    let expected_len = long_dir
        .join("keepers")
        .join("j_18446744073709551615")
        .join("sock")
        .as_os_str()
        .as_encoded_bytes()
        .len();
    assert!(expected_len > 103);
    let macos_err =
        check_macos_socket_path_len(&long_dir).expect_err("over-103-byte socket path must fail");
    assert!(
        macos_err.contains("103") && macos_err.contains(&expected_len.to_string()),
        "error must include 103 and {expected_len}: {macos_err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_02_reserved_state_dir_rejected_on_open_and_job_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().join("host");
    let state_dir = parent.join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let state = AppState::with_runtime(AxpRuntime::new())
        .try_with_policy(
            ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_state_dir(Some(state_dir.clone())),
        )
        .expect("try_with_policy");
    let mut server = TestServer::start(state).await;

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut candidate_paths = vec![
        ("parent", parent.clone()),
        ("inside", state_dir.join("keepers").join("j_1").join("key")),
    ];
    #[cfg(unix)]
    {
        let symlink = dir.path().join("link_to_state");
        std::os::unix::fs::symlink(&state_dir, &symlink).expect("create symlink");
        candidate_paths.push(("symlink", symlink.join("keepers").join("j_1").join("key")));
    }

    for (label, path) in candidate_paths {
        let resp = server
            .rpc(
                "session.open",
                json!({
                    "protocol_version": PROTOCOL_VERSION,
                    "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                    "sandbox_tier": "dev-none",
                    "capabilities": [format!("fs.read({})", path.display())],
                }),
            )
            .await;
        assert_eq!(
            resp["error"]["data"]["kind"], "forbidden",
            "{label}: expected forbidden error: {resp}"
        );
        assert_eq!(
            resp["error"]["data"]["details"]["reason"], "grant_unenforced",
            "{label}: expected grant_unenforced: {resp}"
        );
        assert_eq!(
            resp["error"]["data"]["details"]["cause"], "reserved_path",
            "{label}: expected reserved_path: {resp}"
        );
    }
    server.shutdown();

    // Legacy durable session with an overlapping grant ends at restart.
    let legacy_state_dir = dir.path().join("legacy_state");
    let legacy_sid = SessionId("s_legacy_reserved".to_owned());
    let token = CapToken::generate().expect("generate token");
    {
        let store = DurableStore::open(&legacy_state_dir, "legacy-host").expect("open store");
        let now_ms = 1_700_000_000_000_u64;
        let record = SessionRecord {
            id: legacy_sid.clone(),
            parent_session_id: None,
            token_digest: TokenDigest::of(&token).as_hex().to_owned(),
            workspace: Some(Workspace::new(&ws).expect("workspace").root().to_path_buf()),
            tier: EnforcementTier::DevNone,
            capabilities: vec![format!(
                "fs.read({})",
                legacy_state_dir
                    .join("keepers")
                    .join("j_1")
                    .join("key")
                    .display()
            )],
            allow_in_process_providers: false,
            protocol_version: PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: Default::default(),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            created_at_ms: now_ms,
            expires_at_ms: None,
            idle_timeout_ms: None,
            last_activity_ms: now_ms,
            max_egress_audit_events: 0,
            bound_environment: None,
            ephemeral_workspace: None,
            ended: false,
            audit_truncated: false,
            next_audit_seq: 0,
            extensions: Default::default(),
        };
        store
            .insert_session_for_test(&record)
            .expect("insert legacy session");
    }

    let artifacts = ArtifactStore::on_disk(
        legacy_state_dir.join("artifacts"),
        DEFAULT_ARTIFACT_MAX_BYTES,
    )
    .expect("artifact store");
    let runtime = AxpRuntime::new().with_artifacts(artifacts);
    let store = DurableStore::open(&legacy_state_dir, "legacy-host").expect("reopen store");
    let restored = runtime.enable_durable(store).expect("enable_durable");
    assert_eq!(restored.ended_sessions, 1);
    assert!(
        !runtime.sessions().authorize(&legacy_sid, token.expose()),
        "legacy session with overlapping grant must not remain authorized"
    );
}

/// A session restored from `--state-dir` still answers `session.audit`, and
/// the log names the restore.
#[tokio::test(flavor = "multi_thread")]
async fn durable_restored_session_answers_session_audit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let durable_state = |state_dir: &Path| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let store = loop {
            match DurableStore::open(state_dir, "audit-host") {
                Ok(store) => break store,
                Err(err) => assert!(Instant::now() < deadline, "open DurableStore: {err}"),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let artifacts =
            ArtifactStore::on_disk(state_dir.join("artifacts"), DEFAULT_ARTIFACT_MAX_BYTES)
                .expect("ArtifactStore::on_disk");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        runtime.enable_durable(store).expect("enable_durable");
        AppState::with_runtime(runtime).with_policy(
            ServerPolicy::default()
                .with_host_id("audit-host")
                .with_allow_dev_none(true)
                .with_state_dir(Some(state_dir.to_path_buf()))
                .with_reserved_config_dirs(vec![state_dir.to_path_buf()]),
        )
    };

    let server = TestServer::start(durable_state(&state_dir)).await;
    let (sid, token, open_result) = open_dev_session(&server, &ws).await;
    assert_eq!(open_result["lifecycle"]["durable"], true, "{open_result}");
    server.shutdown_and_wait().await;

    let server = TestServer::start(durable_state(&state_dir)).await;
    let audit = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token }),
        )
        .await;
    assert!(
        audit.get("error").is_none(),
        "session.audit on a restored session failed: {audit}"
    );
    let events = audit["result"]["events"]
        .as_array()
        .expect("events must be an array");
    assert!(
        events.iter().any(|e| e["event"] == "session_opened"),
        "expected pre-restart session_opened event to survive restart: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["event"] == "session_restored"),
        "expected a session_restored event: {events:?}"
    );
    let seqs: Vec<u64> = events
        .iter()
        .map(|e| e["seq"].as_u64().expect("event must carry seq"))
        .collect();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "expected strictly increasing seq across restart: {seqs:?}"
    );

    // Cursor pagination: page 1 with limit=1 returns has_more=true, then after_seq returns the rest.
    let page1 = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token, "limit": 1 }),
        )
        .await;
    assert_eq!(page1["result"]["events"].as_array().unwrap().len(), 1);
    assert_eq!(page1["result"]["has_more"], true);
    let first_seq = page1["result"]["events"][0]["seq"].as_u64().unwrap();

    let page2 = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token, "after_seq": first_seq }),
        )
        .await;
    let p2_events = page2["result"]["events"].as_array().unwrap();
    assert!(!p2_events.is_empty());
    assert!(
        p2_events
            .iter()
            .all(|e| e["seq"].as_u64().unwrap() > first_seq)
    );
    assert_ne!(page2["result"]["has_more"], true);

    // limit=0 is rejected cleanly.
    let bad_limit = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token, "limit": 0 }),
        )
        .await;
    assert!(
        bad_limit.get("error").is_some(),
        "limit=0 must fail: {bad_limit}"
    );

    server.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn session_audit_marks_truncation_and_keeps_flag_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let durable_state = |state_dir: &Path| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let store = loop {
            match DurableStore::open(state_dir, "audit-trunc-host") {
                Ok(store) => break store,
                Err(err) => assert!(Instant::now() < deadline, "open DurableStore: {err}"),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let artifacts =
            ArtifactStore::on_disk(state_dir.join("artifacts"), DEFAULT_ARTIFACT_MAX_BYTES)
                .expect("ArtifactStore::on_disk");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        runtime.enable_durable(store).expect("enable_durable");
        AppState::with_runtime(runtime).with_policy(
            ServerPolicy::default()
                .with_host_id("audit-trunc-host")
                .with_allow_dev_none(true)
                .with_state_dir(Some(state_dir.to_path_buf()))
                .with_reserved_config_dirs(vec![state_dir.to_path_buf()]),
        )
    };

    let state = durable_state(&state_dir);
    let runtime = state.runtime.clone();
    let server = TestServer::start(state).await;
    let (sid, token, _) = open_dev_session(&server, &ws).await;
    {
        let session = runtime
            .sessions()
            .get(&axp_proto::SessionId(sid.clone()))
            .expect("session exists");
        let guard = session.read().unwrap();
        guard.set_max_audit_events(4);
        for i in 0..6 {
            guard.record_audit(axp_core::AuditEventKind::JobDenied {
                required: format!("tool:t{i}"),
            });
        }
    }
    drop(runtime);

    let before = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token }),
        )
        .await;
    assert_eq!(before["result"]["truncated"], true, "{before}");
    let before_events = before["result"]["events"].as_array().unwrap();
    assert!(
        before_events
            .iter()
            .any(|e| e["event"] == "audit_truncated"),
        "expected audit_truncated sentinel: {before_events:?}"
    );
    let last_seq_before = before_events
        .last()
        .and_then(|e| e["seq"].as_u64())
        .expect("last seq");
    server.shutdown_and_wait().await;

    let server = TestServer::start(durable_state(&state_dir)).await;
    let after = server
        .rpc(
            "session.audit",
            json!({ "session_id": sid, "cap_token": token, "after_seq": last_seq_before }),
        )
        .await;
    assert_eq!(after["result"]["truncated"], true, "{after}");
    let after_events = after["result"]["events"].as_array().unwrap();
    assert_eq!(after_events.len(), 1, "{after_events:?}");
    assert_eq!(after_events[0]["event"], "session_restored");
    assert!(after_events[0]["seq"].as_u64().unwrap() > last_seq_before);
    server.shutdown_and_wait().await;
}

#[cfg(unix)]
#[test]
fn keeper_subprocess_entry() {
    let Some(arg1) = std::env::var_os("AXP_TEST_KEEPER_ARG1") else {
        return;
    };
    let mut args = vec![
        std::ffi::OsString::from("axp-keeper-test"),
        arg1,
        std::env::var_os("AXP_TEST_KEEPER_ARG2").unwrap_or_default(),
        std::env::var_os("AXP_TEST_KEEPER_ARG3").unwrap_or_default(),
        std::env::var_os("AXP_TEST_KEEPER_ARG4").unwrap_or_default(),
    ];
    if let Some(arg5) = std::env::var_os("AXP_TEST_KEEPER_ARG5")
        && !arg5.is_empty()
    {
        args.push(arg5);
    }
    let code = axp_core::keeper::job_runner::run_keeper_with_args(args);
    std::process::exit(code);
}

#[cfg(unix)]
fn write_test_keeper_wrapper(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().expect("current_exe");
    let escaped_exe = exe.to_string_lossy().replace('\'', "'\\''");
    let script = dir.join("keeper-wrapper.sh");
    let content = format!(
        "#!/bin/sh\n\
         export AXP_TEST_KEEPER_ARG1=\"$1\"\n\
         export AXP_TEST_KEEPER_ARG2=\"$2\"\n\
         export AXP_TEST_KEEPER_ARG3=\"$3\"\n\
         export AXP_TEST_KEEPER_ARG4=\"$4\"\n\
         export AXP_TEST_KEEPER_ARG5=\"$5\"\n\
         exec '{escaped_exe}' --exact keeper_subprocess_entry\n"
    );
    std::fs::write(&script, content).expect("write keeper wrapper");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    script
}

#[cfg(unix)]
fn build_reattach_state_with_report(
    state_dir: &Path,
    wrapper: &Path,
    window: Duration,
    max_keepers: usize,
) -> (AppState, axp_core::RestoredState) {
    build_reattach_state_from(AxpRuntime::new(), state_dir, wrapper, window, max_keepers)
}

/// Open the store once the last server of this process released it. The last
/// task that holds it closes the database, and can do so after the shutdown.
#[cfg(unix)]
fn open_released_store(state_dir: &Path) -> DurableStore {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match DurableStore::open(state_dir, "reattach-host") {
            Ok(store) => return store,
            Err(err) => assert!(Instant::now() < deadline, "open DurableStore: {err}"),
        }
        // Every test here runs on several threads, so the old tasks progress.
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn build_reattach_state_from(
    runtime: AxpRuntime,
    state_dir: &Path,
    wrapper: &Path,
    window: Duration,
    max_keepers: usize,
) -> (AppState, axp_core::RestoredState) {
    let store = open_released_store(state_dir);
    let artifacts = ArtifactStore::on_disk(state_dir.join("artifacts"), DEFAULT_ARTIFACT_MAX_BYTES)
        .expect("ArtifactStore::on_disk");
    let runtime = runtime.with_artifacts(artifacts);
    let restored = runtime
        .enable_durable_with_reattach(store, window, max_keepers, Some(wrapper.to_path_buf()))
        .expect("enable_durable_with_reattach");
    let policy = ServerPolicy::default()
        .with_host_id("reattach-host")
        .with_allow_dev_none(true)
        .with_state_dir(Some(state_dir.to_path_buf()))
        .with_reattach_window(window)
        .with_max_keepers(max_keepers)
        .with_reserved_config_dirs(vec![state_dir.to_path_buf()]);
    (
        AppState::with_runtime(runtime).with_policy(policy),
        restored,
    )
}

#[cfg(unix)]
fn build_reattach_state(
    state_dir: &Path,
    wrapper: &Path,
    window: Duration,
    max_keepers: usize,
) -> AppState {
    build_reattach_state_with_report(state_dir, wrapper, window, max_keepers).0
}

#[cfg(unix)]
#[test]
fn reattach_test_server_entry() {
    if std::env::var_os("AXP_REATTACH_TEST_SERVER").is_none() {
        return;
    }
    let state_dir =
        PathBuf::from(std::env::var_os("AXP_REATTACH_STATE_DIR").expect("AXP_REATTACH_STATE_DIR"));
    let wrapper =
        PathBuf::from(std::env::var_os("AXP_REATTACH_WRAPPER").expect("AXP_REATTACH_WRAPPER"));
    let ready_file = PathBuf::from(
        std::env::var_os("AXP_REATTACH_READY_FILE").expect("AXP_REATTACH_READY_FILE"),
    );
    let window_secs: u64 = std::env::var("AXP_REATTACH_WINDOW_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    rt.block_on(async move {
        let state =
            build_reattach_state(&state_dir, &wrapper, Duration::from_secs(window_secs), 16);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind child TCP listener");
        let addr = listener.local_addr().expect("child local_addr");
        let tmp_ready = ready_file.with_extension("tmp");
        std::fs::write(&tmp_ready, format!("http://{addr}")).expect("write tmp ready file");
        std::fs::rename(&tmp_ready, &ready_file).expect("rename ready file");
        let _ = serve_with_shutdown(listener, state, std::future::pending::<()>()).await;
    });
}

#[cfg(unix)]
async fn rpc_post(client: &Client, base: &str, method: &str, params: Value) -> Value {
    let resp = client
        .post(base)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .expect("send JSON-RPC request");
    resp.json().await.expect("decode JSON-RPC response")
}

#[cfg(unix)]
fn decode_sse_chunk(raw_json: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(raw_json) else {
        return raw_json.to_owned();
    };
    if let Some(s) = v.get("data").and_then(Value::as_str)
        && let Ok(bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s)
    {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    if let Some(arr) = v.get("data").and_then(Value::as_array) {
        let bytes: Vec<u8> = arr
            .iter()
            .filter_map(|n| n.as_u64().and_then(|u| u8::try_from(u).ok()))
            .collect();
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    raw_json.to_owned()
}

#[cfg(unix)]
async fn wait_for_stop_state_dir(state_dir: &Path) -> axp_core::keeper::restart::StateStopReport {
    let unlock_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match axp_core::keeper::restart::stop_state_dir(state_dir).await {
            Ok(report) => return report,
            Err(err)
                if Instant::now() < unlock_deadline
                    && err.to_string().contains("Database already open") =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("stop_state_dir must succeed once DurableStore is closed: {err}"),
        }
    }
}

#[cfg(unix)]
fn parse_sse_events(body: &str) -> Vec<(Option<u64>, String)> {
    let mut events = Vec::new();
    let mut cur_id: Option<u64> = None;
    let mut cur_data = Vec::new();
    for line in body.lines() {
        if line.is_empty() {
            if cur_id.is_some() || !cur_data.is_empty() {
                events.push((cur_id.take(), cur_data.join("\n")));
                cur_data.clear();
            }
            continue;
        }
        if let Some(id_str) = line.strip_prefix("id:") {
            cur_id = id_str.trim().parse::<u64>().ok();
        } else if let Some(data) = line.strip_prefix("data:") {
            cur_data.push(data.trim_start().to_owned());
        }
    }
    if cur_id.is_some() || !cur_data.is_empty() {
        events.push((cur_id, cur_data.join("\n")));
    }
    events
}

#[cfg(unix)]
async fn wait_for_keeper_exit_file(keeper_dir: &Path) {
    let exit_path = keeper_dir.join("exit");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let alive = read_identity(keeper_dir)
            .ok()
            .flatten()
            .is_some_and(|id| is_keeper_identity_alive(&id));
        if exit_path.exists() && !alive {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "keeper in {} did not exit and write exit record in time",
            keeper_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_03_job_reattach_across_restart_and_last_event_id_resume() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let window = Duration::from_secs(60);

    // 1. Live reattach across server restart + Last-Event-ID resume.
    let (sid, token, j_live, j_valid, j_tamper) = {
        let state1 = build_reattach_state(&state_dir, &wrapper, window, 16);
        let server1 = TestServer::start(state1).await;
        let (sid, token, open_res) = open_dev_session(&server1, &ws).await;
        assert_eq!(open_res["lifecycle"]["reattach_running"], true);

        let go_live = ws.join("go_live");
        let go_valid = ws.join("go_valid");
        let go_tamper = ws.join("go_tamper");

        let start_live = server1
            .rpc(
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "kind": "command",
                    "command": format!(
                        "printf 'alpha\\n'; while [ ! -f '{}' ]; do sleep 0.02; done; printf 'omega\\n'; exit 7",
                        go_live.display()
                    ),
                }),
            )
            .await;
        assert!(
            start_live.get("error").is_none(),
            "start_live: {start_live}"
        );
        let j_live = start_live["result"]["job_id"]
            .as_str()
            .expect("j_live")
            .to_owned();

        let start_valid = server1
            .rpc(
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "kind": "command",
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.02; done; exit 7",
                        go_valid.display()
                    ),
                }),
            )
            .await;
        assert!(
            start_valid.get("error").is_none(),
            "start_valid: {start_valid}"
        );
        let j_valid = start_valid["result"]["job_id"]
            .as_str()
            .expect("j_valid")
            .to_owned();

        let start_tamper = server1
            .rpc(
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "kind": "command",
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.02; done; exit 7",
                        go_tamper.display()
                    ),
                }),
            )
            .await;
        assert!(
            start_tamper.get("error").is_none(),
            "start_tamper: {start_tamper}"
        );
        let j_tamper = start_tamper["result"]["job_id"]
            .as_str()
            .expect("j_tamper")
            .to_owned();

        // Wait until j_live reports reattachable == true and has flushed "alpha".
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = server1
                .rpc(
                    "job.status",
                    json!({ "session_id": sid, "cap_token": token, "job_id": j_live }),
                )
                .await;
            assert_eq!(st["result"]["reattachable"], true);
            let log_path = state_dir.join("jobs").join(format!("{j_live}.log"));
            let has_alpha = std::fs::read(&log_path)
                .map(|b| String::from_utf8_lossy(&b).contains("alpha"))
                .unwrap_or(false);
            if has_alpha && st["result"]["status"]["status"] == "running" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "j_live did not flush alpha in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        server1.shutdown_and_wait().await;
        (sid, token, j_live, j_valid, j_tamper)
    };

    // Let j_valid and j_tamper exit while the server is down, then tamper j_tamper's HMAC.
    std::fs::write(ws.join("go_valid"), b"1").expect("touch go_valid");
    std::fs::write(ws.join("go_tamper"), b"1").expect("touch go_tamper");
    wait_for_keeper_exit_file(&state_dir.join("keepers").join(&j_valid)).await;
    let tamper_keeper_dir = state_dir.join("keepers").join(&j_tamper);
    wait_for_keeper_exit_file(&tamper_keeper_dir).await;

    let tamper_exit_path = tamper_keeper_dir.join("exit");
    let mut exit_json: Value =
        serde_json::from_slice(&std::fs::read(&tamper_exit_path).expect("read tamper exit"))
            .expect("parse tamper exit");
    let orig_hmac = exit_json["hmac_hex"].as_str().expect("hmac_hex").to_owned();
    let flipped = if let Some(rest) = orig_hmac.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &orig_hmac[1..])
    };
    exit_json["hmac_hex"] = Value::String(flipped);
    std::fs::write(
        &tamper_exit_path,
        serde_json::to_vec(&exit_json).expect("serialize tampered exit"),
    )
    .expect("write tampered exit");

    // 2. Restart server and verify live reattach, valid HMAC exit, tampered HMAC exit, and stop_state_dir lock.
    {
        let state2 = build_reattach_state(&state_dir, &wrapper, window, 16);
        let server2 = TestServer::start(state2).await;

        // Dead keeper with valid HMAC exit record restores with exact exit code 7.
        let valid_status = poll_job_until_terminal(&server2, &sid, &token, &j_valid).await;
        assert_eq!(valid_status["status"]["status"], "exited");
        assert_eq!(valid_status["status"]["code"], 7);

        // Dead keeper with tampered HMAC exit record is marked interrupted.
        let tamper_status = poll_job_until_terminal(&server2, &sid, &token, &j_tamper).await;
        assert_eq!(tamper_status["status"]["status"], "interrupted");

        // stop_state_dir fails with store-lock error while server2 holds the DurableStore.
        let lock_err = axp_core::keeper::restart::stop_state_dir(&state_dir)
            .await
            .expect_err("stop_state_dir must fail while DurableStore is open");
        let lock_msg = lock_err.to_string();
        assert!(
            lock_msg.contains("store lock") || lock_msg.contains("Database already open"),
            "unexpected store-lock error: {lock_msg}"
        );

        // Signal live kept job to emit "omega" and exit 7, then verify status + Last-Event-ID resume.
        std::fs::write(ws.join("go_live"), b"1").expect("touch go_live");
        let live_status = poll_job_until_terminal(&server2, &sid, &token, &j_live).await;
        assert_eq!(live_status["status"]["status"], "exited");
        assert_eq!(live_status["status"]["code"], 7);

        let full_attach = server2
            .client
            .get(format!(
                "{}/job/attach?session_id={sid}&job_id={j_live}",
                server2.base
            ))
            .bearer_auth(&token)
            .send()
            .await
            .expect("GET /job/attach full");
        assert_eq!(full_attach.status(), 200);
        let full_text = full_attach.text().await.expect("full SSE text");
        let full_events = parse_sse_events(&full_text);
        let alpha_id = full_events
            .iter()
            .find_map(|(id, data)| {
                decode_sse_chunk(data)
                    .contains("alpha")
                    .then_some(*id)
                    .flatten()
            })
            .unwrap_or_else(|| panic!("alpha SSE event id missing in: {full_text}"));

        let resumed_attach = server2
            .client
            .get(format!(
                "{}/job/attach?session_id={sid}&job_id={j_live}",
                server2.base
            ))
            .bearer_auth(&token)
            .header("Last-Event-ID", alpha_id.to_string())
            .send()
            .await
            .expect("GET /job/attach resumed");
        assert_eq!(resumed_attach.status(), 200);
        let resumed_body = resumed_attach.text().await.expect("resumed SSE text");
        let resumed_decoded: String = parse_sse_events(&resumed_body)
            .into_iter()
            .map(|(_, data)| decode_sse_chunk(&data))
            .collect();
        assert!(
            !resumed_decoded.contains("alpha"),
            "resumed SSE stream must not replay alpha: {resumed_decoded}"
        );
        assert!(
            resumed_decoded.contains("omega"),
            "resumed SSE stream must include omega: {resumed_decoded}"
        );

        server2.shutdown_and_wait().await;
    }

    // 3. stop_state_dir succeeds once DurableStore is closed.
    let unlock_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match axp_core::keeper::restart::stop_state_dir(&state_dir).await {
            Ok(_report) => break,
            Err(err)
                if Instant::now() < unlock_deadline
                    && err.to_string().contains("Database already open") =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("stop_state_dir must succeed once DurableStore is closed: {err}"),
        }
    }

    // 4. max_keepers == 0 with reattach_window > 0 runs command jobs directly with reattachable: false.
    let zero_dir = dir.path().join("zero_keepers_state");
    std::fs::create_dir_all(&zero_dir).expect("create zero_dir");
    let state_zero = build_reattach_state(&zero_dir, &wrapper, window, 0);
    let mut server_zero = TestServer::start(state_zero).await;
    let (z_sid, z_token, z_open) = open_dev_session(&server_zero, &ws).await;
    assert_eq!(z_open["lifecycle"]["reattach_running"], true);

    let z_start = server_zero
        .rpc(
            "job.start",
            json!({
                "session_id": z_sid,
                "cap_token": z_token,
                "kind": "command",
                "command": "printf 'direct\\n'",
            }),
        )
        .await;
    assert!(z_start.get("error").is_none(), "z_start: {z_start}");
    let z_jid = z_start["result"]["job_id"]
        .as_str()
        .expect("z_jid")
        .to_owned();
    let z_status = poll_job_until_terminal(&server_zero, &z_sid, &z_token, &z_jid).await;
    assert_eq!(z_status["status"]["status"], "exited");
    assert_eq!(z_status["reattachable"], false);
    server_zero.shutdown();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_04_sigkill_hard_crash_restart_reattaches_running_job() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    let ready_file = dir.path().join("server1.ready");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = std::process::Command::new(&exe)
        .arg("--exact")
        .arg("reattach_test_server_entry")
        .env("AXP_REATTACH_TEST_SERVER", "1")
        .env("AXP_REATTACH_STATE_DIR", &state_dir)
        .env("AXP_REATTACH_WRAPPER", &wrapper)
        .env("AXP_REATTACH_READY_FILE", &ready_file)
        .env("AXP_REATTACH_WINDOW_SECS", "60")
        .spawn()
        .expect("spawn server1 child process");

    let base1 = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if ready_file.exists() {
                break std::fs::read_to_string(&ready_file).expect("read ready file");
            }
            if let Some(status) = child.try_wait().expect("try_wait server1") {
                panic!("server1 exited prematurely with {status}");
            }
            assert!(
                Instant::now() < deadline,
                "server1 did not write ready file in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    let client = Client::new();
    let open = rpc_post(
        &client,
        &base1,
        "session.open",
        json!({
            "protocol_version": PROTOCOL_VERSION,
            "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
            "sandbox_tier": "dev-none",
            "capabilities": [
                "fs.read($workspace)",
                "fs.write($workspace)",
                "proc.spawn",
            ],
        }),
    )
    .await;
    assert!(open.get("error").is_none(), "session.open: {open}");
    let sid = open["result"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let token = open["result"]["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();

    let go_file = ws.join("go");
    let start = rpc_post(
        &client,
        &base1,
        "job.start",
        json!({
            "session_id": sid,
            "cap_token": token,
            "kind": "command",
            "command": format!(
                "echo before_crash; while [ ! -f '{}' ]; do sleep 0.05; done; echo after_crash; exit 9",
                go_file.display()
            ),
        }),
    )
    .await;
    assert!(start.get("error").is_none(), "job.start: {start}");
    let jid = start["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = rpc_post(
            &client,
            &base1,
            "job.status",
            json!({ "session_id": sid, "cap_token": token, "job_id": jid }),
        )
        .await;
        assert_eq!(st["result"]["reattachable"], true);
        let log_path = state_dir.join("jobs").join(format!("{jid}.log"));
        let has_before = std::fs::read(&log_path)
            .map(|b| String::from_utf8_lossy(&b).contains("before_crash"))
            .unwrap_or(false);
        if has_before && st["result"]["status"]["status"] == "running" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "job {jid} did not flush before_crash in time: {st}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Hard crash server1 with SIGKILL: no clean shutdown, no Detach frame.
    drop(client);
    child.kill().expect("SIGKILL server1");
    let _ = child.wait().expect("wait server1");

    // Start server2 on the same state_dir and verify the job is still running and reattachable.
    let window = Duration::from_secs(60);
    let state2 = build_reattach_state(&state_dir, &wrapper, window, 16);
    let server2 = TestServer::start(state2).await;

    let st2 = server2
        .rpc(
            "job.status",
            json!({ "session_id": sid, "cap_token": token, "job_id": jid }),
        )
        .await;
    assert!(
        st2.get("error").is_none(),
        "job.status after restart: {st2}"
    );
    assert_eq!(st2["result"]["status"]["status"], "running");
    assert_eq!(st2["result"]["reattachable"], true);

    std::fs::write(&go_file, b"1").expect("touch go");
    let final_status = poll_job_until_terminal(&server2, &sid, &token, &jid).await;
    assert_eq!(final_status["status"]["status"], "exited");
    assert_eq!(final_status["status"]["code"], 9);

    let attach_resp = server2
        .client
        .get(format!(
            "{}/job/attach?session_id={sid}&job_id={jid}",
            server2.base
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(attach_resp.status(), 200);
    let body = attach_resp.text().await.expect("SSE body");
    let events = parse_sse_events(&body);
    let seqs: Vec<u64> = events
        .iter()
        .map(|(id, _)| id.expect("SSE event id must be present"))
        .collect();
    assert!(!seqs.is_empty(), "expected SSE events: {body}");
    assert!(
        seqs.windows(2).all(|w| w[1] == w[0] + 1),
        "SSE seq numbers must be contiguous with zero gaps: {seqs:?}"
    );
    let decoded: String = events
        .into_iter()
        .map(|(_, data)| decode_sse_chunk(&data))
        .collect();
    assert!(
        decoded.contains("before_crash"),
        "missing before_crash in /job/attach output: {decoded}"
    );
    assert!(
        decoded.contains("after_crash"),
        "missing after_crash in /job/attach output: {decoded}"
    );

    server2.shutdown_and_wait().await;
    let _ = wait_for_stop_state_dir(&state_dir).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_05_terminal_and_lease_reattach_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let window = Duration::from_secs(60);
    let go_file = ws.join("term_go");

    let (sid, token, cid, lease_id, control_epoch) = {
        let state1 = build_reattach_state(&state_dir, &wrapper, window, 16);
        let server1 = TestServer::start(state1).await;

        let open = server1
            .rpc(
                "session.open",
                json!({
                    "protocol_version": PROTOCOL_VERSION,
                    "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                    "sandbox_tier": "dev-none",
                    "capabilities": [
                        "fs.read($workspace)",
                        "fs.write($workspace)",
                        "proc.spawn",
                        "channel.open(terminal)",
                        "channel.control(terminal)",
                        "channel.observe(terminal)",
                    ],
                    "profiles": {
                        "axp.execution": ["1.0"],
                        "axp.state": ["1.0"],
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"],
                        "axp.lease": ["0.1"],
                    },
                }),
            )
            .await;
        assert!(open.get("error").is_none(), "session.open: {open}");
        assert_eq!(open["result"]["lifecycle"]["reattach_running"], true);
        let sid = open["result"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();
        let token = open["result"]["cap_token"]
            .as_str()
            .expect("cap_token")
            .to_owned();

        let ch = server1
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "kind": "terminal",
                    "params": {
                        "argv": [
                            "/bin/sh",
                            "-c",
                            format!(
                                "printf 'TERM_REATTACH_MARKER\\r\\n'; while [ ! -f '{}' ]; do sleep 0.05; done",
                                go_file.display()
                            ),
                        ],
                    },
                }),
            )
            .await;
        assert!(ch.get("error").is_none(), "channel.open: {ch}");
        let cid = ch["result"]["channel_id"]
            .as_str()
            .expect("channel_id")
            .to_owned();

        let acq = server1
            .rpc(
                "lease.acquire",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "channel_id": cid,
                    "mode": "if_free",
                }),
            )
            .await;
        assert!(acq.get("error").is_none(), "lease.acquire: {acq}");
        let lease_id = acq["result"]["lease_id"]
            .as_str()
            .expect("lease_id")
            .to_owned();
        let control_epoch = acq["result"]["control_epoch"]
            .as_u64()
            .expect("control_epoch");

        let screen_uri = format!("state://channel/{cid}/screen");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let screen = server1
                .rpc(
                    "state.read",
                    json!({
                        "session_id": sid,
                        "cap_token": token,
                        "uri": screen_uri,
                    }),
                )
                .await;
            if screen.get("error").is_none()
                && screen["result"]["value"]
                    .to_string()
                    .contains("TERM_REATTACH_MARKER")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "terminal screen did not render marker in time: {screen}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        server1.shutdown_and_wait().await;
        (sid, token, cid, lease_id, control_epoch)
    };

    let (state2, restored) = build_reattach_state_with_report(&state_dir, &wrapper, window, 16);
    assert_eq!(restored.reattached_channels, 1);
    let server2 = TestServer::start(state2).await;

    let status = server2
        .rpc(
            "channel.status",
            json!({
                "session_id": sid,
                "cap_token": token,
                "channel_id": cid,
            }),
        )
        .await;
    assert!(status.get("error").is_none(), "channel.status: {status}");
    assert_eq!(status["result"]["state"], "open");
    assert_eq!(status["result"]["lease"]["status"], "held");
    assert_eq!(status["result"]["lease"]["control_epoch"], control_epoch);

    let renew = server2
        .rpc(
            "lease.renew",
            json!({
                "session_id": sid,
                "cap_token": token,
                "lease_id": lease_id,
            }),
        )
        .await;
    assert!(renew.get("error").is_none(), "lease.renew: {renew}");
    assert_eq!(renew["result"]["lease_id"], lease_id);
    assert!(renew["result"]["expires_at_millis"].as_u64().is_some());

    let screen_uri = format!("state://channel/{cid}/screen");
    let screen = server2
        .rpc(
            "state.read",
            json!({
                "session_id": sid,
                "cap_token": token,
                "uri": screen_uri,
            }),
        )
        .await;
    assert!(screen.get("error").is_none(), "state.read: {screen}");
    assert!(
        screen["result"]["value"]
            .to_string()
            .contains("TERM_REATTACH_MARKER"),
        "restored terminal screen must retain marker: {screen}"
    );

    std::fs::write(&go_file, b"1").expect("touch term_go");
    let closed = server2
        .rpc(
            "channel.close",
            json!({
                "session_id": sid,
                "cap_token": token,
                "channel_id": cid,
            }),
        )
        .await;
    assert!(closed.get("error").is_none(), "channel.close: {closed}");

    server2.shutdown_and_wait().await;
    let _ = wait_for_stop_state_dir(&state_dir).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_06_hung_keeper_login_does_not_hang_startup_or_stop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let window = Duration::from_secs(60);
    let jid = {
        let state1 = build_reattach_state(&state_dir, &wrapper, window, 16);
        let server1 = TestServer::start(state1).await;
        let (sid, token, _open) = open_dev_session(&server1, &ws).await;

        let start = server1
            .rpc(
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": token,
                    "kind": "command",
                    "command": "sleep 30",
                }),
            )
            .await;
        assert!(start.get("error").is_none(), "job.start: {start}");
        let jid = start["result"]["job_id"]
            .as_str()
            .expect("job_id")
            .to_owned();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = server1
                .rpc(
                    "job.status",
                    json!({ "session_id": sid, "cap_token": token, "job_id": jid }),
                )
                .await;
            if st["result"]["reattachable"] == true && st["result"]["status"]["status"] == "running"
            {
                break;
            }
            assert!(Instant::now() < deadline, "job did not start in time: {st}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        server1.shutdown_and_wait().await;
        jid
    };

    // Freeze the keeper with SIGSTOP so its socket accepts connections but never sends AuthFrame2.
    let keeper_dir = state_dir.join("keepers").join(&jid);
    let id = read_identity(&keeper_dir)
        .expect("read_identity")
        .expect("keeper identity");
    let stop_status = std::process::Command::new("kill")
        .args(["-STOP", &id.pid.to_string()])
        .status()
        .expect("send SIGSTOP to keeper");
    assert!(stop_status.success(), "kill -STOP failed: {stop_status}");

    // 1. enable_durable_with_reattach must not block on the hung keeper.
    let t_start = Instant::now();
    let state2 = build_reattach_state(&state_dir, &wrapper, window, 16);
    let startup_elapsed = t_start.elapsed();
    assert!(
        startup_elapsed < Duration::from_secs(1),
        "enable_durable_with_reattach took {startup_elapsed:?}, expected < 1s"
    );
    // Leave the job to its keeper, as a clean server stop does.
    assert_eq!(state2.runtime.engine().detach_all().await, 1);
    state2.runtime.shutdown();
    drop(state2);

    // 2. stop_state_dir must finish within the bounded timeout rather than hanging forever.
    let t_stop = Instant::now();
    let report = wait_for_stop_state_dir(&state_dir).await;
    let stop_elapsed = t_stop.elapsed();
    assert_eq!(report.stopped_keepers, 1, "{report:?}");
    assert_eq!(report.finalized_jobs, 1, "{report:?}");
    assert!(
        !is_keeper_identity_alive(&id),
        "the stopped keeper outlived stop_state_dir"
    );
    assert!(
        stop_elapsed < Duration::from_secs(10),
        "stop_state_dir took {stop_elapsed:?}, expected < 10s"
    );
}

#[cfg(unix)]
async fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_07_job_timeout_passes_while_no_server_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");
    let start = || async {
        let runtime = AxpRuntime::new().with_job_timeout(Some(Duration::from_secs(2)));
        let window = Duration::from_secs(60);
        let (state, _) = build_reattach_state_from(runtime, &state_dir, &wrapper, window, 16);
        TestServer::start(state).await
    };

    let server = start().await;
    let (sid, token, _) = open_dev_session(&server, &ws).await;
    let job = server
        .rpc(
            "job.start",
            json!({
                "session_id": sid, "cap_token": token,
                "kind": "command", "command": "sleep 300",
            }),
        )
        .await;
    let jid = job["result"]["job_id"].as_str().expect("job_id").to_owned();
    server.shutdown_and_wait().await;
    let exit = state_dir.join("keepers").join(&jid).join("exit");
    wait_for("the keeper enforces the timeout", || exit.exists()).await;

    let server = start().await;
    let status = poll_job_until_terminal(&server, &sid, &token, &jid).await;
    assert_eq!(status["status"]["status"], "failed", "{status}");
    assert_eq!(status["status"]["detail"]["kind"], "timeout", "{status}");
    server.shutdown_and_wait().await;
}

/// A `kernel-lsm` session, or `None` where the host cannot run one with egress
/// and Python.
#[cfg(target_os = "linux")]
async fn open_sandboxed_session(
    server: &TestServer,
    ws: &Path,
    extra: &[&str],
) -> (String, String) {
    let mut capabilities = vec!["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"];
    capabilities.extend(extra);
    let open = server
        .rpc(
            "session.open",
            json!({
                "protocol_version": PROTOCOL_VERSION,
                "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                "sandbox_tier": "kernel-lsm",
                "capabilities": capabilities,
            }),
        )
        .await;
    assert!(open.get("error").is_none(), "session.open: {open}");
    (
        open["result"]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned(),
        open["result"]["cap_token"]
            .as_str()
            .expect("token")
            .to_owned(),
    )
}

#[cfg(target_os = "linux")]
async fn sandbox_available(test: &str) -> bool {
    use axp_core::EgressAvailability;

    let egress = AxpRuntime::new()
        .egress_availability(EnforcementTier::KernelLsm)
        .await;
    let ok = egress == EgressAvailability::Available && Path::new("/usr/bin/python3").exists();
    if !ok {
        assert!(
            std::env::var("AXP_LINUX_SANDBOX_REQUIRED").as_deref() != Ok("1"),
            "{test}: no Landlock, network namespaces or python3 with AXP_LINUX_SANDBOX_REQUIRED=1"
        );
        eprintln!("SKIP {test}: needs Landlock, network namespaces and python3");
    }
    ok
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_08_egress_waits_for_the_next_server() {
    if !sandbox_available("rfc0009_08").await {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");
    let window = Duration::from_secs(60);

    // Asks the proxy for a host that the session can reach and the job cannot,
    // at each `askN` file. `403` means that a proxy answered, knew the
    // credential and applied the job's own grants.
    let script = r#"
import base64, os, socket, time, urllib.parse
u = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
auth = base64.b64encode(f'{u.username}:{u.password}'.encode()).decode()
for n in range(3):
    while not os.path.exists(f'ask{n}'):
        time.sleep(0.02)
    try:
        s = socket.create_connection((u.hostname, u.port), timeout=1)
        s.sendall(f'CONNECT session-only.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode())
        reply = s.recv(64).decode().split(' ')[1]
        s.close()
    except OSError as e:
        reply = type(e).__name__
    open(f'tmp{n}', 'w').write(reply)
    os.rename(f'tmp{n}', f'reply{n}')
"#;
    std::fs::write(ws.join("ask.py"), script).expect("write script");
    let ask = |n: usize| {
        let (ask, reply) = (ws.join(format!("ask{n}")), ws.join(format!("reply{n}")));
        async move {
            std::fs::write(ask, b"").expect("ask");
            wait_for("the tree's request", || reply.exists()).await;
            std::fs::read_to_string(reply).expect("reply")
        }
    };

    let state = build_reattach_state(&state_dir, &wrapper, window, 16);
    let server = TestServer::start(state).await;
    let (sid, token) = open_sandboxed_session(
        &server,
        &ws,
        &[
            "net.connect(allowed.example:443)",
            "net.connect(session-only.example:443)",
        ],
    )
    .await;
    let job = server
        .rpc(
            "job.start",
            json!({
                "session_id": sid, "cap_token": token,
                "kind": "command", "command": "/usr/bin/python3 ask.py",
                "capabilities": [
                    "fs.read($workspace)", "fs.write($workspace)", "proc.spawn",
                    "net.connect(allowed.example:443)",
                ],
            }),
        )
        .await;
    assert!(job.get("error").is_none(), "job.start: {job}");
    let jid = job["result"]["job_id"].as_str().expect("job_id").to_owned();
    assert_eq!(ask(0).await, "403");
    server.shutdown_and_wait().await;

    let down = ask(1).await;
    assert_ne!(down, "403", "a proxy answered while no server ran");

    let state = build_reattach_state(&state_dir, &wrapper, window, 16);
    let server = TestServer::start(state).await;
    // The proxy comes back once the keeper handed its listeners over. Until
    // then a connection waits in their backlog.
    assert_eq!(ask(2).await, "403");
    let status = poll_job_until_terminal(&server, &sid, &token, &jid).await;
    assert_eq!(status["status"], json!({ "status": "exited", "code": 0 }));
    server.shutdown_and_wait().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn rfc0009_09_sandboxed_tree_gets_nothing_from_its_keeper() {
    if !sandbox_available("rfc0009_09").await {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let wrapper = write_test_keeper_wrapper(dir.path());
    let state_dir = dir.path().join("state");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    std::fs::create_dir_all(&ws).expect("create workspace");
    let window = Duration::from_secs(60);

    let script = r#"
import os, socket, struct, sys, time
sock = sys.argv[1]
def attempt(data):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        s.connect(sock)
        if data:
            s.sendall(data)
        got = s.recv(64)
        return 'closed' if got == b'' else 'ANSWERED'
    except ConnectionError:
        return 'closed'
    except OSError as e:
        return type(e).__name__
body = b'{"nonce":"00","mac":"00"}'
for path in ('key', 'challenge'):
    try:
        open(os.path.join(os.path.dirname(sock), path)).read()
        print('READ', path)
    except OSError:
        print('hidden', path)
print('forged', attempt(struct.pack('>IB', len(body), 1) + body))
print('silent', attempt(b''))
held = []
for _ in range(80):
    try:
        s = socket.socket(socket.AF_UNIX); s.connect(sock); held.append(s)
    except OSError:
        pass
open('flooded', 'w').close()
while not os.path.exists('go'):
    time.sleep(0.02)
print('finished')
"#;
    std::fs::write(ws.join("attack.py"), script).expect("write script");

    let state = build_reattach_state(&state_dir, &wrapper, window, 16);
    let server = TestServer::start(state).await;
    let (sid, token) = open_sandboxed_session(&server, &ws, &[]).await;
    let sock = state_dir.join("keepers").join("j_1").join("sock");
    let job = server
        .rpc(
            "job.start",
            json!({
                "session_id": sid, "cap_token": token, "kind": "command",
                "command": format!(
                    "sleep 0.5; /usr/bin/python3 -u attack.py '{}'", sock.display()
                ),
            }),
        )
        .await;
    let jid = job["result"]["job_id"].as_str().expect("job_id").to_owned();
    assert_eq!(jid, "j_1");
    wait_for("the tree floods its keeper", || ws.join("flooded").exists()).await;
    server.shutdown_and_wait().await;

    // The keeper still takes a server that has the key.
    let state = build_reattach_state(&state_dir, &wrapper, window, 16);
    let server = TestServer::start(state).await;
    std::fs::write(ws.join("go"), b"").expect("go");
    let status = poll_job_until_terminal(&server, &sid, &token, &jid).await;
    assert_eq!(status["status"], json!({ "status": "exited", "code": 0 }));
    let events = axp_core::keeper::tail_reader::JobLogTailReader::open(
        state_dir.join("jobs").join("j_1.log"),
        1 << 20,
    )
    .expect("open log")
    .poll()
    .expect("read log");
    let bytes: Vec<u8> = events.iter().flat_map(|e| e.data.to_vec()).collect();
    let output = String::from_utf8_lossy(&bytes);
    assert!(
        output.contains("hidden key") && output.contains("hidden challenge"),
        "{output}"
    );
    assert!(
        output.contains("forged ") && output.contains("silent "),
        "{output}"
    );
    assert!(
        !output.contains("ANSWERED") && !output.contains("READ"),
        "{output}"
    );
    assert!(output.contains("finished"), "{output}");
    server.shutdown_and_wait().await;
}
