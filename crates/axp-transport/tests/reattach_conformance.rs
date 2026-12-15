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
fn build_reattach_state(
    state_dir: &Path,
    wrapper: &Path,
    window: Duration,
    max_keepers: usize,
) -> AppState {
    let store = DurableStore::open(state_dir, "reattach-host").expect("open DurableStore");
    let artifacts = ArtifactStore::on_disk(state_dir.join("artifacts"), DEFAULT_ARTIFACT_MAX_BYTES)
        .expect("ArtifactStore::on_disk");
    let runtime = AxpRuntime::new().with_artifacts(artifacts);
    runtime
        .enable_durable_with_reattach(store, window, max_keepers, Some(wrapper.to_path_buf()))
        .expect("enable_durable_with_reattach");
    let policy = ServerPolicy::default()
        .with_host_id("reattach-host")
        .with_allow_dev_none(true)
        .with_state_dir(Some(state_dir.to_path_buf()))
        .with_reattach_window(window)
        .with_max_keepers(max_keepers)
        .with_reserved_config_dirs(vec![state_dir.to_path_buf()]);
    AppState::with_runtime(runtime).with_policy(policy)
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
        let decode_chunk = |raw_json: &str| -> String {
            let Ok(v) = serde_json::from_str::<Value>(raw_json) else {
                return raw_json.to_owned();
            };
            if let Some(arr) = v.get("data").and_then(Value::as_array) {
                let bytes: Vec<u8> = arr
                    .iter()
                    .filter_map(|n| n.as_u64().and_then(|u| u8::try_from(u).ok()))
                    .collect();
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            raw_json.to_owned()
        };

        let full_text = full_attach.text().await.expect("full SSE text");
        let full_events = parse_sse_events(&full_text);
        let alpha_id = full_events
            .iter()
            .find_map(|(id, data)| {
                decode_chunk(data)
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
            .map(|(_, data)| decode_chunk(&data))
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
    let unlock_deadline = Instant::now() + Duration::from_secs(2);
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
