//! RFC 0007 (Windows `process-token` Sandbox, Job Object Teardown, and ConPTY
//! Channels) conformance test suite.
//!
//! Covers:
//! 1. Cross-OS wire/policy shapes (`ServerPolicy` defaults, `max_grant_walk_objects`
//!    validation, `SessionAuditEventKind::GrantAclPartial`, `cpu_time_limit` detail).
//! 2. Windows-only live `process-token` lifecycle: `init_windows_sandbox` probe
//!    (`Lpac`/`Standard`), `proc.tree_teardown` + LPAC-gated `fs.read_scope` /
//!    `fs.write_scope`, `cmd.exe` job execution and non-granted path denial,
//!    `command_multiline` / `command_too_long` rejections, `net.connect`
//!    `grant_unenforced` (`egress_backend_unavailable`), ConPTY `channel.open`,
//!    and clean session close.
//! 3. Windows durable restart: a restored `process-token` session keeps its
//!    AppContainer profile, and the profile's records name the new process.
//! 3. Windows-only `dev-none` Job Object `proc.tree_teardown` and `%SystemRoot%`
//!    `path_reserved` rejection.

use axp_core::WindowsAppContainerMode;
use axp_proto::{ErrorDetail, ErrorKind, SessionAuditEventKind};
use axp_transport::{AppState, ServerPolicy};
use serde_json::{Value, json};

#[test]
fn rfc0007_01_server_policy_and_error_wire_shapes() {
    let policy = ServerPolicy::default();
    assert_eq!(policy.max_grant_walk_objects, 1_000_000);
    assert_eq!(
        policy.windows_appcontainer_mode,
        WindowsAppContainerMode::Auto
    );

    let zero_policy = ServerPolicy::default().with_max_grant_walk_objects(0);
    let err = AppState::new()
        .try_with_policy(zero_policy)
        .err()
        .expect("zero max_grant_walk_objects must be rejected at startup");
    assert!(
        err.to_string().contains("max_grant_walk_objects"),
        "unexpected error: {err}"
    );

    let audit = SessionAuditEventKind::GrantAclPartial {
        grant: "fs.read(C:\\work)".to_string(),
        skipped_hard_links: 2,
        skipped_reparse_points: 1,
        labelled: 42,
    };
    let wire: Value = serde_json::to_value(&audit).expect("serialize GrantAclPartial");
    assert_eq!(wire["event"], "grant_acl_partial");
    assert_eq!(wire["grant"], "fs.read(C:\\work)");
    assert_eq!(wire["skipped_hard_links"], 2);
    assert_eq!(wire["skipped_reparse_points"], 1);
    assert_eq!(wire["labelled"], 42);

    let timeout_detail = ErrorDetail {
        kind: ErrorKind::Timeout,
        retryable: false,
        retry_after_ms: None,
        field_path: None,
        details: Some(json!({ "reason": "cpu_time_limit" })),
    };
    let timeout_wire: Value =
        serde_json::to_value(&timeout_detail).expect("serialize timeout ErrorDetail");
    assert_eq!(timeout_wire["kind"], "timeout");
    assert_eq!(timeout_wire["details"]["reason"], "cpu_time_limit");
}

#[cfg(target_os = "windows")]
mod windows_live {
    use std::time::Duration;

    use axp_core::{AxpRuntime, WindowsAppContainerMode, WindowsProbeMode};
    use axp_transport::{AppState, ServerPolicy, build_router};
    use reqwest::Client;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    struct TestServer {
        base: String,
        client: Client,
        shutdown_tx: Option<oneshot::Sender<()>>,
        workspace: tempfile::TempDir,
        jobs: axp_core::JobStore,
    }

    impl TestServer {
        async fn start(runtime: AxpRuntime, policy: ServerPolicy) -> Self {
            let state = AppState::with_runtime(runtime)
                .try_with_policy(policy)
                .expect("valid test ServerPolicy");
            Self::serve(state).await
        }

        async fn serve(state: AppState) -> Self {
            let workspace = tempfile::tempdir().expect("create temp workspace");
            let jobs = state.runtime.engine().jobs().clone();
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
                shutdown_tx: Some(shutdown_tx),
                workspace,
                jobs,
            }
        }

        /// The stdout and stderr text a job has logged so far.
        fn job_output(&self, job_id: &str) -> String {
            let job = self
                .jobs
                .get(&axp_proto::JobId(job_id.to_owned()))
                .expect("job exists");
            let guard = job.read().unwrap_or_else(|p| p.into_inner());
            let replay = guard.replay_log.replay_from(0);
            let mut out = Vec::new();
            for event in replay.events() {
                out.extend_from_slice(&event.data);
            }
            String::from_utf8_lossy(&out).into_owned()
        }

        fn workspace_path(&self) -> String {
            self.workspace.path().to_string_lossy().into_owned()
        }

        async fn rpc(&self, method: &str, params: Value) -> Value {
            self.client
                .post(format!("{}/", self.base))
                .timeout(Duration::from_secs(30))
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": params,
                }))
                .send()
                .await
                .unwrap_or_else(|e| panic!("send RPC request ({method}): {e}"))
                .json::<Value>()
                .await
                .unwrap_or_else(|e| panic!("decode RPC response ({method}): {e}"))
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    /// Use the helper executable the CI step names. The test binary is not `axp.exe`.
    fn use_helper_exe_from_env() {
        if let Ok(path) = std::env::var("AXP_HELPER_EXE")
            && !path.is_empty()
        {
            let _ = axp_core::set_helper_exe_for_tests(std::path::PathBuf::from(path));
        }
    }

    fn configured_mode() -> WindowsAppContainerMode {
        use_helper_exe_from_env();
        match std::env::var("AXP_WINDOWS_APPCONTAINER_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "standard" => WindowsAppContainerMode::Standard,
            _ => WindowsAppContainerMode::Auto,
        }
    }

    async fn run_job_and_wait(
        srv: &TestServer,
        session_id: &str,
        cap_token: &str,
        command: &str,
    ) -> Value {
        run_job(srv, session_id, cap_token, command).await.0
    }

    /// Run a command job to its end and return its status and job id.
    async fn run_job(
        srv: &TestServer,
        session_id: &str,
        cap_token: &str,
        command: &str,
    ) -> (Value, String) {
        let start = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "command",
                    "command": command,
                }),
            )
            .await;
        assert!(start["error"].is_null(), "job.start failed: {start}");
        let job_id = start["result"]["job_id"]
            .as_str()
            .expect("job_id in job.start result")
            .to_string();

        for _ in 0..200 {
            let status = srv
                .rpc(
                    "job.status",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "job_id": job_id,
                    }),
                )
                .await;
            assert!(status["error"].is_null(), "job.status failed: {status}");
            let state = status["result"]["status"]["status"].as_str().unwrap_or("");
            if matches!(state, "exited" | "killed" | "failed" | "interrupted") {
                return (status, job_id);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("job {job_id} did not finish within timeout");
    }

    #[tokio::test]
    async fn rfc0007_02_windows_probe_and_process_token_lifecycle() {
        let requested_mode = configured_mode();
        let runtime = AxpRuntime::new();
        runtime
            .init_windows_sandbox(requested_mode, false, &std::collections::BTreeSet::new())
            .await;
        let mode = axp_core::windows_probe_mode();
        let is_unavailable = matches!(mode, axp_core::WindowsProbeMode::Unavailable { .. });
        if std::env::var("AXP_WINDOWS_SANDBOX_REQUIRED").as_deref() == Ok("1") {
            assert!(
                !is_unavailable,
                "AXP_WINDOWS_SANDBOX_REQUIRED=1 but Windows sandbox probe returned {mode:?}"
            );
        }
        if is_unavailable {
            eprintln!("SKIPPED live Windows process-token test: sandbox mode {mode:?}");
            return;
        }
        println!("LIVE_WINDOWS_OK mode={mode:?}");

        let policy = ServerPolicy::default().with_windows_appcontainer_mode(requested_mode);
        let srv = TestServer::start(runtime, policy).await;
        let ws = srv.workspace_path();
        let outside_dir = tempfile::tempdir().expect("create outside dir");
        let outside_file = outside_dir.path().join("outside.txt");
        std::fs::write(&outside_file, b"secret").expect("write outside file");

        let open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "profiles": {
                        "axp.core": ["0.2"],
                        "axp.execution": ["0.2"],
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"]
                    },
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": [
                        "fs.read($workspace)",
                        "fs.write($workspace)",
                        "proc.spawn",
                        "channel.open(terminal)",
                        "channel.control(terminal)",
                        "channel.observe(terminal)"
                    ]
                }),
            )
            .await;
        assert!(open["error"].is_null(), "session.open failed: {open}");
        let result = &open["result"];
        assert_eq!(result["granted_tier"], "process-token");
        let session_id = result["session_id"].as_str().unwrap().to_string();
        let cap_token = result["cap_token"].as_str().unwrap().to_string();

        let grants = result["grants"].as_array().expect("grants array");
        let proc_grant = grants
            .iter()
            .find(|g| g["grant"] == "proc.spawn")
            .expect("proc.spawn grant");
        let proc_guarantees = proc_grant["guarantees"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        assert!(
            proc_guarantees.iter().any(|g| g == "proc.tree_teardown"),
            "missing proc.tree_teardown: {proc_grant}"
        );

        let read_grant = grants
            .iter()
            .find(|g| {
                g["grant"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("fs.read"))
            })
            .expect("fs.read grant");
        let read_guarantees = read_grant["guarantees"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let has_read_scope = read_guarantees.iter().any(|g| g == "fs.read_scope");
        if mode == WindowsProbeMode::Lpac {
            assert!(
                has_read_scope,
                "Lpac mode must advertise fs.read_scope: {read_grant}"
            );
        } else {
            assert!(
                !has_read_scope,
                "Standard mode must not advertise fs.read_scope: {read_grant}"
            );
        }

        // Write inside workspace via cmd.exe.
        let ok_status =
            run_job_and_wait(&srv, &session_id, &cap_token, "echo ok > inside.txt").await;
        assert_eq!(
            ok_status["result"]["status"]["status"], "exited",
            "inside workspace command failed: {ok_status}"
        );
        assert_eq!(
            ok_status["result"]["status"]["code"].as_i64(),
            Some(0),
            "inside workspace command exit code nonzero: {ok_status}"
        );
        assert!(srv.workspace.path().join("inside.txt").exists());

        // Non-granted path denial inside AppContainer.
        let outside_cmd = format!("type \"{}\"", outside_file.display());
        let (deny_status, deny_job) = run_job(&srv, &session_id, &cap_token, &outside_cmd).await;
        assert_eq!(deny_status["result"]["status"]["status"], "exited");
        assert_ne!(
            deny_status["result"]["status"]["code"].as_i64(),
            Some(0),
            "reading non-granted path must fail: {deny_status}"
        );
        // The refusal comes from the ACL, not from a missing file.
        let deny_output = srv.job_output(&deny_job);
        assert!(
            deny_output.contains("Access is denied"),
            "outside read must log `Access is denied`, got {deny_output:?}"
        );

        // command_multiline rejection.
        let multiline = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "command",
                    "command": "echo a\necho b"
                }),
            )
            .await;
        assert_eq!(
            multiline["error"]["data"]["details"]["reason"], "command_multiline",
            "unexpected multiline response: {multiline}"
        );

        // command_too_long rejection.
        let long_arg = "a".repeat(9_000);
        let too_long = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "command",
                    "command": long_arg
                }),
            )
            .await;
        assert_eq!(
            too_long["error"]["data"]["details"]["reason"], "command_too_long",
            "unexpected too_long response: {too_long}"
        );

        // net.connect fails closed with grant_unenforced (egress_backend_unavailable).
        let net_open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": ["net.connect(example.com:443)"]
                }),
            )
            .await;
        assert_eq!(
            net_open["error"]["data"]["details"]["reason"], "grant_unenforced",
            "unexpected net_open response: {net_open}"
        );
        assert_eq!(
            net_open["error"]["data"]["details"]["cause"], "egress_backend_unavailable",
            "unexpected net_open cause: {net_open}"
        );

        // ConPTY terminal channel open.
        let cmd_exe = format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())
        );
        let chan = srv
            .rpc(
                "channel.open",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "terminal",
                    "params": {
                        "argv": [cmd_exe, "/d"],
                        "cols": 80,
                        "rows": 24
                    }
                }),
            )
            .await;
        assert!(chan["error"].is_null(), "channel.open failed: {chan}");
        let channel_id = chan["result"]["channel_id"].as_str().unwrap().to_string();

        let close_chan = srv
            .rpc(
                "channel.close",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "channel_id": channel_id
                }),
            )
            .await;
        assert!(
            close_chan["error"].is_null(),
            "channel.close failed: {close_chan}"
        );

        // Clean session close + ACL/profile teardown.
        let close = srv
            .rpc(
                "session.close",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token
                }),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
    }

    #[tokio::test]
    async fn rfc0007_03_windows_dev_none_job_object_and_reserved_paths() {
        let requested_mode = configured_mode();
        let runtime = AxpRuntime::new();
        runtime
            .init_windows_sandbox(requested_mode, false, &std::collections::BTreeSet::new())
            .await;
        let policy = ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_windows_appcontainer_mode(requested_mode);
        let srv = TestServer::start(runtime, policy).await;
        let ws = srv.workspace_path();

        let open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "dev-none",
                    "capabilities": ["fs.read($workspace)", "proc.spawn"]
                }),
            )
            .await;
        assert!(open["error"].is_null(), "session.open failed: {open}");
        let session_id = open["result"]["session_id"].as_str().unwrap().to_string();
        let cap_token = open["result"]["cap_token"].as_str().unwrap().to_string();

        let grants = open["result"]["grants"].as_array().unwrap();
        let proc_grant = grants.iter().find(|g| g["grant"] == "proc.spawn").unwrap();
        assert!(
            proc_grant["guarantees"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g == "proc.tree_teardown"),
            "dev-none proc.spawn must advertise proc.tree_teardown: {proc_grant}"
        );

        let status = run_job_and_wait(&srv, &session_id, &cap_token, "echo dev-none-ok").await;
        assert_eq!(status["result"]["status"]["status"], "exited");
        assert_eq!(status["result"]["status"]["code"].as_i64(), Some(0));

        let close = srv
            .rpc(
                "session.close",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token
                }),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");

        // %SystemRoot% (C:\Windows) is refused as a grant with path_reserved.
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let reserved_open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": [format!("fs.read({sysroot})"), "proc.spawn"]
                }),
            )
            .await;
        // The refusal arrives at `session.open`, not at the first job (RFC 0007 §4).
        assert!(
            !reserved_open["error"].is_null(),
            "session.open must refuse a grant on %SystemRoot%: {reserved_open}"
        );
        assert_eq!(
            reserved_open["error"]["data"]["details"]["reason"], "path_reserved",
            "unexpected reserved_open error: {reserved_open}"
        );
    }

    /// A command that runs for minutes with no output, network or console input.
    const BUSY_LOOP: &str = "for /l %i in (1,1,2000000000) do @rem";

    async fn open_process_token_session(srv: &TestServer, caps: Value) -> (String, String) {
        let ws = srv.workspace_path();
        let open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": caps
                }),
            )
            .await;
        assert!(open["error"].is_null(), "session.open failed: {open}");
        (
            open["result"]["session_id"].as_str().unwrap().to_string(),
            open["result"]["cap_token"].as_str().unwrap().to_string(),
        )
    }

    async fn start_job(srv: &TestServer, sid: &str, tok: &str, command: &str) -> String {
        let start = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": sid,
                    "cap_token": tok,
                    "kind": "command",
                    "command": command,
                }),
            )
            .await;
        assert!(start["error"].is_null(), "job.start failed: {start}");
        start["result"]["job_id"].as_str().unwrap().to_string()
    }

    async fn wait_for_end(srv: &TestServer, sid: &str, tok: &str, job_id: &str) -> Value {
        for _ in 0..400 {
            let status = srv
                .rpc(
                    "job.status",
                    json!({"session_id": sid, "cap_token": tok, "job_id": job_id}),
                )
                .await;
            let state = status["result"]["status"]["status"].as_str().unwrap_or("");
            if matches!(state, "exited" | "killed" | "failed" | "interrupted") {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("job {job_id} did not finish");
    }

    async fn ready_runtime(runtime: AxpRuntime) -> Option<AxpRuntime> {
        let requested_mode = configured_mode();
        runtime
            .init_windows_sandbox(requested_mode, false, &std::collections::BTreeSet::new())
            .await;
        if matches!(
            axp_core::windows_probe_mode(),
            axp_core::WindowsProbeMode::Unavailable { .. }
        ) {
            assert!(
                std::env::var("AXP_WINDOWS_SANDBOX_REQUIRED").as_deref() != Ok("1"),
                "AXP_WINDOWS_SANDBOX_REQUIRED=1 but the sandbox is unavailable"
            );
            return None;
        }
        Some(runtime)
    }

    #[tokio::test]
    async fn rfc0007_04_windows_job_output_environment_and_cancel() {
        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let (sid, tok) = open_process_token_session(
            &srv,
            json!(["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]),
        )
        .await;

        // The job log carries stdout (B1).
        let (st, job) = run_job(&srv, &sid, &tok, "echo hello-from-job").await;
        assert_eq!(st["result"]["status"]["status"], "exited", "{st}");
        assert!(
            srv.job_output(&job).contains("hello-from-job"),
            "stdout missing from the job log: {:?}",
            srv.job_output(&job)
        );

        // `&` runs two commands in one cmd.exe line.
        let (st, job) = run_job(&srv, &sid, &tok, "echo first&echo second").await;
        assert_eq!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");
        let out = srv.job_output(&job);
        assert!(out.contains("first") && out.contains("second"), "{out:?}");

        // Environment block (RFC 0007 §3).
        let (_, job) = run_job(&srv, &sid, &tok, "echo OS=%OS%").await;
        assert!(srv.job_output(&job).contains("OS=Windows_NT"));
        let (_, job) = run_job(&srv, &sid, &tok, "echo TERM=%TERM%").await;
        assert!(srv.job_output(&job).contains("TERM=dumb"));
        // The runtime canonicalizes the workspace, so an 8.3 short name in
        // the temp path (`RUNNER~1` on CI runners) comes back in long form.
        let ws_canonical = std::fs::canonicalize(srv.workspace_path())
            .expect("canonicalize workspace")
            .to_string_lossy()
            .to_lowercase();
        let ws_lower = ws_canonical.trim_start_matches(r"\\?\").to_owned();
        for var in ["HOME", "USERPROFILE"] {
            let (_, job) = run_job(&srv, &sid, &tok, &format!("echo {var}=%{var}%")).await;
            let out = srv.job_output(&job).to_lowercase();
            assert!(
                out.contains(&format!("{}={ws_lower}", var.to_lowercase())),
                "{var} must be the workspace root, got {out:?}"
            );
        }
        let (_, job) = run_job(&srv, &sid, &tok, "echo TEMP=%TEMP%").await;
        let out = srv.job_output(&job);
        assert!(
            out.to_lowercase().contains("\\packages\\axp."),
            "TEMP must be in the profile storage folder, got {out:?}"
        );

        // `job.cancel` ends a running job as `killed`.
        let long = start_job(&srv, &sid, &tok, BUSY_LOOP).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let cancel = srv
            .rpc(
                "job.cancel",
                json!({"session_id": sid, "cap_token": tok, "job_id": long}),
            )
            .await;
        assert!(cancel["error"].is_null(), "job.cancel failed: {cancel}");
        let st = wait_for_end(&srv, &sid, &tok, &long).await;
        assert_eq!(st["result"]["status"]["status"], "killed", "{st}");

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
    }

    #[tokio::test]
    async fn rfc0007_05_windows_job_timeout_fails_with_timeout_detail() {
        let runtime = AxpRuntime::new().with_job_timeout(Some(Duration::from_secs(2)));
        let Some(runtime) = ready_runtime(runtime).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let (sid, tok) = open_process_token_session(
            &srv,
            json!(["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]),
        )
        .await;
        let job = start_job(&srv, &sid, &tok, BUSY_LOOP).await;
        let st = wait_for_end(&srv, &sid, &tok, &job).await;
        assert_eq!(st["result"]["status"]["status"], "failed", "{st}");
        assert_eq!(
            st["result"]["status"]["detail"]["kind"], "timeout",
            "a timed out job must carry the timeout detail: {st}"
        );
        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
    }

    #[tokio::test]
    async fn rfc0007_06_windows_session_profile_is_created_at_open_and_removed_at_close() {
        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let packages = std::path::PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default())
            .join("Packages");
        let count_profiles = || {
            std::fs::read_dir(&packages)
                .map(|dir| {
                    dir.filter_map(|e| e.ok())
                        .filter(|e| e.file_name().to_string_lossy().starts_with("axp."))
                        .count()
                })
                .unwrap_or(0)
        };
        let before = count_profiles();
        let (sid, tok) = open_process_token_session(
            &srv,
            json!(["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]),
        )
        .await;
        assert_eq!(
            count_profiles(),
            before + 1,
            "session.open must create the profile"
        );

        // Two jobs with the same fs set share the session profile.
        let _ = run_job(&srv, &sid, &tok, "echo one").await;
        let _ = run_job(&srv, &sid, &tok, "echo two").await;
        assert_eq!(count_profiles(), before + 1, "jobs must reuse the profile");

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
        for _ in 0..100 {
            if count_profiles() == before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the profile folder must be gone after session.close");
    }

    /// Run `cmd` with `args` on the host and require success.
    fn host_cmd(args: &[&str]) {
        let status = std::process::Command::new("cmd")
            .args(args)
            .output()
            .expect("run cmd on the host");
        assert!(
            status.status.success(),
            "host command {args:?} failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[tokio::test]
    async fn rfc0007_07_windows_command_bounds() {
        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let (sid, tok) = open_process_token_session(
            &srv,
            json!(["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]),
        )
        .await;

        // A NUL byte is refused like a line break.
        let nul = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": sid, "cap_token": tok, "kind": "command",
                    "command": "echo a\u{0}b"
                }),
            )
            .await;
        assert_eq!(
            nul["error"]["data"]["details"]["reason"], "command_multiline",
            "NUL in a command must be refused: {nul}"
        );

        // The whole line `<cmd.exe> /d /s /c "<command>"` may hold 8191 UTF-16 units.
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let fixed = format!(r#"{root}\System32\cmd.exe /d /s /c """#)
            .encode_utf16()
            .count();
        let fits = "a".repeat(8191 - fixed);
        let job = start_job(&srv, &sid, &tok, &fits).await;
        let _ = wait_for_end(&srv, &sid, &tok, &job).await;
        let over = srv
            .rpc(
                "job.start",
                json!({
                    "session_id": sid, "cap_token": tok, "kind": "command",
                    "command": "a".repeat(8192 - fixed)
                }),
            )
            .await;
        assert_eq!(
            over["error"]["data"]["details"]["reason"], "command_too_long",
            "8192 units must be refused: {over}"
        );
        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
    }

    #[tokio::test]
    async fn rfc0007_08_windows_hard_link_and_junction_grants() {
        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let outside = tempfile::tempdir().expect("outside dir");
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"secret").expect("write secret");
        let ws = srv.workspace.path();
        std::fs::hard_link(&secret, ws.join("linked.txt")).expect("hard link");
        host_cmd(&[
            "/c",
            "mklink",
            "/J",
            &ws.join("jn").to_string_lossy(),
            &outside.path().to_string_lossy(),
        ]);

        let (sid, tok) = open_process_token_session(
            &srv,
            json!(["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]),
        )
        .await;

        // A plain file in the grant works.
        let (st, _) = run_job(&srv, &sid, &tok, "echo ok> plain.txt").await;
        assert_eq!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");

        // A hard link keeps the ACL of its other name, so the grant skips it.
        let (st, _) = run_job(&srv, &sid, &tok, "echo x>> linked.txt").await;
        assert_ne!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");
        let (st, _) = run_job(&srv, &sid, &tok, "type linked.txt").await;
        assert_ne!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");
        assert_eq!(std::fs::read(&secret).expect("read secret"), b"secret");

        // A junction in the grant gives no access to its target.
        let (st, _) = run_job(&srv, &sid, &tok, r"type jn\secret.txt").await;
        assert_ne!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");
        let (st, _) = run_job(&srv, &sid, &tok, r"echo x> jn\new.txt").await;
        assert_ne!(st["result"]["status"]["code"].as_i64(), Some(0), "{st}");
        assert!(!outside.path().join("new.txt").exists());

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
        // Removal leaves the tree readable: nothing keeps an entry for the profile.
        assert_eq!(std::fs::read(&secret).expect("read secret"), b"secret");
    }

    async fn open_terminal_session(srv: &TestServer) -> (String, String) {
        let ws = srv.workspace_path();
        let open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "profiles": {
                        "axp.core": ["0.2"],
                        "axp.execution": ["0.2"],
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"]
                    },
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": [
                        "fs.read($workspace)",
                        "fs.write($workspace)",
                        "proc.spawn",
                        "channel.open(terminal)",
                        "channel.control(terminal)",
                        "channel.observe(terminal)"
                    ]
                }),
            )
            .await;
        assert!(open["error"].is_null(), "session.open failed: {open}");
        (
            open["result"]["session_id"].as_str().unwrap().to_string(),
            open["result"]["cap_token"].as_str().unwrap().to_string(),
        )
    }

    fn cmd_exe_path() -> String {
        format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())
        )
    }

    async fn wait_channel_closed(srv: &TestServer, sid: &str, tok: &str, cid: &str) -> Value {
        for _ in 0..200 {
            let st = srv
                .rpc(
                    "channel.status",
                    json!({"session_id": sid, "cap_token": tok, "channel_id": cid}),
                )
                .await;
            if st["result"]["state"] == "closed" {
                return st["result"].clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("channel {cid} did not close");
    }

    #[tokio::test]
    async fn rfc0007_09_windows_terminal_exit_code_and_signal_detail() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let (sid, tok) = open_terminal_session(&srv).await;
        let cmd = cmd_exe_path();

        // A shell that exits ends the channel with its exit code.
        let chan = srv
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid, "cap_token": tok, "kind": "terminal",
                    "params": {"argv": [cmd, "/d", "/c", "exit 7"], "cols": 80, "rows": 24}
                }),
            )
            .await;
        assert!(chan["error"].is_null(), "channel.open failed: {chan}");
        let cid = chan["result"]["channel_id"].as_str().unwrap().to_string();
        let closed = wait_channel_closed(&srv, &sid, &tok, &cid).await;
        assert_eq!(closed["close_reason"], "source_ended", "{closed}");
        assert_eq!(closed["detail"]["exit_code"], 7, "{closed}");

        // A `TERM` signal ends the channel and the detail names it.
        for signal in ["TERM", "HUP"] {
            let chan = srv
                .rpc(
                    "channel.open",
                    json!({
                        "session_id": sid, "cap_token": tok, "kind": "terminal",
                        "params": {"argv": [cmd, "/d"], "cols": 80, "rows": 24}
                    }),
                )
                .await;
            assert!(chan["error"].is_null(), "channel.open failed: {chan}");
            let cid = chan["result"]["channel_id"].as_str().unwrap().to_string();
            let url = format!(
                "{}/channel/attach?channel_id={cid}&role=control&session_id={sid}",
                srv.base.replacen("http", "ws", 1)
            );
            let mut req = url.into_client_request().expect("ws request");
            req.headers_mut().insert(
                "authorization",
                format!("Bearer {tok}").parse().expect("header value"),
            );
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("attach the terminal");
            let hello = tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .expect("hello frame");
            let Some(Ok(Message::Text(hello_text))) = hello else {
                panic!("expected a hello frame, got {hello:?}");
            };
            let hello_json: Value = serde_json::from_str(&hello_text).expect("hello JSON");
            let next_seq = hello_json["up_next_seq"].as_u64().unwrap_or(1);
            let frame = json!({"type": "signal", "seq": next_seq, "name": signal});
            ws.send(Message::Text(frame.to_string().into()))
                .await
                .expect("send the signal");
            // Read whatever the server sends back, for a clear failure message.
            let mut seen = Vec::new();
            while let Ok(Some(msg)) =
                tokio::time::timeout(Duration::from_millis(1500), ws.next()).await
            {
                seen.push(format!("{msg:?}").chars().take(200).collect::<String>());
                if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                    break;
                }
            }
            eprintln!("signal {signal}: frames after the signal: {seen:?}");
            let closed = wait_channel_closed(&srv, &sid, &tok, &cid).await;
            assert_eq!(
                closed["detail"]["signal"].as_str().map(str::to_uppercase),
                Some(signal.to_string()),
                "{closed}"
            );
        }

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
    }

    #[tokio::test]
    async fn rfc0007_10_windows_failed_terminal_spawn_leaves_no_profile() {
        let Some(runtime) = ready_runtime(AxpRuntime::new()).await else {
            return;
        };
        let policy = ServerPolicy::default().with_windows_appcontainer_mode(configured_mode());
        let srv = TestServer::start(runtime, policy).await;
        let packages = std::path::PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default())
            .join("Packages");
        let count_profiles = || {
            std::fs::read_dir(&packages)
                .map(|dir| {
                    dir.filter_map(|e| e.ok())
                        .filter(|e| e.file_name().to_string_lossy().starts_with("axp."))
                        .count()
                })
                .unwrap_or(0)
        };
        let before = count_profiles();
        let (sid, tok) = open_terminal_session(&srv).await;
        assert_eq!(count_profiles(), before + 1);

        // A file that is not an executable passes the path checks and fails in
        // `CreateProcessW`, after the sandbox objects exist.
        let bad = srv.workspace.path().join("bad.exe");
        std::fs::write(&bad, b"not an executable").expect("write bad.exe");
        let chan = srv
            .rpc(
                "channel.open",
                json!({
                    "session_id": sid, "cap_token": tok, "kind": "terminal",
                    "params": {"argv": [bad.to_string_lossy(), "/d"], "cols": 80, "rows": 24}
                }),
            )
            .await;
        assert!(
            !chan["error"].is_null(),
            "a bad executable must fail: {chan}"
        );
        assert_eq!(
            count_profiles(),
            before + 1,
            "a failed spawn must not leave a second profile"
        );

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
        for _ in 0..100 {
            if count_profiles() == before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("every profile folder must be gone after session.close");
    }

    const RESTART_PHASE_ENV: &str = "AXP_TEST_DURABLE_RESTART_PHASE";
    const RESTART_DIR_ENV: &str = "AXP_TEST_DURABLE_RESTART_DIR";
    const RESTART_HOST_ENV: &str = "AXP_TEST_DURABLE_RESTART_HOST";
    const RESTART_TEST: &str =
        "windows_live::rfc0007_11_windows_durable_restart_keeps_the_session_profile";

    /// The profile records of `host_id`'s session `sid` in the ACL journal.
    fn session_profiles(host_id: &str, sid: &str) -> Vec<axp_sandbox::ProfileJournalRecord> {
        let journal = axp_sandbox::AclJournal::open_default().expect("open the ACL journal");
        journal
            .read_replay()
            .expect("read the ACL journal")
            .profiles
            .into_values()
            .filter(|r| r.host_id == host_id && r.session_id == sid)
            .collect()
    }

    /// Start a durable server on `dir` and run the Windows startup probe.
    /// `None` when the host cannot run `process-token`.
    async fn durable_server(dir: &std::path::Path, host_id: &str) -> Option<TestServer> {
        let policy = ServerPolicy::default()
            .with_windows_appcontainer_mode(configured_mode())
            .with_host_id(host_id)
            .with_state_dir(Some(dir.join("state")));
        let state = AppState::new()
            .try_with_policy(policy)
            .expect("durable ServerPolicy");
        state.init_windows_sandbox_if_needed().await;
        if matches!(
            axp_core::windows_probe_mode(),
            axp_core::WindowsProbeMode::Unavailable { .. }
        ) {
            assert!(
                std::env::var("AXP_WINDOWS_SANDBOX_REQUIRED").as_deref() != Ok("1"),
                "AXP_WINDOWS_SANDBOX_REQUIRED=1 but the sandbox is unavailable"
            );
            return None;
        }
        Some(TestServer::serve(state).await)
    }

    /// First boot, in a child process: open a session, run a job, then end
    /// the process without a shutdown, as a crash does.
    async fn durable_restart_first_boot(dir: std::path::PathBuf, host_id: String) {
        let Some(srv) = durable_server(&dir, &host_id).await else {
            println!("RESTART_SKIPPED");
            std::process::exit(0);
        };
        let ws = dir.join("workspace");
        let open = srv
            .rpc(
                "session.open",
                json!({
                    "protocol_version": "0.2.0",
                    "resources": [{"kind": "workspace", "id": ws}],
                    "sandbox_tier": "process-token",
                    "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn"]
                }),
            )
            .await;
        assert!(open["error"].is_null(), "session.open failed: {open}");
        assert_eq!(open["result"]["lifecycle"]["durable"], true, "{open}");
        let sid = open["result"]["session_id"].as_str().unwrap().to_owned();
        let tok = open["result"]["cap_token"].as_str().unwrap().to_owned();
        let status = run_job_and_wait(&srv, &sid, &tok, "echo one> first.txt").await;
        assert_eq!(status["result"]["status"]["code"], 0, "{status}");
        std::fs::write(
            dir.join("handoff.json"),
            json!({"session_id": sid, "cap_token": tok}).to_string(),
        )
        .expect("write the handoff file");
        std::process::exit(0);
    }

    #[tokio::test]
    async fn rfc0007_11_windows_durable_restart_keeps_the_session_profile() {
        if std::env::var(RESTART_PHASE_ENV).as_deref() == Ok("first") {
            let dir = std::env::var(RESTART_DIR_ENV).expect("restart dir");
            let host = std::env::var(RESTART_HOST_ENV).expect("restart host id");
            durable_restart_first_boot(dir.into(), host).await;
            unreachable!("the first boot ends its process");
        }

        // The sweep restores a profile only when its owner process is gone,
        // so the first boot runs in a child process.
        let dir = tempfile::tempdir().expect("restart dir");
        std::fs::create_dir(dir.path().join("workspace")).expect("workspace");
        let host_id = format!("durable-restart-{}", std::process::id());
        let child = std::process::Command::new(std::env::current_exe().expect("test exe"))
            .args([RESTART_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(RESTART_PHASE_ENV, "first")
            .env(RESTART_DIR_ENV, dir.path())
            .env(RESTART_HOST_ENV, &host_id)
            .output()
            .expect("run the first boot");
        let child_out = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success(),
            "first boot failed: {child_out}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        if child_out.contains("RESTART_SKIPPED") {
            return;
        }
        let handoff: Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("handoff.json")).expect("read the handoff file"),
        )
        .expect("parse the handoff file");
        let sid = handoff["session_id"].as_str().unwrap().to_owned();
        let tok = handoff["cap_token"].as_str().unwrap().to_owned();
        let before = session_profiles(&host_id, &sid);
        assert_eq!(before.len(), 1, "one session profile: {before:?}");
        assert_ne!(before[0].owner_pid, std::process::id());

        let srv = durable_server(dir.path(), &host_id)
            .await
            .expect("the sandbox ran in the first boot");
        let after = session_profiles(&host_id, &sid);
        assert_eq!(after.len(), 1, "the profile stays: {after:?}");
        assert_eq!(after[0].profile_name, before[0].profile_name);
        assert_eq!(
            after[0].owner_pid,
            std::process::id(),
            "the record names the new runtime: {after:?}"
        );

        let (status, job_id) =
            run_job(&srv, &sid, &tok, "type first.txt & echo two> second.txt").await;
        assert_eq!(status["result"]["status"]["status"], "exited", "{status}");
        assert_eq!(status["result"]["status"]["code"], 0, "{status}");
        assert!(
            srv.job_output(&job_id).contains("one"),
            "the restored session reads its workspace: {}",
            srv.job_output(&job_id)
        );
        assert!(
            dir.path().join("workspace").join("second.txt").exists(),
            "the restored session writes its workspace"
        );
        let during = session_profiles(&host_id, &sid);
        assert_eq!(
            during.len(),
            1,
            "the job used the restored profile: {during:?}"
        );
        assert_eq!(during[0].profile_name, before[0].profile_name);

        let close = srv
            .rpc(
                "session.close",
                json!({"session_id": sid, "cap_token": tok}),
            )
            .await;
        assert!(close["error"].is_null(), "session.close failed: {close}");
        for _ in 0..100 {
            if session_profiles(&host_id, &sid).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("session.close must remove the restored profile");
    }
}
