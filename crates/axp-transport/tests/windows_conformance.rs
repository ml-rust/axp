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
    }

    impl TestServer {
        async fn start(runtime: AxpRuntime, policy: ServerPolicy) -> Self {
            let workspace = tempfile::tempdir().expect("create temp workspace");
            let state = AppState::with_runtime(runtime)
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

    fn configured_mode() -> WindowsAppContainerMode {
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
                return status;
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
        let deny_status = run_job_and_wait(&srv, &session_id, &cap_token, &outside_cmd).await;
        assert_eq!(deny_status["result"]["status"]["status"], "exited");
        assert_ne!(
            deny_status["result"]["status"]["code"].as_i64(),
            Some(0),
            "reading non-granted path must fail: {deny_status}"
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
        if !reserved_open["error"].is_null() {
            assert_eq!(
                reserved_open["error"]["data"]["details"]["reason"], "path_reserved",
                "unexpected reserved_open error: {reserved_open}"
            );
        } else {
            let rsid = reserved_open["result"]["session_id"].as_str().unwrap();
            let rtok = reserved_open["result"]["cap_token"].as_str().unwrap();
            let reserved_job = srv
                .rpc(
                    "job.start",
                    json!({
                        "session_id": rsid,
                        "cap_token": rtok,
                        "kind": "command",
                        "command": "echo hi"
                    }),
                )
                .await;
            assert_eq!(
                reserved_job["error"]["data"]["details"]["reason"], "path_reserved",
                "unexpected reserved_job response: {reserved_job}"
            );
        }
    }
}
