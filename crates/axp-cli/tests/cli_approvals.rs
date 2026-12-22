use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use axp_core::{AuditEventKind, AxpRuntime, InProcessOutput, InProcessProvider, ProviderRegistry};
use axp_proto::{ApprovalDecision, Capability, CapabilityAnnotations, SessionId};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BIN: &str = env!("CARGO_BIN_EXE_axp");

struct TestServer {
    base_url: String,
    runtime: AxpRuntime,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let provider = InProcessProvider::builder("ops")
            .capability_with_meta(
                "gated_action",
                "Perform a gated action requiring explicit approval",
                "gated_action(value?: string): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "value": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
                None,
                Some(
                    CapabilityAnnotations::new()
                        .with_requires_approval(true)
                        .with_destructive(true),
                ),
                |params, _ctx| {
                    Box::pin(async move {
                        let value = params
                            .get("value")
                            .and_then(|v| v.as_str())
                            .unwrap_or("default");
                        InProcessOutput::json(&serde_json::json!({
                            "approved": true,
                            "value": value,
                        }))
                    })
                },
            )
            .build()
            .expect("build in-process provider");

        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");
        let runtime = AxpRuntime::with_registry(registry);
        let state = AppState::with_runtime(runtime.clone())
            .try_with_policy(
                ServerPolicy::default()
                    .with_allow_dev_none(true)
                    .with_allow_in_process_providers(true)
                    .with_approve_capabilities_wire([Capability("tool:gated_action".to_owned())])
                    .expect("approve capabilities"),
            )
            .expect("valid policy");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, state, async move {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            base_url: format!("http://{addr}"),
            runtime,
            shutdown: Some(tx),
            handle,
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}

fn axp_cmd(state_dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("AXP_CLI_STATE_DIR", state_dir)
        .env_remove("AXP_PROFILE")
        .output()
        .expect("spawn axp binary")
}

fn connect_session(state_dir: &Path, base_url: &str, workspace: &Path) -> SessionId {
    let ws = workspace.to_str().expect("utf8 workspace path");
    let out = axp_cmd(
        state_dir,
        &[
            "connect",
            base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--capability",
            "tool:gated_action",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "connect failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("connect json");
    SessionId(val["session_id"].as_str().expect("session_id").to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn run_pauses_with_exit_75_and_respond_approves_or_rejects() {
    let server = TestServer::start().await;
    let state_dir = tempfile::tempdir().expect("state tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    connect_session(state_dir.path(), &server.base_url, workspace.path());

    // 1. axp run --json pauses with exit code 75, structured JSON, and empty stderr.
    let run_out = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "gated_action",
            "--params",
            r#"{"value":"alpha"}"#,
            "--json",
        ],
    );
    assert_eq!(
        run_out.status.code(),
        Some(75),
        "expected exit code 75\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr),
    );
    assert!(
        run_out.stderr.is_empty(),
        "expected empty stderr in --json pause mode, got: {}",
        String::from_utf8_lossy(&run_out.stderr),
    );
    let paused: serde_json::Value = serde_json::from_slice(&run_out.stdout).expect("pause json");
    let job_id = paused["job_id"].as_str().expect("job_id").to_owned();
    let approval_id = paused["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_owned();
    assert_eq!(paused["status"]["status"], "awaiting_approval");
    assert_eq!(paused["status"]["approval_id"], approval_id);
    assert!(paused["summary"].is_string());

    // 2. axp respond --approve --json ignores the replayed AwaitingApproval frame and exits 0.
    let approve_out = axp_cmd(
        state_dir.path(),
        &["respond", &job_id, &approval_id, "--approve", "--json"],
    );
    assert!(
        approve_out.status.success(),
        "approve failed: status={:?}\nstdout={}\nstderr={}",
        approve_out.status,
        String::from_utf8_lossy(&approve_out.stdout),
        String::from_utf8_lossy(&approve_out.stderr),
    );
    let approved: serde_json::Value =
        serde_json::from_slice(&approve_out.stdout).expect("approve json");
    assert_eq!(approved["job_id"], job_id);
    assert_eq!(approved["status"]["status"], "exited");
    assert_eq!(approved["status"]["code"], 0);
    assert_eq!(approved["result"]["approved"], true);
    assert_eq!(approved["result"]["value"], "alpha");

    // 3. axp respond --reject --json rejects the approval and exits 1 with failed status.
    let run_out_2 = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "gated_action",
            "--params",
            r#"{"value":"beta"}"#,
            "--json",
        ],
    );
    assert_eq!(run_out_2.status.code(), Some(75));
    let paused_2: serde_json::Value =
        serde_json::from_slice(&run_out_2.stdout).expect("second pause json");
    let job_id_2 = paused_2["job_id"].as_str().expect("job_id_2").to_owned();
    let approval_id_2 = paused_2["approval_id"]
        .as_str()
        .expect("approval_id_2")
        .to_owned();

    let reject_out = axp_cmd(
        state_dir.path(),
        &["respond", &job_id_2, &approval_id_2, "--reject", "--json"],
    );
    assert_eq!(
        reject_out.status.code(),
        Some(1),
        "expected exit code 1 on reject\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&reject_out.stdout),
        String::from_utf8_lossy(&reject_out.stderr),
    );
    let rejected: serde_json::Value =
        serde_json::from_slice(&reject_out.stdout).expect("reject json");
    assert_eq!(rejected["job_id"], job_id_2);
    assert_eq!(rejected["status"]["status"], "failed");
    assert_eq!(
        rejected["status"]["detail"]["details"]["reason"],
        "approval_rejected"
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn run_wait_approval_stays_attached_until_externally_approved() {
    let server = TestServer::start().await;
    let state_dir = tempfile::tempdir().expect("state tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let session_id = connect_session(state_dir.path(), &server.base_url, workspace.path());

    let runtime = server.runtime.clone();
    let approver = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(events) = runtime.audit_events(&session_id)
                && let Some((job_id, approval_id)) = events.iter().find_map(|ev| match &ev.kind {
                    AuditEventKind::ApprovalRequested {
                        job_id,
                        approval_id,
                        ..
                    } => Some((job_id.clone(), approval_id.clone())),
                    _ => None,
                })
            {
                runtime
                    .respond_approval(
                        &session_id,
                        &job_id,
                        approval_id,
                        ApprovalDecision::Approve,
                        None,
                    )
                    .expect("approve pending job");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for ApprovalRequested audit event"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    // Use the default --wait-ms 10000 where start_job returns AwaitingApproval immediately.
    let out = tokio::process::Command::new(BIN)
        .args([
            "run",
            "gated_action",
            "--params",
            r#"{"value":"waited"}"#,
            "--wait-approval",
            "--json",
        ])
        .env("AXP_CLI_STATE_DIR", state_dir.path())
        .env_remove("AXP_PROFILE")
        .output()
        .await
        .expect("spawn axp run --wait-approval");

    approver.await.expect("approver task");

    assert!(
        out.status.success(),
        "run --wait-approval failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("wait-approval json");
    assert_eq!(val["status"]["status"], "exited");
    assert_eq!(val["status"]["code"], 0);
    assert_eq!(val["result"]["approved"], true);
    assert_eq!(val["result"]["value"], "waited");

    server.stop().await;
}
