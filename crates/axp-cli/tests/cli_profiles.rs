use std::path::Path;
use std::process::{Command, Output};

use axp_client::Client;
use axp_proto::{IndexRequest, SessionId};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BIN: &str = env!("CARGO_BIN_EXE_axp");

struct TestServer {
    base_url: String,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let state = AppState::new()
            .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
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

fn axp_cmd(state_dir: &Path, args: &[&str], env_profile: Option<&str>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env("AXP_CLI_STATE_DIR", state_dir);
    match env_profile {
        Some(name) => {
            cmd.env("AXP_PROFILE", name);
        }
        None => {
            cmd.env_remove("AXP_PROFILE");
        }
    }
    cmd.output().expect("spawn axp binary")
}

fn run_json(state_dir: &Path, args: &[&str], env_profile: Option<&str>) -> serde_json::Value {
    let out = axp_cmd(state_dir, args, env_profile);
    assert!(
        out.status.success(),
        "axp {:?} failed (status={:?})\nstdout: {}\nstderr: {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
}

#[tokio::test(flavor = "multi_thread")]
async fn named_profiles_isolate_sessions_and_replace_safely() {
    let server = TestServer::start().await;
    let state_dir = tempfile::tempdir().expect("state tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let ws = workspace.path().to_str().expect("utf8 workspace path");

    // 1. Connect two independent named profiles: alpha (via --profile) and beta (via AXP_PROFILE).
    let alpha_connect = run_json(
        state_dir.path(),
        &[
            "connect",
            &server.base_url,
            "--profile",
            "alpha",
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
        None,
    );
    let alpha_session_1 = alpha_connect["session_id"]
        .as_str()
        .expect("alpha session_id")
        .to_owned();
    assert!(alpha_connect.get("replaced_session_id").is_none());

    let beta_connect = run_json(
        state_dir.path(),
        &[
            "connect",
            &server.base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
        Some("beta"),
    );
    let beta_session = beta_connect["session_id"]
        .as_str()
        .expect("beta session_id")
        .to_owned();
    assert_ne!(alpha_session_1, beta_session);

    let alpha_profile_path = state_dir.path().join("profiles").join("alpha.json");
    let beta_profile_path = state_dir.path().join("profiles").join("beta.json");
    assert!(alpha_profile_path.exists());
    assert!(beta_profile_path.exists());

    let alpha_saved_1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&alpha_profile_path).expect("read alpha profile"))
            .expect("parse alpha profile");
    let alpha_cap_token_1 = alpha_saved_1["cap_token"]
        .as_str()
        .expect("alpha cap_token")
        .to_owned();
    let alpha_proto_1 = alpha_saved_1["protocol_version"]
        .as_str()
        .map(str::to_owned);

    // 2. Both profiles can index independently (alpha via AXP_PROFILE, beta via --profile).
    let _ = run_json(state_dir.path(), &["index", "--json"], Some("alpha"));
    let _ = run_json(
        state_dir.path(),
        &["index", "--profile", "beta", "--json"],
        None,
    );

    // 3. Disconnecting beta leaves alpha working.
    let beta_disc = run_json(
        state_dir.path(),
        &["disconnect", "--profile", "beta", "--json"],
        None,
    );
    assert_eq!(beta_disc["disconnected"], true);
    assert!(!beta_profile_path.exists());

    let beta_after = axp_cmd(state_dir.path(), &["index", "--json"], Some("beta"));
    assert!(!beta_after.status.success(), "beta should be disconnected");

    let _ = run_json(
        state_dir.path(),
        &["index", "--profile", "alpha", "--json"],
        None,
    );

    // 4. Reconnecting alpha closes the old session and reports replaced_session_id.
    let alpha_reconnect = run_json(
        state_dir.path(),
        &[
            "connect",
            &server.base_url,
            "--profile",
            "alpha",
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
        None,
    );
    let alpha_session_2 = alpha_reconnect["session_id"]
        .as_str()
        .expect("new alpha session_id")
        .to_owned();
    assert_ne!(alpha_session_1, alpha_session_2);
    assert_eq!(
        alpha_reconnect["replaced_session_id"].as_str(),
        Some(alpha_session_1.as_str())
    );

    // Old alpha session must now be closed on the server.
    let client = Client::new(&server.base_url).expect("client");
    if let Some(ver) = &alpha_proto_1 {
        client.register_session_version(&SessionId(alpha_session_1.clone()), ver);
    }
    let old_err = client
        .index(&IndexRequest::new(
            SessionId(alpha_session_1.clone()),
            alpha_cap_token_1,
        ))
        .await;
    assert!(old_err.is_err(), "replaced alpha session should be closed");

    // 5. A failed reconnect leaves the existing alpha profile intact and working.
    let bad_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dead port");
    let dead_port = bad_listener.local_addr().expect("dead addr").port();
    drop(bad_listener);
    let dead_url = format!("http://127.0.0.1:{dead_port}");

    let failed = axp_cmd(
        state_dir.path(),
        &["connect", &dead_url, "--profile", "alpha", "--json"],
        None,
    );
    assert!(!failed.status.success(), "connect to dead port must fail");

    let alpha_saved_after_fail: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&alpha_profile_path).expect("read alpha profile"))
            .expect("parse alpha profile");
    assert_eq!(
        alpha_saved_after_fail["session_id"].as_str(),
        Some(alpha_session_2.as_str())
    );
    let _ = run_json(
        state_dir.path(),
        &["index", "--profile", "alpha", "--json"],
        None,
    );

    // 6. Invalid AXP_PROFILE fails with exit code 2 across client subcommands.
    let bad_env = axp_cmd(state_dir.path(), &["index", "--json"], Some("../escape"));
    assert_eq!(bad_env.status.code(), Some(2));

    server.stop().await;
}
