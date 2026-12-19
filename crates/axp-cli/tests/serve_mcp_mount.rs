use std::{net::TcpListener, time::Duration};

use axp_client::Client;
use axp_proto::{
    Capability, DescribeRequest, EnforcementTier, IndexRequest, SessionCloseRequest,
    SessionOpenRequest, SessionOpenResponse,
};
use tokio::{process::Child, time::timeout};

const MCP_DESC: &str = "Search documentation with an external MCP bridge";
const MCP_LOOKUP_DESC: &str = "Lookup documentation pages with an external MCP bridge";

struct ServerProcess {
    child: Child,
}

impl ServerProcess {
    async fn shutdown(mut self) {
        let _ = self.child.start_kill();
        let _ = timeout(Duration::from_secs(2), self.child.wait()).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_mcp_mount_is_visible_in_runtime_discovery() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let token_dir = tempfile::tempdir().expect("token tempdir");
    let token_file = token_dir.path().join("boot.token");
    std::fs::write(&token_file, "mcp-mount-secret\n").expect("write token");
    let (mut server, base) = spawn_axp_serve_with_mcp_mount(workspace.path(), &token_file).await;
    let client = Client::new(&base).expect("client");

    let session = open_session_when_ready(
        &client,
        &mut server.child,
        &workspace,
        &["tool:search"],
        "mcp-mount-secret",
    )
    .await;

    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index");
    assert!(
        index
            .entries
            .iter()
            .any(|entry| entry.name == "search" && entry.desc == MCP_DESC),
        "expected mounted MCP tool in index, got {:?}",
        index.entries
    );

    let detail = client
        .describe(&DescribeRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            "search",
        ))
        .await
        .expect("describe mounted MCP tool");
    assert_eq!(detail.signature, "search(input: object): string");
    assert_eq!(
        detail.schema,
        serde_json::json!({
            "type": "object",
            "additionalProperties": true
        })
    );

    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close session");
    assert!(closed.ok);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_mcp_config_tools_are_visible_in_runtime_discovery() {
    let config_dir = tempfile::tempdir().expect("config tempdir");
    let config_path = config_dir.path().join("mcp.json");
    std::fs::write(
        &config_path,
        format!(
            r#"{{
                "provider": "docs",
                "bridge": {{
                    "program": "axp-mcp-bridge",
                    "args": ["call"]
                }},
                "tools": [
                    {{
                        "name": "search",
                        "desc": "{MCP_DESC}"
                    }},
                    {{
                        "name": "lookup",
                        "desc": "{MCP_LOOKUP_DESC}",
                        "schema": {{
                            "type": "object",
                            "properties": {{
                                "id": {{ "type": "string" }}
                            }},
                            "required": ["id"]
                        }}
                    }}
                ]
            }}"#
        ),
    )
    .expect("write MCP config");

    let workspace = tempfile::tempdir().expect("tempdir");
    let token_file = config_dir.path().join("boot.token");
    std::fs::write(&token_file, "mcp-config-secret\n").expect("write token");
    let (mut server, base) =
        spawn_axp_serve_with_mcp_config(&config_path, workspace.path(), &token_file).await;
    let client = Client::new(&base).expect("client");

    let session = open_session_when_ready(
        &client,
        &mut server.child,
        &workspace,
        &["tool:search", "tool:lookup"],
        "mcp-config-secret",
    )
    .await;

    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index");
    assert!(
        index
            .entries
            .iter()
            .any(|entry| entry.name == "search" && entry.desc == MCP_DESC),
        "expected search MCP tool in index, got {:?}",
        index.entries
    );
    assert!(
        index
            .entries
            .iter()
            .any(|entry| entry.name == "lookup" && entry.desc == MCP_LOOKUP_DESC),
        "expected lookup MCP tool in index, got {:?}",
        index.entries
    );

    let search = client
        .describe(&DescribeRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            "search",
        ))
        .await
        .expect("describe search MCP tool");
    assert_eq!(search.signature, "search(input: object): string");
    assert_eq!(
        search.schema,
        serde_json::json!({
            "type": "object",
            "additionalProperties": true
        })
    );

    let lookup = client
        .describe(&DescribeRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            "lookup",
        ))
        .await
        .expect("describe lookup MCP tool");
    assert_eq!(lookup.signature, "lookup(input: object): string");
    assert_eq!(
        lookup.schema,
        serde_json::json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" }
            },
            "required": ["id"]
        })
    );

    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close session");
    assert!(closed.ok);

    server.shutdown().await;
}

async fn spawn_axp_serve_with_mcp_mount(
    workspace_root: &std::path::Path,
    token_file: &std::path::Path,
) -> (ServerProcess, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);

    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("serve")
        .arg("--allow-dev-none")
        .arg("--addr")
        .arg(addr.to_string())
        .arg("--workspace-root")
        .arg(workspace_root)
        .arg("--bootstrap-token-file")
        .arg(token_file)
        .arg("--mcp-provider")
        .arg("docs")
        .arg("--mcp-tool")
        .arg("search")
        .arg("--mcp-desc")
        .arg(MCP_DESC)
        .arg("--mcp-bridge")
        .arg("axp-mcp-bridge")
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve");

    (ServerProcess { child }, format!("http://{addr}"))
}

async fn spawn_axp_serve_with_mcp_config(
    config_path: &std::path::Path,
    workspace_root: &std::path::Path,
    token_file: &std::path::Path,
) -> (ServerProcess, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);

    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("serve")
        .arg("--allow-dev-none")
        .arg("--addr")
        .arg(addr.to_string())
        .arg("--workspace-root")
        .arg(workspace_root)
        .arg("--bootstrap-token-file")
        .arg(token_file)
        .arg("--mcp-config")
        .arg(config_path)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve");

    (ServerProcess { child }, format!("http://{addr}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_rejects_dev_none_when_allow_dev_none_is_omitted() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);

    let workspace = tempfile::tempdir().expect("tempdir");
    let token_dir = tempfile::tempdir().expect("token tempdir");
    let token_file = token_dir.path().join("boot.token");
    std::fs::write(&token_file, "dev-none-secret\n").expect("write token");

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("serve")
        .arg("--addr")
        .arg(addr.to_string())
        .arg("--workspace-root")
        .arg(workspace.path())
        .arg("--bootstrap-token-file")
        .arg(&token_file)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve");

    let client = Client::new(format!("http://{addr}")).expect("client");
    let request = SessionOpenRequest::v1_0()
        .with_workspace_resource(workspace.path().to_string_lossy().into_owned())
        .with_sandbox_tier(EnforcementTier::DevNone);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match client
            .open_session_with_token(&request, "dev-none-secret")
            .await
        {
            Ok(session) => panic!("dev-none session unexpectedly opened: {session:?}"),
            Err(axp_client::Error::Rpc { code, message, .. }) => {
                assert_eq!(code, axp_transport::DENIED);
                assert!(
                    message.contains("dev-none"),
                    "expected dev-none policy denial message, got: {message}"
                );
                break;
            }
            Err(axp_client::Error::Http { message, .. }) => {
                if let Some(status) = child.try_wait().expect("poll server process") {
                    panic!("axp serve exited before accepting sessions: {status}");
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!("timed out waiting for axp serve: {message}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(other) => panic!("unexpected error from open_session: {other:?}"),
        }
    }

    ServerProcess { child }.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_max_capability_caps_grants_outside_the_workspace() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);

    let workspace = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("outside tempdir");
    let token_dir = tempfile::tempdir().expect("token tempdir");
    let token_file = token_dir.path().join("boot.token");
    std::fs::write(&token_file, "ceiling-secret\n").expect("write token");

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("serve")
        .arg("--allow-dev-none")
        .arg("--addr")
        .arg(addr.to_string())
        .arg("--workspace-root")
        .arg(workspace.path())
        .arg("--bootstrap-token-file")
        .arg(&token_file)
        .arg("--max-capability")
        .arg("fs.read($workspace)")
        .arg("--max-capability")
        .arg("proc.spawn")
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve");

    let client = Client::new(format!("http://{addr}")).expect("client");
    let within = open_session_when_ready(
        &client,
        &mut child,
        &workspace,
        &["fs.read($workspace)", "proc.spawn"],
        "ceiling-secret",
    )
    .await;
    assert!(!within.session_id.0.is_empty());

    let outside_grant = format!("fs.read({})", outside.path().display());
    let request = SessionOpenRequest::v1_0()
        .with_workspace_resource(workspace.path().to_string_lossy().into_owned())
        .with_sandbox_tier(EnforcementTier::DevNone)
        .with_capabilities(vec![Capability(outside_grant)]);
    match client
        .open_session_with_token(&request, "ceiling-secret")
        .await
    {
        Ok(session) => panic!("grant above the ceiling unexpectedly opened: {session:?}"),
        Err(axp_client::Error::Rpc { code, message, .. }) => {
            assert_eq!(code, axp_transport::DENIED);
            assert!(
                message.contains("ceiling"),
                "expected a ceiling denial, got: {message}"
            );
        }
        Err(other) => panic!("unexpected error from open_session: {other:?}"),
    }

    ServerProcess { child }.shutdown().await;
}

async fn open_session_when_ready(
    client: &Client,
    child: &mut Child,
    workspace: &tempfile::TempDir,
    capabilities: &[&str],
    bootstrap_token: &str,
) -> SessionOpenResponse {
    let request = SessionOpenRequest::v1_0()
        .with_workspace_resource(workspace.path().to_string_lossy().into_owned())
        .with_sandbox_tier(EnforcementTier::DevNone)
        .with_capabilities(
            capabilities
                .iter()
                .map(|cap| Capability((*cap).to_owned()))
                .collect(),
        );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut last_error = match client
        .open_session_with_token(&request, bootstrap_token)
        .await
    {
        Ok(session) => return session,
        Err(err) => Some(err),
    };

    loop {
        if let Some(status) = child.try_wait().expect("poll server process") {
            panic!("axp serve exited before accepting sessions: {status}");
        }

        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for axp serve to accept sessions; last error: {:?}",
                last_error
            );
        }

        tokio::time::sleep(Duration::from_millis(25)).await;

        match client
            .open_session_with_token(&request, bootstrap_token)
            .await
        {
            Ok(session) => return session,
            Err(err) => last_error = Some(err),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_connect_index_describe_run_and_disconnect_end_to_end() {
    let ws_root = tempfile::tempdir().expect("ws_root");
    let cli_state = tempfile::tempdir().expect("cli_state");
    let token_file = cli_state.path().join("boot.token");
    std::fs::write(&token_file, "cli-boot-secret-999\n").expect("write token");

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = probe.local_addr().expect("local_addr");
    drop(probe);

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .args([
            "serve",
            "--addr",
            &addr.to_string(),
            "--base-path",
            "/axp",
            "--allow-dev-none",
            "--bootstrap-token-file",
            token_file.to_str().unwrap(),
            "--workspace-root",
            ws_root.path().to_str().unwrap(),
            "--default-workspace",
            ws_root.path().to_str().unwrap(),
            "--default-sandbox-tier",
            "dev-none",
            "--default-capability",
            "tool:read_file",
        ])
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve");

    let url = format!("http://{addr}/axp");
    // Wait until GET /axp responds 200.
    let http = Client::new(&url).expect("client");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if http.discover().await.is_ok() {
            break;
        }
        if let Some(status) = child.try_wait().expect("poll") {
            panic!("axp serve exited early: {status}");
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for axp serve /axp"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let run_cli = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_axp"))
            .env("AXP_CLI_STATE_DIR", cli_state.path())
            .args(args)
            .output()
            .expect("run axp cli")
    };

    // 1. axp connect --token-file
    let connect_out = run_cli(&[
        "connect",
        &url,
        "--token-file",
        token_file.to_str().unwrap(),
        "--capability",
        "tool:read_file",
        "--capability",
        "fs.read($workspace)",
        "--capability",
        "artifact.read(*)",
    ]);
    assert!(
        connect_out.status.success(),
        "connect failed: {}",
        String::from_utf8_lossy(&connect_out.stderr)
    );

    // Profile exists with 0600 perms and does NOT persist bootstrap_token.
    let profile_path = cli_state.path().join("profile.json");
    let profile_raw = std::fs::read_to_string(&profile_path).expect("read profile");
    assert!(
        !profile_raw.contains("cli-boot-secret-999"),
        "profile must never persist bootstrap_token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&profile_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. axp index
    let index_out = run_cli(&["index"]);
    assert!(index_out.status.success());
    assert!(String::from_utf8_lossy(&index_out.stdout).contains("read_file"));

    // 3. axp describe read_file
    let desc_out = run_cli(&["describe", "read_file"]);
    assert!(desc_out.status.success());
    assert!(String::from_utf8_lossy(&desc_out.stdout).contains("read_file(path: string)"));

    // 4. axp run read_file on a file in the session's ephemeral workspace prints stdout (Finding #1).
    let sess_dir = std::fs::read_dir(ws_root.path())
        .expect("read_dir")
        .flatten()
        .next()
        .expect("ephemeral session workspace created")
        .path();
    std::fs::write(sess_dir.join("hello.txt"), "hello-from-axp-run\n").expect("write sample");
    let run_out = run_cli(&["run", "read_file", "--params", r#"{"path":"hello.txt"}"#]);
    assert!(
        run_out.status.success(),
        "axp run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run_out.stdout).contains("hello-from-axp-run"),
        "axp run must print stdout for inline-completing capabilities, got: {:?}",
        String::from_utf8_lossy(&run_out.stdout)
    );

    // 5. axp artifact get -o streams & verifies SHA-256.
    let profile_val: serde_json::Value = serde_json::from_str(&profile_raw).expect("parse profile");
    let sid = axp_proto::SessionId(profile_val["session_id"].as_str().unwrap().to_owned());
    let cap_tok = profile_val["cap_token"].as_str().unwrap();
    let art_meta = http
        .put_artifact(&sid, cap_tok, "text/plain", b"cli-artifact-bytes".to_vec())
        .await
        .expect("put_artifact");
    let dl_path = cli_state.path().join("downloaded.bin");
    let art_out = run_cli(&[
        "artifact",
        "get",
        &art_meta.id,
        "-o",
        dl_path.to_str().unwrap(),
    ]);
    assert!(
        art_out.status.success(),
        "axp artifact get failed: {}",
        String::from_utf8_lossy(&art_out.stderr)
    );
    assert_eq!(
        std::fs::read(&dl_path).expect("read"),
        b"cli-artifact-bytes"
    );

    // 6. axp disconnect cleans up profile.
    let disc_out = run_cli(&["disconnect"]);
    assert!(disc_out.status.success());
    assert!(!profile_path.exists());
    ServerProcess { child }.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn serve_unix_socket_creates_0600_socket_serves_http_and_cleans_up_on_shutdown() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let sock_dir = dir.path().join("sub");
    let sock_path = sock_dir.join("axp.sock");

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("serve")
        .arg("--socket")
        .arg(&sock_path)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn axp serve --socket");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match tokio::net::UnixStream::connect(&sock_path).await {
            Ok(s) => break s,
            Err(_) => {
                if let Some(status) = child.try_wait().expect("poll server process") {
                    panic!("axp serve --socket exited early: {status}");
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for UDS at {}",
                    sock_path.display()
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    };

    let dir_mode = std::fs::metadata(&sock_dir)
        .expect("dir meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = std::fs::metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTP request");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read response");
    let resp = String::from_utf8_lossy(&buf);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 over UDS, got: {resp}"
    );

    let pid = child.id().expect("child pid");
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success(), "kill -TERM failed: {kill_status}");

    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("server should exit on SIGTERM")
        .expect("wait");
    assert!(status.success(), "server exited non-zero: {status}");
    assert!(
        !sock_path.exists(),
        "socket file should be removed on shutdown"
    );
}
