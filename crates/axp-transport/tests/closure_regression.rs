//! Final integrity closure regression tests (Sections A & E):
//! - Section A: complete protocol negotiation matrix for `command` vs `capability`,
//!   `allow_command_jobs`, workspace-less sessions, missing profile vs missing resource
//!   vs missing authorization, and durable session restoration when `allow_command_jobs`
//!   changes on restart.
//! - Section E: active HTTP/SSE stream termination on session close and session expiry.

use std::fs;
use std::time::Duration;

use axp_core::{AxpRuntime, CapabilityDescriptor, ExecutionSpec, NativeProvider};
use axp_transport::{AppState, ServerPolicy, build_router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_server(state: AppState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

async fn rpc(
    client: &reqwest::Client,
    base: &str,
    bearer: Option<&str>,
    method: &str,
    params: Value,
) -> Value {
    let mut rb = client
        .post(format!("{base}/"))
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }));
    if let Some(tok) = bearer {
        rb = rb.header("authorization", format!("Bearer {tok}"));
    }
    rb.send()
        .await
        .expect("rpc send")
        .json()
        .await
        .expect("rpc json")
}

fn echo_provider() -> std::sync::Arc<NativeProvider> {
    std::sync::Arc::new(
        NativeProvider::new(
            "test-echo",
            vec![CapabilityDescriptor {
                name: "ping_tool".to_owned(),
                desc: "Echo a pong string for testing".to_owned(),
                signature: "ping_tool(): string".to_owned(),
                schema: json!({"type":"object","properties":{},"additionalProperties":false}),
                exec: ExecutionSpec {
                    program: "echo".into(),
                    args_template: vec![axp_core::CapabilityArg::Literal("pong".into())],
                },
            }],
        )
        .expect("provider"),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn section_a_command_negotiation_matrix() {
    let ws = tempfile::tempdir().expect("ws");
    let ws_str = ws.path().to_string_lossy().into_owned();
    let bootstrap = "boot-matrix";
    let client = reqwest::Client::new();

    // 1. Server supports commands (default allow_command_jobs: true).
    let policy = ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("tok")
        .with_allow_dev_none(true)
        .with_workspace_roots(vec![ws.path().to_path_buf()])
        .expect("roots");
    let runtime = AxpRuntime::new();
    runtime.register_provider(echo_provider()).expect("reg");
    let state = AppState::with_runtime(runtime)
        .try_with_policy(policy)
        .expect("policy");
    let (base, _h1) = spawn_server(state).await;

    // 1a. Workspace bound: command member advertised, command succeeds.
    let open_ws = rpc(
        &client,
        &base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [{"kind": "workspace", "id": ws_str}],
            "sandbox_tier": "dev-none",
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    let opt = open_ws["result"]["profiles"]["axp.execution"]["optional"]
        .as_array()
        .expect("optional");
    assert!(opt.iter().any(|v| v.as_str() == Some("command")));
    let sid = open_ws["result"]["session_id"].as_str().unwrap();
    let tok = open_ws["result"]["cap_token"].as_str().unwrap();
    let cmd_ok = rpc(
        &client,
        &base,
        Some(tok),
        "job.start",
        json!({
            "session_id": sid,
            "cap_token": tok,
            "kind": "command",
            "command": "echo matrix-ok",
            "wait_ms": 5000,
        }),
    )
    .await;
    assert_eq!(cmd_ok["result"]["status"]["status"], "exited");

    // 1b. Workspace absent: command member STILL advertised (server supports commands),
    // missing proc.spawn -> -32002 (missing auth before resource);
    // with proc.spawn -> -32602 (workspace_required), NOT -32003 (not_implemented).
    let open_no_auth = rpc(
        &client,
        &base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    let opt_no_ws = open_no_auth["result"]["profiles"]["axp.execution"]["optional"]
        .as_array()
        .expect("optional");
    assert!(opt_no_ws.iter().any(|v| v.as_str() == Some("command")));
    let sid_na = open_no_auth["result"]["session_id"].as_str().unwrap();
    let tok_na = open_no_auth["result"]["cap_token"].as_str().unwrap();
    let cmd_no_auth = rpc(
        &client,
        &base,
        Some(tok_na),
        "job.start",
        json!({
            "session_id": sid_na,
            "cap_token": tok_na,
            "kind": "command",
            "command": "echo hi",
        }),
    )
    .await;
    assert_eq!(cmd_no_auth["error"]["code"], -32002);

    let open_with_spawn = rpc(
        &client,
        &base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [],
            "sandbox_tier": "dev-none",
            "capabilities": ["proc.spawn"],
        }),
    )
    .await;
    let sid_sp = open_with_spawn["result"]["session_id"].as_str().unwrap();
    let tok_sp = open_with_spawn["result"]["cap_token"].as_str().unwrap();
    let cmd_no_ws = rpc(
        &client,
        &base,
        Some(tok_sp),
        "job.start",
        json!({
            "session_id": sid_sp,
            "cap_token": tok_sp,
            "kind": "command",
            "command": "echo hi",
        }),
    )
    .await;
    assert_eq!(cmd_no_ws["error"]["code"], -32602);
    assert_eq!(
        cmd_no_ws["error"]["data"]["details"]["reason"],
        "workspace_required"
    );

    // 1c. Missing axp.execution profile -> -32003 (not_implemented) even with workspace bound.
    let open_core = rpc(
        &client,
        &base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [{"kind": "workspace", "id": ws_str}],
            "sandbox_tier": "dev-none",
            "capabilities": ["proc.spawn"],
            "profiles": { "axp.core": ["1.0"] },
        }),
    )
    .await;
    let sid_core = open_core["result"]["session_id"].as_str().unwrap();
    let tok_core = open_core["result"]["cap_token"].as_str().unwrap();
    let cmd_no_prof = rpc(
        &client,
        &base,
        Some(tok_core),
        "job.start",
        json!({
            "session_id": sid_core,
            "cap_token": tok_core,
            "kind": "command",
            "command": "echo hi",
        }),
    )
    .await;
    assert_eq!(cmd_no_prof["error"]["code"], -32003);
    assert_eq!(
        cmd_no_prof["error"]["data"]["details"]["reason"],
        "not_implemented"
    );

    // 2. Capability-only server (allow_command_jobs: false) omits "command" and rejects with -32003.
    let cap_only_policy = ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("tok")
        .with_allow_dev_none(true)
        .with_allow_command_jobs(false);
    let cap_only_rt = AxpRuntime::new();
    cap_only_rt.register_provider(echo_provider()).expect("reg");
    let cap_state = AppState::with_runtime(cap_only_rt)
        .try_with_policy(cap_only_policy)
        .expect("policy");
    let (cap_base, _h2) = spawn_server(cap_state).await;

    let open_cap = rpc(
        &client,
        &cap_base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [],
            "sandbox_tier": "dev-none",
            "capabilities": ["tool:ping_tool"],
        }),
    )
    .await;
    let cap_opt = open_cap["result"]["profiles"]["axp.execution"]["optional"]
        .as_array()
        .expect("optional");
    assert!(!cap_opt.iter().any(|v| v.as_str() == Some("command")));
    assert!(cap_opt.iter().any(|v| v.as_str() == Some("capability")));

    let sid_c = open_cap["result"]["session_id"].as_str().unwrap();
    let tok_c = open_cap["result"]["cap_token"].as_str().unwrap();
    let cmd_disallowed = rpc(
        &client,
        &cap_base,
        Some(tok_c),
        "job.start",
        json!({
            "session_id": sid_c,
            "cap_token": tok_c,
            "kind": "command",
            "command": "echo hi",
        }),
    )
    .await;
    assert_eq!(cmd_disallowed["error"]["code"], -32003);
    assert_eq!(
        cmd_disallowed["error"]["data"]["details"]["reason"],
        "not_implemented"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn section_a_restored_session_loses_command_when_allow_command_jobs_turns_off() {
    let dir = tempfile::tempdir().expect("dir");
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).expect("ws");
    let bootstrap = "boot-restore";
    let client = reqwest::Client::new();

    // Boot 1: allow_command_jobs = true, open a session (in its own Tokio runtime so
    // dropping it cleanly releases the redb file lock, simulating a full server restart).
    let (sid, tok) = {
        let ws_boot1 = ws.clone();
        let state_dir = dir.path().join("state");
        tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("rt");
            let res = rt.block_on(async {
                let policy = ServerPolicy::default()
                    .with_bootstrap_token(bootstrap)
                    .expect("tok")
                    .with_allow_dev_none(true)
                    .with_workspace_roots(vec![ws_boot1.clone()])
                    .expect("roots")
                    .with_state_dir(Some(state_dir));
                let state = AppState::new().try_with_policy(policy).expect("durable");
                let (base, handle) = spawn_server(state).await;
                let boot_client = reqwest::Client::new();
                let open = rpc(
                    &boot_client,
                    &base,
                    Some(bootstrap),
                    "session.open",
                    json!({
                        "protocol_version": "1.0.0",
                        "resources": [{"kind": "workspace", "id": ws_boot1.to_string_lossy()}],
                        "sandbox_tier": "dev-none",
                        "capabilities": ["proc.spawn"],
                    }),
                )
                .await;
                drop(boot_client);
                handle.abort();
                let _ = handle.await;
                (
                    open["result"]["session_id"].as_str().unwrap().to_owned(),
                    open["result"]["cap_token"].as_str().unwrap().to_owned(),
                )
            });
            rt.shutdown_timeout(Duration::from_secs(5));
            res
        })
        .await
        .expect("boot1")
    };

    // Boot 2: allow_command_jobs = false. Session survives, but command jobs fail -32003.
    let policy2 = ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("tok")
        .with_allow_dev_none(true)
        .with_allow_command_jobs(false)
        .with_workspace_roots(vec![ws.clone()])
        .expect("roots")
        .with_state_dir(Some(dir.path().join("state")));
    let state2 = AppState::new().try_with_policy(policy2).expect("durable");
    let (base2, _h3) = spawn_server(state2).await;

    // Core method still works on restored session.
    let idx = rpc(
        &client,
        &base2,
        Some(&tok),
        "axp.index",
        json!({ "session_id": sid, "cap_token": tok }),
    )
    .await;
    assert!(
        idx.get("result").is_some(),
        "session should stay alive: {idx}"
    );

    // Command job is now refused with -32003 (not_implemented).
    let cmd = rpc(
        &client,
        &base2,
        Some(&tok),
        "job.start",
        json!({
            "session_id": sid,
            "cap_token": tok,
            "kind": "command",
            "command": "echo hi",
        }),
    )
    .await;
    assert_eq!(cmd["error"]["code"], -32003);
    assert_eq!(cmd["error"]["data"]["details"]["reason"], "not_implemented");
}

#[tokio::test(flavor = "multi_thread")]
async fn section_e_active_sse_streams_close_on_session_close_and_expiry() {
    let bootstrap = "boot-streams";
    let client = reqwest::Client::new();

    // 1. Active POST /state/subscribe terminates promptly on session.close.
    let policy = ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("tok")
        .with_allow_dev_none(true);
    let (base, _h4) = spawn_server(AppState::new().try_with_policy(policy).expect("policy")).await;
    let open = rpc(
        &client,
        &base,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    let sid = open["result"]["session_id"].as_str().unwrap().to_owned();
    let tok = open["result"]["cap_token"].as_str().unwrap().to_owned();

    let mut resp = client
        .post(format!("{base}/state/subscribe"))
        .header("authorization", format!("Bearer {tok}"))
        .header("x-axp-session-id", &sid)
        .json(&json!({}))
        .send()
        .await
        .expect("subscribe");
    assert_eq!(resp.status().as_u16(), 200);

    // Close the session while the SSE stream is open.
    let closed = rpc(
        &client,
        &base,
        Some(&tok),
        "session.close",
        json!({ "session_id": sid, "cap_token": tok }),
    )
    .await;
    assert!(closed.get("result").is_some());

    // Stream must terminate (EOF) promptly.
    let ended = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(_)) = resp.chunk().await {}
    })
    .await;
    assert!(
        ended.is_ok(),
        "active /state/subscribe SSE stream must close promptly on session.close"
    );

    // 2. Active POST /state/subscribe terminates when idle_timeout expires.
    let policy_exp = ServerPolicy::default()
        .with_bootstrap_token(bootstrap)
        .expect("tok")
        .with_allow_dev_none(true)
        .with_session_idle_timeout(Some(Duration::from_millis(150)));
    let (base_exp, _h5) =
        spawn_server(AppState::new().try_with_policy(policy_exp).expect("policy")).await;
    let open_exp = rpc(
        &client,
        &base_exp,
        Some(bootstrap),
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "resources": [],
            "sandbox_tier": "dev-none",
            "capabilities": [],
        }),
    )
    .await;
    let sid_e = open_exp["result"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let tok_e = open_exp["result"]["cap_token"].as_str().unwrap().to_owned();

    let mut resp_e = client
        .post(format!("{base_exp}/state/subscribe"))
        .header("authorization", format!("Bearer {tok_e}"))
        .header("x-axp-session-id", &sid_e)
        .json(&json!({}))
        .send()
        .await
        .expect("subscribe exp");
    assert_eq!(resp_e.status().as_u16(), 200);

    let ended_exp = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(_)) = resp_e.chunk().await {}
    })
    .await;
    assert!(
        ended_exp.is_ok(),
        "active /state/subscribe SSE stream must terminate when session idle_timeout expires"
    );
}
