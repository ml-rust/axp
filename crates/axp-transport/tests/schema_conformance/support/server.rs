//! A real server on a loopback port, with a `1.0.0` session already open.

use std::sync::Arc;
use std::time::Duration;

use axp_core::{AxpRuntime, InProcessOutput, InProcessProvider};
use axp_proto::EnforcementTier;
use axp_transport::{AppState, ServerPolicy, serve};
use axum::body::Bytes;
use reqwest::Client;
use serde_json::{Value, json};
use tempfile::TempDir;

const PROTOCOL: &str = "1.0.0";

pub struct Fixture {
    pub base: String,
    pub client: Client,
    pub runtime: AxpRuntime,
    pub session_id: String,
    pub cap_token: String,
    pub workspace: TempDir,
}

pub async fn spawn(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{addr}")
}

pub fn policy() -> ServerPolicy {
    ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_allow_in_process_providers(true)
}

pub async fn rpc(client: &Client, base: &str, method: &str, params: Value) -> Value {
    client
        .post(format!("{base}/"))
        .timeout(Duration::from_secs(10))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
        .send()
        .await
        .expect("rpc request")
        .json::<Value>()
        .await
        .expect("rpc json")
}

/// The `details.reason` of a JSON-RPC error response.
pub fn reason_of(response: &Value) -> Option<&str> {
    response["error"]["data"]["details"]["reason"].as_str()
}

fn provider() -> InProcessProvider {
    InProcessProvider::builder("schema_tests")
        .capability(
            "echo",
            "Return the params",
            "echo(): object",
            json!({ "type": "object" }),
            |params, _ctx| {
                let value = params.clone();
                Box::pin(async move { Ok(InProcessOutput::default().with_result(value)) })
            },
        )
        .capability(
            "stream_all",
            "Emit progress, an artifact and an approval, then a result",
            "stream_all(): object",
            json!({ "type": "object" }),
            |_params, ctx| {
                Box::pin(async move {
                    let emitter = ctx.emitter.expect("emitter wired");
                    emitter.emit_progress(25.0, "phase-1", Some(json!({ "step": 1 })));
                    emitter
                        .emit_artifact("text/plain", Bytes::from_static(b"part-a"))
                        .expect("emit artifact");
                    emitter
                        .request_approval("Checkpoint", "Pause for the schema test", None)
                        .await?;
                    Ok(InProcessOutput::default()
                        .with_result(json!({ "done": true }))
                        .with_revision("rev_1")
                        .with_undo_token("undo_1"))
                })
            },
        )
        .build()
        .expect("valid provider")
}

/// Start a server with a default tier and open a `1.0.0` session that can run commands and both tools.
pub async fn start() -> Fixture {
    let runtime = AxpRuntime::new();
    runtime
        .register_provider(Arc::new(provider()))
        .expect("register provider");
    let state = AppState::with_runtime(runtime.clone())
        .try_with_policy(policy().with_default_sandbox_tier(EnforcementTier::DevNone))
        .expect("valid policy");
    let base = spawn(state).await;
    let client = Client::new();
    let workspace = tempfile::tempdir().expect("tempdir");
    let opened = rpc(
        &client,
        &base,
        "session.open",
        json!({
            "protocol_version": PROTOCOL,
            "sandbox_tier": "dev-none",
            "resources": [{ "kind": "workspace", "id": workspace.path() }],
            "capabilities": ["proc.spawn", "tool:echo", "tool:stream_all"]
        }),
    )
    .await;
    assert!(opened.get("error").is_none(), "session.open: {opened}");
    let result = &opened["result"];
    Fixture {
        base,
        client,
        runtime,
        session_id: result["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned(),
        cap_token: result["cap_token"].as_str().expect("cap_token").to_owned(),
        workspace,
    }
}

impl Fixture {
    /// Credentials that every authenticated request carries.
    pub fn auth(&self) -> Value {
        json!({ "session_id": self.session_id, "cap_token": self.cap_token })
    }

    /// `body` with the credentials merged in. A field that `body` sets stays.
    pub fn with_auth(&self, mut body: Value) -> Value {
        let auth = self.auth();
        if let (Some(target), Some(extra)) = (body.as_object_mut(), auth.as_object()) {
            for (k, v) in extra {
                target.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        body
    }

    pub async fn call(&self, method: &str, params: Value) -> Value {
        rpc(&self.client, &self.base, method, params).await
    }

    pub async fn call_authed(&self, method: &str, params: Value) -> Value {
        self.call(method, self.with_auth(params)).await
    }
}
