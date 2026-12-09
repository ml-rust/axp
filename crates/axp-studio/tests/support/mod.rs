//! Shared fixtures: a test actor and a scripted OpenAI-compatible mock server.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axp_studio::{LlmConfig, LlmProviderPreset, StudioActor};
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// Actor enum used by the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Human,
    Assistant,
    WorkerModeler,
}

impl StudioActor for Actor {
    const HUMAN: Self = Self::Human;
    const ASSISTANT: Self = Self::Assistant;

    fn is_ai(self) -> bool {
        !matches!(self, Self::Human)
    }

    fn is_worker(self) -> bool {
        matches!(self, Self::WorkerModeler)
    }
}

/// One scripted response of the mock LLM.
#[derive(Debug, Clone)]
pub enum Reply {
    /// `200 application/json` body.
    Json(Value),
    /// `200 text/event-stream` body.
    Sse(String),
    /// Non-2xx status with a text body.
    Status(u16, String),
}

/// Builds a non-streaming completion with a text reply.
pub fn text_reply(text: &str) -> Reply {
    Reply::Json(json!({
        "choices": [{ "message": { "role": "assistant", "content": text } }],
        "usage": { "prompt_tokens": 50, "completion_tokens": 5, "total_tokens": 55 }
    }))
}

/// Builds a non-streaming completion with one tool call.
pub fn tool_reply(id: &str, name: &str, args: &Value) -> Reply {
    Reply::Json(json!({
        "choices": [{ "message": {
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": args.to_string() }
            }]
        } }]
    }))
}

#[derive(Default)]
pub struct Script {
    replies: Mutex<VecDeque<Reply>>,
    requests: Mutex<Vec<Value>>,
}

impl Script {
    /// Returns every request body received so far.
    pub fn requests(&self) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn chat(State(script): State<Arc<Script>>, body: String) -> Response {
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    script
        .requests
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(parsed);
    let next = script
        .replies
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front();
    match next {
        Some(Reply::Json(v)) => axum::Json(v).into_response(),
        Some(Reply::Sse(body)) => {
            ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
        }
        Some(Reply::Status(code, text)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            text,
        )
            .into_response(),
        None => (StatusCode::INTERNAL_SERVER_ERROR, "script exhausted").into_response(),
    }
}

/// A running mock LLM server.
pub struct MockLlm {
    pub addr: SocketAddr,
    pub script: Arc<Script>,
}

impl MockLlm {
    /// Returns a config pointing at the mock's `/v1` base URL.
    pub fn config(&self) -> LlmConfig {
        let mut config = LlmConfig::from_preset(LlmProviderPreset::Custom);
        config.base_url = format!("http://{}/v1", self.addr);
        config.model = "mock".to_owned();
        config
    }
}

/// Starts a mock LLM that answers `/v1/chat/completions` from `replies` and
/// `/v1/models` with `models_status`.
pub async fn start_mock_llm(replies: Vec<Reply>, models_status: u16) -> std::io::Result<MockLlm> {
    let script = Arc::new(Script {
        replies: Mutex::new(replies.into()),
        requests: Mutex::new(Vec::new()),
    });
    let models = move || async move {
        let code = StatusCode::from_u16(models_status).unwrap_or(StatusCode::OK);
        (
            code,
            axum::Json(json!({ "data": [{ "id": "mock" }, { "id": "mock-2" }] })),
        )
    };
    let tags = || async { axum::Json(json!({ "models": [{ "name": "llama" }] })) };
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/models", get(models))
        .route("/api/tags", get(tags))
        .with_state(Arc::clone(&script));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(MockLlm { addr, script })
}
