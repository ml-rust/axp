//! OpenAI-compatible `/chat/completions` client with bounded bodies, cooperative
//! cancellation, SSE streaming, and connection probing.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::config::{
    HTTP_CHAT_TIMEOUT, HTTP_CONNECT_TIMEOUT, HTTP_PROBE_TIMEOUT, LlmConfig, LlmProviderPreset,
    MAX_LLM_RESPONSE_BYTES, RedactedSecret, is_loopback_endpoint_host, join_endpoint,
    validate_base_url,
};
use crate::error::{Error, Result};

/// Maximum characters kept in streamed tool detail and summary previews.
pub const MAX_STREAM_PREVIEW_CHARS: usize = 240;

/// Interval at which pending HTTP reads re-check the cancel flag.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Real-time progress events emitted during an assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssistantStreamEvent {
    /// Short plain-language status for a live UI ticker.
    StatusUpdate {
        /// Status label (for example `"Thinking..."`).
        label: String,
    },
    /// Incremental reply text received over SSE.
    TokenDelta {
        /// Reply text fragment.
        delta: String,
    },
    /// A tool or meta-tool call started.
    ToolStarted {
        /// Tool label (for example `"read_state"` or a capability name).
        tool: String,
        /// Preview of the arguments.
        detail: String,
    },
    /// A tool or meta-tool call finished.
    ToolFinished {
        /// Tool label.
        tool: String,
        /// Whether the call succeeded.
        ok: bool,
        /// Wall-clock duration in milliseconds.
        elapsed_ms: u64,
        /// Preview of the result.
        summary: String,
    },
    /// A delegated worker started a sub-task.
    WorkerStarted {
        /// Worker name.
        worker: String,
        /// Task assigned to the worker.
        task: String,
    },
    /// A delegated worker finished.
    WorkerFinished {
        /// Worker name.
        worker: String,
        /// Whether the worker succeeded.
        ok: bool,
        /// Preview of the worker result.
        summary: String,
    },
    /// Older turns were compacted into narrative memory.
    ContextCompacted {
        /// Estimated tokens before compaction.
        before_tokens: usize,
        /// Estimated tokens after compaction.
        after_tokens: usize,
        /// Number of turns folded into narrative memory.
        turns_folded: usize,
    },
    /// The assistant produced its final reply.
    AssistantReply {
        /// Reply text.
        reply: String,
        /// Number of completion rounds used (1-based).
        rounds: usize,
    },
    /// The turn failed.
    Error(String),
    /// The turn stopped because the cancel flag was set.
    Cancelled,
}

/// Sends `event` when a stream sender is present; a closed receiver is ignored.
pub fn emit_stream_event(
    tx: Option<&UnboundedSender<AssistantStreamEvent>>,
    event: AssistantStreamEvent,
) {
    if let Some(sender) = tx {
        let _ = sender.send(event);
    }
}

/// Status labels shown while a completion streams in.
pub trait StatusLabels: Send + Sync {
    /// Label shown while the model streams reasoning tokens.
    fn reasoning(&self) -> &str {
        "Thinking..."
    }

    /// Label shown while the model streams reply text.
    fn writing_reply(&self) -> &str {
        "Writing reply..."
    }

    /// Label shown once the model starts streaming a call to `tool_name`.
    fn streaming_tool(&self, tool_name: &str) -> &str {
        let _ = tool_name;
        "Preparing action..."
    }
}

/// [`StatusLabels`] with the default generic labels.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultStatusLabels;

impl StatusLabels for DefaultStatusLabels {}

/// A prior chat turn passed to the meta-tool loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatTurn {
    /// Message role (`"user"`, `"assistant"`, or `"system"`).
    pub role: String,
    /// Message text.
    pub content: String,
}

/// Token usage reported by the endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmUsage {
    /// Prompt tokens.
    #[serde(default)]
    pub prompt_tokens: usize,
    /// Completion tokens.
    #[serde(default)]
    pub completion_tokens: usize,
    /// Total billed tokens.
    #[serde(default)]
    pub total_tokens: usize,
}

/// Final result of an assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmChatResponse {
    /// Final reply text.
    pub reply: String,
    /// Tool calls executed during the turn, in order.
    pub tool_calls_made: Vec<String>,
    /// Authoritative document revision after the turn.
    pub revision: u64,
    /// Token usage of the last round, if reported.
    #[serde(default)]
    pub usage: Option<LlmUsage>,
}

/// Parsed `/chat/completions` response (JSON or assembled from SSE).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ChatCompletion {
    /// Completion choices; the harness uses the first.
    pub choices: Vec<ChatChoice>,
    /// Token usage, when reported.
    #[serde(default)]
    pub usage: Option<LlmUsage>,
}

/// One completion choice.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ChatChoice {
    /// Assistant message.
    pub message: AssistantMessage,
}

/// Assistant message with optional text and tool calls.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AssistantMessage {
    /// Reply text.
    #[serde(default)]
    pub content: Option<String>,
    /// Requested tool calls.
    #[serde(default)]
    pub tool_calls: Option<Vec<ToolCall>>,
}

/// A tool call requested by the model.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned call id; may be missing on some local servers.
    #[serde(default)]
    pub id: Option<String>,
    /// Call type, normally `"function"`.
    #[serde(rename = "type", default = "default_function_type")]
    pub kind: String,
    /// Function name and arguments.
    pub function: FunctionCall,
}

/// Function name and raw arguments of a [`ToolCall`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FunctionCall {
    /// OpenAI function name.
    pub name: String,
    /// Arguments as a JSON string or an inline JSON value.
    #[serde(default)]
    pub arguments: Value,
}

fn default_function_type() -> String {
    "function".to_owned()
}

/// Truncates `text` to `max_chars` characters, appending `…` when cut.
#[must_use]
pub fn truncate_preview(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => format!("{}…", &text[..byte_idx]),
        None => text.to_owned(),
    }
}

/// Renders tool arguments as the string form the OpenAI API expects.
#[must_use]
pub fn format_arguments_string(raw: &Value) -> String {
    match raw {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Parses tool arguments given as a JSON string, an inline value, or null.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when a string argument is not valid JSON.
pub fn parse_tool_arguments(raw: &Value) -> Result<Value> {
    match raw {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(json!({}))
            } else {
                serde_json::from_str(trimmed).map_err(|err| {
                    Error::InvalidInput(format!("invalid JSON tool arguments: {err}"))
                })
            }
        }
        Value::Null => Ok(json!({})),
        other => Ok(other.clone()),
    }
}

/// Returns the provider call id, or a deterministic `call_<round>_<idx>` id.
#[must_use]
pub fn resolve_tool_call_id(raw_id: Option<&str>, round: usize, idx: usize) -> String {
    match raw_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_owned(),
        None => format!("call_{round}_{idx}"),
    }
}

/// Assigns ids to `calls` and builds the assistant message echoing them back.
#[must_use]
pub fn normalize_tool_calls(
    content: Option<String>,
    calls: Vec<ToolCall>,
    round: usize,
) -> (Vec<(String, ToolCall)>, Value) {
    let normalized: Vec<(String, ToolCall)> = calls
        .into_iter()
        .enumerate()
        .map(|(idx, call)| (resolve_tool_call_id(call.id.as_deref(), round, idx), call))
        .collect();
    let echoed: Vec<Value> = normalized
        .iter()
        .map(|(call_id, call)| {
            json!({
                "id": call_id,
                "type": call.kind,
                "function": {
                    "name": call.function.name,
                    "arguments": format_arguments_string(&call.function.arguments),
                }
            })
        })
        .collect();
    let message = json!({
        "role": "assistant",
        "content": content,
        "tool_calls": echoed,
    });
    (normalized, message)
}

/// Builds a redirect-free HTTP client with connect and request timeouts.
///
/// # Errors
///
/// Returns [`Error::Llm`] when the client cannot be built.
pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(timeout)
        .build()
        .map_err(|err| Error::Llm(format!("failed to build HTTP client: {err}")))
}

/// Reads a response body as UTF-8, failing once it exceeds `max_bytes`.
///
/// # Errors
///
/// Returns [`Error::Llm`] when the body is too large, unreadable, or not UTF-8.
pub async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<String> {
    if let Some(len) = resp.content_length().filter(|len| *len > max_bytes as u64) {
        return Err(Error::Llm(format!(
            "HTTP response body exceeds {max_bytes} byte limit (Content-Length: {len})"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| Error::Llm(format!("failed to read HTTP body: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Error::Llm(format!(
                "HTTP response body exceeds {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|err| Error::Llm(format!("HTTP response body is not valid UTF-8: {err}")))
}

/// Awaits `fut`, returning [`Error::Cancelled`] soon after `cancel` is set.
async fn await_with_cancel<F, T>(cancel: &AtomicBool, fut: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    let mut fut = std::pin::pin!(fut);
    loop {
        tokio::select! {
            res = fut.as_mut() => return res,
            () = tokio::time::sleep(CANCEL_POLL_INTERVAL) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(Error::Cancelled);
                }
            }
        }
    }
}

/// Per-round options for [`ChatClient::complete`].
#[derive(Clone, Copy)]
pub struct RoundOptions<'a> {
    /// Cooperative cancel flag.
    pub cancel: &'a AtomicBool,
    /// Optional progress sink; when set, the request asks for SSE streaming.
    pub events: Option<&'a UnboundedSender<AssistantStreamEvent>>,
    /// Whether streamed reply text is forwarded as [`AssistantStreamEvent::TokenDelta`].
    pub emit_token_deltas: bool,
    /// Status labels used while streaming.
    pub labels: &'a dyn StatusLabels,
}

impl std::fmt::Debug for RoundOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoundOptions")
            .field("cancelled", &self.cancel.load(Ordering::Relaxed))
            .field("streaming", &self.events.is_some())
            .field("emit_token_deltas", &self.emit_token_deltas)
            .finish_non_exhaustive()
    }
}

/// Redirect-free client bound to one validated `/chat/completions` endpoint.
#[derive(Debug, Clone)]
pub struct ChatClient {
    http: reqwest::Client,
    endpoint: String,
    api_key: Option<RedactedSecret>,
}

impl ChatClient {
    /// Builds a client for `config` with [`HTTP_CHAT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] for a rejected base URL, or [`Error::Llm`]
    /// when the HTTP client cannot be built.
    pub fn new(config: &LlmConfig) -> Result<Self> {
        Self::with_timeout(config, HTTP_CHAT_TIMEOUT)
    }

    /// Builds a client for `config` with a custom total request timeout.
    ///
    /// # Errors
    ///
    /// Same as [`Self::new`].
    pub fn with_timeout(config: &LlmConfig, timeout: Duration) -> Result<Self> {
        let base = validate_base_url(&config.base_url)?;
        Ok(Self {
            http: build_http_client(timeout)?,
            endpoint: join_endpoint(&base, "chat/completions"),
            api_key: config.bearer_token().map(RedactedSecret::new),
        })
    }

    /// Returns the full `/chat/completions` URL.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Sends one completion round.
    ///
    /// Requests SSE (`stream: true`, usage included) when `opts.events` is set
    /// and falls back to plain JSON when the server replies with
    /// `application/json`. Errors are returned, not emitted: the caller
    /// reports them once.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`] when the cancel flag is set, or
    /// [`Error::Llm`] for transport errors, non-2xx status, oversized bodies,
    /// stream errors, premature stream end, and invalid JSON.
    pub async fn complete(
        &self,
        config: &LlmConfig,
        messages: &[Value],
        tools: &[Value],
        opts: RoundOptions<'_>,
    ) -> Result<ChatCompletion> {
        if opts.cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }

        let mut body = json!({
            "model": config.model,
            "temperature": config.temperature,
            "messages": messages,
        });
        if let Some(obj) = body.as_object_mut() {
            if !tools.is_empty() {
                obj.insert("tools".to_owned(), Value::Array(tools.to_vec()));
            }
            if opts.events.is_some() {
                obj.insert("stream".to_owned(), Value::Bool(true));
                obj.insert(
                    "stream_options".to_owned(),
                    json!({ "include_usage": true }),
                );
            }
        }

        let mut req = self.http.post(&self.endpoint).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key.expose());
        }
        let resp = await_with_cancel(opts.cancel, async move {
            req.send()
                .await
                .map_err(|err| Error::Llm(format!("HTTP request failed: {err}")))
        })
        .await?;

        let status = resp.status();
        if !status.is_success() {
            let raw =
                await_with_cancel(opts.cancel, read_bounded_body(resp, MAX_LLM_RESPONSE_BYTES))
                    .await?;
            return Err(Error::Llm(format!(
                "LLM endpoint `{}` returned HTTP {status}: {}",
                self.endpoint,
                truncate_preview(&raw, 512)
            )));
        }

        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        if is_sse {
            read_sse_completion(resp, MAX_LLM_RESPONSE_BYTES, opts).await
        } else {
            let raw =
                await_with_cancel(opts.cancel, read_bounded_body(resp, MAX_LLM_RESPONSE_BYTES))
                    .await?;
            if opts.cancel.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            serde_json::from_str::<ChatCompletion>(&raw)
                .map_err(|err| Error::Llm(format!("invalid chat completion JSON: {err}")))
        }
    }
}

#[derive(Debug)]
struct ToolCallAcc {
    id: Option<String>,
    kind: String,
    name: String,
    arguments: String,
}

/// Incremental decoder for OpenAI-compatible `text/event-stream` completions.
#[derive(Debug, Default)]
pub(crate) struct SseDecoder {
    content: String,
    has_content: bool,
    tool_calls: BTreeMap<usize, ToolCallAcc>,
    usage: Option<LlmUsage>,
    last_status: Option<String>,
    done: bool,
}

impl SseDecoder {
    fn emit_status(&mut self, tx: Option<&UnboundedSender<AssistantStreamEvent>>, label: &str) {
        if self.last_status.as_deref() != Some(label) {
            self.last_status = Some(label.to_owned());
            emit_stream_event(
                tx,
                AssistantStreamEvent::StatusUpdate {
                    label: label.to_owned(),
                },
            );
        }
    }

    /// Processes one SSE line. Returns `true` once `[DONE]` was seen.
    pub(crate) fn process_line(&mut self, line: &str, opts: &RoundOptions<'_>) -> Result<bool> {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return Ok(false);
        }
        let Some(raw_data) = trimmed.strip_prefix("data:") else {
            return Ok(false);
        };
        let data = raw_data.trim();
        if data.is_empty() {
            return Ok(false);
        }
        if data == "[DONE]" {
            self.done = true;
            return Ok(true);
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return Ok(false);
        };
        if let Some(err_val) = val.get("error").filter(|v| !v.is_null()) {
            let detail = err_val
                .get("message")
                .and_then(Value::as_str)
                .map_or_else(|| err_val.to_string(), str::to_owned);
            return Err(Error::Llm(format!(
                "LLM SSE stream error: {}",
                truncate_preview(&detail, 512)
            )));
        }
        if let Some(usage) = val
            .get("usage")
            .filter(|v| v.is_object())
            .and_then(|v| LlmUsage::deserialize(v).ok())
        {
            self.usage = Some(usage);
        }
        let Some(delta) = val
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("delta"))
        else {
            return Ok(false);
        };

        let non_empty = |key: &str| {
            delta
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        };
        if non_empty("reasoning_content") || non_empty("reasoning") {
            self.emit_status(opts.events, opts.labels.reasoning());
        }

        if let Some(items) = delta.get("tool_calls").and_then(Value::as_array) {
            for item in items {
                let idx = item
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or_else(|| {
                        self.tool_calls
                            .keys()
                            .next_back()
                            .map_or(0, |last| last.saturating_add(1))
                    });
                let entry = self.tool_calls.entry(idx).or_insert_with(|| ToolCallAcc {
                    id: None,
                    kind: default_function_type(),
                    name: String::new(),
                    arguments: String::new(),
                });
                if let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    entry.id = Some(id.to_owned());
                }
                if let Some(kind) = item
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    entry.kind = kind.to_owned();
                }
                let mut name_label: Option<String> = None;
                if let Some(func) = item.get("function") {
                    if let Some(part) = func
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.name.push_str(part);
                        name_label = Some(opts.labels.streaming_tool(&entry.name).to_owned());
                    }
                    if let Some(part) = func.get("arguments").and_then(Value::as_str) {
                        entry.arguments.push_str(part);
                    }
                }
                if let Some(label) = name_label {
                    self.emit_status(opts.events, &label);
                }
            }
        }

        if let Some(part) = delta
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.has_content = true;
            self.content.push_str(part);
            if self.tool_calls.is_empty() {
                self.emit_status(opts.events, opts.labels.writing_reply());
                if opts.emit_token_deltas {
                    emit_stream_event(
                        opts.events,
                        AssistantStreamEvent::TokenDelta {
                            delta: part.to_owned(),
                        },
                    );
                }
            }
        }
        Ok(false)
    }

    /// Assembles the final completion.
    pub(crate) fn finish(self) -> Result<ChatCompletion> {
        if !self.done && !self.has_content && self.tool_calls.is_empty() {
            return Err(Error::Llm(
                "SSE stream ended before [DONE] with no content or tool calls".to_owned(),
            ));
        }
        let tool_calls = if self.tool_calls.is_empty() {
            None
        } else {
            Some(
                self.tool_calls
                    .into_values()
                    .map(|acc| ToolCall {
                        id: acc.id,
                        kind: if acc.kind.is_empty() {
                            default_function_type()
                        } else {
                            acc.kind
                        },
                        function: FunctionCall {
                            name: acc.name,
                            arguments: Value::String(acc.arguments),
                        },
                    })
                    .collect(),
            )
        };
        Ok(ChatCompletion {
            choices: vec![ChatChoice {
                message: AssistantMessage {
                    content: self.has_content.then_some(self.content),
                    tool_calls,
                },
            }],
            usage: self.usage,
        })
    }

    /// Feeds raw bytes, splitting on `\n`; `pending` carries a partial line.
    pub(crate) fn feed(
        &mut self,
        pending: &mut Vec<u8>,
        chunk: &[u8],
        opts: &RoundOptions<'_>,
    ) -> Result<()> {
        let mut start = 0;
        for (idx, &byte) in chunk.iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            pending.extend_from_slice(&chunk[start..idx]);
            start = idx + 1;
            let done = self.process_line(&String::from_utf8_lossy(pending), opts);
            pending.clear();
            if done? {
                return Ok(());
            }
        }
        if start < chunk.len() {
            pending.extend_from_slice(&chunk[start..]);
        }
        Ok(())
    }

    /// Processes a trailing line that had no terminating newline.
    pub(crate) fn flush(&mut self, pending: &[u8], opts: &RoundOptions<'_>) -> Result<()> {
        if !self.done && !pending.is_empty() {
            self.process_line(&String::from_utf8_lossy(pending), opts)?;
        }
        Ok(())
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done
    }
}

async fn read_sse_completion(
    mut resp: reqwest::Response,
    max_bytes: usize,
    opts: RoundOptions<'_>,
) -> Result<ChatCompletion> {
    let mut total: usize = 0;
    let mut pending: Vec<u8> = Vec::new();
    let mut decoder = SseDecoder::default();

    while !decoder.is_done() {
        let next = await_with_cancel(opts.cancel, async {
            resp.chunk()
                .await
                .map_err(|err| Error::Llm(format!("failed to read SSE stream: {err}")))
        })
        .await?;
        let Some(chunk) = next else {
            break;
        };
        if opts.cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            return Err(Error::Llm(format!(
                "HTTP response body exceeds {max_bytes} byte limit"
            )));
        }
        decoder.feed(&mut pending, &chunk, &opts)?;
    }
    decoder.flush(&pending, &opts)?;
    decoder.finish()
}

/// Result of probing an LLM endpoint with [`test_connection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionTestResult {
    /// Whether the endpoint is reachable and accepted the credentials.
    pub ok: bool,
    /// HTTP status of the decisive probe.
    pub status_code: u16,
    /// Total probe latency in milliseconds.
    pub latency_ms: u64,
    /// Status or diagnostic message.
    pub message: String,
    /// Number of models listed by `/models` or `/api/tags`.
    pub models_found: usize,
}

/// Attaches `key` as a bearer token when one is configured.
fn with_bearer(req: reqwest::RequestBuilder, key: Option<&str>) -> reqwest::RequestBuilder {
    match key {
        Some(key) => req.bearer_auth(key),
        None => req,
    }
}

fn count_models(raw_body: &str) -> usize {
    let Ok(val) = serde_json::from_str::<Value>(raw_body) else {
        return 0;
    };
    val.get("data")
        .or_else(|| val.get("models"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn auth_failure_message(status_code: u16) -> String {
    if status_code == 401 {
        "401 Unauthorized — check API key".to_owned()
    } else {
        format!("{status_code} Forbidden — check API key")
    }
}

fn is_auth_failure(code: u16) -> bool {
    code == 401 || code == 403
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Probes connectivity and authentication for `config`.
///
/// Sends `GET {base}/models`. On HTTP 404 from a loopback or local Ollama
/// endpoint it falls back to `GET {origin}/api/tags`. For remote hosts a
/// successful `/models` is followed by a `max_tokens: 1` chat probe, because
/// some providers list models without checking the key. Redirects are refused.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] for a rejected base URL and [`Error::Llm`]
/// when a probe request cannot be sent or its body cannot be read.
pub async fn test_connection(config: &LlmConfig) -> Result<ConnectionTestResult> {
    let base_url = validate_base_url(&config.base_url)?;
    let is_loopback = base_url.host_str().is_some_and(is_loopback_endpoint_host);
    let client = build_http_client(HTTP_PROBE_TIMEOUT)?;
    let auth_key = config.bearer_token();
    let started = Instant::now();

    let models_req = with_bearer(client.get(join_endpoint(&base_url, "models")), auth_key);
    let models_resp = models_req
        .send()
        .await
        .map_err(|err| Error::Llm(format!("connection test request failed: {err}")))?;
    let status = models_resp.status().as_u16();
    let raw_body = read_bounded_body(models_resp, MAX_LLM_RESPONSE_BYTES).await?;

    if is_auth_failure(status) {
        return Ok(ConnectionTestResult {
            ok: false,
            status_code: status,
            latency_ms: elapsed_ms(started),
            message: auth_failure_message(status),
            models_found: 0,
        });
    }

    if status == 404 && (is_loopback || config.preset == LlmProviderPreset::OllamaLocal) {
        let origin = base_url.origin().ascii_serialization();
        let tags_req = with_bearer(
            client.get(format!("{}/api/tags", origin.trim_end_matches('/'))),
            auth_key,
        );
        let tags_resp = tags_req
            .send()
            .await
            .map_err(|err| Error::Llm(format!("Ollama /api/tags probe failed: {err}")))?;
        let tags_status = tags_resp.status();
        let tags_body = read_bounded_body(tags_resp, MAX_LLM_RESPONSE_BYTES).await?;
        let code = tags_status.as_u16();
        if tags_status.is_success() {
            let models_found = count_models(&tags_body);
            return Ok(ConnectionTestResult {
                ok: true,
                status_code: code,
                latency_ms: elapsed_ms(started),
                message: format!("Connected via /api/tags ({models_found} models)"),
                models_found,
            });
        }
        return Ok(ConnectionTestResult {
            ok: false,
            status_code: code,
            latency_ms: elapsed_ms(started),
            message: if is_auth_failure(code) {
                auth_failure_message(code)
            } else {
                format!("HTTP {code} from /api/tags")
            },
            models_found: 0,
        });
    }

    if !(200..300).contains(&status) {
        return Ok(ConnectionTestResult {
            ok: false,
            status_code: status,
            latency_ms: elapsed_ms(started),
            message: format!("HTTP {status} from /models"),
            models_found: 0,
        });
    }

    let models_found = count_models(&raw_body);

    if !is_loopback {
        let ping = json!({
            "model": config.model,
            "messages": [{ "role": "user", "content": "ping" }],
            "max_tokens": 1,
        });
        let chat_req = with_bearer(
            client
                .post(join_endpoint(&base_url, "chat/completions"))
                .json(&ping),
            auth_key,
        );
        let chat_resp = chat_req
            .send()
            .await
            .map_err(|err| Error::Llm(format!("auth probe request failed: {err}")))?;
        let chat_status = chat_resp.status();
        let _ = read_bounded_body(chat_resp, MAX_LLM_RESPONSE_BYTES).await?;
        let code = chat_status.as_u16();
        if !chat_status.is_success() {
            return Ok(ConnectionTestResult {
                ok: false,
                status_code: code,
                latency_ms: elapsed_ms(started),
                message: if is_auth_failure(code) {
                    auth_failure_message(code)
                } else {
                    format!("HTTP {code} from /chat/completions")
                },
                models_found,
            });
        }
    }

    Ok(ConnectionTestResult {
        ok: true,
        status_code: status,
        latency_ms: elapsed_ms(started),
        message: format!("Connected ({models_found} models)"),
        models_found,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(
        body: &str,
        events: Option<&UnboundedSender<AssistantStreamEvent>>,
    ) -> Result<ChatCompletion> {
        let cancel = AtomicBool::new(false);
        let opts = RoundOptions {
            cancel: &cancel,
            events,
            emit_token_deltas: true,
            labels: &DefaultStatusLabels,
        };
        let mut decoder = SseDecoder::default();
        let mut pending = Vec::new();
        // Split mid-line to exercise partial-line buffering.
        let (a, b) = body.as_bytes().split_at(body.len() / 2);
        decoder.feed(&mut pending, a, &opts)?;
        if !decoder.is_done() {
            decoder.feed(&mut pending, b, &opts)?;
        }
        decoder.flush(&pending, &opts)?;
        decoder.finish()
    }

    #[test]
    fn sse_accumulates_split_tool_call_arguments_and_usage() -> Result<()> {
        let c1 = json!({"choices":[{"delta":{"reasoning_content":"hmm"}}]});
        let c2 = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"demo_echo","arguments":"{\"text\":"}}]}}]});
        let c3 = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"hi\"}"}}]}}]});
        let c4 = json!({"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}});
        let body = format!(
            ": keep-alive\n\ndata: {c1}\n\ndata: {c2}\r\n\r\ndata: {c3}\n\ndata: {c4}\n\ndata: [DONE]\n\n"
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let completion = decode(&body, Some(&tx))?;
        let calls = completion.choices[0]
            .message
            .tool_calls
            .clone()
            .unwrap_or_default();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id.as_deref(), Some("call_1"));
        assert_eq!(calls[0].function.name, "demo_echo");
        assert_eq!(
            parse_tool_arguments(&calls[0].function.arguments)?,
            json!({"text":"hi"})
        );
        assert_eq!(completion.usage.map(|u| u.total_tokens), Some(12));
        let mut labels = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let AssistantStreamEvent::StatusUpdate { label } = ev {
                labels.push(label);
            }
        }
        assert_eq!(labels, vec!["Thinking...", "Preparing action..."]);
        Ok(())
    }

    #[test]
    fn sse_content_emits_token_deltas_without_adjacent_duplicate_status() -> Result<()> {
        let c1 = json!({"choices":[{"delta":{"content":"Hello "}}]});
        let c2 = json!({"choices":[{"delta":{"content":"world"}}]});
        let body = format!("data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let completion = decode(&body, Some(&tx))?;
        assert_eq!(
            completion.choices[0].message.content.as_deref(),
            Some("Hello world")
        );
        let mut deltas = String::new();
        let mut statuses = 0;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                AssistantStreamEvent::TokenDelta { delta } => deltas.push_str(&delta),
                AssistantStreamEvent::StatusUpdate { .. } => statuses += 1,
                _ => {}
            }
        }
        assert_eq!(deltas, "Hello world");
        assert_eq!(statuses, 1);
        Ok(())
    }

    #[test]
    fn sse_error_frame_and_premature_eof_fail() {
        let err_body = "data: {\"error\":{\"message\":\"rate limited\"}}\n\n";
        assert!(
            matches!(decode(err_body, None), Err(Error::Llm(msg)) if msg.contains("rate limited"))
        );
        let eof_body = "data: {\"choices\":[{\"delta\":{}}]}\n";
        assert!(
            matches!(decode(eof_body, None), Err(Error::Llm(msg)) if msg.contains("before [DONE]"))
        );
    }

    #[test]
    fn sse_trailing_line_without_newline_is_processed() -> Result<()> {
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}";
        let completion = decode(body, None)?;
        assert_eq!(completion.choices[0].message.content.as_deref(), Some("ok"));
        Ok(())
    }

    #[test]
    fn tool_call_ids_and_previews_are_deterministic() {
        assert_eq!(resolve_tool_call_id(None, 2, 1), "call_2_1");
        assert_eq!(resolve_tool_call_id(Some("  "), 0, 0), "call_0_0");
        assert_eq!(resolve_tool_call_id(Some("abc"), 0, 0), "abc");
        assert_eq!(truncate_preview("héllo", 2), "hé…");
        assert_eq!(truncate_preview("hi", 5), "hi");
        assert!(parse_tool_arguments(&json!("{bad")).is_err());
        assert_eq!(parse_tool_arguments(&Value::Null).ok(), Some(json!({})));
    }
}
