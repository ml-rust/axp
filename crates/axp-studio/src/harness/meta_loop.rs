//! Agent loop that drives a studio only through the five LLM meta-tools.

use std::time::Instant;

use axp_proto::SessionId;
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::LlmConfig;
use crate::error::{Error, Result};
use crate::harness::domain::StudioDomain;
use crate::harness::tools::meta_tools_schema;
use crate::harness::{DomainLabels, TurnIo};
use crate::host::{DEFAULT_RUN_TOOL_WAIT_MS, RunTool};
use crate::llm::{
    AssistantStreamEvent, ChatClient, ChatTurn, LlmChatResponse, LlmUsage,
    MAX_STREAM_PREVIEW_CHARS, RoundOptions, normalize_tool_calls, parse_tool_arguments,
    truncate_preview,
};

fn extract_string_vec(args: &Value, field: &str) -> Result<Vec<String>> {
    let arr = args
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| Error::InvalidInput(format!("missing array field `{field}`")))?;
    arr.iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| Error::InvalidInput(format!("non-string element in `{field}`")))
        })
        .collect()
}

fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|err| Error::Llm(err.to_string()))
}

fn run_tool_label(tool_name: &str, args: Option<&Value>) -> String {
    match args.and_then(|a| a.get("name")).and_then(Value::as_str) {
        Some(cap) if tool_name == "run_tool" => format!("run_tool:{cap}"),
        _ => tool_name.to_owned(),
    }
}

/// Dispatches one meta-tool call. Returns `(label, ok, content)`.
async fn dispatch_meta_tool<D: StudioDomain>(
    domain: &D,
    session_id: &SessionId,
    config: &LlmConfig,
    tool_name: &str,
    args: Result<Value>,
) -> (String, bool, String) {
    let args = match args {
        Ok(args) => args,
        Err(err) => {
            return (
                tool_name.to_owned(),
                false,
                json!({ "error": err.to_string() }).to_string(),
            );
        }
    };
    let label = run_tool_label(tool_name, Some(&args));
    let host = domain.host();
    let profile = domain.profile();

    let result: Result<String> = match tool_name {
        "find_tools" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            host.find_tools(
                session_id,
                args.get("namespace").and_then(Value::as_str),
                args.get("query").and_then(Value::as_str),
                args.get("cursor").and_then(Value::as_str),
                limit,
            )
            .and_then(|resp| encode(&resp))
        }
        "inspect_tools" => extract_string_vec(&args, "names")
            .and_then(|names| host.inspect_tools(session_id, &names))
            .and_then(|resp| encode(&resp)),
        "read_state" => extract_string_vec(&args, "uris").and_then(|uris| {
            domain.sync_state();
            host.read_state(session_id, &uris)
                .and_then(|resp| encode(&resp))
        }),
        "run_tool" => match args.get("name").and_then(Value::as_str) {
            None => Err(Error::InvalidInput(
                "missing string field `name` for `run_tool`".to_owned(),
            )),
            Some(cap) => {
                let dry_run = args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if profile.is_gated(cap) && !dry_run {
                    Err(Error::InvalidInput(format!(
                        "`{cap}` requires explicit human approval; set dry_run=true to preview"
                    )))
                } else if profile.is_camera_blocked(cap, config.allow_camera_control) {
                    Err(Error::InvalidInput(
                        "camera control is disabled by allow_camera_control".to_owned(),
                    ))
                } else {
                    let call = RunTool {
                        name: cap.to_owned(),
                        params: args.get("params").cloned().unwrap_or_else(|| json!({})),
                        dry_run,
                        expected_revision: args
                            .get("expected_revision")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        wait_ms: Some(
                            args.get("wait_ms")
                                .and_then(Value::as_u64)
                                .unwrap_or(DEFAULT_RUN_TOOL_WAIT_MS),
                        ),
                    };
                    host.run_tool(session_id, call)
                        .await
                        .and_then(|resp| encode(&resp))
                }
            }
        },
        "read_artifact" => match args.get("artifact_id").and_then(Value::as_str) {
            None => Err(Error::InvalidInput(
                "missing string field `artifact_id` for `read_artifact`".to_owned(),
            )),
            Some(artifact_id) => host
                .read_artifact(
                    artifact_id,
                    args.get("start").and_then(Value::as_u64),
                    args.get("end_exclusive").and_then(Value::as_u64),
                )
                .and_then(|slice| encode(&slice)),
        },
        unknown => Err(Error::InvalidInput(format!(
            "unsupported meta-tool `{unknown}`"
        ))),
    };

    match result {
        Ok(content) => (label, true, content),
        Err(err) => (
            label,
            false,
            json!({ "error": err.to_string() }).to_string(),
        ),
    }
}

/// Runs a chat turn in which the model reaches the studio only through the
/// meta-tools `find_tools`, `inspect_tools`, `read_state`, `run_tool`, and
/// `read_artifact`.
///
/// `run_tool` refuses committing calls to gated capabilities and camera
/// control when it is disabled. `approve_job` is never offered.
///
/// # Errors
///
/// Returns [`Error::Cancelled`], [`Error::InvalidInput`] for a rejected base
/// URL, or [`Error::Llm`] for transport failures and when
/// [`LlmConfig::max_tool_rounds`] is exceeded.
pub async fn meta_tool_chat<D: StudioDomain>(
    domain: &D,
    session_id: &SessionId,
    config: &LlmConfig,
    history: &[ChatTurn],
    user_prompt: &str,
    io: TurnIo<'_, D::Actor>,
) -> Result<LlmChatResponse> {
    let res = meta_tool_chat_inner(domain, session_id, config, history, user_prompt, io).await;
    match &res {
        Ok(_) => {}
        Err(Error::Cancelled) => io.emit(AssistantStreamEvent::Cancelled),
        Err(err) => io.emit(AssistantStreamEvent::Error(err.to_string())),
    }
    res
}

async fn meta_tool_chat_inner<D: StudioDomain>(
    domain: &D,
    session_id: &SessionId,
    config: &LlmConfig,
    history: &[ChatTurn],
    user_prompt: &str,
    io: TurnIo<'_, D::Actor>,
) -> Result<LlmChatResponse> {
    let profile = domain.profile();
    let client = ChatClient::new(config)?;
    let tools = meta_tools_schema(profile.namespace);
    let labels = DomainLabels { domain };

    let mut messages = Vec::with_capacity(history.len() + 2);
    messages.push(json!({ "role": "system", "content": profile.meta_tool_prompt }));
    for turn in history {
        messages.push(json!({ "role": turn.role, "content": turn.content }));
    }
    messages.push(json!({ "role": "user", "content": user_prompt }));

    let mut calls_made = Vec::new();
    let mut last_usage: Option<LlmUsage> = None;

    for round in 0..=config.max_tool_rounds {
        if io.cancelled() {
            return Err(Error::Cancelled);
        }
        let opts = RoundOptions {
            cancel: io.cancel,
            events: io.events,
            emit_token_deltas: true,
            labels: &labels,
        };
        let completion = client.complete(config, &messages, &tools, opts).await?;
        if completion.usage.is_some() {
            last_usage = completion.usage;
        }
        let Some(choice) = completion.choices.into_iter().next() else {
            return Err(Error::Llm("LLM response contained no choices".to_owned()));
        };
        let calls = choice.message.tool_calls.unwrap_or_default();
        if calls.is_empty() {
            let reply = choice.message.content.unwrap_or_default();
            let revision = domain.revision().await;
            io.emit(AssistantStreamEvent::AssistantReply {
                reply: reply.clone(),
                rounds: round + 1,
            });
            return Ok(LlmChatResponse {
                reply,
                tool_calls_made: calls_made,
                revision,
                usage: last_usage,
            });
        }
        if round == config.max_tool_rounds {
            break;
        }

        let (normalized, assistant_msg) =
            normalize_tool_calls(choice.message.content, calls, round);
        messages.push(assistant_msg);

        for (call_id, call) in normalized {
            if io.cancelled() {
                return Err(Error::Cancelled);
            }
            let parsed = parse_tool_arguments(&call.function.arguments);
            io.emit(AssistantStreamEvent::ToolStarted {
                tool: run_tool_label(&call.function.name, parsed.as_ref().ok()),
                detail: truncate_preview(
                    &crate::llm::format_arguments_string(&call.function.arguments),
                    MAX_STREAM_PREVIEW_CHARS,
                ),
            });
            let started = Instant::now();
            let (label, ok, output) =
                dispatch_meta_tool(domain, session_id, config, &call.function.name, parsed).await;
            io.emit(AssistantStreamEvent::ToolFinished {
                tool: label.clone(),
                ok,
                elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                summary: truncate_preview(&output, MAX_STREAM_PREVIEW_CHARS),
            });
            calls_made.push(label);
            messages.push(json!({
                "role": "tool",
                "tool_call_id": call_id,
                "content": output,
            }));
        }
    }

    Err(Error::Llm(format!(
        "exceeded max_tool_rounds ({})",
        config.max_tool_rounds
    )))
}
