//! Domain-free assistant runtime shared by AXP desktop studios.
//!
//! - [`ActivityBus`]: monotonically sequenced human/assistant/worker activity
//!   with a replay ring for SSE reconnects.
//! - [`ChatClient`] and [`LlmConfig`]: OpenAI-compatible chat completions with
//!   SSE streaming, cancellation, bounded bodies, and provider presets.
//! - [`StudioHost`]: the five AXP meta-tools (`find_tools`, `inspect_tools`,
//!   `read_state`, `run_tool`, `read_artifact`) plus `approve_job`.
//! - [`AssistantHarness`]: the agent loop, parameterized over a studio's
//!   [`StudioDomain`] and static [`AssistantProfile`].
//! - [`server`] glue: unified loopback AXP/MCP router.
//!
//! The crate enables no `reqwest` TLS backend; studios that talk to `https`
//! providers enable one (for example `reqwest/rustls`) in their own manifest.

mod activity;
mod config;
mod error;
mod fsutil;
mod harness;
mod host;
mod llm;
mod paths;
mod sanitize;
pub mod server;

pub use activity::{
    ACTIVITY_RING_CAPACITY, ACTIVITY_STATE_PROVIDER_ID, ActivityBus, ActivityEvent, ActivityPhase,
    ActivitySink, ActivitySnapshot, ActivityStateProvider, HUMAN_ACTIVE_TTL_MS,
    STATE_URI_STUDIO_ACTIVITY, STATE_URI_STUDIO_STATE, STATE_URI_STUDIO_UI_TREE, StudioActor,
    UiElementRect, UiTreeSnapshot, WindowGeometry, now_unix_ms,
};
pub use config::{
    DEFAULT_CONTEXT_LIMIT_TOKENS, DEFAULT_MAX_TOOL_ROUNDS, DEFAULT_TEMPERATURE, HTTP_CHAT_TIMEOUT,
    HTTP_CONNECT_TIMEOUT, HTTP_PROBE_TIMEOUT, LlmConfig, LlmProviderPreset, MAX_CONFIG_FILE_BYTES,
    MAX_LLM_RESPONSE_BYTES, RedactedSecret, join_endpoint, validate_base_url,
};
pub use error::{Error, Result};
pub use fsutil::write_private_file_atomic;
pub use harness::domain::{
    AssistantProfile, CompactionMode, HarnessLabels, PinnedSlot, StudioDomain, WorkerSpec,
};
pub use harness::intent::{IntentLexicon, TurnIntent, classify_turn_intent, extract_user_request};
pub use harness::memory::{
    COMPACTION_TARGET_PERCENT, COMPACTION_TRIGGER_PERCENT, CompactionReport, ContextBudgetStatus,
    NarrativeMemory, PersistedTurn, PinnedFacts, SessionMemory, estimate_session_tokens,
    estimate_tokens, fold_turns_deterministically,
};
pub use harness::meta_loop::meta_tool_chat;
pub use harness::persist::{
    MAX_SESSION_FILE_BYTES, PERSISTED_SESSION_VERSION, PersistedSession,
    load_persisted_session_rkyv, save_persisted_session_rkyv,
};
pub use harness::tools::{
    DELEGATE_WORKER_TOOL, capability_to_openai_name, delegate_worker_tool_schema,
    meta_tools_schema, openai_to_capability_name, project_capabilities_to_openai_tools,
};
pub use harness::{
    AssistantHarness, MAX_DIRECT_TOOLS, SHARED_TURN_TOOL_BUDGET, STATE_URI_PROJECT_SUMMARY, TurnIo,
    WORKER_MAX_ROUNDS, build_blackboard_context, refresh_pinned_facts,
};
pub use host::{
    ArtifactSlice, DEFAULT_RUN_TOOL_WAIT_MS, DEFAULT_WORKER_SESSION_TTL_SECS, RunTool, StudioHost,
    capability_set_for_tools,
};
pub use llm::{
    AssistantMessage, AssistantStreamEvent, ChatChoice, ChatClient, ChatCompletion, ChatTurn,
    ConnectionTestResult, DefaultStatusLabels, FunctionCall, LlmChatResponse, LlmUsage,
    MAX_STREAM_PREVIEW_CHARS, RoundOptions, StatusLabels, ToolCall, build_http_client,
    emit_stream_event, format_arguments_string, normalize_tool_calls, parse_tool_arguments,
    read_bounded_body, resolve_tool_call_id, test_connection, truncate_preview,
};
pub use paths::{PathConfinement, resolve_workspace_input_path, resolve_workspace_output_path};
pub use sanitize::{DEFAULT_UNTRUSTED_TAG, wrap_untrusted_text};
