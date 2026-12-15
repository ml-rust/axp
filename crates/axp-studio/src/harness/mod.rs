//! Domain-parameterized assistant harness: blackboard pre-injection, intent
//! gating, direct typed tools, delegated workers, compaction, activity
//! reporting, and session persistence.

pub(crate) mod domain;
pub(crate) mod intent;
pub(crate) mod memory;
pub(crate) mod meta_loop;
pub(crate) mod persist;
pub(crate) mod tools;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use axp_proto::{JobStatusProto, SessionId};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::activity::{ActivityPhase, ActivitySink, StudioActor};
use crate::config::LlmConfig;
use crate::error::{Error, Result};
use crate::host::{DEFAULT_RUN_TOOL_WAIT_MS, DEFAULT_WORKER_SESSION_TTL_SECS, RunTool};
use crate::llm::{
    AssistantStreamEvent, ChatClient, LlmChatResponse, LlmUsage, MAX_STREAM_PREVIEW_CHARS,
    RoundOptions, StatusLabels, ToolCall, emit_stream_event, format_arguments_string,
    normalize_tool_calls, parse_tool_arguments, truncate_preview,
};

use self::domain::{AssistantProfile, CompactionMode, StudioDomain, WorkerSpec};
use self::intent::{TurnIntent, classify_turn_intent};
use self::memory::{
    COMPACTION_TRIGGER_PERCENT, CompactionReport, CompactionTarget, ContextBudgetStatus,
    NarrativeMemory, PersistedTurn, PinnedFacts, PrunePlan, SessionMemory, estimate_session_tokens,
    fold_turns_deterministically,
};
use self::persist::{
    PERSISTED_SESSION_VERSION, PersistedSession, load_persisted_session_rkyv,
    save_persisted_session_rkyv,
};
use self::tools::{
    DELEGATE_WORKER_TOOL, delegate_worker_tool_schema, openai_to_capability_name,
    project_capabilities_to_openai_tools,
};

/// Maximum completion rounds inside one delegated worker.
pub const WORKER_MAX_ROUNDS: usize = 4;

/// Maximum tool calls across one user turn, workers included.
pub const SHARED_TURN_TOOL_BUDGET: usize = 20;

/// Maximum direct typed tools offered on a write turn.
pub const MAX_DIRECT_TOOLS: usize = 7;

/// State URI holding the project summary with its `revision_tag`.
pub const STATE_URI_PROJECT_SUMMARY: &str = "state://project/summary";

/// Cancel flag, progress sink, and activity sink for one turn.
pub struct TurnIo<'a, A> {
    /// Cooperative cancel flag.
    pub cancel: &'a AtomicBool,
    /// Optional progress event sink.
    pub events: Option<&'a UnboundedSender<AssistantStreamEvent>>,
    /// Optional activity bus.
    pub activity: Option<&'a dyn ActivitySink<A>>,
}

impl<A> Clone for TurnIo<'_, A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for TurnIo<'_, A> {}

impl<A> std::fmt::Debug for TurnIo<'_, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnIo")
            .field("cancelled", &self.cancel.load(Ordering::Relaxed))
            .field("events", &self.events.is_some())
            .field("activity", &self.activity.is_some())
            .finish()
    }
}

impl<'a, A> TurnIo<'a, A> {
    /// Builds turn I/O with only a cancel flag.
    #[must_use]
    pub fn new(cancel: &'a AtomicBool) -> Self {
        Self {
            cancel,
            events: None,
            activity: None,
        }
    }

    /// Adds a progress event sink.
    #[must_use]
    pub fn with_events(mut self, events: &'a UnboundedSender<AssistantStreamEvent>) -> Self {
        self.events = Some(events);
        self
    }

    /// Adds an activity sink.
    #[must_use]
    pub fn with_activity(mut self, activity: &'a dyn ActivitySink<A>) -> Self {
        self.activity = Some(activity);
        self
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn emit(&self, event: AssistantStreamEvent) {
        emit_stream_event(self.events, event);
    }

    fn publish(&self, actor: A, phase: ActivityPhase, detail: Option<String>) {
        if let Some(sink) = self.activity {
            sink.publish_activity(actor, phase, detail);
        }
    }

    fn status(&self, label: &str) {
        self.emit(AssistantStreamEvent::StatusUpdate {
            label: label.to_owned(),
        });
    }
}

/// [`StatusLabels`] backed by a studio domain.
struct DomainLabels<'a, D> {
    domain: &'a D,
}

impl<D: StudioDomain> StatusLabels for DomainLabels<'_, D> {
    fn reasoning(&self) -> &str {
        self.domain.profile().labels.reasoning
    }

    fn writing_reply(&self) -> &str {
        self.domain.profile().labels.writing_reply
    }

    fn streaming_tool(&self, tool_name: &str) -> &str {
        self.domain.streaming_tool_label(tool_name)
    }
}

/// Reads `uris` after a domain state sync and returns their values by URI.
fn read_snapshots<D: StudioDomain>(
    domain: &D,
    session_id: &SessionId,
    uris: &[&str],
) -> BTreeMap<String, Value> {
    domain.sync_state();
    let owned: Vec<String> = uris.iter().map(|u| (*u).to_owned()).collect();
    match domain.host().read_state(session_id, &owned) {
        Ok(batch) => batch
            .entries
            .into_iter()
            .map(|(uri, entry)| (uri, entry.value))
            .collect(),
        Err(_) => BTreeMap::new(),
    }
}

/// Builds the compact JSON blackboard from [`AssistantProfile::blackboard_uris`].
#[must_use]
pub fn build_blackboard_context<D: StudioDomain>(domain: &D, session_id: &SessionId) -> String {
    let snapshots = read_snapshots(domain, session_id, domain.profile().blackboard_uris);
    serde_json::to_string(&snapshots).unwrap_or_else(|_| "{}".to_owned())
}

/// Refreshes `facts` from live state: the generic revision tag plus domain slots.
pub fn refresh_pinned_facts<D: StudioDomain>(
    domain: &D,
    session_id: &SessionId,
    facts: &mut PinnedFacts,
) {
    let mut uris: Vec<&str> = domain.profile().pinned_fact_uris.to_vec();
    if !uris.contains(&STATE_URI_PROJECT_SUMMARY) {
        uris.push(STATE_URI_PROJECT_SUMMARY);
    }
    let snapshots = read_snapshots(domain, session_id, &uris);
    if let Some(rev) = snapshots
        .get(STATE_URI_PROJECT_SUMMARY)
        .and_then(|v| v.get("revision_tag"))
        .and_then(Value::as_str)
    {
        facts.revision_tag = rev.to_owned();
    }
    domain.refresh_pinned_facts(facts, &snapshots);
}

fn tool_message(call_id: &str, content: String) -> Value {
    json!({
        "role": "tool",
        "tool_call_id": call_id,
        "content": content,
    })
}

fn error_json(message: &dyn std::fmt::Display) -> String {
    json!({ "error": message.to_string() }).to_string()
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Replays retained turns as chat messages, restoring assistant tool calls and
/// tool results when their JSON payloads are intact.
fn append_turns_to_messages(turns: &[PersistedTurn], messages: &mut Vec<Value>) {
    for (idx, turn) in turns.iter().enumerate() {
        if turn.role == "assistant" {
            let calls = turn
                .tool_calls_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .filter(|v| v.as_array().is_some_and(|arr| !arr.is_empty()));
            let next_is_tool = turns.get(idx + 1).is_some_and(|next| next.role == "tool");
            if let (Some(calls), true) = (calls, next_is_tool) {
                let content = if turn.content.is_empty() {
                    Value::Null
                } else {
                    Value::String(turn.content.clone())
                };
                messages.push(json!({
                    "role": "assistant",
                    "content": content,
                    "tool_calls": calls,
                }));
                continue;
            }
        }
        if turn.role == "tool" {
            let call_id = turn
                .tool_results_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .and_then(|v| {
                    v.get("tool_call_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
            if let Some(call_id) = call_id {
                messages.push(tool_message(&call_id, turn.content.clone()));
                continue;
            }
            // A tool result without its call id cannot be replayed; keep it as context.
            messages.push(json!({ "role": "user", "content": turn.content }));
            continue;
        }
        messages.push(json!({ "role": turn.role, "content": turn.content }));
    }
}

/// Outcome of one direct tool call.
struct ToolOutcome {
    label: String,
    ok: bool,
    dry_run: bool,
    output: String,
}

/// Per-turn shared counters.
struct TurnBudget {
    remaining: usize,
    calls_made: Vec<String>,
}

/// One direct typed tool call request.
struct DirectCall<'a, A> {
    session_id: &'a SessionId,
    allowed: &'a [&'static str],
    actor: A,
    openai_name: &'a str,
    raw_args: &'a Value,
}

async fn dispatch_direct_tool<D: StudioDomain>(
    domain: &D,
    pinned: &mut PinnedFacts,
    call: DirectCall<'_, D::Actor>,
    io: TurnIo<'_, D::Actor>,
) -> ToolOutcome {
    let profile = domain.profile();
    let Some(cap) = openai_to_capability_name(profile, call.openai_name) else {
        return ToolOutcome {
            label: call.openai_name.to_owned(),
            ok: false,
            dry_run: false,
            output: error_json(&format!(
                "unsupported or disallowed tool `{}`",
                call.openai_name
            )),
        };
    };
    if !call.allowed.contains(&cap) {
        return ToolOutcome {
            label: cap.to_owned(),
            ok: false,
            dry_run: false,
            output: error_json(&format!(
                "capability `{cap}` is not allowed in the active scope"
            )),
        };
    }

    let status = domain.tool_status_label(cap);
    io.status(status);
    let detail = truncate_preview(
        &format_arguments_string(call.raw_args),
        MAX_STREAM_PREVIEW_CHARS,
    );
    io.emit(AssistantStreamEvent::ToolStarted {
        tool: cap.to_owned(),
        detail: detail.clone(),
    });
    io.publish(
        call.actor,
        ActivityPhase::ToolRunning {
            tool: cap.to_owned(),
            label: status.trim_end_matches('.').to_owned(),
        },
        Some(detail),
    );

    let started = Instant::now();
    let (ok, dry_run, output) = match parse_tool_arguments(call.raw_args) {
        Err(err) => (false, false, error_json(&err)),
        Ok(args) => {
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            // The harness owns its session exclusively, so no optimistic revision
            // guard is sent; engine revisions and session counters can differ.
            let run = RunTool {
                name: cap.to_owned(),
                params: args,
                dry_run,
                expected_revision: None,
                wait_ms: Some(DEFAULT_RUN_TOOL_WAIT_MS),
            };
            match domain.host().run_tool(call.session_id, run).await {
                Ok(resp) => {
                    let exited_ok = matches!(resp.status, Some(JobStatusProto::Exited { code: 0 }));
                    let artifact_ids: Vec<String> = resp
                        .artifacts
                        .iter()
                        .map(|a| a.artifact_id.clone())
                        .collect();
                    pinned.record_tool_output(
                        resp.result.as_ref(),
                        resp.revision.as_deref(),
                        &artifact_ids,
                    );
                    if let Some(result) = resp.result.as_ref().filter(|_| exited_ok) {
                        domain.record_tool_facts(pinned, cap, result);
                    }
                    let encoded =
                        serde_json::to_string(&resp).unwrap_or_else(|err| error_json(&err));
                    (exited_ok, dry_run, encoded)
                }
                Err(err) => (false, dry_run, error_json(&err)),
            }
        }
    };

    io.emit(AssistantStreamEvent::ToolFinished {
        tool: cap.to_owned(),
        ok,
        elapsed_ms: elapsed_ms(started),
        summary: truncate_preview(&output, MAX_STREAM_PREVIEW_CHARS),
    });
    ToolOutcome {
        label: cap.to_owned(),
        ok,
        dry_run,
        output,
    }
}

/// Capabilities a write turn may dispatch: everything registered except gated
/// capabilities and, when disabled, camera control.
fn write_scope(profile: &AssistantProfile, config: &LlmConfig) -> Vec<&'static str> {
    let names: &'static [&'static str] = profile.capability_names;
    names
        .iter()
        .copied()
        .filter(|cap| !profile.is_gated(cap))
        .filter(|cap| !profile.is_camera_blocked(cap, config.allow_camera_control))
        .collect()
}

fn worker_scope(
    profile: &AssistantProfile,
    config: &LlmConfig,
    worker: &WorkerSpec,
) -> Vec<&'static str> {
    worker
        .capabilities
        .iter()
        .copied()
        .filter(|cap| !profile.is_gated(cap))
        .filter(|cap| !profile.is_camera_blocked(cap, config.allow_camera_control))
        .collect()
}

/// Stateful assistant harness for one conversation.
#[derive(Debug, Clone, Default)]
pub struct AssistantHarness {
    /// Pinned facts and narrative memory.
    pub memory: SessionMemory,
    /// Retained turns.
    pub turns: Vec<PersistedTurn>,
    last_prompt_tokens: Option<usize>,
    compacted_count: u32,
}

impl AssistantHarness {
    /// Creates an empty harness.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Exports the harness state as a versioned archive.
    #[must_use]
    pub fn to_persisted_session(&self) -> PersistedSession {
        PersistedSession {
            version: PERSISTED_SESSION_VERSION,
            pinned: self.memory.pinned.clone(),
            narrative: self.memory.narrative.clone(),
            turns: self.turns.clone(),
            last_prompt_tokens: u32::try_from(self.last_prompt_tokens.unwrap_or(0))
                .unwrap_or(u32::MAX),
            compacted_count: self.compacted_count,
        }
    }

    /// Rebuilds a harness from an archive.
    #[must_use]
    pub fn from_persisted_session(session: PersistedSession) -> Self {
        Self {
            memory: SessionMemory {
                pinned: session.pinned,
                narrative: session.narrative,
            },
            turns: session.turns,
            last_prompt_tokens: (session.last_prompt_tokens > 0)
                .then(|| usize::try_from(session.last_prompt_tokens).unwrap_or(usize::MAX)),
            compacted_count: session.compacted_count,
        }
    }

    /// Saves the session atomically to `path` with the profile's magic header.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when encoding or writing fails.
    pub fn save_session_rkyv(&self, profile: &AssistantProfile, path: &Path) -> Result<()> {
        save_persisted_session_rkyv(&self.to_persisted_session(), &profile.session_magic, path)
    }

    /// Loads a session saved with the profile's magic header.
    ///
    /// # Errors
    ///
    /// See [`load_persisted_session_rkyv`].
    pub fn load_session_rkyv(profile: &AssistantProfile, path: &Path) -> Result<Self> {
        load_persisted_session_rkyv(&profile.session_magic, path).map(Self::from_persisted_session)
    }

    /// Appends a plain text turn.
    pub fn push_turn(&mut self, role: impl Into<String>, content: impl Into<String>) {
        self.turns.push(PersistedTurn::text(role, content));
    }

    /// Appends a full turn, including tool payloads.
    pub fn push_turn_full(&mut self, turn: PersistedTurn) {
        self.turns.push(turn);
    }

    /// Records provider token usage to anchor budget estimates.
    pub fn record_usage(&mut self, usage: LlmUsage) {
        if usage.prompt_tokens > 0 {
            self.last_prompt_tokens = Some(usage.prompt_tokens);
        }
    }

    /// Returns context utilization, anchored to provider usage when known.
    #[must_use]
    pub fn context_usage(
        &self,
        profile: &AssistantProfile,
        config: &LlmConfig,
    ) -> ContextBudgetStatus {
        let limit_tokens = config.context_limit_tokens.max(1);
        let local = estimate_session_tokens(profile, &self.memory, &self.turns);
        let used_tokens = self
            .last_prompt_tokens
            .map_or(local, |reported| local.max(reported));
        ContextBudgetStatus {
            used_tokens,
            limit_tokens,
            percent: used_tokens.saturating_mul(100) / limit_tokens,
            compacted_count: self.compacted_count,
        }
    }

    fn compaction_target<'a>(&'a mut self, profile: &'a AssistantProfile) -> CompactionTarget<'a> {
        CompactionTarget {
            profile,
            memory: &mut self.memory,
            turns: &mut self.turns,
            last_prompt_tokens: &mut self.last_prompt_tokens,
            compacted_count: &mut self.compacted_count,
        }
    }

    /// Compacts with the local fold down to the target share of `limit_tokens`,
    /// keeping pinned facts verbatim.
    pub fn compact_deterministic(
        &mut self,
        profile: &AssistantProfile,
        limit_tokens: usize,
    ) -> CompactionReport {
        self.compaction_target(profile)
            .compact_deterministic(limit_tokens)
    }

    /// Compacts using the profile's [`CompactionMode`].
    ///
    /// With [`CompactionMode::LlmSummary`] the folded turns are summarized by
    /// the LLM without tools; any failure falls back to the local fold.
    pub async fn compact_now(
        &mut self,
        profile: &AssistantProfile,
        config: &LlmConfig,
    ) -> CompactionReport {
        if profile.compaction == CompactionMode::Deterministic {
            return self.compact_deterministic(profile, config.context_limit_tokens);
        }
        let plan = self
            .compaction_target(profile)
            .prune(config.context_limit_tokens);
        let (fold_len, before_tokens, target_tokens) = match plan {
            PrunePlan::Done(report) => return report,
            PrunePlan::Fold {
                fold_len,
                before_tokens,
                target_tokens,
            } => (fold_len, before_tokens, target_tokens),
        };
        let narrative = if fold_len == 0 {
            None
        } else {
            let folded = &self.turns[..fold_len];
            Some(
                match llm_narrative_summary(config, &self.memory.narrative, folded).await {
                    Ok(summary) => summary,
                    Err(_) => fold_turns_deterministically(&self.memory.narrative, folded),
                },
            )
        };
        self.compaction_target(profile)
            .finish(narrative, fold_len, before_tokens, target_tokens)
    }

    /// Runs one user turn.
    ///
    /// Refreshes pinned facts, compacts at [`COMPACTION_TRIGGER_PERCENT`],
    /// classifies the turn intent, injects the blackboard and memory, then
    /// loops completion rounds, dispatching direct typed tools and
    /// `delegate_worker` calls under [`SHARED_TURN_TOOL_BUDGET`]. A failed or
    /// dry-run tool aborts the rest of that round's call chain. Errors are
    /// reported on the event and activity sinks; cancellation emits
    /// [`AssistantStreamEvent::Cancelled`] and resets the assistant to idle.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`], [`Error::InvalidInput`] for a rejected
    /// base URL, [`Error::Axp`] for discovery failures, or [`Error::Llm`].
    pub async fn chat_turn<D: StudioDomain>(
        &mut self,
        domain: &D,
        session_id: &SessionId,
        config: &LlmConfig,
        user_prompt: &str,
        io: TurnIo<'_, D::Actor>,
    ) -> Result<LlmChatResponse> {
        match self
            .chat_turn_inner(domain, session_id, config, user_prompt, io)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(Error::Cancelled) => {
                io.emit(AssistantStreamEvent::Cancelled);
                io.publish(
                    <D::Actor as StudioActor>::ASSISTANT,
                    ActivityPhase::Idle,
                    None,
                );
                Err(Error::Cancelled)
            }
            Err(err) => {
                let message = err.to_string();
                io.emit(AssistantStreamEvent::Error(message.clone()));
                io.publish(
                    <D::Actor as StudioActor>::ASSISTANT,
                    ActivityPhase::Error { message },
                    None,
                );
                Err(err)
            }
        }
    }

    async fn chat_turn_inner<D: StudioDomain>(
        &mut self,
        domain: &D,
        session_id: &SessionId,
        config: &LlmConfig,
        user_prompt: &str,
        io: TurnIo<'_, D::Actor>,
    ) -> Result<LlmChatResponse> {
        let profile = domain.profile();
        let turn_started = Instant::now();
        if io.cancelled() {
            return Err(Error::Cancelled);
        }
        io.status(profile.labels.thinking);
        io.publish(
            <D::Actor as StudioActor>::ASSISTANT,
            ActivityPhase::Thinking {
                step: profile.labels.thinking.to_owned(),
                elapsed_s: 0,
            },
            None,
        );

        let client = ChatClient::new(config)?;

        refresh_pinned_facts(domain, session_id, &mut self.memory.pinned);
        let budget = self.context_usage(profile, config);
        if budget.used_tokens.saturating_mul(100)
            >= budget
                .limit_tokens
                .saturating_mul(COMPACTION_TRIGGER_PERCENT)
        {
            let report = self.compact_now(profile, config).await;
            if !report.skipped {
                io.emit(AssistantStreamEvent::ContextCompacted {
                    before_tokens: report.before_tokens,
                    after_tokens: report.after_tokens,
                    turns_folded: report.turns_folded,
                });
            }
        }

        let blackboard = build_blackboard_context(domain, session_id);
        let (tools, allowed, allow_delegate, directive) =
            match classify_turn_intent(user_prompt, &profile.lexicon) {
                TurnIntent::ConsultOnly => {
                    (Vec::new(), Vec::new(), false, profile.consult_directive)
                }
                TurnIntent::AnalyzeReadOnly => {
                    let scope: Vec<&'static str> = profile
                        .read_only_capabilities
                        .iter()
                        .copied()
                        .filter(|cap| !profile.is_gated(cap))
                        .filter(|cap| !profile.is_camera_blocked(cap, config.allow_camera_control))
                        .collect();
                    let tools = project_capabilities_to_openai_tools(
                        domain.host(),
                        profile,
                        session_id,
                        &scope,
                        false,
                    )?;
                    (tools, scope, false, profile.analyze_directive)
                }
                TurnIntent::ExecuteWrite => {
                    let mut direct: Vec<&'static str> = Vec::with_capacity(MAX_DIRECT_TOOLS);
                    for cap in domain.select_direct_tools(user_prompt) {
                        if direct.len() < MAX_DIRECT_TOOLS
                            && !profile.is_gated(cap)
                            && !profile.is_camera_blocked(cap, config.allow_camera_control)
                            && !direct.contains(&cap)
                        {
                            direct.push(cap);
                        }
                    }
                    let mut tools = project_capabilities_to_openai_tools(
                        domain.host(),
                        profile,
                        session_id,
                        &direct,
                        false,
                    )?;
                    let delegate = !profile.workers.is_empty();
                    if delegate {
                        tools.push(delegate_worker_tool_schema(profile));
                    }
                    (tools, write_scope(profile, config), delegate, "")
                }
            };

        let system = format!(
            "{}{directive}\n\n[SessionMemory]\n{}\n\n[Blackboard]\n{blackboard}",
            profile.skill_prompt,
            self.memory.render_compact(profile)
        );
        let mut messages = Vec::with_capacity(self.turns.len() + 2);
        messages.push(json!({ "role": "system", "content": system }));
        append_turns_to_messages(&self.turns, &mut messages);
        messages.push(json!({ "role": "user", "content": user_prompt }));

        let labels = DomainLabels { domain };
        let mut budget = TurnBudget {
            remaining: SHARED_TURN_TOOL_BUDGET,
            calls_made: Vec::new(),
        };
        let mut last_usage: Option<LlmUsage> = None;
        let mut nudged = false;

        for round in 0..=config.max_tool_rounds {
            if io.cancelled() {
                return Err(Error::Cancelled);
            }
            if round > 0 {
                io.status(profile.labels.reviewing);
                io.publish(
                    <D::Actor as StudioActor>::ASSISTANT,
                    ActivityPhase::Thinking {
                        step: profile.labels.reviewing.to_owned(),
                        elapsed_s: turn_started.elapsed().as_secs(),
                    },
                    None,
                );
            }

            let opts = RoundOptions {
                cancel: io.cancel,
                events: io.events,
                emit_token_deltas: true,
                labels: &labels,
            };
            let completion = client.complete(config, &messages, &tools, opts).await?;
            if let Some(usage) = completion.usage {
                last_usage = Some(usage);
                self.record_usage(usage);
            }
            let Some(choice) = completion.choices.into_iter().next() else {
                return Err(Error::Llm("LLM response contained no choices".to_owned()));
            };

            let calls = choice.message.tool_calls.unwrap_or_default();
            if calls.is_empty() {
                let reply = choice.message.content.unwrap_or_default();
                if !nudged
                    && round == 0
                    && round < config.max_tool_rounds
                    && let Some(nudge) = domain.nudge_after_reply(user_prompt, &reply)
                {
                    nudged = true;
                    messages.push(json!({ "role": "assistant", "content": reply }));
                    messages.push(json!({ "role": "user", "content": nudge }));
                    continue;
                }
                refresh_pinned_facts(domain, session_id, &mut self.memory.pinned);
                self.push_turn("user", user_prompt);
                self.push_turn("assistant", reply.clone());
                let revision = domain.revision().await;
                let rev = domain.revision_tag().await;
                io.publish(
                    <D::Actor as StudioActor>::ASSISTANT,
                    ActivityPhase::Responded {
                        rev,
                        actions: budget.calls_made.len(),
                        elapsed_ms: elapsed_ms(turn_started),
                    },
                    None,
                );
                io.emit(AssistantStreamEvent::AssistantReply {
                    reply: reply.clone(),
                    rounds: round + 1,
                });
                return Ok(LlmChatResponse {
                    reply,
                    tool_calls_made: budget.calls_made,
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

            let mut aborted: Option<String> = None;
            for (call_id, call) in normalized {
                if io.cancelled() {
                    return Err(Error::Cancelled);
                }
                if let Some(reason) = &aborted {
                    let content = json!({ "aborted": true, "reason": reason }).to_string();
                    messages.push(tool_message(&call_id, content));
                    continue;
                }
                if budget.remaining == 0 {
                    messages.push(tool_message(
                        &call_id,
                        error_json(&format!(
                            "shared turn tool budget ({SHARED_TURN_TOOL_BUDGET}) exhausted"
                        )),
                    ));
                    aborted = Some("shared turn tool budget exhausted".to_owned());
                    continue;
                }

                if call.function.name == DELEGATE_WORKER_TOOL {
                    let (content, abort) = self
                        .handle_delegate_call(
                            domain,
                            session_id,
                            config,
                            &client,
                            &call,
                            allow_delegate,
                            &mut budget,
                            io,
                        )
                        .await?;
                    messages.push(tool_message(&call_id, content));
                    aborted = abort;
                    continue;
                }

                budget.remaining = budget.remaining.saturating_sub(1);
                let outcome = dispatch_direct_tool(
                    domain,
                    &mut self.memory.pinned,
                    DirectCall {
                        session_id,
                        allowed: &allowed,
                        actor: <D::Actor as StudioActor>::ASSISTANT,
                        openai_name: &call.function.name,
                        raw_args: &call.function.arguments,
                    },
                    io,
                )
                .await;
                budget.calls_made.push(outcome.label);
                messages.push(tool_message(&call_id, outcome.output));
                if !outcome.ok {
                    aborted = Some(format!("tool `{}` failed", call.function.name));
                } else if outcome.dry_run {
                    aborted = Some(format!(
                        "tool `{}` ran with dry_run=true; stopping downstream chain",
                        call.function.name
                    ));
                }
            }
        }

        Err(Error::Llm(format!(
            "exceeded max_tool_rounds ({})",
            config.max_tool_rounds
        )))
    }

    /// Validates and runs one `delegate_worker` call.
    ///
    /// Returns the tool message content and an optional chain-abort reason.
    #[allow(clippy::too_many_arguments)]
    async fn handle_delegate_call<D: StudioDomain>(
        &mut self,
        domain: &D,
        session_id: &SessionId,
        config: &LlmConfig,
        client: &ChatClient,
        call: &ToolCall,
        allow_delegate: bool,
        budget: &mut TurnBudget,
        io: TurnIo<'_, D::Actor>,
    ) -> Result<(String, Option<String>)> {
        if !allow_delegate {
            let msg = "worker delegation is disabled for this turn".to_owned();
            return Ok((error_json(&msg), Some(msg)));
        }
        let args = match parse_tool_arguments(&call.function.arguments) {
            Ok(args) => args,
            Err(err) => return Ok((error_json(&err), Some(err.to_string()))),
        };
        let worker_name = args.get("worker").and_then(Value::as_str).unwrap_or("");
        let task = args
            .get("task")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let profile = domain.profile();
        let Some(worker) = profile.worker(worker_name) else {
            let expected: Vec<&str> = profile.workers.iter().map(|w| w.name).collect();
            return Ok((
                error_json(&format!(
                    "unsupported worker `{worker_name}`; expected one of: {}",
                    expected.join(", ")
                )),
                Some("invalid worker kind".to_owned()),
            ));
        };
        if task.is_empty() {
            return Ok((
                error_json(&"missing non-empty `task` for `delegate_worker`"),
                Some("empty worker task".to_owned()),
            ));
        }

        match self
            .run_delegated_worker(domain, session_id, config, client, worker, task, budget, io)
            .await
        {
            Ok((ok, summary)) => {
                budget
                    .calls_made
                    .push(format!("{DELEGATE_WORKER_TOOL}:{}", worker.name));
                let content =
                    json!({ "worker": worker.name, "ok": ok, "summary": summary }).to_string();
                let abort = (!ok).then(|| format!("worker `{}` reported failure", worker.name));
                Ok((content, abort))
            }
            Err(Error::Cancelled) => Err(Error::Cancelled),
            Err(err) => {
                let reason = err.to_string();
                let content =
                    json!({ "worker": worker.name, "ok": false, "error": reason }).to_string();
                Ok((content, Some(reason)))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_delegated_worker<D: StudioDomain>(
        &mut self,
        domain: &D,
        parent: &SessionId,
        config: &LlmConfig,
        client: &ChatClient,
        worker: &WorkerSpec,
        task: &str,
        budget: &mut TurnBudget,
        io: TurnIo<'_, D::Actor>,
    ) -> Result<(bool, String)> {
        let profile = domain.profile();
        let actor = domain.worker_actor(worker.name);
        let finish = |ok: bool, summary: String| {
            io.emit(AssistantStreamEvent::WorkerFinished {
                worker: worker.name.to_owned(),
                ok,
                summary,
            });
        };

        io.status(profile.labels.delegating);
        io.emit(AssistantStreamEvent::WorkerStarted {
            worker: worker.name.to_owned(),
            task: truncate_preview(task, MAX_STREAM_PREVIEW_CHARS),
        });
        io.publish(
            actor,
            ActivityPhase::Thinking {
                step: truncate_preview(task, 120),
                elapsed_s: 0,
            },
            None,
        );

        let scope = worker_scope(profile, config, worker);
        let child = match domain.host().delegate_tool_session(
            parent,
            &scope,
            Some(DEFAULT_WORKER_SESSION_TTL_SECS),
        ) {
            Ok((child, _tier, _token)) => child,
            Err(err) => {
                let summary = truncate_preview(&err.to_string(), MAX_STREAM_PREVIEW_CHARS);
                io.publish(
                    actor,
                    ActivityPhase::Error {
                        message: summary.clone(),
                    },
                    None,
                );
                finish(false, summary);
                return Err(err);
            }
        };
        domain
            .host()
            .set_session_revision(&child, domain.revision_tag().await);

        let result = self
            .run_worker_loop(
                domain,
                WorkerRun {
                    session_id: &child,
                    actor,
                    scope: &scope,
                    task,
                },
                config,
                client,
                budget,
                io,
            )
            .await;

        // Always close the attenuated child session, whatever the outcome.
        let _ = domain.host().close_session(&child);

        match result {
            Ok((ok, summary)) => {
                let phase = if ok {
                    ActivityPhase::Idle
                } else {
                    ActivityPhase::Error {
                        message: truncate_preview(&summary, MAX_STREAM_PREVIEW_CHARS),
                    }
                };
                io.publish(actor, phase, None);
                finish(ok, truncate_preview(&summary, MAX_STREAM_PREVIEW_CHARS));
                Ok((ok, summary))
            }
            Err(Error::Cancelled) => {
                io.publish(actor, ActivityPhase::Idle, None);
                finish(false, "cancelled".to_owned());
                Err(Error::Cancelled)
            }
            Err(err) => {
                let summary = truncate_preview(&err.to_string(), MAX_STREAM_PREVIEW_CHARS);
                io.publish(
                    actor,
                    ActivityPhase::Error {
                        message: summary.clone(),
                    },
                    None,
                );
                finish(false, summary);
                Err(err)
            }
        }
    }

    async fn run_worker_loop<D: StudioDomain>(
        &mut self,
        domain: &D,
        run: WorkerRun<'_, D::Actor>,
        config: &LlmConfig,
        client: &ChatClient,
        budget: &mut TurnBudget,
        io: TurnIo<'_, D::Actor>,
    ) -> Result<(bool, String)> {
        let profile = domain.profile();
        let tools = project_capabilities_to_openai_tools(
            domain.host(),
            profile,
            run.session_id,
            run.scope,
            false,
        )?;
        let blackboard = build_blackboard_context(domain, run.session_id);
        let mut messages = vec![
            json!({
                "role": "system",
                "content": format!(
                    "{}\n\n[PinnedFacts]\n{}\n\n[Blackboard]\n{blackboard}",
                    profile.worker_prompt,
                    self.memory.render_compact(profile)
                ),
            }),
            json!({ "role": "user", "content": run.task }),
        ];
        let labels = DomainLabels { domain };

        for round in 0..=WORKER_MAX_ROUNDS {
            if io.cancelled() {
                return Err(Error::Cancelled);
            }
            if round > 0 {
                io.status(profile.labels.reviewing_worker);
                io.publish(
                    run.actor,
                    ActivityPhase::Thinking {
                        step: profile.labels.reviewing_worker.to_owned(),
                        elapsed_s: 0,
                    },
                    None,
                );
            }

            let opts = RoundOptions {
                cancel: io.cancel,
                events: io.events,
                emit_token_deltas: false,
                labels: &labels,
            };
            let completion = client.complete(config, &messages, &tools, opts).await?;
            let Some(choice) = completion.choices.into_iter().next() else {
                return Ok((false, "worker received no LLM choices".to_owned()));
            };
            let calls = choice.message.tool_calls.unwrap_or_default();
            if calls.is_empty() {
                refresh_pinned_facts(domain, run.session_id, &mut self.memory.pinned);
                return Ok((true, choice.message.content.unwrap_or_default()));
            }
            if round == WORKER_MAX_ROUNDS {
                break;
            }

            let (normalized, assistant_msg) =
                normalize_tool_calls(choice.message.content, calls, round);
            messages.push(assistant_msg);

            let mut aborted: Option<String> = None;
            for (call_id, call) in normalized {
                if io.cancelled() {
                    return Err(Error::Cancelled);
                }
                if let Some(reason) = &aborted {
                    let content = json!({ "aborted": true, "reason": reason }).to_string();
                    messages.push(tool_message(&call_id, content));
                    continue;
                }
                if budget.remaining == 0 {
                    return Ok((
                        false,
                        format!("shared turn tool budget ({SHARED_TURN_TOOL_BUDGET}) exhausted"),
                    ));
                }
                budget.remaining = budget.remaining.saturating_sub(1);
                let outcome = dispatch_direct_tool(
                    domain,
                    &mut self.memory.pinned,
                    DirectCall {
                        session_id: run.session_id,
                        allowed: run.scope,
                        actor: run.actor,
                        openai_name: &call.function.name,
                        raw_args: &call.function.arguments,
                    },
                    io,
                )
                .await;
                budget.calls_made.push(outcome.label);
                messages.push(tool_message(&call_id, outcome.output));
                if !outcome.ok {
                    aborted = Some(format!("worker tool `{}` failed", call.function.name));
                } else if outcome.dry_run {
                    aborted = Some(format!(
                        "worker tool `{}` ran with dry_run=true; stopping downstream chain",
                        call.function.name
                    ));
                }
            }
        }

        Ok((
            false,
            format!("worker exceeded max rounds ({WORKER_MAX_ROUNDS})"),
        ))
    }
}

/// One delegated worker run.
struct WorkerRun<'a, A> {
    session_id: &'a SessionId,
    actor: A,
    scope: &'a [&'static str],
    task: &'a str,
}

/// Asks the LLM (no tools) to fold `folded` turns into narrative memory.
async fn llm_narrative_summary(
    config: &LlmConfig,
    existing: &NarrativeMemory,
    folded: &[PersistedTurn],
) -> Result<NarrativeMemory> {
    let client = ChatClient::with_timeout(config, std::time::Duration::from_secs(15))?;
    let mut transcript = String::new();
    for turn in folded {
        transcript.push_str(&turn.role);
        transcript.push_str(": ");
        transcript.push_str(&truncate_preview(&turn.content, 300));
        transcript.push('\n');
    }
    let existing_json = serde_json::to_string(existing).unwrap_or_else(|_| "{}".to_owned());
    let messages = [
        json!({
            "role": "system",
            "content": "Fold the conversation turns into a compact JSON object with exact keys: {\"goal\": string, \"constraints\": [string], \"decisions\": [string]}. Preserve exact dimensions, material names, and identifiers. Return JSON only."
        }),
        json!({
            "role": "user",
            "content": format!("Existing memory:\n{existing_json}\n\nTurns to fold:\n{transcript}")
        }),
    ];
    let cancel = AtomicBool::new(false);
    let mut summary_config = config.clone();
    summary_config.temperature = 0.0;
    let completion = client
        .complete(
            &summary_config,
            &messages,
            &[],
            RoundOptions {
                cancel: &cancel,
                events: None,
                emit_token_deltas: false,
                labels: &crate::llm::DefaultStatusLabels,
            },
        )
        .await?;
    let content = completion
        .choices
        .into_iter()
        .next()
        .and_then(|c| c.message.content)
        .ok_or_else(|| Error::Llm("empty compaction summary".to_owned()))?;
    let trimmed = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    serde_json::from_str::<NarrativeMemory>(trimmed)
        .map_err(|err| Error::Llm(format!("invalid narrative JSON: {err}")))
}
