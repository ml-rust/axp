//! The trait and static profile a studio supplies to drive the shared harness.

use std::collections::BTreeMap;
use std::future::Future;

use serde_json::Value;

use crate::activity::StudioActor;
use crate::harness::intent::IntentLexicon;
use crate::harness::memory::PinnedFacts;
use crate::host::StudioHost;

/// A delegated specialist worker: its name, purpose, and capability allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerSpec {
    /// Wire name used in `delegate_worker` calls (for example `"modeler"`).
    pub name: &'static str,
    /// Capabilities granted to the worker's child session.
    pub capabilities: &'static [&'static str],
}

/// A pinned-fact slot rendered into session memory, with its fallback text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedSlot {
    /// Slot key in [`PinnedFacts::slots`] (for example `"body"`).
    pub key: &'static str,
    /// Text rendered when the slot is unset (for example `"none"`).
    pub fallback: &'static str,
}

/// How the harness folds old turns into narrative memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompactionMode {
    /// Fold turns with a fixed local summary. Sends nothing to the LLM.
    #[default]
    Deterministic,
    /// Ask the LLM (no tools) for a JSON summary; use the local summary on failure.
    LlmSummary,
}

/// Status texts shown by the harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarnessLabels {
    /// Shown when a turn starts.
    pub thinking: &'static str,
    /// Shown before each follow-up round.
    pub reviewing: &'static str,
    /// Shown before each follow-up worker round.
    pub reviewing_worker: &'static str,
    /// Shown when the assistant delegates to a worker.
    pub delegating: &'static str,
    /// Shown while the model streams reasoning tokens.
    pub reasoning: &'static str,
    /// Shown while the model streams reply text.
    pub writing_reply: &'static str,
}

impl HarnessLabels {
    /// Generic English labels.
    pub const DEFAULT: Self = Self {
        thinking: "Thinking...",
        reviewing: "Reviewing results...",
        reviewing_worker: "Reviewing worker results...",
        delegating: "Delegating task...",
        reasoning: "Thinking through the design...",
        writing_reply: "Writing reply...",
    };
}

impl Default for HarnessLabels {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Static description of a studio's assistant: prompts, capabilities, workers,
/// intent vocabulary, memory layout, and persistence format.
#[derive(Debug, Clone, Copy)]
pub struct AssistantProfile {
    /// Capability namespace used for discovery (for example `"calibr"`).
    pub namespace: &'static str,
    /// Every registered capability name, dotted.
    pub capability_names: &'static [&'static str],
    /// Capabilities that need human approval and are never offered to the LLM.
    /// Names ending in `.reset` are always treated as gated.
    pub approval_gated_capabilities: &'static [&'static str],
    /// Camera-control capability gated by [`crate::LlmConfig::allow_camera_control`].
    pub camera_capability: Option<&'static str>,
    /// Non-mutating capabilities offered for read-only analysis turns.
    pub read_only_capabilities: &'static [&'static str],
    /// Delegated specialist workers.
    pub workers: &'static [WorkerSpec],
    /// Assistant system prompt for typed-tool turns.
    pub skill_prompt: &'static str,
    /// System prompt for delegated workers.
    pub worker_prompt: &'static str,
    /// System prompt for the meta-tool loop.
    pub meta_tool_prompt: &'static str,
    /// Description of the `delegate_worker` tool shown to the LLM.
    pub delegate_description: &'static str,
    /// Directive appended for consult-only turns.
    pub consult_directive: &'static str,
    /// Directive appended for read-only analysis turns.
    pub analyze_directive: &'static str,
    /// State URIs pre-injected as the blackboard context.
    pub blackboard_uris: &'static [&'static str],
    /// State URIs read to refresh pinned facts.
    pub pinned_fact_uris: &'static [&'static str],
    /// Pinned-fact slots rendered into session memory, in order.
    pub pinned_slots: &'static [PinnedSlot],
    /// Revision tag rendered before any revision is known (for example `"rev-0"`).
    pub default_revision_tag: &'static str,
    /// Fixed token overhead for the base prompt and tool schemas.
    pub fixed_overhead_tokens: usize,
    /// 8-byte magic header for persisted sessions (for example `b"CALRSES2"`).
    pub session_magic: [u8; 8],
    /// How old turns are compacted.
    pub compaction: CompactionMode,
    /// Vocabulary for the deterministic turn-intent gate.
    pub lexicon: IntentLexicon,
    /// Status texts.
    pub labels: HarnessLabels,
}

impl AssistantProfile {
    /// Returns `true` when `capability` must never be offered to the LLM.
    #[must_use]
    pub fn is_gated(&self, capability: &str) -> bool {
        self.approval_gated_capabilities.contains(&capability) || capability.ends_with(".reset")
    }

    /// Returns `true` when `capability` is the camera capability and `allow_camera` is off.
    #[must_use]
    pub fn is_camera_blocked(&self, capability: &str, allow_camera: bool) -> bool {
        !allow_camera && self.camera_capability == Some(capability)
    }

    /// Looks up a worker by wire name, ignoring case and surrounding whitespace.
    #[must_use]
    pub fn worker(&self, name: &str) -> Option<&'static WorkerSpec> {
        let wanted = name.trim();
        let workers: &'static [WorkerSpec] = self.workers;
        workers.iter().find(|w| w.name.eq_ignore_ascii_case(wanted))
    }
}

/// Domain hooks a studio implements so the shared harness can drive its tools.
///
/// The studio keeps its command registry, providers, workflows, review rules,
/// and state URIs; this trait only exposes what the agent loop needs.
pub trait StudioDomain: Send + Sync {
    /// Actor type published on the studio's activity bus.
    type Actor: StudioActor;

    /// The in-process AXP host with the studio's providers registered.
    fn host(&self) -> &StudioHost;

    /// Static assistant profile.
    fn profile(&self) -> &AssistantProfile;

    /// Authoritative document revision counter.
    fn revision(&self) -> impl Future<Output = u64> + Send;

    /// Authoritative document revision tag (for example `"rev-4"`).
    fn revision_tag(&self) -> impl Future<Output = String> + Send;

    /// Publishes fresh state snapshots into the runtime's state store before reads.
    fn sync_state(&self) {}

    /// Actor used on the activity bus for the worker named `worker`.
    fn worker_actor(&self, worker: &str) -> Self::Actor;

    /// Picks the typed capabilities offered directly for a write turn.
    ///
    /// The harness drops gated and duplicate names and keeps at most seven.
    fn select_direct_tools(&self, prompt: &str) -> Vec<&'static str>;

    /// Status label shown while `capability` runs.
    fn tool_status_label(&self, capability: &str) -> &'static str {
        let _ = capability;
        "Running action..."
    }

    /// Status label shown when the model starts streaming a call to `tool_name`.
    fn streaming_tool_label(&self, tool_name: &str) -> &'static str {
        if tool_name.trim() == "delegate_worker" {
            self.profile().labels.delegating
        } else {
            "Preparing action..."
        }
    }

    /// Updates domain slots of `facts` from the state snapshots read at
    /// [`AssistantProfile::pinned_fact_uris`] (keyed by URI).
    fn refresh_pinned_facts(&self, facts: &mut PinnedFacts, snapshots: &BTreeMap<String, Value>) {
        let _ = (facts, snapshots);
    }

    /// Updates domain slots of `facts` from a successful tool result.
    fn record_tool_facts(&self, facts: &mut PinnedFacts, capability: &str, result: &Value) {
        let _ = (facts, capability, result);
    }

    /// Returns a corrective user message when a first-round text reply should
    /// have been a tool call (for example the model printed source instead of applying it).
    fn nudge_after_reply(&self, prompt: &str, reply: &str) -> Option<String> {
        let _ = (prompt, reply);
        None
    }
}
