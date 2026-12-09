//! Session memory, token estimation, and context compaction.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::harness::domain::AssistantProfile;
use crate::llm::truncate_preview;

/// Context utilization percentage at which a turn compacts automatically.
pub const COMPACTION_TRIGGER_PERCENT: usize = 80;

/// Target context utilization percentage after compaction.
pub const COMPACTION_TARGET_PERCENT: usize = 55;

/// Older turns longer than this many bytes are pruned first.
const PRUNE_THRESHOLD_BYTES: usize = 600;

/// Deterministic facts synchronized from host state and tool results.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
pub struct PinnedFacts {
    /// Latest authoritative revision tag.
    pub revision_tag: String,
    /// Studio-defined facts (active body, level, selection, material, ...).
    pub slots: BTreeMap<String, String>,
    /// Workspace paths exported or generated in this session.
    pub exported_paths: Vec<String>,
    /// Artifact ids produced in this session.
    pub artifact_ids: Vec<String>,
}

impl PinnedFacts {
    /// Sets a slot; an empty or whitespace-only value is ignored.
    pub fn set_slot(&mut self, key: &str, value: impl Into<String>) {
        let value = value.into();
        if !value.trim().is_empty() {
            self.slots.insert(key.to_owned(), value);
        }
    }

    /// Returns a slot value.
    #[must_use]
    pub fn slot(&self, key: &str) -> Option<&str> {
        self.slots.get(key).map(String::as_str)
    }

    fn push_artifact(&mut self, id: &str) {
        if !id.trim().is_empty() && !self.artifact_ids.iter().any(|a| a == id) {
            self.artifact_ids.push(id.to_owned());
        }
    }

    /// Records the generic facts of a tool result: revision, output `path`,
    /// and artifact ids (`artifact_id`, `*_artifact_id`, and job artifacts).
    pub fn record_tool_output(
        &mut self,
        result: Option<&Value>,
        revision: Option<&str>,
        artifact_ids: &[String],
    ) {
        if let Some(rev) = revision {
            self.revision_tag = rev.to_owned();
        }
        for id in artifact_ids {
            self.push_artifact(id);
        }
        let Some(val) = result else {
            return;
        };
        if let Some(rev) = val
            .get("revision_tag")
            .or_else(|| val.get("revision"))
            .and_then(Value::as_str)
        {
            self.revision_tag = rev.to_owned();
        }
        if let Some(path) = val
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.trim().is_empty())
        {
            if !self.exported_paths.iter().any(|p| p == path) {
                self.exported_paths.push(path.to_owned());
            }
        }
        if let Some(obj) = val.as_object() {
            for (key, value) in obj {
                if key == "artifact_id" || key.ends_with("_artifact_id") {
                    if let Some(id) = value.as_str() {
                        self.push_artifact(id);
                    }
                }
            }
        }
    }
}

/// Narrative summary of session intent, constraints, and decisions.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
pub struct NarrativeMemory {
    /// High-level objective.
    pub goal: String,
    /// Persistent constraints (dimensions, materials, codes, tolerances).
    pub constraints: Vec<String>,
    /// Completed decisions and outcomes.
    pub decisions: Vec<String>,
}

/// Pinned facts plus narrative memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMemory {
    /// Deterministic facts.
    pub pinned: PinnedFacts,
    /// Narrative folded from compacted turns.
    pub narrative: NarrativeMemory,
}

impl SessionMemory {
    /// Renders memory as compact text for system-prompt injection.
    #[must_use]
    pub fn render_compact(&self, profile: &AssistantProfile) -> String {
        let rev = if self.pinned.revision_tag.is_empty() {
            profile.default_revision_tag
        } else {
            &self.pinned.revision_tag
        };
        let mut head = format!("PinnedFacts: rev={rev}");
        for slot in profile.pinned_slots {
            let value = self.pinned.slot(slot.key).unwrap_or(slot.fallback);
            head.push_str(&format!(", {}={value}", slot.key));
        }
        let mut lines = vec![head];
        if !self.pinned.exported_paths.is_empty() {
            lines.push(format!("Paths: {}", self.pinned.exported_paths.join(", ")));
        }
        if !self.pinned.artifact_ids.is_empty() {
            lines.push(format!(
                "Artifacts: {}",
                self.pinned.artifact_ids.join(", ")
            ));
        }
        if !self.narrative.goal.trim().is_empty() {
            lines.push(format!("Goal: {}", self.narrative.goal.trim()));
        }
        if !self.narrative.constraints.is_empty() {
            lines.push(format!(
                "Constraints: {}",
                self.narrative.constraints.join(" | ")
            ));
        }
        if !self.narrative.decisions.is_empty() {
            lines.push(format!(
                "Decisions: {}",
                self.narrative.decisions.join(" | ")
            ));
        }
        lines.join("\n")
    }
}

/// One retained chat turn.
///
/// Tool payloads are stored as JSON strings so the whole session archive
/// derives `rkyv` serialization with `bytecheck` validation.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
pub struct PersistedTurn {
    /// Message role (`"user"`, `"assistant"`, or `"tool"`).
    pub role: String,
    /// Message text.
    pub content: String,
    /// Assistant tool calls as a JSON array string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls_json: Option<String>,
    /// Tool result metadata as a JSON object string with a `tool_call_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_results_json: Option<String>,
}

impl PersistedTurn {
    /// Builds a plain text turn.
    #[must_use]
    pub fn text(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            tool_calls_json: None,
            tool_results_json: None,
        }
    }
}

/// Context-window utilization of a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBudgetStatus {
    /// Estimated or provider-reported tokens in use.
    pub used_tokens: usize,
    /// Configured context limit.
    pub limit_tokens: usize,
    /// `used_tokens * 100 / limit_tokens`.
    pub percent: usize,
    /// Compactions performed in this session.
    pub compacted_count: u32,
}

/// Outcome of one compaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    /// Estimated tokens before compaction.
    pub before_tokens: usize,
    /// Estimated tokens after compaction.
    pub after_tokens: usize,
    /// Turns folded into narrative memory.
    pub turns_folded: usize,
    /// `true` when nothing needed compacting.
    pub skipped: bool,
}

/// Estimates tokens with the calibrated character-class formula
/// `ceil(ascii_letters / 3.5 + digits_or_punct / 1.8 + non_ascii_bytes / 1.5)`.
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    let mut letters = 0_usize;
    let mut digits_or_punct = 0_usize;
    let mut non_ascii_bytes = 0_usize;
    for ch in text.chars() {
        if ch.is_ascii_digit() || ch.is_ascii_punctuation() {
            digits_or_punct += 1;
        } else if ch.is_ascii() {
            letters += 1;
        } else {
            non_ascii_bytes += ch.len_utf8();
        }
    }
    let raw = letters as f64 / 3.5 + digits_or_punct as f64 / 1.8 + non_ascii_bytes as f64 / 1.5;
    raw.ceil() as usize
}

pub(crate) fn estimate_turn_tokens(turn: &PersistedTurn) -> usize {
    4_usize
        .saturating_add(estimate_tokens(&turn.content))
        .saturating_add(turn.tool_calls_json.as_deref().map_or(0, estimate_tokens))
        .saturating_add(turn.tool_results_json.as_deref().map_or(0, estimate_tokens))
}

fn base_tokens(profile: &AssistantProfile, memory: &SessionMemory) -> usize {
    profile
        .fixed_overhead_tokens
        .saturating_add(estimate_tokens(profile.skill_prompt))
        .saturating_add(estimate_tokens(&memory.render_compact(profile)))
}

/// Estimates the tokens of the system prompt, memory, and retained turns.
#[must_use]
pub fn estimate_session_tokens(
    profile: &AssistantProfile,
    memory: &SessionMemory,
    turns: &[PersistedTurn],
) -> usize {
    turns
        .iter()
        .fold(base_tokens(profile, memory), |acc, turn| {
            acc.saturating_add(estimate_turn_tokens(turn))
        })
}

/// Folds `folded` turns into `existing` narrative with a fixed local summary.
#[must_use]
pub fn fold_turns_deterministically(
    existing: &NarrativeMemory,
    folded: &[PersistedTurn],
) -> NarrativeMemory {
    let mut goal = existing.goal.clone();
    let mut constraints: BTreeSet<String> = existing.constraints.iter().cloned().collect();
    let mut decisions = existing.decisions.clone();
    for turn in folded {
        let preview = truncate_preview(turn.content.trim(), 96);
        if preview.is_empty() {
            continue;
        }
        if turn.role == "user" {
            if goal.is_empty() {
                goal = preview;
            } else if constraints.len() < 4 {
                constraints.insert(preview);
            }
        } else if turn.role == "assistant" && decisions.len() < 4 {
            decisions.push(preview);
        }
    }
    NarrativeMemory {
        goal,
        constraints: constraints.into_iter().collect(),
        decisions,
    }
}

/// Mutable compaction state borrowed from a harness.
pub(crate) struct CompactionTarget<'a> {
    pub(crate) profile: &'a AssistantProfile,
    pub(crate) memory: &'a mut SessionMemory,
    pub(crate) turns: &'a mut Vec<PersistedTurn>,
    pub(crate) last_prompt_tokens: &'a mut Option<usize>,
    pub(crate) compacted_count: &'a mut u32,
}

/// Result of the prune phase.
pub(crate) enum PrunePlan {
    /// Compaction finished (or was skipped) during pruning.
    Done(CompactionReport),
    /// The first `fold_len` turns must be folded into narrative memory.
    Fold {
        fold_len: usize,
        before_tokens: usize,
        target_tokens: usize,
    },
}

impl CompactionTarget<'_> {
    fn estimate(&self) -> usize {
        estimate_session_tokens(self.profile, &*self.memory, self.turns.as_slice())
    }

    fn mark_compacted(&mut self) {
        *self.last_prompt_tokens = None;
        *self.compacted_count = self.compacted_count.saturating_add(1);
    }

    /// Phase 1: prune tool payloads and long prose in older turns, then plan the fold.
    pub(crate) fn prune(&mut self, limit_tokens: usize) -> PrunePlan {
        let local_before = self.estimate();
        let before_tokens = self
            .last_prompt_tokens
            .map_or(local_before, |reported| local_before.max(reported));
        let target_tokens = limit_tokens
            .max(1)
            .saturating_mul(COMPACTION_TARGET_PERCENT)
            / 100;

        if self.turns.is_empty() {
            return PrunePlan::Done(CompactionReport {
                before_tokens,
                after_tokens: before_tokens,
                turns_folded: 0,
                skipped: true,
            });
        }

        let mut pruned_any = false;
        let prune_limit = self.turns.len().saturating_sub(2);
        for turn in self.turns.iter_mut().take(prune_limit) {
            if turn.tool_calls_json.take().is_some() {
                pruned_any = true;
            }
            if turn.tool_results_json.take().is_some() {
                pruned_any = true;
            }
            if turn.content.len() > PRUNE_THRESHOLD_BYTES {
                turn.content = format!("{} [pruned]", truncate_preview(&turn.content, 240));
                pruned_any = true;
            }
        }

        let after_prune = self.estimate();
        if pruned_any && after_prune <= target_tokens {
            self.mark_compacted();
            return PrunePlan::Done(CompactionReport {
                before_tokens,
                after_tokens: after_prune,
                turns_folded: 0,
                skipped: false,
            });
        }

        let len = self.turns.len();
        let mut keep = if len > 4 {
            4
        } else if len > 2 {
            2
        } else {
            0
        };
        if keep == 4 {
            let tail: usize = self.turns[len - 4..].iter().map(estimate_turn_tokens).sum();
            if base_tokens(self.profile, &*self.memory).saturating_add(tail) > target_tokens {
                keep = 2;
            }
        }
        let fold_len = len.saturating_sub(keep);
        if fold_len == 0 && !pruned_any {
            return PrunePlan::Done(CompactionReport {
                before_tokens,
                after_tokens: before_tokens,
                turns_folded: 0,
                skipped: true,
            });
        }
        PrunePlan::Fold {
            fold_len,
            before_tokens,
            target_tokens,
        }
    }

    /// Phase 3: after folding, shrink the tail until the target is met.
    pub(crate) fn finish(
        &mut self,
        narrative: Option<NarrativeMemory>,
        fold_len: usize,
        before_tokens: usize,
        target_tokens: usize,
    ) -> CompactionReport {
        if let Some(narrative) = narrative {
            self.memory.narrative = narrative;
        }
        let fold_len = fold_len.min(self.turns.len());
        self.turns.drain(..fold_len);

        if self.estimate() > target_tokens && self.turns.len() > 2 {
            let extra = self.turns.len() - 2;
            self.turns.drain(..extra);
        }
        if self.estimate() > target_tokens {
            for turn in self.turns.iter_mut() {
                turn.tool_calls_json = None;
                turn.tool_results_json = None;
                if turn.content.len() > 200 {
                    turn.content = format!("{} [compacted]", truncate_preview(&turn.content, 120));
                }
            }
        }
        while self.estimate() > target_tokens && self.memory.narrative.decisions.len() > 1 {
            self.memory.narrative.decisions.pop();
        }
        if self.estimate() > target_tokens {
            self.turns.clear();
        }

        self.mark_compacted();
        CompactionReport {
            before_tokens,
            after_tokens: self.estimate(),
            turns_folded: fold_len,
            skipped: false,
        }
    }

    /// Runs all phases with the deterministic fold.
    pub(crate) fn compact_deterministic(&mut self, limit_tokens: usize) -> CompactionReport {
        match self.prune(limit_tokens) {
            PrunePlan::Done(report) => report,
            PrunePlan::Fold {
                fold_len,
                before_tokens,
                target_tokens,
            } => {
                let narrative = (fold_len > 0).then(|| {
                    fold_turns_deterministically(&self.memory.narrative, &self.turns[..fold_len])
                });
                self.finish(narrative, fold_len, before_tokens, target_tokens)
            }
        }
    }
}
