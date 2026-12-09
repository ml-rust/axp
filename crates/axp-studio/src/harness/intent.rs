//! Deterministic turn-intent gate that decides which tools the LLM may see.

/// Turn intent classified before any tool schema is exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnIntent {
    /// Open-ended request or question: no tools, so the model consults first.
    ConsultOnly,
    /// Inspection or analysis question: read-only tools only.
    AnalyzeReadOnly,
    /// Explicit specs, an edit command, or a confirmation: write tools unlocked.
    ExecuteWrite,
}

/// Studio vocabulary for [`classify_turn_intent`].
///
/// Words are matched as whole lowercase tokens; phrases are matched as
/// consecutive tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentLexicon {
    /// Unit suffixes that make a number a specification (for example `"mm"`).
    pub units: &'static [&'static str],
    /// Words that request a mutation, export, or camera change.
    pub write_words: &'static [&'static str],
    /// Phrases that request a mutation.
    pub write_phrases: &'static [&'static [&'static str]],
    /// Words that request read-only analysis.
    pub analysis_words: &'static [&'static str],
    /// Phrases that request read-only analysis.
    pub analysis_phrases: &'static [&'static [&'static str]],
}

/// Words that confirm a proposal when they lead a non-question message.
const LEADING_CONFIRM_WORDS: &[&str] = &["yes", "yep", "ok", "okay", "sure", "ya"];

/// Messages that are a confirmation on their own.
const STANDALONE_CONFIRMATIONS: &[&str] = &[
    "yes", "yep", "ok", "okay", "sure", "go", "build", "proceed", "ya", "setuju", "teruskan",
];

/// Confirmation phrases.
const CONFIRM_PHRASES: &[&[&str]] = &[
    &["go", "ahead"],
    &["sounds", "good"],
    &["looks", "good"],
    &["build", "it"],
    &["do", "it"],
    &["make", "it"],
];

/// Confirmation words anywhere in the message.
const CONFIRM_WORDS: &[&str] = &["proceed", "confirm", "approve"];

/// Returns the user request when the UI prepends `[Active Context]...[User Request]`.
#[must_use]
pub fn extract_user_request(prompt: &str) -> &str {
    prompt
        .rsplit_once("[User Request]")
        .map_or_else(|| prompt.trim(), |(_, tail)| tail.trim())
}

fn has_numeric_spec(lower: &str, units: &[&str]) -> bool {
    let is_unit = |tok: &str| units.contains(&tok);
    let tokens: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '°' | '%' | '×' | '-')))
        .map(|s| s.trim_matches(|c: char| matches!(c, '.' | '-')))
        .filter(|s| !s.is_empty())
        .collect();

    for (idx, tok) in tokens.iter().enumerate() {
        if !tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let mut saw_dot = false;
        let mut split_at = 0;
        for (byte_idx, ch) in tok.char_indices() {
            if ch.is_ascii_digit() {
                split_at = byte_idx + ch.len_utf8();
            } else if ch == '.' && !saw_dot {
                saw_dot = true;
                split_at = byte_idx + ch.len_utf8();
            } else {
                break;
            }
        }
        let suffix = &tok[split_at..];
        if suffix.is_empty() {
            let next_is_unit = tokens
                .get(idx + 1)
                .is_some_and(|next: &&str| is_unit(next) || matches!(*next, "x" | "×"));
            if next_is_unit {
                return true;
            }
            continue;
        }
        if is_unit(suffix) {
            return true;
        }
        let dimension = suffix
            .strip_prefix('x')
            .or_else(|| suffix.strip_prefix('×'))
            .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()));
        if dimension {
            return true;
        }
    }
    false
}

/// Classifies `prompt` into a [`TurnIntent`] with `lexicon`.
///
/// A numeric value with a unit, a write word or phrase, or a confirmation
/// gives [`TurnIntent::ExecuteWrite`]. Otherwise an analysis word or phrase
/// gives [`TurnIntent::AnalyzeReadOnly`]. Anything else is
/// [`TurnIntent::ConsultOnly`].
#[must_use]
pub fn classify_turn_intent(prompt: &str, lexicon: &IntentLexicon) -> TurnIntent {
    let lower = extract_user_request(prompt).to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let has_word = |needles: &[&str]| needles.iter().any(|n| words.contains(n));
    let has_phrase = |phrases: &[&[&str]]| {
        phrases
            .iter()
            .any(|p| !p.is_empty() && words.windows(p.len()).any(|win| win == *p))
    };

    let is_question = lower.trim_end().ends_with('?');
    let standalone = lower.trim().trim_end_matches(['!', '.']);
    let leading_confirm = !is_question
        && words
            .first()
            .is_some_and(|w| LEADING_CONFIRM_WORDS.contains(w));
    let confirmation = has_phrase(CONFIRM_PHRASES)
        || has_word(CONFIRM_WORDS)
        || leading_confirm
        || STANDALONE_CONFIRMATIONS.contains(&standalone);
    let write = has_word(lexicon.write_words) || has_phrase(lexicon.write_phrases);

    if has_numeric_spec(&lower, lexicon.units) || write || confirmation {
        return TurnIntent::ExecuteWrite;
    }
    if has_word(lexicon.analysis_words) || has_phrase(lexicon.analysis_phrases) {
        return TurnIntent::AnalyzeReadOnly;
    }
    TurnIntent::ConsultOnly
}
