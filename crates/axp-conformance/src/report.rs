//! Case outcomes and the report that backs the conformance claim.

use serde::{Deserialize, Serialize};

/// The sentence a report may print only when the evidence supports it.
pub const CLAIM: &str = "AXP 1.0 conformant";

/// Result of one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The server did what the RFC requires.
    Passed,
    /// The server broke a rule, or answered in a way that the RFC or a schema refuses.
    Failed,
    /// The suite could not reach the behavior. `detail` says why.
    NotExercised,
}

/// Outcome of a single conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseResult {
    /// Unique case name inside its group.
    pub name: String,
    /// Area: `discovery`, `versions`, `profiles`, `strict`, `authorization`, `http`,
    /// `axp.core`, `axp.execution`, `axp.state` or `axp.artifact`.
    pub group: String,
    /// Stable profile that the case belongs to.
    pub profile: String,
    /// RFC section that the case checks.
    pub rfc: String,
    /// Outcome.
    pub status: Status,
    /// For a not exercised case: `true` when the claim needs this case to run.
    pub blocking: bool,
    /// Failure text, or the reason that the case did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Early exit of a case body.
#[derive(Debug)]
pub(crate) enum Stop {
    /// The server broke a rule.
    Fail(String),
    /// The case cannot run here.
    Skip { reason: String, blocking: bool },
}

impl Stop {
    /// A case that the claim needs, and that this run cannot reach.
    pub(crate) fn skip(reason: impl Into<String>) -> Self {
        Self::Skip {
            reason: reason.into(),
            blocking: true,
        }
    }

    /// A case that needs a feature that the RFC does not oblige a server to have.
    pub(crate) fn skip_optional(reason: impl Into<String>) -> Self {
        Self::Skip {
            reason: reason.into(),
            blocking: false,
        }
    }
}

impl From<String> for Stop {
    fn from(text: String) -> Self {
        Self::Fail(text)
    }
}

impl From<&str> for Stop {
    fn from(text: &str) -> Self {
        Self::Fail(text.to_owned())
    }
}

/// Aggregated report produced by [`crate::run_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteReport {
    /// Server base URL targeted by this run.
    pub target_url: String,
    /// Tier that the suite used for its sessions.
    pub sandbox_tier: String,
    /// Stable profiles that the caller selected, `axp.core` first.
    pub profiles_requested: Vec<String>,
    /// Stable profiles that the server offers, read from `session.open`.
    pub profiles_offered: Vec<String>,
    /// Profiles whose cases ran.
    pub profiles_run: Vec<String>,
    /// Profiles that the server offers and the run skipped.
    pub profiles_offered_not_run: Vec<String>,
    /// Profiles that the caller selected and the server does not offer.
    pub profiles_requested_not_offered: Vec<String>,
    /// Number of cases.
    pub total: usize,
    /// Number of passed cases.
    pub passed: usize,
    /// Number of failed cases.
    pub failed: usize,
    /// Number of cases that did not run.
    pub not_exercised: usize,
    /// Every case, in execution order.
    pub cases: Vec<CaseResult>,
    /// `true` when the evidence supports the claim [`CLAIM`].
    pub conformant: bool,
    /// What stops the claim. Empty when `conformant` is `true`.
    pub missing: Vec<String>,
}

/// Profile bookkeeping that the report needs.
pub(crate) struct ProfileSummary {
    pub requested: Vec<String>,
    pub offered: Vec<String>,
    pub run: Vec<String>,
}

impl SuiteReport {
    pub(crate) fn build(
        target_url: &str,
        sandbox_tier: &str,
        profiles: ProfileSummary,
        cases: Vec<CaseResult>,
    ) -> Self {
        let passed = cases.iter().filter(|c| c.status == Status::Passed).count();
        let failed = cases.iter().filter(|c| c.status == Status::Failed).count();
        let not_exercised = cases
            .iter()
            .filter(|c| c.status == Status::NotExercised)
            .count();
        let offered_not_run: Vec<String> = profiles
            .offered
            .iter()
            .filter(|p| !profiles.run.contains(p))
            .cloned()
            .collect();
        let requested_not_offered: Vec<String> = profiles
            .requested
            .iter()
            .filter(|p| !profiles.offered.contains(p))
            .cloned()
            .collect();

        let mut missing = Vec::new();
        if cases.is_empty() {
            missing.push("no case ran".to_owned());
        }
        if !profiles.run.iter().any(|p| p == axp_proto::PROFILE_CORE) {
            missing.push("axp.core did not run".to_owned());
        }
        for profile in &offered_not_run {
            missing.push(format!(
                "the server offers `{profile}` and the run skipped it (add it to --profiles)"
            ));
        }
        if failed > 0 {
            missing.push(format!("{failed} case(s) failed"));
        }
        for case in &cases {
            if case.status == Status::NotExercised && case.blocking {
                missing.push(format!(
                    "case `{}::{}` not exercised: {}",
                    case.group,
                    case.name,
                    case.detail.as_deref().unwrap_or("no reason given")
                ));
            }
        }

        Self {
            target_url: target_url.to_owned(),
            sandbox_tier: sandbox_tier.to_owned(),
            profiles_requested: profiles.requested,
            profiles_offered: profiles.offered,
            profiles_run: profiles.run,
            profiles_offered_not_run: offered_not_run,
            profiles_requested_not_offered: requested_not_offered,
            total: cases.len(),
            passed,
            failed,
            not_exercised,
            cases,
            conformant: missing.is_empty(),
            missing,
        }
    }

    /// Returns [`CLAIM`] when the evidence supports it.
    #[must_use]
    pub fn claim(&self) -> Option<&'static str> {
        self.conformant.then_some(CLAIM)
    }

    /// Plain-text report for a terminal.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "AXP 1.0.0 suite against {} (tier `{}`)\n",
            self.target_url, self.sandbox_tier
        ));
        out.push_str(&format!(
            "  passed {}, failed {}, not exercised {}, total {}\n",
            self.passed, self.failed, self.not_exercised, self.total
        ));
        out.push_str(&format!(
            "  profiles run: {}\n",
            list_or_none(&self.profiles_run)
        ));
        out.push_str(&format!(
            "  profiles offered by the server: {}\n",
            list_or_none(&self.profiles_offered)
        ));
        if !self.profiles_offered_not_run.is_empty() {
            out.push_str(&format!(
                "  offered and not run: {}\n",
                self.profiles_offered_not_run.join(", ")
            ));
        }
        if !self.profiles_requested_not_offered.is_empty() {
            out.push_str(&format!(
                "  requested and not offered: {}\n",
                self.profiles_requested_not_offered.join(", ")
            ));
        }
        for case in &self.cases {
            let detail = case.detail.as_deref().unwrap_or("");
            match case.status {
                Status::Passed => {
                    out.push_str(&format!("  [PASS] {}::{}\n", case.group, case.name));
                }
                Status::Failed => {
                    out.push_str(&format!(
                        "  [FAIL] {}::{} ({}): {}\n",
                        case.group, case.name, case.rfc, detail
                    ));
                }
                Status::NotExercised => {
                    let kind = if case.blocking { "needed" } else { "optional" };
                    out.push_str(&format!(
                        "  [SKIP] {}::{} ({kind}): {}\n",
                        case.group, case.name, detail
                    ));
                }
            }
        }
        match self.claim() {
            Some(claim) => {
                out.push_str(&format!("Result: {claim}\n"));
            }
            None => {
                out.push_str("Result: the evidence does not support an AXP 1.0 claim.\n");
                for item in &self.missing {
                    out.push_str(&format!("  - {item}\n"));
                }
            }
        }
        out
    }
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}
