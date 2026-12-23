//! Case outcomes and the report that backs the conformance claim.

use serde::{Deserialize, Serialize};

/// The sentence a report may print only when the evidence supports it.
pub const CLAIM: &str = "AXP 1.0 conformant";

/// Current machine-readable `SuiteReport` schema version.
///
/// Version 1 reports carried only 3-way `Status` (`passed`, `failed`, `not_exercised`)
/// and omitted `result_scope`, `runner_version`, and `assessment_timestamp`.
/// Version 2 adds 5-way `Status`, `result_scope`, and machine-readable evidence while
/// keeping all version 1 fields intact for backwards compatibility.
pub const REPORT_SCHEMA_VERSION: u32 = 2;

fn default_legacy_report_schema_version() -> u32 {
    1
}

/// Result of one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The server did what the RFC requires.
    Passed,
    /// The server broke a rule, or answered in a way that the RFC or a schema refuses.
    Failed,
    /// The case does not apply to this server configuration or offered profiles.
    NotApplicable,
    /// The suite could not reach the behavior (e.g. missing fixture or omitted flag). `detail` says why.
    NotExercised,
    /// The case ran but could not establish pass or fail. Always blocks conformance.
    Inconclusive,
    /// Forward-compatibility fallback for unrecognized future status names.
    #[serde(other)]
    Unknown,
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
    /// The case does not apply to this server or fixture configuration.
    NotApplicable(String),
    /// The case cannot run here.
    Skip { reason: String, blocking: bool },
    /// The case ran but produced an inconclusive outcome.
    #[allow(dead_code)]
    Inconclusive(String),
}

impl Stop {
    /// A case that the claim needs, and that this run cannot reach.
    pub(crate) fn skip(reason: impl Into<String>) -> Self {
        Self::Skip {
            reason: reason.into(),
            blocking: true,
        }
    }

    /// A case that needs an optional harness fixture or flag that was not supplied.
    pub(crate) fn skip_optional(reason: impl Into<String>) -> Self {
        Self::Skip {
            reason: reason.into(),
            blocking: false,
        }
    }

    /// A case that does not apply to this target's capabilities or offered profiles.
    pub(crate) fn not_applicable(reason: impl Into<String>) -> Self {
        Self::NotApplicable(reason.into())
    }

    /// A case whose outcome could not be determined.
    #[allow(dead_code)]
    pub(crate) fn inconclusive(reason: impl Into<String>) -> Self {
        Self::Inconclusive(reason.into())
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

/// Identity metadata observed from the target during preflight.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetIdentity {
    /// Server base URL targeted by this run.
    pub url: String,
    /// `host_id` reported by the baseline `session.open`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// `protocol_version` advertised in the discovery document, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_protocol_version: Option<String>,
    /// `supported_versions` advertised in the discovery document.
    #[serde(default)]
    pub supported_versions: Vec<String>,
    /// Optional members advertised under `axp.execution`.
    #[serde(default)]
    pub execution_members: Vec<String>,
}

/// Machine-readable summary of fixture flags supplied to the conformance runner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureSummary {
    pub has_workspace: bool,
    pub resource_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tier_requested: Option<String>,
    pub no_tools: bool,
    pub has_tool: bool,
    pub has_read_tool: bool,
    pub has_token: bool,
    pub has_state_change_hook: bool,
    pub slow: bool,
    pub max_body_bytes: u64,
    pub timeout_secs: u64,
}

/// Machine-readable record of a case that did not pass or fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCase {
    /// Fully qualified `group::name` identifier.
    pub id: String,
    /// `not_applicable`, `not_exercised`, or `inconclusive`.
    pub status: Status,
    /// Whether this outcome blocks the conformance claim.
    pub blocking: bool,
    /// Reason recorded by the case.
    pub reason: String,
}

/// Overall verification scope of the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    /// All offered profiles and applicable checks ran with no scope limitations.
    Full,
    /// All offered profiles passed with no blocking gaps, but optional or fixture-gated scope was narrowed.
    Scoped,
    /// Run failed, had inconclusive results, skipped an offered profile, or left a blocking case unexercised.
    #[default]
    Partial,
}

/// Explicit scope transparency metadata so a scoped run cannot be misrepresented as broader verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultScope {
    pub kind: ScopeKind,
    #[serde(default)]
    pub limitations: Vec<String>,
}

/// Aggregated report produced by [`crate::run_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteReport {
    /// Schema version of this conformance report (`1` for legacy reports, `2` for current).
    #[serde(default = "default_legacy_report_schema_version")]
    pub report_schema_version: u32,
    /// Server base URL targeted by this run.
    pub target_url: String,
    /// Tier that the suite used for its sessions.
    pub sandbox_tier: String,
    /// Version of the `axp-conformance` runner.
    #[serde(default)]
    pub runner_version: String,
    /// UTC RFC 3339 timestamp when the report was produced.
    #[serde(default)]
    pub assessment_timestamp: String,
    /// Protocol version negotiated by the baseline session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol_version: Option<String>,
    /// Target metadata observed during preflight.
    #[serde(default)]
    pub target_identity: TargetIdentity,
    /// Fixture configuration supplied to this run.
    #[serde(default)]
    pub fixture_config: FixtureSummary,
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
    /// Sorted list of RPC methods and HTTP route operations exercised during the run.
    #[serde(default)]
    pub exercised_operations: Vec<String>,
    /// Number of cases.
    pub total: usize,
    /// Number of passed cases.
    pub passed: usize,
    /// Number of failed cases.
    pub failed: usize,
    /// Number of cases that were not applicable.
    #[serde(default)]
    pub not_applicable: usize,
    /// Number of cases that were not exercised.
    pub not_exercised: usize,
    /// Number of cases that were inconclusive.
    #[serde(default)]
    pub inconclusive: usize,
    /// Flat machine-readable list of all non-passing/non-failing cases with reasons.
    #[serde(default)]
    pub skipped_cases: Vec<SkippedCase>,
    /// Explicit verification scope and limitations.
    #[serde(default)]
    pub result_scope: ResultScope,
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

/// Extra evidence collected during a suite run.
#[derive(Default)]
pub(crate) struct RunEvidence {
    pub negotiated_protocol_version: Option<String>,
    pub target_identity: TargetIdentity,
    pub fixture_config: FixtureSummary,
    pub exercised_operations: Vec<String>,
}

impl SuiteReport {
    /// Construct a report from profile summary, cases, and run evidence.
    #[must_use]
    pub fn from_parts(
        target_url: &str,
        sandbox_tier: &str,
        profiles_requested: Vec<String>,
        profiles_offered: Vec<String>,
        profiles_run: Vec<String>,
        cases: Vec<CaseResult>,
    ) -> Self {
        Self::build(
            target_url,
            sandbox_tier,
            ProfileSummary {
                requested: profiles_requested,
                offered: profiles_offered,
                run: profiles_run,
            },
            cases,
            RunEvidence {
                target_identity: TargetIdentity {
                    url: target_url.to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
    }

    pub(crate) fn build(
        target_url: &str,
        sandbox_tier: &str,
        profiles: ProfileSummary,
        cases: Vec<CaseResult>,
        evidence: RunEvidence,
    ) -> Self {
        let passed = cases.iter().filter(|c| c.status == Status::Passed).count();
        let failed = cases.iter().filter(|c| c.status == Status::Failed).count();
        let not_applicable = cases
            .iter()
            .filter(|c| c.status == Status::NotApplicable)
            .count();
        let not_exercised = cases
            .iter()
            .filter(|c| c.status == Status::NotExercised)
            .count();
        let inconclusive = cases
            .iter()
            .filter(|c| matches!(c.status, Status::Inconclusive | Status::Unknown))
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
        if inconclusive > 0 {
            missing.push(format!("{inconclusive} case(s) were inconclusive"));
        }

        let mut skipped_cases = Vec::new();
        for case in &cases {
            match case.status {
                Status::Passed | Status::Failed => {}
                Status::NotApplicable
                | Status::NotExercised
                | Status::Inconclusive
                | Status::Unknown => {
                    let reason = case
                        .detail
                        .clone()
                        .unwrap_or_else(|| "no reason given".to_owned());
                    let is_blocking = matches!(case.status, Status::Inconclusive | Status::Unknown)
                        || (case.status == Status::NotExercised && case.blocking);
                    if case.status == Status::NotExercised && case.blocking {
                        missing.push(format!(
                            "case `{}::{}` not exercised: {reason}",
                            case.group, case.name
                        ));
                    } else if matches!(case.status, Status::Inconclusive | Status::Unknown) {
                        missing.push(format!(
                            "case `{}::{}` inconclusive: {reason}",
                            case.group, case.name
                        ));
                    }
                    skipped_cases.push(SkippedCase {
                        id: format!("{}::{}", case.group, case.name),
                        status: case.status,
                        blocking: is_blocking,
                        reason,
                    });
                }
            }
        }

        let conformant = missing.is_empty();
        let mut limitations = Vec::new();
        if evidence.fixture_config.no_tools {
            limitations.push(
                "run configured with --no-tools (capability execution not exercised)".to_owned(),
            );
        }
        if !evidence.fixture_config.has_workspace && evidence.fixture_config.timeout_secs > 0 {
            limitations.push("run configured without a workspace resource".to_owned());
        }
        if !evidence.fixture_config.slow && evidence.fixture_config.timeout_secs > 0 {
            limitations.push("--slow not set (time-delayed expiry cases not exercised)".to_owned());
        }
        if !evidence.fixture_config.has_state_change_hook
            && evidence.fixture_config.timeout_secs > 0
        {
            limitations.push(
                "--state-change-hook not set (live host state mutation checks not exercised)"
                    .to_owned(),
            );
        }
        for profile in &requested_not_offered {
            limitations.push(format!(
                "profile `{profile}` was requested but not offered by the server"
            ));
        }
        if not_exercised > 0 {
            limitations.push(format!("{not_exercised} case(s) were not exercised"));
        }
        let scope_kind = if !conformant {
            ScopeKind::Partial
        } else if limitations.is_empty() {
            ScopeKind::Full
        } else {
            ScopeKind::Scoped
        };

        Self {
            report_schema_version: REPORT_SCHEMA_VERSION,
            target_url: target_url.to_owned(),
            sandbox_tier: sandbox_tier.to_owned(),
            runner_version: env!("CARGO_PKG_VERSION").to_owned(),
            assessment_timestamp: utc_now_rfc3339(),
            negotiated_protocol_version: evidence.negotiated_protocol_version,
            target_identity: evidence.target_identity,
            fixture_config: evidence.fixture_config,
            profiles_requested: profiles.requested,
            profiles_offered: profiles.offered,
            profiles_run: profiles.run,
            profiles_offered_not_run: offered_not_run,
            profiles_requested_not_offered: requested_not_offered,
            exercised_operations: evidence.exercised_operations,
            total: cases.len(),
            passed,
            failed,
            not_applicable,
            not_exercised,
            inconclusive,
            skipped_cases,
            result_scope: ResultScope {
                kind: scope_kind,
                limitations,
            },
            cases,
            conformant,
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
            "  passed {}, failed {}, not applicable {}, not exercised {}, inconclusive {}, total {}\n",
            self.passed,
            self.failed,
            self.not_applicable,
            self.not_exercised,
            self.inconclusive,
            self.total
        ));
        let scope_label = match self.result_scope.kind {
            ScopeKind::Full => "full",
            ScopeKind::Scoped => "scoped",
            ScopeKind::Partial => "partial",
        };
        out.push_str(&format!("  scope: {scope_label}\n"));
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
                Status::NotApplicable => {
                    out.push_str(&format!(
                        "  [N/A ] {}::{}: {}\n",
                        case.group, case.name, detail
                    ));
                }
                Status::NotExercised => {
                    let kind = if case.blocking { "needed" } else { "optional" };
                    out.push_str(&format!(
                        "  [SKIP] {}::{} ({kind}): {}\n",
                        case.group, case.name, detail
                    ));
                }
                Status::Inconclusive | Status::Unknown => {
                    out.push_str(&format!(
                        "  [INC ] {}::{}: {}\n",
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

fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_v1_report_json_deserializes_safely_with_partial_default_scope() {
        let legacy_json = serde_json::json!({
            "target_url": "http://127.0.0.1:7300",
            "sandbox_tier": "kernel-lsm",
            "profiles_requested": ["axp.core"],
            "profiles_offered": ["axp.core"],
            "profiles_run": ["axp.core"],
            "profiles_offered_not_run": [],
            "profiles_requested_not_offered": [],
            "total": 1,
            "passed": 1,
            "failed": 0,
            "not_exercised": 0,
            "cases": [{
                "name": "discovery_document",
                "group": "versions",
                "profile": "axp.core",
                "rfc": "0010 s8",
                "status": "passed",
                "blocking": false
            }],
            "conformant": true,
            "missing": []
        });
        let report: SuiteReport =
            serde_json::from_value(legacy_json).expect("deserialize legacy v1 report");
        assert_eq!(report.report_schema_version, 1);
        assert_eq!(report.result_scope.kind, ScopeKind::Partial);
        assert!(report.runner_version.is_empty());
        assert!(report.assessment_timestamp.is_empty());
        assert_eq!(report.not_applicable, 0);
        assert_eq!(report.inconclusive, 0);
    }

    #[test]
    fn v2_report_json_remains_consumable_by_v1_reader() {
        #[derive(Deserialize)]
        struct LegacyV1Reader {
            target_url: String,
            sandbox_tier: String,
            total: usize,
            passed: usize,
            failed: usize,
            not_exercised: usize,
            conformant: bool,
            missing: Vec<String>,
        }

        let report = SuiteReport::from_parts(
            "http://127.0.0.1:7300",
            "dev-none",
            vec!["axp.core".to_owned()],
            vec!["axp.core".to_owned()],
            vec!["axp.core".to_owned()],
            vec![CaseResult {
                name: "ok".to_owned(),
                group: "core".to_owned(),
                profile: "axp.core".to_owned(),
                rfc: "0010 s3".to_owned(),
                status: Status::Passed,
                blocking: false,
                detail: None,
            }],
        );
        assert_eq!(report.report_schema_version, REPORT_SCHEMA_VERSION);
        let json = serde_json::to_string(&report).expect("serialize v2 report");
        let legacy: LegacyV1Reader =
            serde_json::from_str(&json).expect("v1 reader must parse v2 report");
        assert_eq!(legacy.target_url, "http://127.0.0.1:7300");
        assert_eq!(legacy.sandbox_tier, "dev-none");
        assert_eq!(legacy.total, 1);
        assert_eq!(legacy.passed, 1);
        assert_eq!(legacy.failed, 0);
        assert_eq!(legacy.not_exercised, 0);
        assert!(legacy.conformant);
        assert!(legacy.missing.is_empty());
    }

    #[test]
    fn unknown_future_status_deserializes_and_blocks_conformance() {
        let raw_case = serde_json::json!({
            "name": "future_check",
            "group": "core",
            "profile": "axp.core",
            "rfc": "0010 s9",
            "status": "quarantined_future_status",
            "blocking": false,
            "detail": "future runner state"
        });
        let case: CaseResult =
            serde_json::from_value(raw_case).expect("unknown status deserializes");
        assert_eq!(case.status, Status::Unknown);

        let report = SuiteReport::from_parts(
            "http://127.0.0.1:7300",
            "dev-none",
            vec!["axp.core".to_owned()],
            vec!["axp.core".to_owned()],
            vec!["axp.core".to_owned()],
            vec![case],
        );
        assert!(!report.conformant);
        assert_eq!(report.result_scope.kind, ScopeKind::Partial);
        assert_eq!(report.inconclusive, 1);
    }
}
