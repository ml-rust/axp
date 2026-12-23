//! URL-targeted conformance suite for AXP `1.0` servers, and a runner that
//! checks a client of any language against the client scenarios.
//!
//! The suite speaks plain HTTP and SSE, so it checks a server written in any
//! language. RFC 0010 section 12 lets a server claim `AXP 1.0` when it
//! implements `axp.core` and passes this suite for every stable profile that
//! it offers. [`SuiteReport::claim`] returns the claim only when the evidence
//! supports it.

mod cases;
mod catalog;
mod check;
mod client;
mod config;
mod ctx;
mod http;
mod probe;
mod report;
mod schemas;

pub use client::{
    ClientCheckConfig, ClientReport, ScenarioInfo, ScenarioReport, StepReport, TASK_FORMAT,
    client_scenarios, run_client_check,
};
pub use config::{
    ConformanceConfig, DEFAULT_MAX_BODY_BYTES, ReadToolSpec, ResourceSpec, StateTrigger,
    SuiteError, ToolSpec, default_stable_profiles,
};
pub use report::{
    CLAIM, CaseResult, FixtureSummary, REPORT_SCHEMA_VERSION, ResultScope, ScopeKind, SkippedCase,
    Status, SuiteReport, TargetIdentity,
};

use ctx::Ctx;
use report::{ProfileSummary, RunEvidence};

/// Run the suite against `cfg.url`.
///
/// # Errors
///
/// Returns [`SuiteError::Config`] for a bad flag or value, and
/// [`SuiteError::Preflight`] when the server cannot be reached or refuses a
/// baseline session.
pub async fn run_suite(cfg: &ConformanceConfig) -> Result<SuiteReport, SuiteError> {
    let wanted = cfg.validated_profiles()?;
    let mut ctx = Ctx::new(cfg)?;
    ctx.preflight(&wanted).await?;
    ctx.write_probe_file().await;
    cases::run_all(&mut ctx).await;

    let summary = ProfileSummary {
        requested: wanted,
        offered: ctx.offered.clone(),
        run: ctx.run.clone(),
    };
    let tier = ctx.tier.clone();
    let evidence = RunEvidence {
        negotiated_protocol_version: ctx.negotiated_protocol_version.clone(),
        target_identity: TargetIdentity {
            url: cfg.url.clone(),
            host_id: ctx.host_id.clone(),
            discovery_protocol_version: ctx.discovery_protocol_version.clone(),
            supported_versions: ctx.supported_versions.clone(),
            execution_members: ctx.members.clone(),
        },
        fixture_config: FixtureSummary {
            has_workspace: cfg.has_workspace(),
            resource_kinds: cfg
                .resolved_resources()
                .into_iter()
                .map(|r| r.kind)
                .collect(),
            sandbox_tier_requested: cfg.sandbox_tier.clone(),
            no_tools: cfg.no_tools,
            has_tool: cfg.tool.is_some(),
            has_read_tool: cfg.read_tool.is_some(),
            has_token: cfg.token.is_some(),
            has_state_change_hook: cfg.state_trigger.is_some(),
            slow: cfg.slow,
            max_body_bytes: cfg.max_body_bytes,
            timeout_secs: cfg.timeout.as_secs(),
        },
        exercised_operations: ctx.exercised_operations(),
    };
    Ok(SuiteReport::build(
        &cfg.url,
        &tier,
        summary,
        ctx.take_cases(),
        evidence,
    ))
}
