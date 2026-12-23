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
pub use report::{CLAIM, CaseResult, Status, SuiteReport};

use ctx::Ctx;
use report::ProfileSummary;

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
    Ok(SuiteReport::build(
        &cfg.url,
        &tier,
        summary,
        ctx.take_cases(),
    ))
}
