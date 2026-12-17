//! Cases, grouped by the topic of the RFC.

mod artifact;
mod authorization;
mod basics;
mod execution;
mod guarantees;
mod http_rules;
mod profiles;
mod state;
mod strict;
mod versions;

use crate::ctx::Ctx;

/// Run every group. A group of a stable profile runs only when the run covers it.
pub(crate) async fn run_all(ctx: &mut Ctx<'_>) {
    versions::run(ctx).await;
    profiles::run(ctx).await;
    strict::run(ctx).await;
    guarantees::run(ctx).await;
    authorization::run(ctx).await;
    basics::run(ctx).await;
    if ctx.runs("axp.execution") {
        execution::run(ctx).await;
    }
    if ctx.runs("axp.state") {
        state::run(ctx).await;
    }
    if ctx.runs("axp.artifact") {
        artifact::run(ctx).await;
    }
    http_rules::run(ctx).await;
}
