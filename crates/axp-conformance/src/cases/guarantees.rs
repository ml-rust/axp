//! Tiers, guarantees and preview grants (RFC 0010 sections 6 and 7).

use serde_json::{Value, json};

use crate::check::Want;
use crate::ctx::{Ctx, case, merged, session_from, spec};
use crate::report::Stop;

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "guarantees",
            "unmet_required_guarantee",
            "axp.core",
            "0010 s6"
        ),
        {
            for name in ["fs.write_scope", "vendor.not-a-guarantee"] {
                let params = merged(
                    &ctx.open_params(&[]),
                    json!({ "required_guarantees": [name] }),
                );
                let rpc = ctx.open_rpc(params).await?;
                ctx.err(&rpc, &Want::reason("guarantee_unavailable"))
                    .map_err(|e| format!("`{name}`: {e}"))?;
                let listed = rpc
                    .details()
                    .and_then(|d| d.get("missing"))
                    .and_then(Value::as_array)
                    .is_some_and(|l| l.iter().any(|v| v.as_str() == Some(name)));
                if !listed {
                    return Err(format!("`{name}`: details.missing must list the guarantee").into());
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "guarantees",
            "granted_tier_matches_request",
            "axp.core",
            "0010 s6"
        ),
        {
            let baseline = ctx.baseline_grants();
            let s = ctx.open(&baseline).await?;
            ctx.close(&s).await;
            let granted = s
                .open
                .get("granted_tier")
                .and_then(Value::as_str)
                .unwrap_or("");
            if granted != ctx.tier {
                return Err(format!("asked for tier `{}`, granted `{granted}`", ctx.tier).into());
            }
            if !ctx.has_workspace() {
                return Ok(());
            }
            let grants = s
                .open
                .get("grants")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let entry = grants
                .iter()
                .find(|g| g.get("grant").and_then(Value::as_str) == Some("proc.spawn"))
                .ok_or("the grant proc.spawn is missing from the grant report")?;
            let enforced = entry
                .get("enforced_by")
                .and_then(Value::as_str)
                .unwrap_or("");
            // The runtime itself refuses a command without this grant, so every tier enforces it.
            if matches!(enforced, "none" | "") {
                return Err(format!(
                    "the server must enforce proc.spawn, the report says `{enforced}`"
                )
                .into());
            }
            let fs = grants
                .iter()
                .find(|g| {
                    g.get("grant")
                        .and_then(Value::as_str)
                        .is_some_and(|g| g.starts_with("fs.read("))
                })
                .ok_or("the fs.read grant is missing from the grant report")?;
            let enforced = fs.get("enforced_by").and_then(Value::as_str).unwrap_or("");
            let promised = fs
                .get("guarantees")
                .and_then(Value::as_array)
                .is_some_and(|names| !names.is_empty());
            if ctx.tier == "dev-none" && (enforced != "none" || promised) {
                return Err(
                    format!("tier dev-none confines no process, the report says {fs}").into(),
                );
            }
            if ctx.tier != "dev-none" && enforced == "none" {
                return Err(format!(
                    "tier {} must enforce fs.read or refuse it, the report says `none`",
                    ctx.tier
                )
                .into());
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "guarantees",
            "enforced_guarantee_can_be_required",
            "axp.core",
            "0010 s6"
        ),
        {
            let params = merged(
                &ctx.open_params(&["proc.spawn"]),
                json!({ "required_guarantees": ["proc.spawn_gate"] }),
            );
            let s = ctx.open_with(params).await?;
            ctx.close(&s).await;
            if ctx.tier == "dev-none" && ctx.has_workspace() {
                let params = merged(
                    &ctx.open_params(&["fs.read($workspace)"]),
                    json!({ "required_guarantees": ["fs.read_scope"] }),
                );
                ctx.open_err(params, &Want::reason("guarantee_unavailable"))
                    .await?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("guarantees", "tier_unavailable", "axp.core", "0010 s6"),
        {
            let mut refused = 0;
            for tier in ["kernel-lsm", "process-token", "dev-none"] {
                let params = merged(&ctx.open_params(&[]), json!({ "sandbox_tier": tier }));
                let rpc = ctx.open_rpc(params).await?;
                if rpc.error().is_some() {
                    ctx.err(&rpc, &Want::reason("tier_unavailable"))
                        .map_err(|e| format!("tier `{tier}`: {e}"))?;
                    let named = rpc
                        .details()
                        .and_then(|d| d.get("tier"))
                        .and_then(Value::as_str);
                    if named != Some(tier) {
                        return Err(format!("tier `{tier}`: details.tier is {named:?}").into());
                    }
                    refused += 1;
                } else {
                    let s = session_from(ctx.ok(&rpc, "session.open.response.json")?)?;
                    ctx.close(&s).await;
                    let granted = s.open.get("granted_tier").and_then(Value::as_str);
                    if granted != Some(tier) {
                        return Err(format!("tier `{tier}` was granted as {granted:?}: the server must not fall back").into());
                    }
                }
            }
            if refused == 0 {
                return Err(Stop::skip_optional(
                    "the server opens every tier here, so no refusal could be observed",
                ));
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "guarantees",
            "preview_grants_are_unimplemented",
            "axp.core",
            "0010 s7"
        ),
        {
            for grant in [
                "pty.open",
                "channel.open(terminal)",
                "channel.observe(terminal)",
                "environment.create(x)",
            ] {
                let params = ctx.open_params(&[grant]);
                ctx.open_err(params, &Want::reason("grant_unimplemented"))
                    .await
                    .map_err(|e| format!("grant `{grant}`: {e}"))?;
            }
            Ok(())
        }
    );
}
