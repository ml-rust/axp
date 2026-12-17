//! Profile negotiation (RFC 0010 section 2).

use axp_proto::{PREVIEW_PROFILES, STABLE_PROFILES};
use reqwest::Method;
use serde_json::{Value, json};

use crate::check::{INVALID_PARAMS, NOT_IMPLEMENTED, Want};
use crate::ctx::{Ctx, case, merged, spec, with_session};
use crate::http::pct;

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "profiles",
            "default_selection_is_stable_only",
            "axp.core",
            "0010 s2"
        ),
        {
            let s = ctx.open(&[]).await?;
            ctx.close(&s).await;
            let map = s
                .open
                .get("profiles")
                .and_then(Value::as_object)
                .ok_or("session.open must report profiles")?;
            if !map.contains_key("axp.core") {
                return Err("axp.core must always be selected".into());
            }
            for (name, entry) in map {
                if PREVIEW_PROFILES.contains(&name.as_str()) {
                    return Err(
                        format!("preview profile `{name}` selected without a request").into(),
                    );
                }
                let version = entry.get("version").and_then(Value::as_str).unwrap_or("");
                if STABLE_PROFILES.contains(&name.as_str()) && version != "1.0" {
                    return Err(format!(
                        "stable profile `{name}` reports version `{version}`, not 1.0"
                    )
                    .into());
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("profiles", "core_version_mismatch", "axp.core", "0010 s2"),
        {
            let base = ctx.open_params(&[]);
            for bad in ["0.2", "2.0"] {
                let params = merged(&base, json!({ "profiles": { "axp.core": [bad] } }));
                let rpc = ctx.open_rpc(params).await?;
                ctx.err(&rpc, &Want::reason("profile_unavailable"))
                    .map_err(|e| format!("axp.core {bad}: {e}"))?;
                let missing = rpc
                    .details()
                    .and_then(|d| d.get("missing"))
                    .and_then(Value::as_array)
                    .map(|l| l.iter().any(|v| v.as_str() == Some("axp.core")))
                    .unwrap_or(false);
                if !missing {
                    return Err(
                        format!("axp.core {bad}: details.missing must list axp.core").into(),
                    );
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "any_stable_minor_selects",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.7"] } }),
            );
            let s = ctx.open_with(params).await?;
            ctx.close(&s).await;
            let version = s
                .open
                .get("profiles")
                .and_then(|p| p.get("axp.core"))
                .and_then(|p| p.get("version"))
                .and_then(Value::as_str);
            if version != Some("1.0") {
                return Err(format!(
                    "axp.core `1.7` must report the real version 1.0, got {version:?}"
                )
                .into());
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "explicit_selection_is_exact",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"] } }),
            );
            let s = ctx.open_with(params).await?;
            ctx.close(&s).await;
            let keys: Vec<&String> = s
                .open
                .get("profiles")
                .and_then(Value::as_object)
                .map(|m| m.keys().collect())
                .unwrap_or_default();
            if keys != ["axp.core"] {
                return Err(format!(
                    "profiles {{axp.core}} must select exactly axp.core, got {keys:?}"
                )
                .into());
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "required_name_missing_from_profiles",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"] }, "required_profiles": ["axp.state"] }),
            );
            let rpc = ctx.open_rpc(params).await?;
            ctx.err(&rpc, &Want::code(INVALID_PARAMS))?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "required_preview_without_selection",
            "axp.core",
            "0010 s2"
        ),
        {
            for preview in PREVIEW_PROFILES {
                let params = merged(
                    &ctx.open_params(&[]),
                    json!({ "required_profiles": [preview] }),
                );
                let rpc = ctx.open_rpc(params).await?;
                ctx.err(&rpc, &Want::reason("profile_unavailable"))
                    .map_err(|e| format!("{preview}: {e}"))?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("profiles", "required_unknown_name", "axp.core", "0010 s2"),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({
                    "profiles": { "axp.core": ["1.0"], "vendor.conformance": ["1.0"] },
                    "required_profiles": ["vendor.conformance"]
                }),
            );
            let rpc = ctx.open_rpc(params).await?;
            ctx.err(&rpc, &Want::reason("profile_unavailable"))?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "unknown_name_not_required_is_left_out",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"], "vendor.conformance": ["1.0"] } }),
            );
            let s = ctx.open_with(params).await?;
            ctx.close(&s).await;
            let has = s
                .open
                .get("profiles")
                .and_then(Value::as_object)
                .is_some_and(|m| m.contains_key("vendor.conformance"));
            if has {
                return Err(
                    "a profile that the server does not implement must not be selected".into(),
                );
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "malformed_profile_versions",
            "axp.core",
            "0010 s2"
        ),
        {
            let base = ctx.open_params(&[]);
            for bad in ["1", "1.0.0", "x.y", "", "1.-1"] {
                let params = merged(&base, json!({ "profiles": { "axp.core": [bad] } }));
                let rpc = ctx.open_rpc(params).await?;
                ctx.err(&rpc, &Want::code(INVALID_PARAMS))
                    .map_err(|e| format!("profile version `{bad}`: {e}"))?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "profile_check_precedes_field_check",
            "axp.core",
            "0010 s4"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"] } }),
            );
            let s = ctx.open_with(params).await?;
            let call = json!({ "kind": "command", "command": "echo x", "bogus": 1 });
            let outcome = ctx
                .call_err(&s, "job.start", call, &Want::code(NOT_IMPLEMENTED))
                .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );

    core_only_routes(ctx).await;
}

/// A session that selected only `axp.core` has no method of the other profiles.
async fn core_only_routes(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "profiles",
            "core_only_session_refuses_other_profiles",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"] } }),
            );
            let s = ctx.open_with(params).await?;
            let outcome: Result<(), String> = async {
                let calls = [
                    (
                        "job.start",
                        json!({ "kind": "command", "command": "echo x" }),
                    ),
                    ("job.status", json!({ "job_id": "j-none" })),
                    (
                        "job.attach_ticket",
                        json!({ "kind": "job", "job_id": "j-none" }),
                    ),
                    ("state.list", json!({})),
                    ("state.read", json!({ "uri": "state://host/presence" })),
                    (
                        "state.read_batch",
                        json!({ "uris": ["state://host/presence"] }),
                    ),
                ];
                for (method, extra) in calls {
                    ctx.call_err(&s, method, extra, &Want::code(NOT_IMPLEMENTED))
                        .await?;
                }
                let q = format!("session_id={}&job_id=j-none", pct(&s.id));
                let artifact_url = ctx.url(&format!("/artifacts/{}", "0".repeat(64)));
                let routes = [
                    (Method::GET, format!("{}?{q}", ctx.url("/job/attach")), None),
                    (Method::POST, ctx.url("/state/subscribe"), Some(json!({}))),
                    (Method::PUT, ctx.url("/artifacts"), None),
                    (Method::GET, artifact_url, None),
                ];
                for (method, url, body) in routes {
                    let mut rb = s.authed(ctx.req(method.clone(), &url));
                    if let Some(body) = body {
                        rb = rb.json(&body);
                    } else if method == Method::PUT {
                        rb = rb
                            .header("content-type", "application/octet-stream")
                            .body("x");
                    }
                    let reply = ctx.send(rb).await?;
                    ctx.http_err(&reply, &Want::code(NOT_IMPLEMENTED))
                        .map_err(|e| format!("{method} {url}: {e}"))?;
                }
                Ok(())
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "profiles",
            "core_only_session_keeps_core_methods",
            "axp.core",
            "0010 s2"
        ),
        {
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "profiles": { "axp.core": ["1.0"] } }),
            );
            with_session!(ctx, s, ctx.open_with(params), {
                ctx.call_ok(&s, "axp.index", json!({}), "axp.index.response.json")
                    .await?;
                ctx.call_ok(
                    &s,
                    "session.audit",
                    json!({}),
                    "session.audit.response.json",
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );
}
