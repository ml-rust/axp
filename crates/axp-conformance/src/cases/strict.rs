//! Strict `1.x` request validation (RFC 0010 section 4).

use axp_proto::MAX_SAFE_INTEGER;
use serde_json::{Value, json};

use super::authorization::{denial_tool, need_command_jobs};
use crate::check::{INVALID_PARAMS, NOT_IMPLEMENTED, UNAUTHORIZED, Want, reason_of};
use crate::ctx::{Ctx, Session, case, members_of, merged, session_from, spec, with_session};
use crate::http::pct;

/// One method with a valid request body and the profile it belongs to.
pub(super) struct Method {
    pub name: &'static str,
    pub profile: &'static str,
    pub params: fn() -> Value,
}

pub(super) const METHODS: &[Method] = &[
    Method {
        name: "axp.index",
        profile: "axp.core",
        params: || json!({}),
    },
    Method {
        name: "axp.describe",
        profile: "axp.core",
        params: || json!({ "name": "x" }),
    },
    Method {
        name: "axp.describe_batch",
        profile: "axp.core",
        params: || json!({ "names": ["x"] }),
    },
    Method {
        name: "session.audit",
        profile: "axp.core",
        params: || json!({}),
    },
    Method {
        name: "session.delegate",
        profile: "axp.core",
        params: || json!({}),
    },
    Method {
        name: "job.start",
        profile: "axp.execution",
        params: || json!({ "kind": "command", "command": "echo x" }),
    },
    Method {
        name: "job.status",
        profile: "axp.execution",
        params: || json!({ "job_id": "j-none" }),
    },
    Method {
        name: "job.cancel",
        profile: "axp.execution",
        params: || json!({ "job_id": "j-none" }),
    },
    Method {
        name: "job.respond",
        profile: "axp.execution",
        params: || json!({ "job_id": "j-none", "approval_id": "a", "decision": "approve" }),
    },
    Method {
        name: "job.attach_ticket",
        profile: "axp.execution",
        params: || json!({ "kind": "job", "job_id": "j-none" }),
    },
    Method {
        name: "state.list",
        profile: "axp.state",
        params: || json!({}),
    },
    Method {
        name: "state.read",
        profile: "axp.state",
        params: || json!({ "uri": "state://host/presence" }),
    },
    Method {
        name: "state.read_batch",
        profile: "axp.state",
        params: || json!({ "uris": ["state://host/presence"] }),
    },
];

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "strict",
            "unknown_field_on_every_method",
            "axp.core",
            "0010 s4"
        ),
        {
            let rpc = ctx
                .open_rpc(merged(&ctx.open_params(&[]), json!({ "bogus": 1 })))
                .await?;
            ctx.err(&rpc, &Want::reason("unknown_field").path("/bogus"))
                .map_err(|e| format!("session.open: {e}"))?;
            with_session!(ctx, s, ctx.open(&[]), {
                for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                    let extra = merged(&(m.params)(), json!({ "bogus": 1 }));
                    ctx.call_err(
                        &s,
                        m.name,
                        extra,
                        &Want::reason("unknown_field").path("/bogus"),
                    )
                    .await?;
                }
                ctx.call_err(
                    &s,
                    "session.close",
                    json!({ "bogus": 1 }),
                    &Want::reason("unknown_field").path("/bogus"),
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "x_fields_are_accepted_on_every_method",
            "axp.core",
            "0010 s4"
        ),
        {
            let open = merged(&ctx.open_params(&[]), json!({ "x-conformance": 1 }));
            let s = ctx.open_with(open).await?;
            let outcome: Result<(), String> = async {
                for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                    let extra = merged(
                        &(m.params)(),
                        json!({ "x-conformance": { "any": ["value"] } }),
                    );
                    let rpc = ctx.call(&s, m.name, extra).await?;
                    if let Some(err) = rpc.error() {
                        let reason = crate::check::reason_of(err);
                        if matches!(
                            reason,
                            Some("unknown_field" | "unknown_value" | "invalid_type")
                        ) {
                            return Err(format!("{}: an x- field is refused: {err}", m.name));
                        }
                    }
                }
                Ok(())
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            let nested = if let Some(res) = ctx.cfg.resolved_resources().into_iter().next() {
                merged(
                    &ctx.open_params(&[]),
                    json!({ "resources": [{ "kind": res.kind, "id": res.id, "x-note": "n" }] }),
                )
            } else {
                merged(&ctx.open_params(&[]), json!({ "x-note": "n" }))
            };
            let s = ctx.open_with(nested).await?;
            ctx.close(&s).await;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("strict", "nested_unknown_field", "axp.core", "0010 s4"),
        {
            let (kind, id) = ctx.cfg.resolved_resources().into_iter().next().map_or_else(
                || ("workspace".to_owned(), "default".to_owned()),
                |r| (r.kind, r.id),
            );
            let resources = json!([{ "kind": kind, "id": id, "bogus": 1 }]);
            let params = merged(&ctx.open_params(&[]), json!({ "resources": resources }));
            ctx.open_err(
                params,
                &Want::reason("unknown_field").path("/resources/0/bogus"),
            )
            .await?;
            with_session!(ctx, s, ctx.open(&[]), {
                let extra = json!({ "resources": [{ "kind": kind, "id": id, "bogus": 1 }] });
                ctx.call_err(
                    &s,
                    "session.delegate",
                    extra,
                    &Want::reason("unknown_field").path("/resources/0/bogus"),
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("strict", "version_only_fields_on_1x", "axp.core", "0010 s4"),
        {
            for field in ["workspace", "features"] {
                let value = if field == "workspace" {
                    let ws = if ctx.cfg.workspace.is_empty() {
                        "default"
                    } else {
                        &ctx.cfg.workspace
                    };
                    json!(ws)
                } else {
                    json!(["x"])
                };
                let params = merged(&ctx.open_params(&[]), json!({ (field): value }));
                ctx.open_err(params, &Want::reason("version_field_mismatch"))
                    .await
                    .map_err(|e| format!("`{field}`: {e}"))?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "unknown_values_of_fixed_sets",
            "axp.core",
            "0010 s4"
        ),
        {
            let params = merged(&ctx.open_params(&[]), json!({ "sandbox_tier": "quantum" }));
            ctx.open_err(params, &Want::reason("unknown_value").path("/sandbox_tier"))
                .await?;
            let wanted = Want::reason("unknown_value");
            with_session!(ctx, s, ctx.open(&[]), {
                if ctx.runs("axp.execution") {
                    ctx.call_err(
                        &s,
                        "job.start",
                        json!({ "kind": "teleport", "command": "x" }),
                        &wanted.clone().path("/kind"),
                    )
                    .await?;
                    ctx.call_err(
                        &s,
                        "job.attach_ticket",
                        json!({ "kind": "bogus" }),
                        &wanted.clone().path("/kind"),
                    )
                    .await?;
                    let respond =
                        json!({ "job_id": "j-none", "approval_id": "a", "decision": "maybe" });
                    ctx.call_err(
                        &s,
                        "job.respond",
                        respond,
                        &wanted.clone().path("/decision"),
                    )
                    .await?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(ctx, spec("strict", "wrong_types", "axp.core", "0010 s4"), {
        let bad = [
            ("capabilities", json!("proc.spawn")),
            ("resources", json!({})),
            ("profiles", json!([])),
            ("required_profiles", json!("axp.core")),
            ("sandbox_tier", json!(3)),
        ];
        for (field, value) in bad {
            let params = merged(&ctx.open_params(&[]), json!({ (field): value }));
            ctx.open_err(
                params,
                &Want::reason("invalid_type").path(&format!("/{field}")),
            )
            .await
            .map_err(|e| format!("`{field}`: {e}"))?;
        }
        let rpc = ctx.open_rpc(json!([])).await?;
        ctx.err(&rpc, &Want::code(INVALID_PARAMS))?;
        with_session!(ctx, s, ctx.open(&[]), {
            ctx.call_err(
                &s,
                "session.delegate",
                json!({ "ttl_secs": "1" }),
                &Want::reason("invalid_type").path("/ttl_secs"),
            )
            .await?;
            ctx.call_err(
                &s,
                "axp.index",
                json!({ "query": 5 }),
                &Want::reason("invalid_type").path("/query"),
            )
            .await?;
            Ok(())
        })?;
        Ok(())
    });

    case!(
        ctx,
        spec("strict", "missing_fields", "axp.core", "0010 s4"),
        {
            let resources = json!([{ "kind": "workspace" }]);
            let params = merged(&ctx.open_params(&[]), json!({ "resources": resources }));
            ctx.open_err(
                params,
                &Want::reason("missing_field").path("/resources/0/id"),
            )
            .await?;
            with_session!(ctx, s, ctx.open(&[]), {
                let missing = Want::reason("missing_field");
                ctx.call_err(
                    &s,
                    "axp.describe",
                    json!({}),
                    &missing.clone().path("/name"),
                )
                .await?;
                ctx.call_err(
                    &s,
                    "axp.describe_batch",
                    json!({}),
                    &missing.clone().path("/names"),
                )
                .await?;
                if ctx.runs("axp.execution") {
                    ctx.call_err(&s, "job.start", json!({}), &missing.clone().path("/kind"))
                        .await?;
                    ctx.call_err(
                        &s,
                        "job.start",
                        json!({ "kind": "command" }),
                        &missing.clone().path("/command"),
                    )
                    .await?;
                    ctx.call_err(
                        &s,
                        "job.start",
                        json!({ "kind": "capability", "params": {} }),
                        &missing.clone().path("/name"),
                    )
                    .await?;
                    ctx.call_err(
                        &s,
                        "job.start",
                        json!({ "kind": "capability", "name": "x" }),
                        &missing.clone().path("/params"),
                    )
                    .await?;
                    ctx.call_err(
                        &s,
                        "job.status",
                        json!({}),
                        &missing.clone().path("/job_id"),
                    )
                    .await?;
                    ctx.call_err(
                        &s,
                        "job.attach_ticket",
                        json!({ "kind": "job" }),
                        &missing.clone().path("/job_id"),
                    )
                    .await?;
                }
                if ctx.runs("axp.state") {
                    ctx.call_err(&s, "state.read", json!({}), &missing.clone().path("/uri"))
                        .await?;
                    ctx.call_err(
                        &s,
                        "state.read_batch",
                        json!({}),
                        &missing.clone().path("/uris"),
                    )
                    .await?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "integers_stay_inside_2_pow_53",
            "axp.core",
            "0010 s4"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                for bad in [json!(MAX_SAFE_INTEGER + 1), json!(-1), json!(u64::MAX)] {
                    ctx.call_err(
                        &s,
                        "axp.index",
                        json!({ "limit": bad }),
                        &Want::reason("integer_out_of_range").path("/limit"),
                    )
                    .await
                    .map_err(|e| format!("limit {bad}: {e}"))?;
                    ctx.call_err(
                        &s,
                        "session.delegate",
                        json!({ "ttl_secs": bad }),
                        &Want::reason("integer_out_of_range").path("/ttl_secs"),
                    )
                    .await
                    .map_err(|e| format!("ttl_secs {bad}: {e}"))?;
                    if ctx.runs("axp.execution") {
                        let extra =
                            json!({ "kind": "command", "command": "echo x", "wait_ms": bad });
                        ctx.call_err(
                            &s,
                            "job.start",
                            extra,
                            &Want::reason("integer_out_of_range").path("/wait_ms"),
                        )
                        .await?;
                    }
                }
                let rpc = ctx
                    .call(&s, "axp.index", json!({ "limit": MAX_SAFE_INTEGER }))
                    .await?;
                if let Some(err) = rpc.error() {
                    return Err(format!("2^53-1 is a legal integer, got {err}").into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("strict", "grant_strings", "axp.core", "0010 s4 s7"),
        {
            let unknown = ["read_file", "foo.bar(x)"];
            let invalid = [
                "fs.read(/a",
                "fs.read(relative)",
                "fs.read($workspace/../x)",
                "proc.spawn(x)",
                "tool:",
                "tool:*",
                "artifact.read(UPPER)",
                "fs.read",
            ];
            for (list, reason) in [
                (&unknown[..], "unknown_grant"),
                (&invalid[..], "invalid_grant"),
            ] {
                for grant in list {
                    let params = ctx.open_params(&["proc.spawn", *grant]);
                    ctx.open_err(params, &Want::reason(reason).path("/capabilities/1"))
                        .await
                        .map_err(|e| format!("session.open grant `{grant}`: {e}"))?;
                }
            }
            with_session!(ctx, s, ctx.open(&[]), {
                for (grant, reason) in [
                    ("foo.bar(x)", "unknown_grant"),
                    ("fs.read(relative)", "invalid_grant"),
                ] {
                    let want = Want::reason(reason).path("/capabilities/0");
                    ctx.call_err(
                        &s,
                        "session.delegate",
                        json!({ "capabilities": [grant] }),
                        &want,
                    )
                    .await?;
                    if ctx.runs("axp.execution") {
                        let extra = json!({ "kind": "command", "command": "echo x", "capabilities": [grant] });
                        ctx.call_err(&s, "job.start", extra, &want).await?;
                    }
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "fields_depend_on_job_kind",
            "axp.execution",
            "0010 s4"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            with_session!(ctx, s, ctx.open(&[]), {
                let cases = [
                    (
                        json!({ "kind": "command", "command": "x", "code": "x" }),
                        "/code",
                    ),
                    (
                        json!({ "kind": "command", "command": "x", "params": {} }),
                        "/params",
                    ),
                    (
                        json!({ "kind": "capability", "name": "x", "params": {}, "command": "x" }),
                        "/command",
                    ),
                ];
                for (extra, path) in cases {
                    ctx.call_err(
                        &s,
                        "job.start",
                        extra,
                        &Want::reason("unknown_field").path(path),
                    )
                    .await?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "preview_kinds_are_not_implemented",
            "axp.core",
            "0010 s2 s4"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            with_session!(ctx, s, ctx.open(&[]), {
                let code_job = json!({ "kind": "code", "source": "x", "bogus": 1 });
                ctx.call_err(&s, "job.start", code_job, &Want::code(NOT_IMPLEMENTED))
                    .await?;
                let channel = json!({ "kind": "channel", "bogus": 1 });
                ctx.call_err(
                    &s,
                    "job.attach_ticket",
                    channel,
                    &Want::code(NOT_IMPLEMENTED),
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(ctx, spec("strict", "check_order", "axp.core", "0010 s4"), {
        // Authentication comes first: a bad field with a wrong token gives an auth error.
        let wrong = json!({ "session_id": "s-none", "cap_token": "wrong", "bogus": 1 });
        let rpc = ctx.rpc("axp.index", wrong).await?;
        ctx.err(&rpc, &Want::code(UNAUTHORIZED))?;
        // Missing credentials can also be a field error, but it must not speak of other fields.
        let rpc = ctx.rpc("axp.index", json!({ "bogus": 1 })).await?;
        let error = rpc.error().ok_or("a call without credentials must fail")?;
        let code = error.get("code").and_then(Value::as_i64);
        if !matches!(code, Some(UNAUTHORIZED | INVALID_PARAMS)) {
            return Err(format!("a call without credentials got the error {error}").into());
        }
        if error.to_string().contains("bogus") || error.to_string().contains("supported_versions") {
            return Err(
                format!("a caller without credentials must learn nothing else: {error}").into(),
            );
        }
        // Field checks come before the grant and guarantee checks.
        let params = merged(
            &ctx.open_params(&["foo.bar(x)"]),
            json!({ "bogus": 1, "required_guarantees": ["fs.write_scope"] }),
        );
        ctx.open_err(params, &Want::reason("unknown_field")).await?;
        Ok(())
    });

    refused_start(ctx).await;
    repeated_fields(ctx).await;
    repeated_names_that_others_own(ctx).await;
}

/// A refused `job.start` must leave no job behind.
async fn refused_start(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "strict",
            "refused_job_start_starts_nothing",
            "axp.execution",
            "0010 s4 s7"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let before = ctx.count_events(&s, "job_started").await?;
                refused_starts(ctx, &s).await?;
                let after = ctx.count_events(&s, "job_started").await?;
                if before != after {
                    return Err(format!(
                        "refused job.start calls left {} started job(s)",
                        after - before
                    )
                    .into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );
}

async fn refused_starts(ctx: &Ctx<'_>, s: &Session) -> Result<(), String> {
    let refused = [
        json!({ "kind": "command", "command": "echo x", "bogus": 1 }),
        json!({ "kind": "command", "command": "echo x", "capabilities": ["foo.bar(x)"] }),
        json!({ "kind": "command", "command": "echo x", "wait_ms": -1 }),
        json!({ "kind": "code", "source": "x" }),
    ];
    for extra in refused {
        let rpc = ctx.call(s, "job.start", extra.clone()).await?;
        if rpc.error().is_none() {
            return Err(format!("job.start {extra} must be refused"));
        }
    }
    Ok(())
}

/// Two members that repeat one `x-` name.
const REPEATED_X: &str = r#""x-conformance":1,"x-conformance":2"#;

/// Join member texts and leave out the empty ones.
fn join(parts: &[String]) -> String {
    let kept: Vec<&str> = parts
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    kept.join(",")
}

/// A field name that appears twice in one object is refused (RFC 0010 section 4). A parsed
/// value cannot hold the repeat, so every request here is sent as text.
async fn repeated_fields(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec("strict", "repeated_field_top_level", "axp.core", "0010 s4"),
        {
            let want = Want::reason("duplicate_field");
            let tier = json!(ctx.tier);
            let text = ctx.open_text(&[], &format!(r#""sandbox_tier":{tier}"#));
            let rpc = ctx.open_rpc_text(&text).await?;
            ctx.err(&rpc, &want.clone().path("/sandbox_tier").versions())
                .map_err(|e| format!("session.open: {e}"))?;
            let text = ctx.open_text(&[], REPEATED_X);
            let rpc = ctx.open_rpc_text(&text).await?;
            ctx.err(&rpc, &want.clone().path("/x-conformance").versions())
                .map_err(|e| format!("session.open x- field: {e}"))?;
            with_session!(ctx, s, ctx.open(&[]), {
                for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                    let members = join(&[members_of(&(m.params)()), REPEATED_X.to_owned()]);
                    let rpc = ctx.call_text(&s, m.name, &members).await?;
                    ctx.err(&rpc, &want.clone().path("/x-conformance"))
                        .map_err(|e| format!("{}: {e}", m.name))?;
                }
                let rpc = ctx
                    .call_text(&s, "axp.index", r#""limit":1,"limit":2"#)
                    .await?;
                ctx.err(&rpc, &want.clone().path("/limit"))
                    .map_err(|e| format!("axp.index: {e}"))?;
                for (name, value) in [("session_id", json!(s.id)), ("cap_token", json!(s.token))] {
                    let rpc = ctx
                        .call_text(&s, "axp.index", &format!(r#""{name}":{value}"#))
                        .await?;
                    ctx.err(&rpc, &want.clone().path(&format!("/{name}")))
                        .map_err(|e| format!("repeated {name}: {e}"))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("strict", "repeated_field_nested", "axp.core", "0010 s4"),
        {
            let want = Want::reason("duplicate_field");
            let (kind, id) = ctx.cfg.resolved_resources().into_iter().next().map_or_else(
                || ("workspace".to_owned(), "default".to_owned()),
                |r| (r.kind, r.id),
            );
            let kind = json!(kind);
            let id = json!(id);
            let entries = [
                (
                    format!(r#""resources":[{{"kind":{kind},"id":{id},"id":{id}}}]"#),
                    "/resources/0/id",
                ),
                (
                    format!(r#""resources":[{{"kind":{kind},"id":{id},"x-note":1,"x-note":2}}]"#),
                    "/resources/0/x-note",
                ),
            ];
            for (members, path) in entries {
                let text = ctx.open_text(&["resources"], &members);
                let rpc = ctx.open_rpc_text(&text).await?;
                ctx.err(&rpc, &want.clone().path(path).versions())
                    .map_err(|e| format!("session.open {path}: {e}"))?;
            }
            let profiles = r#""profiles":{"axp.core":["1.0"],"axp.core":["1.0"]}"#;
            let text = ctx.open_text(&[], profiles);
            let rpc = ctx.open_rpc_text(&text).await?;
            ctx.err(&rpc, &want.clone().path("/profiles/axp.core").versions())
                .map_err(|e| format!("session.open profiles: {e}"))?;
            with_session!(ctx, s, ctx.open(&[]), {
                let members = format!(r#""resources":[{{"kind":{kind},"id":{id},"id":{id}}}]"#);
                let rpc = ctx.call_text(&s, "session.delegate", &members).await?;
                ctx.err(&rpc, &want.clone().path("/resources/0/id"))
                    .map_err(|e| format!("session.delegate: {e}"))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "repeated_field_in_attach_and_subscribe",
            "axp.execution",
            "0010 s4"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            // Route, JSON body, query, and the pointer of the repeat.
            let mut routes = vec![
                (
                    "/job/attach",
                    r#"{"job_id":"j-none","job_id":"j-none"}"#,
                    "job_id=j-none&job_id=j-none",
                    "/job_id",
                ),
                (
                    "/job/attach",
                    r#"{"job_id":"j-none","x-a":1,"x-a":2}"#,
                    "job_id=j-none&x-a=1&x-a=2",
                    "/x-a",
                ),
            ];
            if ctx.runs("axp.state") {
                routes.push((
                    "/state/subscribe",
                    r#"{"prefix":"a","prefix":"a"}"#,
                    "prefix=a&prefix=a",
                    "/prefix",
                ));
                routes.push((
                    "/state/subscribe",
                    r#"{"x-a":1,"x-a":2}"#,
                    "x-a=1&x-a=2",
                    "/x-a",
                ));
            }
            with_session!(ctx, s, ctx.open(&[]), {
                let want = Want::reason("duplicate_field");
                for (route, body, query, path) in routes {
                    let url = ctx.url(route);
                    let post = ctx
                        .req(reqwest::Method::POST, &url)
                        .header("content-type", "application/json")
                        .body(body.to_owned());
                    let reply = ctx.send(s.authed(post)).await?;
                    ctx.http_err(&reply, &want.clone().path(path))
                        .map_err(|e| format!("POST {route} {body}: {e}"))?;
                    let url = format!("{url}?session_id={}&{query}", pct(&s.id));
                    let reply = ctx
                        .send(s.authed(ctx.req(reqwest::Method::GET, &url)))
                        .await?;
                    ctx.http_err(&reply, &want.clone().path(path))
                        .map_err(|e| format!("GET {route}?{query}: {e}"))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "repeated_field_starts_nothing",
            "axp.execution",
            "0010 s4"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let before = ctx.count_events(&s, "job_started").await?;
                for members in [
                    r#""kind":"command","command":"echo x","dry_run":true,"dry_run":false"#,
                    r#""kind":"command","kind":"command","command":"echo x""#,
                    r#""kind":"command","command":"echo x","command":"echo y""#,
                    r#""kind":"command","command":"echo x","wait_ms":0,"wait_ms":1"#,
                ] {
                    let rpc = ctx.call_text(&s, "job.start", members).await?;
                    ctx.err(&rpc, &Want::reason("duplicate_field"))
                        .map_err(|e| format!("job.start {members}: {e}"))?;
                }
                let after = ctx.count_events(&s, "job_started").await?;
                if before != after {
                    return Err(format!(
                        "job.start with a repeated field left {} started job(s)",
                        after - before
                    )
                    .into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "repeated_field_check_order",
            "axp.core",
            "0010 s4"
        ),
        {
            let leaks = |error: &Value| {
                let text = error.to_string();
                text.contains("duplicate") || text.contains("repeated")
            };
            // Authentication comes first, and the caller learns nothing about the repeat.
            let wrong = r#"{"session_id":"s-none","cap_token":"wrong","limit":1,"limit":2}"#;
            let rpc = ctx.rpc_text("axp.index", wrong, &[]).await?;
            ctx.err(&rpc, &Want::code(UNAUTHORIZED))?;
            if rpc.error().is_some_and(leaks) {
                return Err(format!("a wrong token learns about the repeat: {}", rpc.body).into());
            }
            let rpc = ctx
                .rpc_text("axp.index", r#"{"limit":1,"limit":2}"#, &[])
                .await?;
            let error = rpc.error().ok_or("a call without credentials must fail")?;
            let code = error.get("code").and_then(Value::as_i64);
            if !matches!(code, Some(UNAUTHORIZED | INVALID_PARAMS)) || leaks(error) {
                return Err(format!("a call without credentials got the error {error}").into());
            }
            with_session!(ctx, s, ctx.open(&[]), {
                let params = format!(
                    r#"{{"session_id":{},"cap_token":"wrong","limit":1,"limit":2}}"#,
                    json!(s.id)
                );
                let rpc = ctx.rpc_text("axp.index", &params, &[]).await?;
                ctx.err(&rpc, &Want::code(UNAUTHORIZED))?;
                if rpc.error().is_some_and(leaks) {
                    return Err("a wrong token on a live session learns about the repeat".into());
                }
                Ok(())
            })?;
            // The profile of the method comes before the repeat.
            if ctx.runs("axp.execution") {
                let params = merged(
                    &ctx.open_params(&[]),
                    json!({ "profiles": { "axp.core": ["1.0"] } }),
                );
                with_session!(ctx, s, ctx.open_with(params), {
                    let members = r#""job_id":"j-none","job_id":"j-none""#;
                    let rpc = ctx.call_text(&s, "job.status", members).await?;
                    ctx.err(&rpc, &Want::code(NOT_IMPLEMENTED))?;
                    Ok(())
                })?;
            }
            Ok(())
        }
    );
}

/// What another party owns can repeat a name: the `params` of a `capability` job, the `input`
/// of an approval, and the value of an `x-` field.
async fn repeated_names_that_others_own(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "strict",
            "repeated_name_inside_x_value_is_accepted",
            "axp.core",
            "0010 s4"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                for members in [
                    r#""x-conformance":{"a":1,"a":2}"#,
                    r#""x-one":1,"x-two":{"a":1,"a":2}"#,
                ] {
                    let rpc = ctx.call_text(&s, "axp.index", members).await?;
                    ctx.ok(&rpc, "axp.index.response.json")
                        .map_err(|e| format!("axp.index {members}: {e}"))?;
                }
                Ok(())
            })?;
            let text = ctx.open_text(&[], r#""x-conformance":{"a":1,"a":2}"#);
            let rpc = ctx.open_rpc_text(&text).await?;
            let s = session_from(ctx.ok(&rpc, "session.open.response.json")?)?;
            ctx.close(&s).await;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "strict",
            "repeated_name_inside_capability_params_is_accepted",
            "axp.execution",
            "0010 s4"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            let name = denial_tool(ctx)
                .map(|(name, _)| name)
                .unwrap_or_else(|_| "conformance.none".to_owned());
            with_session!(ctx, s, ctx.open(&[]), {
                let job = format!(
                    r#""kind":"capability","name":{},"params":{{"a":1,"a":2}}"#,
                    json!(name)
                );
                let respond = r#""job_id":"j-none","approval_id":"a","decision":"approve","input":{"a":1,"a":2}"#;
                for (method, members) in [("job.start", job.as_str()), ("job.respond", respond)] {
                    let rpc = ctx.call_text(&s, method, members).await?;
                    if let Some(err) = rpc.error()
                        && matches!(reason_of(err), Some("duplicate_field" | "unknown_field"))
                    {
                        return Err(
                            format!("{method}: the repeat is not ours to refuse: {err}").into()
                        );
                    }
                }
                Ok(())
            })?;
            Ok(())
        }
    );
}
