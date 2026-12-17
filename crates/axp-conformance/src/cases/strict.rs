//! Strict `1.x` request validation (RFC 0010 section 4).

use axp_proto::MAX_SAFE_INTEGER;
use serde_json::{Value, json};

use crate::check::{INVALID_PARAMS, NOT_IMPLEMENTED, UNAUTHORIZED, Want};
use crate::ctx::{Ctx, Session, case, merged, spec, with_session};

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
            let nested = merged(
                &ctx.open_params(&[]),
                json!({ "resources": [{ "kind": "workspace", "id": ctx.cfg.workspace, "x-note": "n" }] }),
            );
            let s = ctx.open_with(nested).await?;
            ctx.close(&s).await;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("strict", "nested_unknown_field", "axp.core", "0010 s4"),
        {
            let resources = json!([{ "kind": "workspace", "id": ctx.cfg.workspace, "bogus": 1 }]);
            let params = merged(&ctx.open_params(&[]), json!({ "resources": resources }));
            ctx.open_err(
                params,
                &Want::reason("unknown_field").path("/resources/0/bogus"),
            )
            .await?;
            with_session!(ctx, s, ctx.open(&[]), {
                let extra = json!({ "resources": [{ "kind": "workspace", "id": ctx.cfg.workspace, "bogus": 1 }] });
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
                    json!(ctx.cfg.workspace)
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
