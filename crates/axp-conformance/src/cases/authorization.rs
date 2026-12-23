//! Missing rights and wrong credentials (RFC 0010 sections 5, 7 and 8).
//!
//! Every case here fails on a server that grants more than it was asked to.

use std::time::Duration;

use reqwest::Method;
use serde_json::{Value, json};

use super::strict::METHODS;
use crate::check::{DENIED, INVALID_PARAMS, UNAUTHORIZED, Want};
use crate::ctx::{Ctx, Session, case, merged, spec, with_session};
use crate::http::{Reply, pct};
use crate::report::Stop;

/// Command jobs need the execution profile, its `command` member, and a bound workspace.
pub(super) fn need_command_jobs(ctx: &Ctx<'_>) -> Result<(), Stop> {
    if !ctx.runs("axp.execution") {
        return Err(Stop::not_applicable("axp.execution does not run"));
    }
    if !ctx.has_member("command") {
        return Err(Stop::not_applicable(
            "the server does not list the `command` member of axp.execution",
        ));
    }
    if !ctx.has_workspace() {
        return Err(Stop::not_applicable(
            "the run has no bound workspace, so command jobs require a workspace",
        ));
    }
    Ok(())
}

/// A capability that the suite can call, with params that name a path inside the workspace root.
pub(super) fn denial_tool(ctx: &Ctx<'_>) -> Result<(String, Value), Stop> {
    if let Some(tool) = &ctx.cfg.tool {
        return Ok((tool.name.clone(), tool.params.clone()));
    }
    if let Some(read) = &ctx.cfg.read_tool {
        return Ok((
            read.name.clone(),
            json!({ (read.path_param.as_str()): "." }),
        ));
    }
    if ctx.cfg.no_tools {
        return Err(Stop::skip_optional(
            "the caller declared that the server has no capability",
        ));
    }
    Err(Stop::skip(
        "no capability to call: pass --builtin-tools, --tool NAME with --tool-params, or --no-tools",
    ))
}

fn tool_job(name: &str, params: &Value) -> Value {
    json!({ "kind": "capability", "name": name, "params": params })
}

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    rights(ctx).await;
    delegation(ctx).await;
    credentials(ctx).await;
    routes(ctx).await;
    tickets(ctx).await;
}

async fn rights(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "authorization",
            "command_without_proc_spawn",
            "axp.execution",
            "0010 s7"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&[]), {
                let job = json!({ "kind": "command", "command": "echo denied" });
                ctx.call_err(&s, "job.start", job, &Want::code(DENIED))
                    .await?;
                Ok(())
            })?;
            if ctx.has_workspace() {
                with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                    let before = ctx.count_events(&s, "job_started").await?;
                    let wider = json!({ "kind": "command", "command": "echo x", "capabilities": ["fs.write($workspace)"] });
                    ctx.call_err(&s, "job.start", wider, &Want::code(DENIED))
                        .await?;
                    if ctx.count_events(&s, "job_started").await? != before {
                        return Err("a job that asked for an unheld grant was started".into());
                    }
                    Ok(())
                })?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "tool_without_grant",
            "axp.execution",
            "0010 s7"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(Stop::skip_optional("axp.execution does not run"));
            }
            let (name, params) = denial_tool(ctx)?;
            let baseline = ctx.baseline_grants();
            with_session!(ctx, s, ctx.open(&baseline), {
                ctx.call_err(
                    &s,
                    "job.start",
                    tool_job(&name, &params),
                    &Want::code(DENIED),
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
            "authorization",
            "read_tool_without_fs_read",
            "axp.execution",
            "0010 s7"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(Stop::skip_optional("axp.execution does not run"));
            }
            if !ctx.has_workspace() {
                return Err(Stop::skip_optional("the run has no bound workspace"));
            }
            let Some(read) = ctx.cfg.read_tool.clone() else {
                return Err(if ctx.cfg.no_tools {
                    Stop::skip_optional("the caller declared that the server has no capability")
                } else {
                    Stop::skip(
                        "no read capability: pass --builtin-tools or --read-tool NAME with --read-tool-path-param",
                    )
                });
            };
            let grant = format!("tool:{}", read.name);
            let inside = json!({ (read.path_param.as_str()): "." });
            with_session!(ctx, s, ctx.open(&[grant.as_str()]), {
                ctx.call_err(
                    &s,
                    "job.start",
                    tool_job(&read.name, &inside),
                    &Want::code(DENIED),
                )
                .await?;
                Ok(())
            })?;
            let parent = std::path::Path::new(&ctx.cfg.workspace)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    Stop::skip("the workspace has no parent directory to read outside of")
                })?;
            let outside = json!({ (read.path_param.as_str()): parent });
            with_session!(
                ctx,
                s,
                ctx.open(&[grant.as_str(), "fs.read($workspace)"]),
                {
                    ctx.call_err(
                        &s,
                        "job.start",
                        tool_job(&read.name, &outside),
                        &Want::code(DENIED),
                    )
                    .await?;
                    Ok(())
                }
            )?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "read_tool_inside_workspace",
            "axp.execution",
            "0010 s7"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(Stop::skip_optional("axp.execution does not run"));
            }
            if !ctx.has_workspace() {
                return Err(Stop::skip_optional("the run has no bound workspace"));
            }
            let Some(read) = ctx.cfg.read_tool.clone() else {
                return Err(Stop::skip_optional("no read capability is configured"));
            };
            let Some(file) = ctx.probe_file.clone() else {
                return Err(Stop::skip(format!("no file to read: {}", ctx.probe_note)));
            };
            let path = ctx.workspace_path(&file);
            let grant = format!("tool:{}", read.name);
            with_session!(
                ctx,
                s,
                ctx.open(&[grant.as_str(), "fs.read($workspace)"]),
                {
                    let params = json!({ (read.path_param.as_str()): path });
                    let job_id = ctx.start_job(&s, tool_job(&read.name, &params)).await?;
                    let status = ctx.wait_terminal(&s, &job_id).await?;
                    if status.get("status").and_then(Value::as_str) != Some("exited") {
                        return Err(format!("the read ended with {status}").into());
                    }
                    Ok(())
                }
            )?;
            Ok(())
        }
    );
}

async fn delegation(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "authorization",
            "delegate_cannot_widen",
            "axp.core",
            "0010 s7"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                let widen = Want::reason("delegation_widens");
                ctx.call_err(
                    &s,
                    "session.delegate",
                    json!({ "capabilities": ["proc.spawn"] }),
                    &widen,
                )
                .await?;
                if ctx.has_workspace() {
                    let foreign = json!({ "resources": [{ "kind": "workspace", "id": format!("{}/../axp-conformance-foreign", ctx.cfg.workspace) }] });
                    ctx.call_err(&s, "session.delegate", foreign, &widen)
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
            "authorization",
            "delegate_narrows_and_dies_with_parent",
            "axp.core",
            "0010 s5"
        ),
        {
            let parent = ctx.open(&["proc.spawn"]).await?;
            let outcome: Result<(), String> = async {
                let result = ctx
                    .call_ok(
                        &parent,
                        "session.delegate",
                        json!({ "capabilities": [] }),
                        "session.delegate.response.json",
                    )
                    .await?;
                let child = crate::ctx::session_from(result)?;
                if ctx.runs("axp.execution") && ctx.has_member("command") {
                    let job = json!({ "kind": "command", "command": "echo x" });
                    ctx.call_err(&child, "job.start", job, &Want::code(DENIED))
                        .await?;
                }
                ctx.close(&parent).await;
                let rpc = ctx.call(&child, "axp.index", json!({})).await?;
                ctx.err(&rpc, &Want::code(UNAUTHORIZED))
                    .map_err(|e| format!("a child session must end with its parent: {e}"))
            }
            .await;
            ctx.close(&parent).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "delegate_scoped_grant_narrowing",
            "axp.core",
            "0010 s7"
        ),
        {
            if !ctx.runs("axp.artifact") {
                return Err(Stop::not_applicable(
                    "axp.artifact is not offered/run, so artifact.read narrowing is not applicable",
                ));
            }
            let digest = "a".repeat(64);
            let specific = format!("artifact.read({digest})");
            let parent = ctx.open(&["artifact.read(*)"]).await?;
            let outcome: Result<(), String> = async {
                let child_res = ctx
                    .call_ok(
                        &parent,
                        "session.delegate",
                        json!({ "capabilities": [specific] }),
                        "session.delegate.response.json",
                    )
                    .await?;
                let child = crate::ctx::session_from(child_res)?;
                ctx.call_err(
                    &child,
                    "session.delegate",
                    json!({ "capabilities": ["artifact.read(*)"] }),
                    &Want::reason("delegation_widens"),
                )
                .await
                .map_err(|e| format!("narrowed child must not widen artifact.read back to *: {e}"))
            }
            .await;
            ctx.close(&parent).await;
            outcome?;
            Ok(())
        }
    );
}

async fn credentials(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "authorization",
            "closed_session_is_dead",
            "axp.core",
            "0010 s5"
        ),
        {
            let s = ctx.open(&[]).await?;
            ctx.call_ok(
                &s,
                "session.close",
                json!({}),
                "session.close.response.json",
            )
            .await?;
            for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                ctx.call_err(&s, m.name, (m.params)(), &Want::code(UNAUTHORIZED))
                    .await?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "wrong_token_on_every_method",
            "axp.core",
            "0010 s5"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                    let params = merged(
                        &(m.params)(),
                        json!({ "session_id": s.id, "cap_token": "wrong-token" }),
                    );
                    let rpc = ctx.rpc(m.name, params).await?;
                    ctx.err(&rpc, &Want::code(UNAUTHORIZED))
                        .map_err(|e| format!("{}: {e}", m.name))?;
                    if has_versions(&rpc) {
                        return Err(format!(
                            "{}: an authentication error must not carry supported_versions",
                            m.name
                        )
                        .into());
                    }
                }
                let close = ctx
                    .rpc(
                        "session.close",
                        json!({ "session_id": s.id, "cap_token": "wrong-token" }),
                    )
                    .await?;
                ctx.err(&close, &Want::code(UNAUTHORIZED))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "missing_token_on_every_method",
            "axp.core",
            "0010 s5"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                for m in METHODS.iter().filter(|m| ctx.runs(m.profile)) {
                    for omit in ["cap_token", "session_id"] {
                        let mut params = merged(
                            &(m.params)(),
                            json!({ "session_id": s.id, "cap_token": s.token }),
                        );
                        if let Some(map) = params.as_object_mut() {
                            map.remove(omit);
                        }
                        let rpc = ctx.rpc(m.name, params).await?;
                        let code = rpc
                            .error()
                            .and_then(|e| e.get("code"))
                            .and_then(Value::as_i64);
                        if rpc.status != 200 || !matches!(code, Some(UNAUTHORIZED | INVALID_PARAMS))
                        {
                            return Err(format!(
                                "{} without {omit}: expected -32004 or -32602, got {}",
                                m.name, rpc.body
                            )
                            .into());
                        }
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
            "authorization",
            "unknown_session_looks_like_wrong_token",
            "axp.core",
            "0010 s5"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                let wrong = ctx
                    .rpc(
                        "axp.index",
                        json!({ "session_id": s.id, "cap_token": "wrong-token" }),
                    )
                    .await?;
                let unknown = ctx
                    .rpc(
                        "axp.index",
                        json!({ "session_id": "s-conformance-none", "cap_token": "wrong-token" }),
                    )
                    .await?;
                if wrong.body.get("error") != unknown.body.get("error") {
                    return Err(format!(
                        "an unknown session must answer like a wrong token: {} vs {}",
                        wrong.body, unknown.body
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
            "authorization",
            "token_of_another_session",
            "axp.core",
            "0010 s5"
        ),
        {
            let a = ctx.open(&[]).await?;
            let b = match ctx.open(&[]).await {
                Ok(b) => b,
                Err(e) => {
                    ctx.close(&a).await;
                    return Err(e.into());
                }
            };
            let outcome: Result<(), String> = async {
                let crossed = [(&a.id, &b.token), (&b.id, &a.token)];
                for (id, token) in crossed {
                    let rpc = ctx
                        .rpc("axp.index", json!({ "session_id": id, "cap_token": token }))
                        .await?;
                    ctx.err(&rpc, &Want::code(UNAUTHORIZED))?;
                }
                if ctx.runs("axp.state") {
                    let url = format!("{}?session_id={}", ctx.url("/state/subscribe"), pct(&a.id));
                    let reply = ctx
                        .send(ctx.req(Method::GET, &url).bearer_auth(&b.token))
                        .await?;
                    ctx.http_err(&reply, &Want::code(UNAUTHORIZED))?;
                }
                Ok(())
            }
            .await;
            ctx.close(&a).await;
            ctx.close(&b).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "job_of_another_session",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            let a = ctx.open(&["proc.spawn"]).await?;
            let b = match ctx.open(&["proc.spawn"]).await {
                Ok(b) => b,
                Err(e) => {
                    ctx.close(&a).await;
                    return Err(e.into());
                }
            };
            let outcome: Result<(), String> = async {
                let job = ctx.run_command(&a, "echo x").await?;
                let own = json!({ "job_id": job.job_id });
                ctx.call_err(&b, "job.status", own.clone(), &Want::reason("not_found"))
                    .await?;
                ctx.call_err(&b, "job.cancel", own.clone(), &Want::reason("not_found"))
                    .await?;
                ctx.call_err(
                    &b,
                    "job.attach_ticket",
                    json!({ "kind": "job", "job_id": job.job_id }),
                    &Want::reason("not_found"),
                )
                .await?;
                let url = format!(
                    "{}?session_id={}&job_id={}",
                    ctx.url("/job/attach"),
                    pct(&b.id),
                    pct(&job.job_id)
                );
                let reply = ctx.send(b.authed(ctx.req(Method::GET, &url))).await?;
                ctx.http_err(&reply, &Want::reason("not_found"))
            }
            .await;
            ctx.close(&a).await;
            ctx.close(&b).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("authorization", "bootstrap_token", "axp.core", "0010 s5"),
        {
            let Some(token) = ctx.cfg.token.clone() else {
                return Err(Stop::skip_optional(
                    "the run has no --token, so the server is open and has no bootstrap check to test",
                ));
            };
            let params = ctx.open_params(&[]);
            for header in [
                None,
                Some("Bearer wrong-bootstrap".to_owned()),
                Some(format!("Basic {token}")),
                Some(format!("Bearer{token}")),
            ] {
                let rpc = match &header {
                    Some(h) => {
                        ctx.rpc_with(
                            "session.open",
                            params.clone(),
                            &[("authorization", h.as_str())],
                        )
                        .await?
                    }
                    None => ctx.rpc("session.open", params.clone()).await?,
                };
                ctx.err(&rpc, &Want::code(UNAUTHORIZED))
                    .map_err(|e| format!("bootstrap header {header:?}: {e}"))?;
                if has_versions(&rpc) {
                    return Err("an authentication error must not carry supported_versions".into());
                }
            }
            // The bootstrap token is not a session token, and a session token is not a bootstrap token.
            let s = ctx.open(&[]).await?;
            let outcome: Result<(), String> = async {
                let rpc = ctx
                    .rpc(
                        "axp.index",
                        json!({ "session_id": s.id, "cap_token": token }),
                    )
                    .await?;
                ctx.err(&rpc, &Want::code(UNAUTHORIZED))?;
                let header = format!("Bearer {}", s.token);
                let rpc = ctx
                    .rpc_with(
                        "session.open",
                        params.clone(),
                        &[("authorization", header.as_str())],
                    )
                    .await?;
                ctx.err(&rpc, &Want::code(UNAUTHORIZED))
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );
}

fn has_versions(rpc: &crate::http::Rpc) -> bool {
    rpc.details()
        .and_then(|d| d.get("supported_versions"))
        .is_some()
}

/// A missing credential gives 401, or 400 when the server reads it as a missing field.
fn missing_credential(ctx: &Ctx<'_>, reply: &Reply) -> Result<(), String> {
    let body = reply.json()?;
    let code = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64);
    let expected = match code {
        Some(UNAUTHORIZED) => 401,
        Some(INVALID_PARAMS) => 400,
        other => return Err(format!("expected -32004 or -32602, got {other:?}: {body}")),
    };
    if reply.status != expected {
        return Err(format!(
            "code {code:?} must travel with HTTP {expected}, got {}",
            reply.status
        ));
    }
    let err = body.get("error").ok_or("no error object")?;
    ctx.check_error(err, &Want::default())
}

async fn routes(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "authorization",
            "http_routes_require_credentials",
            "axp.core",
            "0010 s8"
        ),
        {
            let sha = "0".repeat(64);
            let mut routes: Vec<(&str, Method, String)> = Vec::new();
            if ctx.runs("axp.execution") {
                routes.push((
                    "axp.execution",
                    Method::GET,
                    format!("{}?job_id=j-none", ctx.url("/job/attach")),
                ));
                routes.push(("axp.execution", Method::POST, ctx.url("/job/attach")));
            }
            if ctx.runs("axp.state") {
                routes.push(("axp.state", Method::GET, ctx.url("/state/subscribe")));
                routes.push(("axp.state", Method::POST, ctx.url("/state/subscribe")));
            }
            if ctx.runs("axp.artifact") {
                routes.push((
                    "axp.artifact",
                    Method::GET,
                    ctx.url(&format!("/artifacts/{sha}")),
                ));
                routes.push(("axp.artifact", Method::PUT, ctx.url("/artifacts")));
            }
            with_session!(ctx, s, ctx.open(&[]), {
                for (_, method, url) in &routes {
                    let build = |rb: reqwest::RequestBuilder| {
                        if *method == Method::PUT {
                            rb.header("content-type", "application/octet-stream")
                                .body("x")
                        } else if *method == Method::POST {
                            rb.json(&json!({ "job_id": "j-none" }))
                        } else {
                            rb
                        }
                    };
                    let bare = ctx.send(build(ctx.req(method.clone(), url))).await?;
                    missing_credential(ctx, &bare)
                        .map_err(|e| format!("{method} {url} with no credentials: {e}"))?;
                    let wrong = ctx
                        .send(build(
                            ctx.req(method.clone(), url)
                                .bearer_auth("wrong-token")
                                .header("x-axp-session-id", &s.id),
                        ))
                        .await?;
                    ctx.http_err(&wrong, &Want::code(UNAUTHORIZED))
                        .map_err(|e| format!("{method} {url} with a wrong token: {e}"))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "authorization",
            "cap_token_in_url_is_refused",
            "axp.core",
            "0010 s8"
        ),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                let mut urls = Vec::new();
                if ctx.runs("axp.execution") {
                    urls.push(ctx.url("/job/attach"));
                }
                if ctx.runs("axp.state") {
                    urls.push(ctx.url("/state/subscribe"));
                }
                for base in urls {
                    let url = format!(
                        "{base}?session_id={}&cap_token={}&job_id=j-none",
                        pct(&s.id),
                        pct(&s.token)
                    );
                    let reply = ctx.send(ctx.req(Method::GET, &url)).await?;
                    ctx.http_err(&reply, &Want::code(UNAUTHORIZED))
                        .map_err(|e| format!("{base}: {e}"))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );
}

/// Fetch `GET /job/attach` with a ticket.
async fn use_ticket(ctx: &Ctx<'_>, ticket: &str, job_id: &str) -> Result<Reply, String> {
    let url = format!(
        "{}?ticket={}&job_id={}",
        ctx.url("/job/attach"),
        pct(ticket),
        pct(job_id)
    );
    ctx.send(ctx.req(Method::GET, &url)).await
}

async fn ticket_for(ctx: &Ctx<'_>, s: &Session, job_id: &str) -> Result<(String, Value), String> {
    ctx.attach_ticket(s, json!({ "kind": "job", "job_id": job_id }))
        .await
}

async fn tickets(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "authorization",
            "attach_ticket_is_single_use_and_bound",
            "axp.execution",
            "0010 s5 s8"
        ),
        {
            need_command_jobs(ctx)?;
            let s = ctx.open(&["proc.spawn"]).await?;
            let outcome: Result<(), String> = async {
                let one = ctx.run_command(&s, "echo one").await?;
                let two = ctx.run_command(&s, "echo two").await?;
                let (ticket, _) = ticket_for(ctx, &s, &one.job_id).await?;
                let first = use_ticket(ctx, &ticket, &one.job_id).await?;
                if first.status != 200 {
                    return Err(format!(
                        "a fresh ticket must attach, got HTTP {}: {}",
                        first.status,
                        first.text()
                    ));
                }
                let again = use_ticket(ctx, &ticket, &one.job_id).await?;
                ctx.http_err(&again, &Want::code(UNAUTHORIZED))
                    .map_err(|e| format!("second use of a ticket: {e}"))?;

                let (ticket, _) = ticket_for(ctx, &s, &one.job_id).await?;
                let wrong_job = use_ticket(ctx, &ticket, &two.job_id).await?;
                if wrong_job.status == 200 {
                    return Err("a ticket for one job must not attach another job".to_owned());
                }
                ctx.http_err(&wrong_job, &Want::default())
                    .map_err(|e| format!("ticket for another job: {e}"))?;

                if ctx.runs("axp.state") {
                    let (state_ticket, _) = ctx
                        .attach_ticket(&s, json!({ "kind": "state_subscribe" }))
                        .await?;
                    let crossed = use_ticket(ctx, &state_ticket, &one.job_id).await?;
                    if crossed.status == 200 {
                        return Err("a state_subscribe ticket must not attach a job".to_owned());
                    }
                }

                let (ticket, _) = ticket_for(ctx, &s, &one.job_id).await?;
                ctx.close(&s).await;
                let after = use_ticket(ctx, &ticket, &one.job_id).await?;
                if after.status == 200 {
                    return Err("a ticket must die with its session".to_owned());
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
            "authorization",
            "attach_ticket_expires",
            "axp.execution",
            "0010 s8"
        ),
        {
            need_command_jobs(ctx)?;
            if !ctx.cfg.slow {
                return Err(Stop::skip_optional(
                    "the ticket lives 30 seconds: pass --slow to wait for it",
                ));
            }
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo expiry").await?;
                let (ticket, result) = ticket_for(ctx, &s, &job.job_id).await?;
                let expires = result
                    .get("expires_at_millis")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if expires == 0 {
                    return Err("expires_at_millis is missing".into());
                }
                tokio::time::sleep(Duration::from_secs(31)).await;
                let late = use_ticket(ctx, &ticket, &job.job_id).await?;
                ctx.http_err(&late, &Want::code(UNAUTHORIZED))
                    .map_err(|e| format!("expired ticket: {e}"))?;
                Ok(())
            })?;
            Ok(())
        }
    );
}
