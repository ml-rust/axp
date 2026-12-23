//! `axp.execution`: jobs, event streams, cancel and idempotency (RFC 0010 section 5).

use reqwest::Method;
use serde_json::{Value, json};

use super::authorization::need_command_jobs;
use crate::check::{INVALID_PARAMS, Want};
use crate::ctx::{Ctx, Session, case, spec, with_session};
use crate::http::{SseEvent, pct, read_sse};
use crate::report::Stop;

/// Check every frame of a job stream and return the `seq` numbers.
fn check_frames(ctx: &Ctx<'_>, events: &[SseEvent]) -> Result<Vec<u64>, String> {
    let mut seqs: Vec<u64> = Vec::new();
    for event in events {
        let frame = event.json()?;
        ctx.schemas.check("job.event.json", "", &frame)?;
        let seq = event.seq()?;
        if let Some(last) = seqs.last()
            && seq <= *last
        {
            return Err(format!("seq must grow: {seq} follows {last}"));
        }
        seqs.push(seq);
    }
    Ok(seqs)
}

fn attach_url(ctx: &Ctx<'_>, s: &Session, job_id: &str, extra: &str) -> String {
    format!(
        "{}?session_id={}&job_id={}{extra}",
        ctx.url("/job/attach"),
        pct(&s.id),
        pct(job_id)
    )
}

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "execution",
            "command_job_end_to_end",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo conformance_ok").await?;
                if job.status.get("status").and_then(Value::as_str) != Some("exited")
                    || job.status.get("code").and_then(Value::as_i64) != Some(0)
                {
                    return Err(format!("expected exited with code 0, got {}", job.status).into());
                }
                if !job.stdout.contains("conformance_ok") {
                    return Err(format!("stdout lacks the echoed text: {:?}", job.stdout).into());
                }
                let events = ctx.attach_events(&s, &job.job_id, None).await?;
                check_frames(ctx, &events)?;
                let last = events
                    .last()
                    .ok_or("the stream of a finished job has no frame")?
                    .json()?;
                if last.get("kind").and_then(Value::as_str) != Some("terminal") {
                    return Err(format!("the last frame must be terminal, got {last}").into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "exit_code_is_reported",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "exit 3").await?;
                if job.status.get("status").and_then(Value::as_str) != Some("exited")
                    || job.status.get("code").and_then(Value::as_i64) != Some(3)
                {
                    return Err(format!("expected exited with code 3, got {}", job.status).into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "resume_with_last_event_id",
            "axp.execution",
            "0010 s8"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo resume").await?;
                let all = ctx.attach_events(&s, &job.job_id, None).await?;
                let seqs = check_frames(ctx, &all)?;
                if seqs.len() < 2 {
                    return Err(
                        format!("a finished job needs at least 2 frames, got {seqs:?}").into(),
                    );
                }
                let first = seqs[0];
                let rest = ctx.attach_events(&s, &job.job_id, Some(first)).await?;
                let resumed = check_frames(ctx, &rest)?;
                if resumed != seqs[1..] {
                    return Err(format!(
                        "Last-Event-ID {first} must resume at {}: got {resumed:?}, want {:?}",
                        first + 1,
                        &seqs[1..]
                    )
                    .into());
                }
                // Last-Event-ID wins over from_offset.
                let url = attach_url(ctx, &s, &job.job_id, "&from_offset=0");
                let rb = s
                    .authed(ctx.req(Method::GET, &url))
                    .header("Last-Event-ID", first.to_string());
                let mut resp = ctx.open_stream(rb).await?;
                let stream = read_sse(&mut resp, crate::ctx::WAIT_LIMIT, &|_| false).await?;
                let both = check_frames(ctx, &stream.events)?;
                if both != seqs[1..] {
                    return Err(
                        format!("Last-Event-ID must win over from_offset: got {both:?}").into(),
                    );
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("execution", "post_attach", "axp.execution", "0010 s8"),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo post").await?;
                let rb = s
                    .authed(ctx.req(Method::POST, &ctx.url("/job/attach")))
                    .json(&json!({ "job_id": job.job_id }));
                let mut resp = ctx.open_stream(rb).await?;
                if resp.status().as_u16() != 200 {
                    return Err(format!("POST /job/attach answered HTTP {}", resp.status()).into());
                }
                let kind = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                if !kind.starts_with("text/event-stream") {
                    return Err(format!(
                        "POST /job/attach must answer text/event-stream, got `{kind}`"
                    )
                    .into());
                }
                let stream = read_sse(&mut resp, crate::ctx::WAIT_LIMIT, &|_| false).await?;
                check_frames(ctx, &stream.events)?;
                let mut kinds = Vec::new();
                for event in &stream.events {
                    let frame = event.json()?;
                    kinds.push(frame["kind"].as_str().unwrap_or("").to_owned());
                }
                if !kinds.iter().any(|k| k == "log")
                    || kinds.last().map(String::as_str) != Some("terminal")
                {
                    return Err(format!(
                        "POST /job/attach must replay the log and end with the terminal event, got {kinds:?}"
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
            "execution",
            "replay_gap_on_attach",
            "axp.execution",
            "0010 s8"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo gap").await?;
                let gap = axp_proto::MAX_SAFE_INTEGER;
                let url = attach_url(ctx, &s, &job.job_id, &format!("&from_offset={gap}"));
                let reply = ctx.send(s.authed(ctx.req(Method::GET, &url))).await?;
                ctx.http_err(&reply, &Want::reason("replay_gap"))?;
                let url = attach_url(ctx, &s, &job.job_id, "");
                let reply = ctx
                    .send(
                        s.authed(ctx.req(Method::GET, &url))
                            .header("Last-Event-ID", gap.to_string()),
                    )
                    .await?;
                ctx.http_err(&reply, &Want::reason("replay_gap"))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "cancel_a_running_job",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let id = ctx
                    .start_job(
                        &s,
                        json!({ "kind": "command", "command": ctx.cfg.long_command }),
                    )
                    .await?;
                ctx.call_ok(
                    &s,
                    "job.cancel",
                    json!({ "job_id": id }),
                    "job.cancel.response.json",
                )
                .await?;
                let status = ctx.wait_terminal(&s, &id).await?;
                if status.get("status").and_then(Value::as_str) != Some("killed") {
                    return Err(format!("a cancelled job must end as killed, got {status}").into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "wait_ms_returns_the_final_status",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let extra = json!({ "kind": "command", "command": "echo wait", "wait_ms": 10_000 });
                let started = ctx
                    .call_ok(&s, "job.start", extra, "job.start.response.json")
                    .await?;
                let status = started
                    .get("status")
                    .and_then(|s| s.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !crate::ctx::is_final(status) {
                    return Err(format!(
                        "wait_ms of 10 s on a quick job must return its final status: {started}"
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
        spec("execution", "idempotency_key", "axp.execution", "0010 s5"),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = json!({ "kind": "command", "command": "echo idem", "idempotency_key": "conformance-key-1" });
                let one = ctx
                    .call_ok(&s, "job.start", job.clone(), "job.start.response.json")
                    .await?;
                let two = ctx
                    .call_ok(&s, "job.start", job, "job.start.response.json")
                    .await?;
                if one.get("job_id") != two.get("job_id") {
                    return Err(format!(
                        "the same key and request must give the same job: {one} vs {two}"
                    )
                    .into());
                }
                let other = json!({ "kind": "command", "command": "echo other", "idempotency_key": "conformance-key-1" });
                ctx.call_err(
                    &s,
                    "job.start",
                    other,
                    &Want::reason("idempotency_conflict"),
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("execution", "unknown_job", "axp.execution", "0010 s5"),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                for method in ["job.status", "job.cancel"] {
                    ctx.call_err(
                        &s,
                        method,
                        json!({ "job_id": "j-conformance-none" }),
                        &Want::reason("not_found"),
                    )
                    .await?;
                }
                let url = attach_url(ctx, &s, "j-conformance-none", "");
                let reply = ctx.send(s.authed(ctx.req(Method::GET, &url))).await?;
                ctx.http_err(&reply, &Want::reason("not_found"))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("execution", "capability_job", "axp.execution", "0010 s5"),
        {
            let (name, params) = if let Some(tool) = ctx.cfg.tool.clone() {
                (tool.name, tool.params)
            } else if let (Some(read), Some(file)) =
                (ctx.cfg.read_tool.clone(), ctx.probe_file.clone())
            {
                let path = ctx.workspace_path(&file);
                (read.name, json!({ (read.path_param.as_str()): path }))
            } else if ctx.cfg.no_tools {
                return Err(Stop::not_applicable(
                    "the caller declared that the server has no capability",
                ));
            } else {
                return Err(Stop::skip(
                    "no capability to run: pass --tool NAME with --tool-params, --builtin-tools, or --no-tools",
                ));
            };
            let grant = format!("tool:{name}");
            let grants: Vec<&str> = if ctx.has_workspace() {
                vec![grant.as_str(), "fs.read($workspace)"]
            } else {
                vec![grant.as_str()]
            };
            with_session!(ctx, s, ctx.open(&grants), {
                let job = json!({ "kind": "capability", "name": name, "params": params });
                let id = ctx.start_job(&s, job).await?;
                let status = ctx.wait_terminal(&s, &id).await?;
                if status.get("status").and_then(Value::as_str) != Some("exited") {
                    return Err(format!("the capability job ended with {status}").into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "unknown_capability_rejected",
            "axp.execution",
            "0010 s5"
        ),
        {
            let ghost = "conformance_no_such_capability";
            let grant = format!("tool:{ghost}");
            with_session!(ctx, s, ctx.open(&[grant.as_str()]), {
                let job = json!({
                    "kind": "capability",
                    "name": ghost,
                    "params": {},
                });
                let rpc = ctx.call(&s, "job.start", job).await?;
                if rpc.error().is_none() {
                    return Err(format!(
                        "job.start for unregistered capability `{ghost}` must fail, got {}",
                        rpc.body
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
            "execution",
            "capability_schema_validation",
            "axp.execution",
            "0010 s4 s5"
        ),
        {
            let Some(read) = ctx.cfg.read_tool.clone() else {
                return Err(Stop::not_applicable(
                    "no --read-tool / --builtin-tools configured for schema validation check",
                ));
            };
            let grant = format!("tool:{}", read.name);
            let grants: Vec<&str> = if ctx.has_workspace() {
                vec![grant.as_str(), "fs.read($workspace)"]
            } else {
                vec![grant.as_str()]
            };
            with_session!(ctx, s, ctx.open(&grants), {
                let missing_param = json!({
                    "kind": "capability",
                    "name": read.name,
                    "params": {},
                });
                ctx.call_err(&s, "job.start", missing_param, &Want::code(INVALID_PARAMS))
                    .await
                    .map_err(|e| format!("missing required param must be rejected: {e}"))?;
                let wrong_type = json!({
                    "kind": "capability",
                    "name": read.name,
                    "params": { (read.path_param.as_str()): 12345 },
                });
                ctx.call_err(&s, "job.start", wrong_type, &Want::code(INVALID_PARAMS))
                    .await
                    .map_err(|e| format!("wrong param type must be rejected: {e}"))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "terminal_state_integrity",
            "axp.execution",
            "0010 s5"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo terminal-check").await?;
                let url = attach_url(ctx, &s, &job.job_id, "&from_offset=0");
                let mut stream = ctx
                    .open_stream(s.authed(ctx.req(Method::GET, &url)))
                    .await?;
                let events = read_sse(&mut stream, crate::ctx::WAIT_LIMIT, &|e| {
                    e.iter().any(|ev| {
                        ev.json()
                            .ok()
                            .and_then(|v| {
                                v.get("kind")
                                    .and_then(Value::as_str)
                                    .map(|k| k == "terminal")
                            })
                            .unwrap_or(false)
                    })
                })
                .await?;
                check_frames(ctx, &events.events)?;
                let mut terminal_count = 0usize;
                let mut terminal_status: Option<Value> = None;
                for (idx, ev) in events.events.iter().enumerate() {
                    let frame = ev.json()?;
                    if frame.get("job_id").and_then(Value::as_str) != Some(job.job_id.as_str()) {
                        return Err(format!(
                            "event attributed to wrong job_id: {frame} (want {})",
                            job.job_id
                        )
                        .into());
                    }
                    if frame.get("kind").and_then(Value::as_str) == Some("terminal") {
                        terminal_count += 1;
                        terminal_status = frame.get("status").cloned();
                        if idx + 1 != events.events.len() {
                            return Err(format!(
                                "events appeared after terminal frame in stream for {}",
                                job.job_id
                            )
                            .into());
                        }
                    }
                }
                if terminal_count != 1 {
                    return Err(
                        format!("expected exactly 1 terminal event, got {terminal_count}").into(),
                    );
                }
                let status_resp = ctx
                    .call_ok(
                        &s,
                        "job.status",
                        json!({ "job_id": job.job_id }),
                        "job.status.response.json",
                    )
                    .await?;
                if status_resp.get("status") != terminal_status.as_ref() {
                    return Err(format!(
                        "job.status disagrees with terminal event: status={status_resp} vs terminal={terminal_status:?}"
                    )
                    .into());
                }
                // Cancelling an already-terminal job must not alter its terminal status.
                let _ = ctx
                    .call(&s, "job.cancel", json!({ "job_id": job.job_id }))
                    .await?;
                let after = ctx
                    .call_ok(
                        &s,
                        "job.status",
                        json!({ "job_id": job.job_id }),
                        "job.status.response.json",
                    )
                    .await?;
                if after.get("status") != status_resp.get("status") {
                    return Err(format!(
                        "terminal status mutated after cancel: before={status_resp} after={after}"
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
            "execution",
            "invalid_resume_offset",
            "axp.execution",
            "0010 s8"
        ),
        {
            need_command_jobs(ctx)?;
            with_session!(ctx, s, ctx.open(&["proc.spawn"]), {
                let job = ctx.run_command(&s, "echo resume-check").await?;
                let bad_get_url = attach_url(ctx, &s, &job.job_id, "&from_offset=not-a-number");
                let reply = ctx
                    .send(s.authed(ctx.req(Method::GET, &bad_get_url)))
                    .await?;
                ctx.http_err(&reply, &Want::code(INVALID_PARAMS))
                    .map_err(|e| format!("GET /job/attach with invalid from_offset: {e}"))?;
                let overflow_get_url = attach_url(
                    ctx,
                    &s,
                    &job.job_id,
                    &format!("&from_offset={}", axp_proto::MAX_SAFE_INTEGER + 1),
                );
                let overflow_get = ctx
                    .send(s.authed(ctx.req(Method::GET, &overflow_get_url)))
                    .await?;
                ctx.http_err(&overflow_get, &Want::reason("integer_out_of_range"))
                    .map_err(|e| format!("GET /job/attach with >2^53-1 from_offset: {e}"))?;
                let post = ctx
                    .send(
                        s.authed(ctx.req(Method::POST, &ctx.url("/job/attach")))
                            .json(&json!({
                                "job_id": job.job_id,
                                "from_offset": axp_proto::MAX_SAFE_INTEGER + 1
                            })),
                    )
                    .await?;
                ctx.http_err(&post, &Want::reason("integer_out_of_range"))
                    .map_err(|e| format!("POST /job/attach with >2^53-1 from_offset: {e}"))?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "execution",
            "approval_lifecycle",
            "axp.execution",
            "0010 s5"
        ),
        {
            let Some(tool) = ctx.cfg.approval_tool.clone() else {
                return Err(Stop::skip_optional(
                    "no --approval-tool configured: RFC 0010 gives no wire trigger for approvals",
                ));
            };
            let grant = format!("tool:{}", tool.name);
            let grants: Vec<&str> = if ctx.has_workspace() {
                vec![grant.as_str(), "fs.read($workspace)"]
            } else {
                vec![grant.as_str()]
            };
            let owner = ctx.open(&grants).await?;
            let other = ctx.open(&grants).await?;
            let outcome: Result<(), String> = async {
                let job_req = json!({
                    "kind": "capability",
                    "name": tool.name,
                    "params": tool.params,
                });
                // 1. Start and reject.
                let j1 = ctx.start_job(&owner, job_req.clone()).await?;
                let mut apr1 = None;
                let deadline = std::time::Instant::now() + crate::ctx::WAIT_LIMIT;
                while std::time::Instant::now() < deadline {
                    let st = ctx
                        .call_ok(
                            &owner,
                            "job.status",
                            json!({ "job_id": j1 }),
                            "job.status.response.json",
                        )
                        .await?;
                    if st.pointer("/status/status").and_then(Value::as_str)
                        == Some("awaiting_approval")
                    {
                        apr1 = st
                            .pointer("/status/approval_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                let approval_id =
                    apr1.ok_or_else(|| format!("job `{j1}` never entered awaiting_approval"))?;

                // Foreign session cannot resolve owner's approval.
                ctx.call_err(
                    &other,
                    "job.respond",
                    json!({
                        "job_id": j1,
                        "approval_id": approval_id,
                        "decision": "approve",
                    }),
                    &Want::reason("not_found"),
                )
                .await?;

                // Reject -> terminal Failed.
                ctx.call_ok(
                    &owner,
                    "job.respond",
                    json!({
                        "job_id": j1,
                        "approval_id": approval_id,
                        "decision": "reject",
                    }),
                    "job.respond.response.json",
                )
                .await?;
                let rejected_status = ctx.wait_terminal(&owner, &j1).await?;
                if rejected_status.get("status").and_then(Value::as_str) != Some("failed") {
                    return Err(format!(
                        "rejected approval job must terminate as failed, got {rejected_status}"
                    ));
                }

                // 2. Start and approve -> terminal Exited.
                let j2 = ctx.start_job(&owner, job_req).await?;
                let mut apr2 = None;
                let deadline = std::time::Instant::now() + crate::ctx::WAIT_LIMIT;
                while std::time::Instant::now() < deadline {
                    let st = ctx
                        .call_ok(
                            &owner,
                            "job.status",
                            json!({ "job_id": j2 }),
                            "job.status.response.json",
                        )
                        .await?;
                    if st.pointer("/status/status").and_then(Value::as_str)
                        == Some("awaiting_approval")
                    {
                        apr2 = st
                            .pointer("/status/approval_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                let approval_id_2 =
                    apr2.ok_or_else(|| format!("job `{j2}` never entered awaiting_approval"))?;
                ctx.call_ok(
                    &owner,
                    "job.respond",
                    json!({
                        "job_id": j2,
                        "approval_id": approval_id_2,
                        "decision": "approve",
                    }),
                    "job.respond.response.json",
                )
                .await?;
                let approved_status = ctx.wait_terminal(&owner, &j2).await?;
                if approved_status.get("status").and_then(Value::as_str) != Some("exited") {
                    return Err(format!(
                        "approved job must terminate as exited, got {approved_status}"
                    ));
                }
                Ok(())
            }
            .await;
            ctx.close(&other).await;
            ctx.close(&owner).await;
            outcome?;
            Ok(())
        }
    );
}
