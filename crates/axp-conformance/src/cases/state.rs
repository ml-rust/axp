//! `axp.state`: reads, batches and the change stream (RFC 0010 section 8).

use axp_proto::MAX_SAFE_INTEGER;
use reqwest::Method;
use serde_json::{Value, json};

use crate::check::{UNAUTHORIZED, Want};
use crate::ctx::{Ctx, Session, WAIT_LIMIT, case, spec, with_session};
use crate::http::{SseEvent, read_sse};
use crate::report::Stop;

const PRESENCE: &str = "state://host/presence";

/// Open the stream with bearer credentials and a JSON body.
async fn subscribe(
    ctx: &Ctx<'_>,
    s: &Session,
    body: Value,
    last_event_id: Option<u64>,
) -> Result<reqwest::Response, String> {
    let mut rb = s
        .authed(ctx.req(Method::POST, &ctx.url("/state/subscribe")))
        .json(&body);
    if let Some(id) = last_event_id {
        rb = rb.header("Last-Event-ID", id.to_string());
    }
    let resp = ctx.open_stream(rb).await?;
    if resp.status().as_u16() != 200 {
        return Err(format!(
            "POST /state/subscribe answered HTTP {}",
            resp.status()
        ));
    }
    let kind = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if !kind.starts_with("text/event-stream") {
        return Err(format!(
            "the stream must be text/event-stream, got `{kind}`"
        ));
    }
    Ok(resp)
}

/// The URI of the first entry of a `state.list` result.
fn first_uri(list: &Value) -> Option<String> {
    list.get("entries")
        .and_then(Value::as_array)
        .and_then(|e| e.first())
        .and_then(|e| e.get("uri"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn check_change(ctx: &Ctx<'_>, event: &SseEvent) -> Result<u64, String> {
    ctx.schemas
        .check("state.change.event.json", "", &event.json()?)?;
    event.seq()
}

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec("state", "list_and_read", "axp.state", "0010 s8"),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                let list = ctx
                    .call_ok(&s, "state.list", json!({}), "state.list.response.json")
                    .await?;
                let first = first_uri(&list);
                ctx.call_err(
                    &s,
                    "state.read",
                    json!({ "uri": "state://conformance/none" }),
                    &Want::reason("not_found"),
                )
                .await?;
                let rpc = ctx
                    .call(&s, "state.read", json!({ "uri": PRESENCE }))
                    .await?;
                if rpc.error().is_none() {
                    let result = ctx.ok(&rpc, "state.read.response.json")?;
                    let value = result.get("value").cloned().unwrap_or(Value::Null);
                    ctx.schemas
                        .check("common.json", "#/$defs/host_presence", &value)?;
                } else {
                    ctx.err(&rpc, &Want::reason("not_found"))?;
                }
                let Some(uri) = first else {
                    return Err(Stop::not_applicable(
                        "the server publishes no state, so no existing URI can be read",
                    ));
                };
                let read = ctx
                    .call_ok(
                        &s,
                        "state.read",
                        json!({ "uri": uri }),
                        "state.read.response.json",
                    )
                    .await?;
                if read.get("uri").and_then(Value::as_str) != Some(uri.as_str()) {
                    return Err(format!("state.read answered for another URI: {read}").into());
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(ctx, spec("state", "read_batch", "axp.state", "0010 s8"), {
        with_session!(ctx, s, ctx.open(&[]), {
            let list = ctx
                .call_ok(&s, "state.list", json!({}), "state.list.response.json")
                .await?;
            let Some(uri) = first_uri(&list) else {
                return Err(Stop::not_applicable(
                    "the server publishes no state, so a batch has no real URI",
                ));
            };
            let batch = ctx
                .call_ok(
                    &s,
                    "state.read_batch",
                    json!({ "uris": [uri] }),
                    "state.read_batch.response.json",
                )
                .await?;
            let entries = batch.get("entries").and_then(Value::as_object);
            if !entries.is_some_and(|m| m.contains_key(&uri)) {
                return Err(format!("the batch must hold an entry for `{uri}`: {batch}").into());
            }
            ctx.call_err(
                &s,
                "state.read_batch",
                json!({ "uris": [uri, "state://conformance/none"] }),
                &Want::reason("not_found"),
            )
            .await?;
            Ok(())
        })?;
        Ok(())
    });

    case!(
        ctx,
        spec("state", "subscribe_routes", "axp.state", "0010 s8"),
        {
            let s = ctx.open(&[]).await?;
            let outcome: Result<(), String> = async {
                let _post = subscribe(ctx, &s, json!({}), None).await?;
                let url = format!(
                    "{}?session_id={}",
                    ctx.url("/state/subscribe"),
                    crate::http::pct(&s.id)
                );
                let get = ctx
                    .open_stream(s.authed(ctx.req(Method::GET, &url)))
                    .await?;
                if get.status().as_u16() != 200 {
                    return Err(format!(
                        "GET /state/subscribe answered HTTP {}",
                        get.status()
                    ));
                }
                let (ticket, _) = ctx
                    .attach_ticket(&s, json!({ "kind": "state_subscribe" }))
                    .await?;
                let url = format!(
                    "{}?ticket={}",
                    ctx.url("/state/subscribe"),
                    crate::http::pct(&ticket)
                );
                let mut by_ticket = ctx.open_stream(ctx.req(Method::GET, &url)).await?;
                if by_ticket.status().as_u16() != 200 {
                    return Err(format!(
                        "a ticket must open the stream, got HTTP {}",
                        by_ticket.status()
                    ));
                }
                // The stream must end when the session closes.
                ctx.close(&s).await;
                let stream = read_sse(&mut by_ticket, WAIT_LIMIT, &|_| false).await?;
                if !stream.ended {
                    return Err("the stream must end when its session closes".to_owned());
                }
                Ok(())
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );

    case!(ctx, spec("state", "replay_gap", "axp.state", "0010 s8"), {
        with_session!(ctx, s, ctx.open(&[]), {
            let rb = s
                .authed(ctx.req(Method::POST, &ctx.url("/state/subscribe")))
                .json(&json!({ "from_seq": MAX_SAFE_INTEGER }));
            let reply = ctx.send(rb).await?;
            ctx.http_err(&reply, &Want::reason("replay_gap"))?;
            let details = reply
                .json()?
                .get("error")
                .and_then(crate::check::details_of)
                .cloned()
                .unwrap_or(Value::Null);
            for key in ["earliest_seq", "latest_seq"] {
                if details.get(key).and_then(Value::as_u64).is_none() {
                    return Err(format!("replay_gap must carry details.{key}: {details}").into());
                }
            }
            let rb = s
                .authed(ctx.req(Method::POST, &ctx.url("/state/subscribe")))
                .header("Last-Event-ID", MAX_SAFE_INTEGER.to_string())
                .json(&json!({}));
            let reply = ctx.send(rb).await?;
            ctx.http_err(&reply, &Want::reason("replay_gap"))?;
            Ok(())
        })?;
        Ok(())
    });

    case!(
        ctx,
        spec("state", "change_event_and_resume", "axp.state", "0010 s8"),
        {
            let Some(trigger) = ctx.cfg.state_trigger.clone() else {
                return Err(Stop::skip_optional(
                    "RFC 0010 gives a client no way to change host state: pass --state-change-hook to run this case",
                ));
            };
            with_session!(ctx, s, ctx.open(&[]), {
                let fire = || {
                    let trigger = trigger.clone();
                    async move {
                        tokio::task::spawn_blocking(move || trigger.fire())
                            .await
                            .map_err(|e| format!("the state change task died: {e}"))?
                    }
                };
                let mut live = subscribe(ctx, &s, json!({}), None).await?;
                fire().await?;
                let first = read_sse(&mut live, WAIT_LIMIT, &|e| !e.is_empty()).await?;
                let event = first
                    .events
                    .first()
                    .ok_or("no state.change event after the host changed state")?;
                let seq = check_change(ctx, event)?;
                fire().await?;
                let mut resumed = subscribe(ctx, &s, json!({}), Some(seq)).await?;
                let more = read_sse(&mut resumed, WAIT_LIMIT, &|e| !e.is_empty()).await?;
                let next = more
                    .events
                    .first()
                    .ok_or("the resumed stream must replay the change after Last-Event-ID")?;
                let next_seq = check_change(ctx, next)?;
                if next_seq != seq + 1 {
                    return Err(format!(
                        "Last-Event-ID {seq} must resume at {}, got {next_seq}",
                        seq + 1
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
        spec("state", "revision_monotonicity", "axp.state", "0010 s8"),
        {
            with_session!(ctx, s, ctx.open(&[]), {
                let list = ctx
                    .call_ok(&s, "state.list", json!({}), "state.list.response.json")
                    .await?;
                let Some(uri) = first_uri(&list) else {
                    return Err(Stop::not_applicable(
                        "the server publishes no state, so revision monotonicity cannot be checked",
                    ));
                };
                let first = ctx
                    .call_ok(
                        &s,
                        "state.read",
                        json!({ "uri": uri }),
                        "state.read.response.json",
                    )
                    .await?;
                let rev1 = first
                    .get("revision")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("state.read missing numeric revision: {first}"))?;
                let second = ctx
                    .call_ok(
                        &s,
                        "state.read",
                        json!({ "uri": uri }),
                        "state.read.response.json",
                    )
                    .await?;
                let rev2 = second
                    .get("revision")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("state.read missing numeric revision: {second}"))?;
                if rev2 < rev1 {
                    return Err(
                        format!("state revision regressed for `{uri}`: {rev2} < {rev1}").into(),
                    );
                }
                if rev2 == rev1 && second.get("value") != first.get("value") {
                    return Err(format!(
                        "state value changed for `{uri}` without advancing revision {rev1}"
                    )
                    .into());
                }
                let filtered = ctx
                    .call_ok(
                        &s,
                        "state.list",
                        json!({ "prefix": uri }),
                        "state.list.response.json",
                    )
                    .await?;
                if let Some(entries) = filtered.get("entries").and_then(Value::as_array) {
                    for entry in entries {
                        let entry_uri = entry.get("uri").and_then(Value::as_str).unwrap_or("");
                        if !entry_uri.starts_with(&uri) {
                            return Err(format!(
                                "state.list(prefix={uri}) returned non-matching entry `{entry_uri}`"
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
            "state",
            "closed_session_cannot_access_state",
            "axp.state",
            "0010 s5 s8"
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
            ctx.call_err(&s, "state.list", json!({}), &Want::code(UNAUTHORIZED))
                .await?;
            ctx.call_err(
                &s,
                "state.read",
                json!({ "uri": PRESENCE }),
                &Want::code(UNAUTHORIZED),
            )
            .await?;
            let sub = ctx
                .send(
                    s.authed(ctx.req(Method::POST, &ctx.url("/state/subscribe")))
                        .json(&json!({})),
                )
                .await?;
            ctx.http_err(&sub, &Want::code(UNAUTHORIZED))?;
            Ok(())
        }
    );
}
