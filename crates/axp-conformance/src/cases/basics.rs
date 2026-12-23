//! `axp.core` positive paths (RFC 0010 section 3).

use serde_json::{Value, json};

use crate::check::{UNAUTHORIZED, Want};
use crate::ctx::{Ctx, case, session_from, spec, with_session};
use crate::report::Stop;

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec(
            "core",
            "session_open_reports_workspace_and_grants",
            "axp.core",
            "0010 s3"
        ),
        {
            if !ctx.has_workspace() {
                let s = ctx.open(&[]).await?;
                ctx.close(&s).await;
                let resources = s
                    .open
                    .get("resources")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("resources must be an array: {}", s.open))?;
                for want in ctx.cfg.resolved_resources() {
                    if !resources.iter().any(|r| {
                        r.get("kind").and_then(Value::as_str) == Some(want.kind.as_str())
                            && r.get("id").and_then(Value::as_str) == Some(want.id.as_str())
                    }) {
                        return Err(format!(
                            "the bound resource `{}:{}` is missing from resources: {}",
                            want.kind, want.id, s.open
                        )
                        .into());
                    }
                }
                return Ok(());
            }
            let s = ctx.open(&["proc.spawn", "fs.read($workspace)"]).await?;
            ctx.close(&s).await;
            let resources = s
                .open
                .get("resources")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !resources
                .iter()
                .any(|r| r.get("kind").and_then(Value::as_str) == Some("workspace"))
            {
                return Err(
                    format!("the bound workspace is missing from resources: {}", s.open).into(),
                );
            }
            let grants = s
                .open
                .get("grants")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            // A server can report the path that `$workspace` stands for.
            for (want, prefix) in [
                ("proc.spawn", "proc.spawn"),
                ("fs.read($workspace)", "fs.read("),
            ] {
                if !grants.iter().any(|g| {
                    g.get("grant")
                        .and_then(Value::as_str)
                        .is_some_and(|g| g.starts_with(prefix))
                }) {
                    return Err(format!(
                        "grant `{want}` is missing from the grant report: {}",
                        s.open
                    )
                    .into());
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("core", "index_and_describe", "axp.core", "0010 s3"),
        {
            // The index lists only what the session can use (RUNTIME-API
            // `axp.index`), so a session without a `tool:<name>` grant sees
            // nothing. With a configured tool the session holds its grant, and
            // an index without the tool is an error, not a gap in the run.
            let tool = ctx
                .cfg
                .tool
                .as_ref()
                .map(|t| t.name.clone())
                .or_else(|| ctx.cfg.read_tool.as_ref().map(|r| r.name.clone()));
            let grant = tool.as_ref().map(|name| format!("tool:{name}"));
            let grants: Vec<&str> = grant.iter().map(String::as_str).collect();
            with_session!(ctx, s, ctx.open(&grants), {
                let index = ctx
                    .call_ok(&s, "axp.index", json!({}), "axp.index.response.json")
                    .await?;
                ctx.call_err(
                    &s,
                    "axp.describe",
                    json!({ "name": "conformance.no-such-name" }),
                    &Want::reason("not_found"),
                )
                .await?;
                let listed: Vec<String> = index
                    .get("entries")
                    .and_then(Value::as_array)
                    .map(|entries| {
                        entries
                            .iter()
                            .filter_map(|e| e.get("name").and_then(Value::as_str))
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let name = match &tool {
                    Some(name) => {
                        if !listed.contains(name) {
                            return Err(format!(
                                "the session holds `tool:{name}`, but the index does not list `{name}`: {index}"
                            )
                            .into());
                        }
                        name.clone()
                    }
                    None => {
                        let Some(first) = listed.first() else {
                            return Err(Stop::not_applicable(
                                "no tool is configured and the index is empty, so there is nothing to describe",
                            ));
                        };
                        first.clone()
                    }
                };
                let desc = ctx
                    .call_ok(
                        &s,
                        "axp.describe",
                        json!({ "name": name }),
                        "axp.describe.response.json",
                    )
                    .await?;
                if desc
                    .get("signature")
                    .and_then(Value::as_str)
                    .is_none_or(|sig| sig.trim().is_empty())
                {
                    return Err(
                        format!("axp.describe({name}) returned empty signature: {desc}").into(),
                    );
                }
                let batch = ctx
                    .call_ok(
                        &s,
                        "axp.describe_batch",
                        json!({ "names": [name] }),
                        "axp.describe_batch.response.json",
                    )
                    .await?;
                let batch_entry = batch
                    .get("capabilities")
                    .and_then(Value::as_object)
                    .and_then(|caps| caps.get(&name))
                    .ok_or_else(|| {
                        format!(
                            "axp.describe_batch must include listed capability `{name}`: {batch}"
                        )
                    })?;
                if batch_entry.get("signature") != desc.get("signature")
                    || batch_entry.get("schema") != desc.get("schema")
                {
                    return Err(format!(
                        "axp.describe_batch({name}) disagrees with axp.describe({name}): {batch_entry} vs {desc}"
                    )
                    .into());
                }
                ctx.call_err(
                    &s,
                    "axp.describe_batch",
                    json!({ "names": ["conformance.no-such-name"] }),
                    &Want::reason("not_found"),
                )
                .await?;
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("core", "delegate_audit_close", "axp.core", "0010 s3 s5"),
        {
            let s = ctx.open(&["proc.spawn"]).await?;
            let outcome: Result<(), String> = async {
                let result = ctx
                    .call_ok(
                        &s,
                        "session.delegate",
                        json!({ "capabilities": [] }),
                        "session.delegate.response.json",
                    )
                    .await?;
                let child = session_from(result)?;
                ctx.call_ok(&child, "axp.index", json!({}), "axp.index.response.json")
                    .await?;
                ctx.call_ok(
                    &child,
                    "session.close",
                    json!({}),
                    "session.close.response.json",
                )
                .await?;
                let events = ctx.audit_events(&s).await?;
                if !events
                    .iter()
                    .any(|e| e.get("event").and_then(Value::as_str) == Some("session_opened"))
                {
                    return Err(format!(
                        "the audit log has no session_opened event: {events:?}"
                    ));
                }
                Ok(())
            }
            .await;
            let closed = ctx
                .call_ok(
                    &s,
                    "session.close",
                    json!({}),
                    "session.close.response.json",
                )
                .await;
            outcome?;
            closed?;
            let again = ctx.call(&s, "session.close", json!({})).await?;
            ctx.err(&again, &Want::code(UNAUTHORIZED))?;
            Ok(())
        }
    );
}
