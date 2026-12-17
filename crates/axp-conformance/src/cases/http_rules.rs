//! HTTP rules of RFC 0010 section 8: content type, Host, Origin, size and envelope.

use reqwest::Method;
use serde_json::{Value, json};

use crate::check::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR, Want};
use crate::ctx::{Ctx, case, spec, with_session};
use crate::http::pct;

/// Every route that the run covers, with its method.
fn routes(ctx: &Ctx<'_>) -> Vec<(Method, String)> {
    let mut out = vec![
        (Method::GET, ctx.rpc_url.clone()),
        (Method::POST, ctx.rpc_url.clone()),
    ];
    if ctx.runs("axp.execution") {
        out.push((Method::GET, ctx.url("/job/attach")));
        out.push((Method::POST, ctx.url("/job/attach")));
    }
    if ctx.runs("axp.state") {
        out.push((Method::GET, ctx.url("/state/subscribe")));
        out.push((Method::POST, ctx.url("/state/subscribe")));
    }
    if ctx.runs("axp.artifact") {
        out.push((Method::PUT, ctx.url("/artifacts")));
        out.push((
            Method::GET,
            ctx.url(&format!("/artifacts/{}", "0".repeat(64))),
        ));
    }
    out
}

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec("http", "content_type_must_be_json", "axp.core", "0010 s8"),
        {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "axp.index", "params": {} })
                .to_string();
            let mut targets = vec![ctx.rpc_url.clone()];
            if ctx.runs("axp.execution") {
                targets.push(ctx.url("/job/attach"));
            }
            if ctx.runs("axp.state") {
                targets.push(ctx.url("/state/subscribe"));
            }
            for url in targets {
                for kind in [
                    Some("text/plain"),
                    Some("application/x-www-form-urlencoded"),
                    None,
                ] {
                    let mut rb = ctx.req(Method::POST, &url).body(body.clone());
                    if let Some(kind) = kind {
                        rb = rb.header("content-type", kind);
                    }
                    let reply = ctx.send(rb).await?;
                    if reply.status != 415 {
                        return Err(format!(
                            "POST {url} with content type {kind:?} must answer 415, got HTTP {}",
                            reply.status
                        )
                        .into());
                    }
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("http", "host_and_origin_are_checked", "axp.core", "0010 s8"),
        {
            for (method, url) in routes(ctx) {
                let mut host = ctx.req(method.clone(), &url).header("host", "evil.invalid");
                let mut origin = ctx
                    .req(method.clone(), &url)
                    .header("origin", "https://evil.invalid");
                if method == Method::POST {
                    host = host.json(&json!({}));
                    origin = origin.json(&json!({}));
                }
                if method == Method::PUT {
                    host = host
                        .header("content-type", "application/octet-stream")
                        .body("x");
                    origin = origin
                        .header("content-type", "application/octet-stream")
                        .body("x");
                }
                for (label, rb) in [("Host", host), ("Origin", origin)] {
                    let reply = ctx.send(rb).await?;
                    if reply.status != 403 {
                        return Err(format!(
                            "{method} {url} with a foreign {label} must answer 403, got HTTP {}",
                            reply.status
                        )
                        .into());
                    }
                }
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("http", "oversize_body_is_413", "axp.core", "0010 s8"),
        {
            let size = usize::try_from(ctx.cfg.max_body_bytes)
                .unwrap_or(usize::MAX - 1024)
                .saturating_add(1024);
            let pad = "a".repeat(size);
            let body = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"axp.index\",\"params\":{{\"x-pad\":\"{pad}\"}}}}"
            );
            let rb = ctx
                .req(Method::POST, &ctx.rpc_url)
                .header("content-type", "application/json")
                .body(body);
            let reply = ctx.send(rb).await?;
            if reply.status != 413 {
                return Err(format!(
                    "a body above {} bytes must answer 413, got HTTP {}",
                    ctx.cfg.max_body_bytes, reply.status
                )
                .into());
            }
            if ctx.runs("axp.artifact") {
                with_session!(ctx, s, ctx.open(&["artifact.read(*)"]), {
                    let rb = s
                        .authed(ctx.req(Method::PUT, &ctx.url("/artifacts")))
                        .header("content-type", "application/octet-stream")
                        .body(vec![b'a'; size]);
                    let reply = ctx.send(rb).await?;
                    if reply.status != 413 {
                        return Err(format!(
                            "an upload above the limit must answer 413, got HTTP {}",
                            reply.status
                        )
                        .into());
                    }
                    Ok(())
                })?;
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("http", "json_rpc_envelope_errors", "axp.core", "0010 s8"),
        {
            let post = |body: &'static str| {
                ctx.req(Method::POST, &ctx.rpc_url)
                    .header("content-type", "application/json")
                    .body(body)
            };
            let bad_json = ctx.send(post("{not json")).await?;
            check_envelope(ctx, &bad_json, PARSE_ERROR)?;
            let no_method = ctx.send(post("{\"jsonrpc\":\"2.0\",\"id\":1}")).await?;
            check_envelope(ctx, &no_method, INVALID_REQUEST)?;
            let wrong_version = ctx
                .send(post(
                    "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"axp.index\"}",
                ))
                .await?;
            check_envelope(ctx, &wrong_version, INVALID_REQUEST)?;
            with_session!(ctx, s, ctx.open(&[]), {
                let rpc = ctx
                    .call(&s, "conformance.no_such_method", json!({}))
                    .await?;
                ctx.err(&rpc, &Want::code(METHOD_NOT_FOUND))?;
                if ctx.runs("axp.execution") {
                    let rpc = ctx
                        .call(&s, "job.attach", json!({ "job_id": "j-none" }))
                        .await?;
                    ctx.err(&rpc, &Want::code(INVALID_REQUEST))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "http",
            "bad_attach_query_is_400",
            "axp.execution",
            "0010 s8"
        ),
        {
            if !ctx.runs("axp.execution") {
                return Err(crate::report::Stop::skip_optional(
                    "axp.execution does not run",
                ));
            }
            with_session!(ctx, s, ctx.open(&[]), {
                let base = ctx.url("/job/attach");
                let queries = [
                    format!("session_id={}", pct(&s.id)),
                    format!("session_id={}&job_id=j-none&from_offset=abc", pct(&s.id)),
                    format!("session_id={}&job_id=j-none&from_offset=-1", pct(&s.id)),
                    format!(
                        "session_id={}&job_id=j-none&from_offset={}",
                        pct(&s.id),
                        axp_proto::MAX_SAFE_INTEGER + 1
                    ),
                ];
                for query in queries {
                    let url = format!("{base}?{query}");
                    let reply = ctx.send(s.authed(ctx.req(Method::GET, &url))).await?;
                    ctx.http_err(&reply, &Want::code(INVALID_PARAMS))
                        .map_err(|e| format!("{query}: {e}"))?;
                }
                Ok(())
            })?;
            Ok(())
        }
    );
}

/// Envelope errors travel with HTTP 200.
fn check_envelope(ctx: &Ctx<'_>, reply: &crate::http::Reply, code: i64) -> Result<(), String> {
    if reply.status != 200 {
        return Err(format!(
            "a JSON-RPC envelope error must travel with HTTP 200, got {}",
            reply.status
        ));
    }
    let body = reply.json()?;
    let err = body
        .get("error")
        .ok_or_else(|| format!("expected error {code}, got {body}"))?;
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(format!("the error answer needs jsonrpc 2.0: {body}"));
    }
    ctx.check_error(err, &Want::code(code))
}
