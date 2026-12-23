//! `axp.artifact`: upload, read, ranges and the read grant (RFC 0010 sections 7 and 8).

use reqwest::Method;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::check::{DENIED, Want};
use crate::ctx::{Ctx, Session, case, spec};

const BODY: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Store `BODY` and return its id. Checks the 201 answer and its schema.
async fn upload(ctx: &Ctx<'_>, s: &Session) -> Result<String, String> {
    let rb = s
        .authed(ctx.req(Method::PUT, &ctx.url("/artifacts")))
        .header("content-type", "application/octet-stream")
        .body(BODY.to_vec());
    let reply = ctx.send(rb).await?;
    if reply.status != 201 {
        return Err(format!(
            "PUT /artifacts must answer 201, got HTTP {}: {}",
            reply.status,
            reply.text()
        ));
    }
    let meta = reply.json()?;
    ctx.schemas.check("artifact.meta.json", "", &meta)?;
    let want = hex(&Sha256::digest(BODY));
    let id = meta.get("id").and_then(Value::as_str).unwrap_or("");
    if id != want {
        return Err(format!(
            "the artifact id must be the lowercase SHA-256 `{want}`, got `{id}`"
        ));
    }
    if meta.get("byte_len").and_then(Value::as_u64) != Some(BODY.len() as u64) {
        return Err(format!("byte_len must be {}: {meta}", BODY.len()));
    }
    Ok(want)
}

async fn fetch(
    ctx: &Ctx<'_>,
    s: &Session,
    id: &str,
    range: Option<&str>,
) -> Result<crate::http::Reply, String> {
    let mut rb = s.authed(ctx.req(Method::GET, &ctx.url(&format!("/artifacts/{id}"))));
    if let Some(range) = range {
        rb = rb.header("range", range);
    }
    ctx.send(rb).await
}

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec("artifact", "put_and_get", "axp.artifact", "0010 s8"),
        {
            let s = ctx.open(&["artifact.read(*)"]).await?;
            let outcome: Result<(), String> = async {
                let id = upload(ctx, &s).await?;
                let reply = fetch(ctx, &s, &id, None).await?;
                if reply.status != 200 || reply.body != BODY {
                    return Err(format!(
                        "GET must answer 200 with the stored bytes, got HTTP {}",
                        reply.status
                    ));
                }
                if reply.header("etag").is_none() {
                    return Err("GET of an artifact must carry an ETag".to_owned());
                }
                if reply.header("content-type").is_none() {
                    return Err("GET of an artifact must carry a Content-Type".to_owned());
                }
                let missing = fetch(ctx, &s, &"0".repeat(64), None).await?;
                ctx.http_err(&missing, &Want::reason("not_found"))
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec("artifact", "byte_ranges", "axp.artifact", "0010 s8"),
        {
            let s = ctx.open(&["artifact.read(*)"]).await?;
            let outcome: Result<(), String> = async {
            let id = upload(ctx, &s).await?;
            let total = BODY.len();
            let table = [
                ("bytes=0-3", 0, 3),
                ("bytes=10-", 10, total - 1),
                ("bytes=-4", total - 4, total - 1),
            ];
            for (range, from, to) in table {
                let reply = fetch(ctx, &s, &id, Some(range)).await?;
                if reply.status != 206 || reply.body != BODY[from..=to] {
                    return Err(format!("Range `{range}` must answer 206 with bytes {from}-{to}, got HTTP {}", reply.status));
                }
                let want = format!("bytes {from}-{to}/{total}");
                if reply.header("content-range").as_deref() != Some(want.as_str()) {
                    return Err(format!("Range `{range}`: Content-Range must be `{want}`, got {:?}", reply.header("content-range")));
                }
            }
            let reply = fetch(ctx, &s, &id, Some("bytes=9999-")).await?;
            if reply.status != 416 || !reply.body.is_empty() {
                return Err(format!("an unsatisfiable range must answer 416 with no body, got HTTP {} and {} bytes", reply.status, reply.body.len()));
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
            "artifact",
            "read_needs_the_artifact_grant",
            "axp.artifact",
            "0010 s7"
        ),
        {
            let owner = ctx.open(&["artifact.read(*)"]).await?;
            let outcome: Result<(), String> = async {
                let id = upload(ctx, &owner).await?;
                let other = "f".repeat(64);
                let cases: [(&str, Vec<String>, bool); 4] = [
                    ("no grant", vec![], false),
                    (
                        "a grant for another artifact",
                        vec![format!("artifact.read({other})")],
                        false,
                    ),
                    (
                        "the exact digest",
                        vec![format!("artifact.read({id})")],
                        true,
                    ),
                    ("the wildcard", vec!["artifact.read(*)".to_owned()], true),
                ];
                for (label, grants, allowed) in cases {
                    let reader = ctx.open_grants(&grants).await?;
                    let reply = fetch(ctx, &reader, &id, None).await;
                    ctx.close(&reader).await;
                    let reply = reply?;
                    if allowed {
                        if reply.status != 200 {
                            return Err(format!(
                                "{label}: expected 200, got HTTP {}",
                                reply.status
                            ));
                        }
                    } else {
                        ctx.http_err(&reply, &Want::code(DENIED))
                            .map_err(|e| format!("{label}: {e}"))?;
                    }
                }
                Ok(())
            }
            .await;
            ctx.close(&owner).await;
            outcome?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "artifact",
            "content_integrity_and_dedup",
            "axp.artifact",
            "0010 s8"
        ),
        {
            let s = ctx.open(&["artifact.read(*)"]).await?;
            let outcome: Result<(), String> = async {
                let id1 = upload(ctx, &s).await?;
                let id2 = upload(ctx, &s).await?;
                if id1 != id2 {
                    return Err(format!(
                        "identical artifact uploads must produce the same digest id: {id1} vs {id2}"
                    ));
                }
                let reply = fetch(ctx, &s, &id1, None).await?;
                if reply.status != 200 {
                    return Err(format!(
                        "GET /artifacts/{id1} expected 200, got HTTP {}",
                        reply.status
                    ));
                }
                if let Some(cl) = reply.header("content-length")
                    && cl.parse::<usize>().ok() != Some(reply.body.len())
                {
                    return Err(format!(
                        "Content-Length `{cl}` does not match body length {}",
                        reply.body.len()
                    ));
                }
                if reply.body.len() != BODY.len() {
                    return Err(format!(
                        "artifact length mismatch: got {} bytes, expected {}",
                        reply.body.len(),
                        BODY.len()
                    ));
                }
                let digest = hex(&Sha256::digest(&reply.body));
                if digest != id1 {
                    return Err(format!(
                        "artifact digest mismatch: body SHA-256 `{digest}` != id `{id1}`"
                    ));
                }
                for invalid_range in ["bytes=10-5", "bytes=abc-def"] {
                    let r = fetch(ctx, &s, &id1, Some(invalid_range)).await?;
                    if r.status != 416 || !r.body.is_empty() {
                        return Err(format!(
                            "invalid Range `{invalid_range}` must answer 416 with empty body, got HTTP {} ({} bytes)",
                            r.status,
                            r.body.len()
                        ));
                    }
                }
                Ok(())
            }
            .await;
            ctx.close(&s).await;
            outcome?;
            Ok(())
        }
    );
}
