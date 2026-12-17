//! Discovery and version negotiation (RFC 0010 sections 1 and 8).

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::check::{INVALID_PARAMS, Want};
use crate::ctx::{Ctx, case, merged, spec, strings_of};

const BAD_VERSIONS: &[&str] = &[
    "0.1.0",
    "0.0.0",
    "0.3.0",
    "2.0.0",
    "1",
    "1.0",
    "1.0.0.0",
    "1.01.0",
    "01.0.0",
    "1.-1.0",
    "1.0.0-rc1",
    " 1.0.0",
    "v1.0.0",
    "",
];

pub(super) async fn run(ctx: &mut Ctx<'_>) {
    case!(
        ctx,
        spec("versions", "discovery_document", "axp.core", "0010 s8"),
        {
            let reply = ctx
                .send(ctx.req(reqwest::Method::GET, &ctx.rpc_url))
                .await?;
            if reply.status != 200 {
                return Err(format!("GET <base> answered HTTP {}", reply.status).into());
            }
            let doc = reply.json()?;
            ctx.schemas.check("discovery.json", "", &doc)?;
            let listed: Vec<&str> = ctx.supported_versions.iter().map(String::as_str).collect();
            if listed.is_empty() {
                return Err("discovery must carry supported_versions".to_owned().into());
            }
            if listed.contains(&"0.1.0") {
                return Err("0.1.0 must not be listed: 1.x servers refuse it"
                    .to_owned()
                    .into());
            }
            let header = reply
                .header("axp-protocol-version")
                .ok_or("the AXP-Protocol-Version header is missing")?;
            let highest =
                highest_listed(&ctx.supported_versions, |_| true).ok_or("no listed version")?;
            if header != highest {
                return Err(format!(
                    "AXP-Protocol-Version is `{header}`, the highest listed is `{highest}`"
                )
                .into());
            }
            let endpoints = doc.get("endpoints").cloned().unwrap_or(Value::Null);
            for (key, suffix) in [
                ("attach", "/job/attach"),
                ("artifacts", "/artifacts"),
                ("artifact", "/artifacts/{id}"),
            ] {
                let path = endpoints.get(key).and_then(Value::as_str).unwrap_or("");
                if !path.ends_with(suffix) {
                    return Err(format!(
                        "endpoints.{key} `{path}` must end with `{suffix}` (RFC section 8)"
                    )
                    .into());
                }
            }
            if let Some(path) = endpoints.get("state_subscribe").and_then(Value::as_str)
                && !path.ends_with("/state/subscribe")
            {
                return Err(format!(
                    "endpoints.state_subscribe `{path}` must end with `/state/subscribe`"
                )
                .into());
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "versions",
            "missing_version_checked_before_other_fields",
            "axp.core",
            "0010 s1"
        ),
        {
            let params = json!({ "bogus": 1, "resources": "not-a-list", "capabilities": 7 });
            let rpc = ctx.open_rpc(params).await?;
            ctx.err(
                &rpc,
                &Want::reason("unsupported_protocol_version").versions(),
            )?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "versions",
            "unsupported_versions_listed_in_error",
            "axp.core",
            "0010 s1"
        ),
        {
            let want: BTreeSet<&str> = ctx.supported_versions.iter().map(String::as_str).collect();
            let base = ctx.open_params(&[]);
            for bad in BAD_VERSIONS {
                let params = merged(&base, json!({ "protocol_version": bad }));
                let rpc = ctx.open_rpc(params).await?;
                ctx.err(
                    &rpc,
                    &Want::reason("unsupported_protocol_version").versions(),
                )
                .map_err(|e| format!("version `{bad}`: {e}"))?;
                let listed: BTreeSet<String> =
                    strings_of(rpc.details().and_then(|d| d.get("supported_versions")))
                        .into_iter()
                        .collect();
                if listed.iter().map(String::as_str).collect::<BTreeSet<_>>() != want {
                    return Err(format!(
                        "version `{bad}`: error lists {listed:?}, discovery lists {want:?}"
                    )
                    .into());
                }
            }
            let wrong_type = merged(&base, json!({ "protocol_version": 1 }));
            let rpc = ctx.open_rpc(wrong_type).await?;
            ctx.err(&rpc, &Want::code(INVALID_PARAMS))?;
            Ok(())
        }
    );

    case!(
        ctx,
        spec(
            "versions",
            "higher_minor_negotiates_down",
            "axp.core",
            "0010 s1"
        ),
        {
            let listed = highest_listed(&ctx.supported_versions, |v| v.starts_with("1."))
                .ok_or("the server lists no 1.x version")?;
            let params = merged(
                &ctx.open_params(&[]),
                json!({ "protocol_version": "1.99.0" }),
            );
            let s = ctx.open_with(params).await?;
            ctx.close(&s).await;
            let got = s.open.get("protocol_version").and_then(Value::as_str);
            if got != Some(listed.as_str()) {
                return Err(format!("1.99.0 must negotiate to `{listed}`, got {got:?}").into());
            }
            Ok(())
        }
    );

    case!(
        ctx,
        spec("versions", "exact_version_is_echoed", "axp.core", "0010 s1"),
        {
            let s = ctx.open(&[]).await?;
            ctx.close(&s).await;
            if s.open.get("protocol_version").and_then(Value::as_str) != Some("1.0.0") {
                return Err(format!("1.0.0 must negotiate to 1.0.0: {}", s.open).into());
            }
            Ok(())
        }
    );
}

/// Highest listed version that passes `keep`, compared as numbers.
fn highest_listed(list: &[String], keep: impl Fn(&str) -> bool) -> Option<String> {
    list.iter()
        .filter(|v| keep(v))
        .filter_map(|v| parse(v).map(|p| (p, v.clone())))
        .max_by_key(|(p, _)| *p)
        .map(|(_, v)| v)
}

fn parse(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let a = parts.next()?.parse().ok()?;
    let b = parts.next()?.parse().ok()?;
    let c = parts.next()?.parse().ok()?;
    Some((a, b, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highest_listed_orders_numerically() {
        let list = vec!["0.2.0".to_owned(), "1.10.0".to_owned(), "1.9.0".to_owned()];
        assert_eq!(highest_listed(&list, |_| true).as_deref(), Some("1.10.0"));
        assert_eq!(
            highest_listed(&list, |v| v.starts_with("0.")).as_deref(),
            Some("0.2.0")
        );
    }
}
