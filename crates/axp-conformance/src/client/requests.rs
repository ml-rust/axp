//! Judge the requests that the scripted server saw.
//!
//! Every rule comes from RFC 0010 or from a published schema: the request
//! schema of the session version, the frozen `0.2.0` field list, the grant
//! rules of section 4, and the facts that the scenario names.

use serde_json::Value;

use crate::schemas::{Schemas, clip};

use super::scenario::Exchange;
use super::server::{Finished, Seen, SeenRoute};

/// The frozen request fields of `0.2.0`.
const V0_2_FIELDS: &str = include_str!("../../../../schemas/v0.2/request-fields.json");

/// Return one problem per rule that the client broke.
pub(crate) fn judge(script: &[Exchange], finished: &Finished, schemas: &Schemas) -> Vec<String> {
    let mut out = finished.problems.clone();
    for route in &finished.unmet {
        out.push(format!(
            "the client never sent the expected {} request",
            route.describe()
        ));
    }
    for seen in &finished.seen {
        match seen.route {
            SeenRoute::Open => {
                judge_open(
                    seen,
                    seen.matched.and_then(|i| script.get(i)),
                    schemas,
                    &mut out,
                );
            }
            SeenRoute::Close => check_envelope_of(seen, &mut out),
            SeenRoute::Attach => {
                if let Some(exchange) = seen.matched.and_then(|i| script.get(i)) {
                    judge_attach(seen, exchange, schemas, &mut out);
                }
            }
            SeenRoute::Discover | SeenRoute::Other => {}
        }
    }
    out
}

fn check_envelope_of(seen: &Seen, out: &mut Vec<String>) {
    if let Some(body) = seen.request.json_body() {
        check_envelope(&body, out);
    }
}

fn check_envelope(body: &Value, out: &mut Vec<String>) {
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        out.push("a JSON-RPC request must carry `\"jsonrpc\": \"2.0\"`".to_owned());
    }
    if !body
        .get("id")
        .is_some_and(|id| id.is_number() || id.is_string())
    {
        out.push("a JSON-RPC request must carry a number or string `id`".to_owned());
    }
    if !body.get("params").is_some_and(Value::is_object) {
        out.push("a JSON-RPC request must carry an object `params`".to_owned());
    }
}

/// The rules of the version apply to every open, also to one that the script
/// did not expect. The facts of the scenario apply when an exchange matched.
fn judge_open(seen: &Seen, exchange: Option<&Exchange>, schemas: &Schemas, out: &mut Vec<String>) {
    let Some(body) = seen.request.json_body() else {
        return;
    };
    check_envelope(&body, out);
    let params = body.get("params").cloned().unwrap_or(Value::Null);
    match params.get("protocol_version").and_then(Value::as_str) {
        Some("1.0.0") => {
            if let Err(e) = schemas.check("session.open.request.json", "", &params) {
                out.push(format!(
                    "session.open for 1.0.0 breaks the 1.0 request schema, so it carries something that 1.0.0 does not define: {e}"
                ));
            }
        }
        Some("0.2.0") => judge_open_0_2(&params, schemas, out),
        Some(other) => out.push(format!(
            "session.open asks for protocol_version `{other}`. The scenarios assume a client that implements 1.0.0 and 0.2.0 only"
        )),
        None => out.push(
            "session.open has no protocol_version. RFC 0010 s1 makes it required".to_owned(),
        ),
    }
    if let Some(want) = exchange.and_then(|e| e.expect.get("params")) {
        let (want, got) = (normalize(want), normalize(&params));
        if want != got {
            out.push(format!(
                "session.open params differ from what the caller's input requires.\n      expected: {}\n      received: {}",
                clip(&want.to_string(), 700),
                clip(&got.to_string(), 700)
            ));
        }
    }
}

/// A `0.2.0` server ignores unknown fields and takes a bare grant word as a
/// tool name. RFC 0010 s1 makes the client check both.
fn judge_open_0_2(params: &Value, schemas: &Schemas, out: &mut Vec<String>) {
    match allowed_fields("session.open") {
        Ok(allowed) => {
            if let Some(map) = params.as_object() {
                for key in map.keys() {
                    if !allowed.iter().any(|a| a == key) {
                        out.push(format!(
                            "session.open on 0.2.0 carries `{key}`, which schemas/v0.2/request-fields.json does not list"
                        ));
                    }
                }
            }
        }
        Err(e) => out.push(e),
    }
    if let Some(grants) = params.get("capabilities").and_then(Value::as_array) {
        for grant in grants {
            if schemas
                .check("common.json", "#/$defs/grant", grant)
                .is_err()
            {
                out.push(format!(
                    "session.open on 0.2.0 carries the grant {grant}, which RFC 0010 s4 refuses (a tool grant is `tool:<name>`)"
                ));
            }
        }
    }
}

fn judge_attach(seen: &Seen, exchange: &Exchange, schemas: &Schemas, out: &mut Vec<String>) {
    let request = &seen.request;
    let Some(session) = &seen.session else {
        out.push("job/attach came before any session was open".to_owned());
        return;
    };
    let body = request.json_body();
    let query: Vec<(String, String)> = request
        .query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_owned(), value.to_owned()),
            None => (pair.to_owned(), String::new()),
        })
        .collect();
    let param = |name: &str| -> Option<String> {
        body.as_ref()
            .and_then(|b| b.get(name))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                query
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
            })
    };

    if query.iter().any(|(key, _)| key == "cap_token") {
        out.push("job/attach puts cap_token in the URL, which RFC 0010 s8 refuses".to_owned());
    }
    let bearer = request
        .header("authorization")
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim().to_owned());
    if bearer.as_deref() != Some(session.cap_token.as_str())
        && param("cap_token").as_deref() != Some(session.cap_token.as_str())
    {
        out.push(
            "job/attach carries no credential of the session: send the cap_token of the open response as `Authorization: Bearer` or in the body"
                .to_owned(),
        );
    }
    let session_id = request
        .header("x-axp-session-id")
        .map(str::to_owned)
        .or_else(|| param("session_id"));
    if session_id.as_deref() != Some(session.session_id.as_str()) {
        out.push(
            "job/attach does not name the session of the open response in `x-axp-session-id` or `session_id`"
                .to_owned(),
        );
    }

    match (session.version.as_str(), &body) {
        ("1.0.0", Some(b)) => {
            if let Err(e) = schemas.check("job.attach.request.json", "", b) {
                out.push(format!(
                    "the job/attach body breaks the 1.0 request schema: {e}"
                ));
            }
        }
        ("0.2.0", Some(Value::Object(map))) => match allowed_fields("job/attach") {
            Ok(allowed) => {
                for key in map.keys() {
                    if !allowed.iter().any(|a| a == key) {
                        out.push(format!(
                            "the job/attach body on 0.2.0 carries `{key}`, which schemas/v0.2/request-fields.json does not list"
                        ));
                    }
                }
            }
            Err(e) => out.push(e),
        },
        _ => {}
    }

    let want = &exchange.expect;
    if let Some(job) = want.get("job_id").and_then(Value::as_str) {
        let got = param("job_id");
        if got.as_deref() != Some(job) {
            out.push(format!(
                "job/attach asks for job {}, the task named `{job}`",
                got.map_or("none".to_owned(), |g| format!("`{g}`"))
            ));
        }
    }
    if let Some(format) = want.get("format") {
        expect_text(
            format,
            param("format").as_deref(),
            "the attach `format`",
            out,
        );
    }
    if let Some(id) = want.get("last_event_id") {
        expect_text(
            id,
            request.header("last-event-id"),
            "the `Last-Event-ID` header",
            out,
        );
    }
}

/// `Value::Null` means that the fact must be absent. A string means that it
/// must be equal.
fn expect_text(want: &Value, got: Option<&str>, what: &str, out: &mut Vec<String>) {
    match want {
        Value::Null => {
            if let Some(got) = got {
                out.push(format!("{what} must be absent, the client sent `{got}`"));
            }
        }
        Value::String(want) if got != Some(want.as_str()) => out.push(format!(
            "{what} must be `{want}`, the client sent {}",
            got.map_or("nothing".to_owned(), |g| format!("`{g}`"))
        )),
        _ => {}
    }
}

/// The names that the frozen `0.2.0` list gives for one method or route.
fn allowed_fields(method: &str) -> Result<Vec<String>, String> {
    let doc: Value = serde_json::from_str(V0_2_FIELDS)
        .map_err(|e| format!("the embedded 0.2.0 field list is not JSON: {e}"))?;
    doc.get("methods")
        .and_then(|m| m.get(method))
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .ok_or_else(|| format!("the 0.2.0 field list has no entry for `{method}`"))
}

/// Drop members that are `null`. A schema treats `null` as absent for the
/// optional fields of `session.open`, and many languages serialize an unset
/// field as `null`.
fn normalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), normalize(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(normalize).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn null_members_count_as_absent() {
        let a = json!({ "x": 1, "y": null, "z": { "k": null, "m": [1, null] } });
        let b = json!({ "x": 1, "z": { "m": [1, null] } });
        assert_eq!(normalize(&a), normalize(&b));
        assert_ne!(normalize(&json!({ "x": 1 })), normalize(&json!({ "x": 2 })));
    }

    #[test]
    fn the_frozen_field_lists_load() {
        let open = allowed_fields("session.open").expect("session.open is listed");
        assert!(open.iter().any(|f| f == "required_guarantees"));
        assert!(!open.iter().any(|f| f == "required_guarantee"));
        let attach = allowed_fields("job/attach").expect("job/attach is listed");
        assert!(attach.iter().any(|f| f == "format"));
        assert!(allowed_fields("no.such.method").is_err());
    }

    #[test]
    fn a_bare_grant_word_and_a_misspelled_field_break_the_0_2_0_rules() {
        let schemas = Schemas::load().expect("schemas load");
        let mut out = Vec::new();
        judge_open_0_2(
            &json!({
                "protocol_version": "0.2.0",
                "capabilities": ["read_file", "tool:read_file"],
                "required_guarantee": ["fs.read_scope"]
            }),
            &schemas,
            &mut out,
        );
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out.iter().any(|p| p.contains("required_guarantee")));
        assert!(out.iter().any(|p| p.contains("\"read_file\"")));
    }

    #[test]
    fn expect_text_judges_presence_and_value() {
        let mut out = Vec::new();
        expect_text(&Value::Null, None, "x", &mut out);
        expect_text(&json!("3"), Some("3"), "x", &mut out);
        assert!(out.is_empty());
        expect_text(&Value::Null, Some("a"), "x", &mut out);
        expect_text(&json!("3"), Some("2"), "x", &mut out);
        expect_text(&json!("3"), None, "x", &mut out);
        assert_eq!(out.len(), 3);
    }
}
