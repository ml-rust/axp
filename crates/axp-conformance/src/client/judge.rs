//! Judge the result document that the client printed.
//!
//! The shape is fixed (see `docs/CONFORMANCE.md`). A document that breaks
//! it fails the step. Then the facts of the scenario apply.

use serde_json::{Map, Value};

use crate::ctx::strings_of;
use crate::schemas::clip;

use super::scenario::{Expect, ExpectError, ExpectSession};

/// The error classes of the result format.
const ERROR_CLASSES: [&str; 6] = [
    "rpc",
    "refused",
    "version",
    "profile",
    "response",
    "transport",
];

/// What the runner made of the standard output of the client.
pub(crate) struct Judged {
    /// The parsed result, when stdout held one JSON document.
    pub document: Option<Value>,
    pub problems: Vec<String>,
}

pub(crate) fn judge(stdout: &str, expect: &Expect) -> Judged {
    let text = stdout.trim();
    if text.is_empty() {
        return Judged {
            document: None,
            problems: vec![
                "the client printed nothing on stdout. It must print one JSON result".to_owned(),
            ],
        };
    }
    let document: Value = match serde_json::from_str(text) {
        Ok(document) => document,
        Err(e) => {
            return Judged {
                document: None,
                problems: vec![format!(
                    "stdout is not one JSON document ({e}). It was: {}",
                    clip(text, 300)
                )],
            };
        }
    };
    let mut problems = shape(&document);
    if problems.is_empty() {
        facts(&document, expect, &mut problems);
    }
    Judged {
        document: Some(document),
        problems,
    }
}

fn is_text_list(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().all(Value::is_string))
}

/// Check the fixed shape of the result.
fn shape(document: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(map) = document.as_object() else {
        return vec!["the result must be a JSON object".to_owned()];
    };
    let outcome = map.get("outcome").and_then(Value::as_str);
    if !matches!(outcome, Some("success" | "error")) {
        out.push("`outcome` must be \"success\" or \"error\"".to_owned());
    }

    match map.get("events").and_then(Value::as_array) {
        None => out.push("`events` must be an array, empty when there is no event".to_owned()),
        Some(list) => {
            for (index, event) in list.iter().enumerate() {
                let kind_ok = event
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| !k.is_empty());
                if !kind_ok || !event.get("seq").is_some_and(Value::is_u64) {
                    out.push(format!(
                        "`events[{index}]` must have a `kind` string and an integer `seq`"
                    ));
                }
            }
        }
    }
    let last_seq_ok = matches!(map.get("last_seq"), Some(Value::Null))
        || map.get("last_seq").is_some_and(Value::is_u64);
    if !last_seq_ok {
        out.push(
            "`last_seq` must be a non-negative integer, or null when no event came".to_owned(),
        );
    }

    match map.get("session") {
        Some(Value::Object(session)) => session_shape(session, &mut out),
        None | Some(Value::Null) => {
            if outcome == Some("success") {
                out.push("a success needs a `session` object".to_owned());
            }
        }
        Some(_) => out.push("`session` must be an object".to_owned()),
    }

    if outcome == Some("error") {
        match map.get("error") {
            Some(Value::Object(error)) => error_shape(error, &mut out),
            _ => out.push("an `error` outcome needs an `error` object".to_owned()),
        }
    }
    out
}

fn session_shape(session: &Map<String, Value>, out: &mut Vec<String>) {
    if !session
        .get("protocol_version")
        .is_some_and(Value::is_string)
    {
        out.push("`session.protocol_version` must be a string".to_owned());
    }
    if !session
        .get("tier_as_requested")
        .is_some_and(Value::is_boolean)
    {
        out.push("`session.tier_as_requested` must be a boolean".to_owned());
    }
    if !is_text_list(session.get("profiles")) {
        out.push("`session.profiles` must be an array of profile names".to_owned());
    }
}

fn error_shape(error: &Map<String, Value>, out: &mut Vec<String>) {
    let class = error.get("class").and_then(Value::as_str);
    match class {
        Some(class) if ERROR_CLASSES.contains(&class) => {}
        _ => out.push(format!(
            "`error.class` must be one of: {}",
            ERROR_CLASSES.join(", ")
        )),
    }
    if class == Some("rpc") {
        if !error.get("code").is_some_and(Value::is_i64) {
            out.push("an `rpc` error needs an integer `code`".to_owned());
        }
        if !error.get("retryable").is_some_and(Value::is_boolean) {
            out.push("an `rpc` error needs a boolean `retryable`".to_owned());
        }
    }
    if class == Some("profile") && !is_text_list(error.get("missing_profiles")) {
        out.push("a `profile` error needs `missing_profiles`, an array of names".to_owned());
    }
}

/// Compare the result with the facts of the scenario.
fn facts(document: &Value, expect: &Expect, out: &mut Vec<String>) {
    let got = document
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("");
    if got != expect.outcome {
        out.push(format!(
            "the outcome is `{got}`, the scenario needs `{}`",
            expect.outcome
        ));
    }
    if let Some(want) = &expect.error {
        match document.get("error").and_then(Value::as_object) {
            Some(error) => error_facts(error, want, out),
            None => out.push("the scenario needs an `error` in the result".to_owned()),
        }
    }
    if let Some(want) = &expect.session {
        match document.get("session").and_then(Value::as_object) {
            Some(session) => session_facts(session, want, out),
            None => out.push("the scenario needs a `session` in the result".to_owned()),
        }
    }
    if let Some(want) = &expect.events {
        let got: Vec<(String, u64)> = document
            .get("events")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|event| {
                        Some((
                            event.get("kind")?.as_str()?.to_owned(),
                            event.get("seq")?.as_u64()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let want: Vec<(String, u64)> = want.iter().map(|e| (e.kind.clone(), e.seq)).collect();
        if got != want {
            out.push(format!(
                "the delivered events are {}, the scenario needs {}",
                events_text(&got),
                events_text(&want)
            ));
        }
    }
    if let Some(want) = expect.last_seq {
        let got = document.get("last_seq").and_then(Value::as_u64);
        if got != Some(want) {
            out.push(format!(
                "`last_seq` is {}, the scenario needs {want}. The cursor keeps the seq of skipped events too",
                got.map_or("null".to_owned(), |g| g.to_string())
            ));
        }
    }
}

fn events_text(events: &[(String, u64)]) -> String {
    let items: Vec<String> = events
        .iter()
        .map(|(kind, seq)| format!("{kind}#{seq}"))
        .collect();
    format!("[{}]", items.join(", "))
}

fn error_facts(error: &Map<String, Value>, want: &ExpectError, out: &mut Vec<String>) {
    if let Some(class) = &want.class {
        let got = error.get("class").and_then(Value::as_str).unwrap_or("");
        if got != class {
            out.push(format!(
                "the error class is `{got}`, the scenario needs `{class}`"
            ));
        }
    }
    if let Some(code) = want.code {
        let got = error.get("code").and_then(Value::as_i64);
        if got != Some(code) {
            out.push(format!(
                "the error code is {}, the scenario needs {code}. A client decides from the code when it does not know the reason",
                got.map_or("missing".to_owned(), |g| g.to_string())
            ));
        }
    }
    if let Some(retryable) = want.retryable {
        let got = error.get("retryable").and_then(Value::as_bool);
        if got != Some(retryable) {
            out.push(format!(
                "`retryable` is {}, the scenario needs {retryable}",
                got.map_or("missing".to_owned(), |g| g.to_string())
            ));
        }
    }
    if let Some(profiles) = &want.missing_profiles {
        let mut got = strings_of(error.get("missing_profiles"));
        let mut want = profiles.clone();
        got.sort();
        want.sort();
        if got != want {
            out.push(format!(
                "`missing_profiles` is {got:?}, the scenario needs {want:?}"
            ));
        }
    }
}

fn session_facts(session: &Map<String, Value>, want: &ExpectSession, out: &mut Vec<String>) {
    if let Some(version) = &want.protocol_version {
        let got = session
            .get("protocol_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        if got != version {
            out.push(format!(
                "the session version is `{got}`, the scenario needs `{version}`"
            ));
        }
    }
    if let Some(flag) = want.tier_as_requested {
        let got = session.get("tier_as_requested").and_then(Value::as_bool);
        if got != Some(flag) {
            out.push(format!(
                "`tier_as_requested` is {}, the scenario needs {flag}",
                got.map_or("missing".to_owned(), |g| g.to_string())
            ));
        }
    }
    let have: Vec<&str> = session
        .get("profiles")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for name in &want.profiles_include {
        if !have.contains(&name.as_str()) {
            out.push(format!("`session.profiles` lacks `{name}`"));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn expect(value: Value) -> Expect {
        serde_json::from_value(value).expect("expectation parses")
    }

    fn success() -> Value {
        json!({
            "outcome": "success",
            "session": { "protocol_version": "1.0.0", "tier_as_requested": true, "profiles": ["axp.core"] },
            "events": [{ "kind": "progress", "seq": 2 }],
            "last_seq": 3
        })
    }

    #[test]
    fn a_matching_result_has_no_problem() {
        let want = expect(json!({
            "outcome": "success",
            "session": { "protocol_version": "1.0.0", "profiles_include": ["axp.core"] },
            "events": [{ "kind": "progress", "seq": 2 }],
            "last_seq": 3
        }));
        let judged = judge(&success().to_string(), &want);
        assert!(judged.problems.is_empty(), "{:?}", judged.problems);
    }

    #[test]
    fn nothing_and_nonsense_fail_with_a_clear_message() {
        let want = expect(json!({ "outcome": "success" }));
        let nothing = judge("  \n", &want);
        assert!(nothing.problems[0].contains("printed nothing"));
        let nonsense = judge("hello", &want);
        assert!(nonsense.problems[0].contains("not one JSON document"));
        let wrong_shape = judge(r#"{"outcome":"maybe"}"#, &want);
        assert!(wrong_shape.problems.iter().any(|p| p.contains("outcome")));
    }

    #[test]
    fn each_wrong_fact_is_named() {
        let want = expect(json!({
            "outcome": "success",
            "session": { "protocol_version": "0.2.0", "tier_as_requested": false },
            "events": [{ "kind": "progress", "seq": 9 }],
            "last_seq": 5
        }));
        let judged = judge(&success().to_string(), &want);
        assert_eq!(judged.problems.len(), 4, "{:?}", judged.problems);
    }

    #[test]
    fn an_error_result_needs_its_class_fields() {
        let want = expect(json!({
            "outcome": "error",
            "error": { "class": "rpc", "code": -32602, "retryable": false }
        }));
        let bad = judge(
            r#"{"outcome":"error","events":[],"last_seq":null,"error":{"class":"rpc"}}"#,
            &want,
        );
        assert!(bad.problems.iter().any(|p| p.contains("`code`")));
        let good = judge(
            r#"{"outcome":"error","events":[],"last_seq":null,"error":{"class":"rpc","code":-32602,"retryable":false,"reason":"x"}}"#,
            &want,
        );
        assert!(good.problems.is_empty(), "{:?}", good.problems);
    }
}
