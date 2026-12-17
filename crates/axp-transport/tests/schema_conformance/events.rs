//! Responses, events and errors of the real router against the published schemas.

use std::collections::BTreeSet;
use std::time::Duration;

use axp_proto::{HostActor, HostPresence};
use serde_json::{Value, json};

use crate::support::schemas::{Schemas, assert_valid, read_v1};
use crate::support::server::{Fixture, reason_of, start};
use crate::support::sse::next_block;

const STREAM_WAIT: Duration = Duration::from_secs(15);

async fn start_capability_job(fx: &Fixture, name: &str) -> String {
    let started = fx
        .call_authed(
            "job.start",
            json!({ "kind": "capability", "name": name, "params": {} }),
        )
        .await;
    started["result"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("job.start {name}: {started}"))
        .to_owned()
}

/// Read the structured stream of a job until its terminal event, and check each
/// event against the schema. An approval request is approved.
async fn read_job_events(fx: &Fixture, schemas: &Schemas, job_id: &str) -> Vec<Value> {
    let event_schema = schemas.validator("job.event.json", "");
    let respond_schema = schemas.validator("job.respond.response.json", "");
    let mut resp = fx
        .client
        .get(format!(
            "{}/job/attach?session_id={}&job_id={job_id}",
            fx.base, fx.session_id
        ))
        .header("authorization", format!("Bearer {}", fx.cap_token))
        .send()
        .await
        .expect("GET /job/attach");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let mut buf = Vec::new();
    let mut events = Vec::new();
    loop {
        let block = tokio::time::timeout(STREAM_WAIT, next_block(&mut resp, &mut buf))
            .await
            .expect("job event before the timeout");
        let Some(block) = block else { break };
        let event: Value = serde_json::from_str(&block.data).expect("event is JSON");
        assert_valid(&event_schema, &event, "job event");
        let kind = event["kind"].as_str().expect("kind").to_owned();
        if kind == "awaiting_approval" {
            let answered = fx
                .call_authed(
                    "job.respond",
                    json!({
                        "job_id": job_id,
                        "approval_id": event["approval_id"],
                        "decision": "approve",
                    }),
                )
                .await;
            assert_valid(&respond_schema, &answered["result"], "job.respond result");
        }
        events.push(event);
        if kind == "terminal" {
            break;
        }
    }
    events
}

fn kinds(events: &[Value]) -> BTreeSet<String> {
    events
        .iter()
        .map(|e| e["kind"].as_str().expect("kind").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_job_event_kind_from_the_router_matches_job_event_schema() {
    let fx = start().await;
    let schemas = Schemas::load();

    let streamed = start_capability_job(&fx, "stream_all").await;
    let events = read_job_events(&fx, &schemas, &streamed).await;
    let seen = kinds(&events);
    for kind in [
        "progress",
        "artifact",
        "awaiting_approval",
        "result",
        "terminal",
    ] {
        assert!(seen.contains(kind), "no `{kind}` event in {seen:?}");
    }
    let result = events
        .iter()
        .find(|e| e["kind"] == "result")
        .expect("result event");
    assert_eq!(result["revision"], "rev_1");
    assert_eq!(result["undo_token"], "undo_1");

    let command = fx
        .call_authed(
            "job.start",
            json!({ "kind": "command", "command": "printf 'hi\\n'" }),
        )
        .await;
    let command_id = command["result"]["job_id"].as_str().expect("job_id");
    let events = read_job_events(&fx, &schemas, command_id).await;
    let seen = kinds(&events);
    assert!(seen.contains("log"), "no `log` event in {seen:?}");
    assert!(seen.contains("terminal"), "no `terminal` event in {seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn state_change_events_from_the_router_match_their_schema() {
    let fx = start().await;
    let schemas = Schemas::load();
    let event_schema = schemas.validator("state.change.event.json", "");

    fx.runtime
        .state()
        .set("state://scene/a", "application/json", json!({ "v": 1 }));
    fx.runtime.state().notify_removed("state://scene/a", 2);

    let mut resp = fx
        .client
        .get(format!(
            "{}/state/subscribe?session_id={}&prefix=state%3A%2F%2Fscene%2F",
            fx.base, fx.session_id
        ))
        .header("authorization", format!("Bearer {}", fx.cap_token))
        .send()
        .await
        .expect("GET /state/subscribe");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let mut buf = Vec::new();
    let mut seen = BTreeSet::new();
    while seen.len() < 2 {
        let block = tokio::time::timeout(STREAM_WAIT, next_block(&mut resp, &mut buf))
            .await
            .expect("state event before the timeout")
            .expect("stream open");
        let event: Value = serde_json::from_str(&block.data).expect("event is JSON");
        assert_valid(&event_schema, &event, "state change event");
        seen.insert(event["kind"].as_str().expect("kind").to_owned());
    }
    assert_eq!(
        seen,
        BTreeSet::from(["removed".to_owned(), "updated".to_owned()])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_stable_response_from_the_router_matches_its_schema() {
    let fx = start().await;
    let schemas = Schemas::load();
    fx.runtime
        .state()
        .set_presence(&HostPresence::new(HostActor::Idle, false, 1_000));

    let opened = fx
        .call(
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": fx.workspace.path() }],
                "capabilities": ["proc.spawn"],
            }),
        )
        .await;
    assert_valid(
        &schemas.validator("session.open.response.json", ""),
        &opened["result"],
        "session.open result",
    );

    let job_id = start_capability_job(&fx, "echo").await;
    let running = fx
        .call_authed(
            "job.start",
            json!({ "kind": "command", "command": "sleep 30" }),
        )
        .await;
    let running_id = running["result"]["job_id"].as_str().expect("job_id");

    let calls: Vec<(&str, Value)> = vec![
        (
            "session.delegate",
            json!({ "capabilities": ["proc.spawn"] }),
        ),
        ("session.audit", json!({})),
        ("axp.index", json!({})),
        ("axp.describe", json!({ "name": "echo" })),
        ("axp.describe_batch", json!({ "names": ["echo"] })),
        (
            "job.start",
            json!({ "kind": "capability", "name": "echo", "params": {} }),
        ),
        ("job.status", json!({ "job_id": job_id })),
        ("job.cancel", json!({ "job_id": running_id })),
        (
            "job.attach_ticket",
            json!({ "kind": "job", "job_id": job_id }),
        ),
        ("job.attach_ticket", json!({ "kind": "state_subscribe" })),
        ("state.list", json!({})),
        ("state.read", json!({ "uri": "state://host/presence" })),
        (
            "state.read_batch",
            json!({ "uris": ["state://host/presence"] }),
        ),
    ];
    for (method, params) in calls {
        let response = fx.call_authed(method, params).await;
        assert!(response.get("error").is_none(), "{method}: {response}");
        let file = format!("{method}.response.json");
        assert_valid(
            &schemas.validator(&file, ""),
            &response["result"],
            &format!("{method} result"),
        );
    }

    let presence = fx
        .call_authed("state.read", json!({ "uri": "state://host/presence" }))
        .await;
    assert_valid(
        &schemas.validator("common.json", "#/$defs/host_presence"),
        &presence["result"]["value"],
        "host presence value",
    );

    let closed = fx.call_authed("session.close", json!({})).await;
    assert_valid(
        &schemas.validator("session.close.response.json", ""),
        &closed["result"],
        "session.close result",
    );
}

struct Refusal {
    label: &'static str,
    method: &'static str,
    authed: bool,
    body: Value,
    /// Set when the exact reason is part of the promise.
    reason: Option<&'static str>,
}

fn refusals() -> Vec<Refusal> {
    vec![
        Refusal {
            label: "unknown field",
            method: "axp.index",
            authed: true,
            body: json!({ "bogus": 1 }),
            reason: Some("unknown_field"),
        },
        Refusal {
            label: "missing field",
            method: "state.read",
            authed: true,
            body: json!({}),
            reason: Some("missing_field"),
        },
        Refusal {
            label: "integer out of range",
            method: "axp.index",
            authed: true,
            body: json!({ "limit": 9_007_199_254_740_992_u64 }),
            reason: Some("integer_out_of_range"),
        },
        Refusal {
            label: "bare tool word",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "capabilities": ["read_file"] }),
            reason: Some("unknown_grant"),
        },
        Refusal {
            label: "removed field",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "workspace": "/tmp" }),
            reason: Some("version_field_mismatch"),
        },
        Refusal {
            label: "unsupported protocol version",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "9.9.9" }),
            reason: Some("unsupported_protocol_version"),
        },
        Refusal {
            label: "unknown job",
            method: "job.status",
            authed: true,
            body: json!({ "job_id": "job_missing" }),
            reason: None,
        },
        Refusal {
            label: "code job without the preview",
            method: "job.start",
            authed: true,
            body: json!({ "kind": "code", "code": "1+1" }),
            reason: None,
        },
        Refusal {
            label: "unknown guarantee",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "required_guarantees": ["no.such"] }),
            reason: None,
        },
        Refusal {
            label: "unknown profile",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "required_profiles": ["no.such"] }),
            reason: None,
        },
        Refusal {
            label: "wrong token",
            method: "session.audit",
            authed: false,
            body: json!({ "session_id": "sess_none", "cap_token": "wrong" }),
            reason: None,
        },
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn error_details_from_the_router_match_the_schema_and_the_reason_catalog() {
    let fx = start().await;
    let schemas = Schemas::load();
    let detail_schema = schemas.validator("common.json", "#/$defs/error_detail");
    let catalog = read_v1("error-reasons.json");
    let entries = catalog["reasons"].as_array().expect("reasons");

    let first = fx
        .call_authed(
            "job.start",
            json!({ "kind": "command", "command": "true", "idempotency_key": "same-key" }),
        )
        .await;
    assert!(first.get("error").is_none(), "first start: {first}");
    let mut all = refusals();
    all.push(Refusal {
        label: "idempotency key reused",
        method: "job.start",
        authed: true,
        body: json!({ "kind": "command", "command": "false", "idempotency_key": "same-key" }),
        reason: None,
    });

    for refusal in all {
        let body = if refusal.authed {
            fx.with_auth(refusal.body.clone())
        } else {
            refusal.body.clone()
        };
        let response = fx.call(refusal.method, body).await;
        let error = response
            .get("error")
            .unwrap_or_else(|| panic!("{}: expected an error: {response}", refusal.label));
        assert_valid(&detail_schema, &error["data"], refusal.label);

        let reason = reason_of(&response);
        if let Some(expected) = refusal.reason {
            assert_eq!(reason, Some(expected), "{}: {response}", refusal.label);
        }
        let Some(reason) = reason else { continue };
        let entry = entries
            .iter()
            .find(|e| e["reason"] == reason)
            .unwrap_or_else(|| {
                panic!("{}: reason `{reason}` is not in the catalog", refusal.label)
            });
        assert_eq!(
            entry["kind"], error["data"]["kind"],
            "{}: kind of `{reason}`",
            refusal.label
        );
        assert_eq!(
            entry["jsonrpc_code"], error["code"],
            "{}: code of `{reason}`",
            refusal.label
        );
        assert_eq!(
            entry["stability"], "stable",
            "{}: `{reason}`",
            refusal.label
        );
    }
}
