//! Request schemas against requests of the axp-proto types and against wrong requests.

use std::collections::BTreeMap;
use std::time::Duration;

use axp_proto::{
    ApprovalDecision, AttachTicketTarget, DescribeBatchRequest, DescribeRequest, EnforcementTier,
    IndexRequest, JobAttachRequest, JobAttachTicketRequest, JobCancelRequest, JobId, JobPayload,
    JobRespondRequest, JobStartRequest, JobStatusRequest, ResourceRef, SessionAuditRequest,
    SessionCloseRequest, SessionDelegateRequest, SessionId, SessionOpenRequest, StateListRequest,
    StateReadBatchRequest, StateReadRequest, StateSubscribeRequest,
};
use serde_json::{Value, json};

use crate::support::schemas::{Schemas, assert_invalid, assert_valid, errors_of, grants};
use crate::support::server::{Fixture, policy, reason_of, rpc, spawn, start};

/// Reasons that say the shape of the request is wrong.
const SHAPE_REASONS: &[&str] = &[
    "unknown_field",
    "unknown_value",
    "invalid_type",
    "missing_field",
    "integer_out_of_range",
    "unknown_grant",
    "invalid_grant",
    "version_field_mismatch",
];

#[derive(Clone, Copy)]
enum Target {
    Rpc(&'static str),
    PostRoute(&'static str),
}

struct Case {
    label: &'static str,
    schema: &'static str,
    target: Target,
    body: Value,
}

fn value<T: serde::Serialize>(request: &T) -> Value {
    serde_json::to_value(request).expect("serialize request")
}

fn sid(fx: &Fixture) -> SessionId {
    SessionId(fx.session_id.clone())
}

fn workspace_ref(fx: &Fixture) -> ResourceRef {
    ResourceRef::new("workspace", fx.workspace.path().to_string_lossy())
}

async fn open_extra_session(fx: &Fixture) -> (String, String) {
    let opened = fx
        .call(
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": fx.workspace.path() }],
            }),
        )
        .await;
    let result = &opened["result"];
    (
        result["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned(),
        result["cap_token"].as_str().expect("cap_token").to_owned(),
    )
}

async fn start_job(fx: &Fixture, command: &str) -> String {
    let started = fx
        .call_authed(
            "job.start",
            json!({ "kind": "command", "command": command }),
        )
        .await;
    started["result"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("job.start: {started}"))
        .to_owned()
}

fn cases(fx: &Fixture, job_id: &str, closable: &(String, String)) -> Vec<Case> {
    let s = sid(fx);
    let tok = fx.cap_token.clone();
    let job = JobId(job_id.to_owned());
    let mut host_ref = workspace_ref(fx);
    host_ref.host = Some("localhost".to_owned());
    let profiles = BTreeMap::from([("axp.core".to_owned(), vec!["1.0".to_owned()])]);
    let ticket =
        |target| value(&JobAttachTicketRequest::new(s.clone(), target).with_cap_token(&tok));

    vec![
        Case {
            label: "session.open minimal",
            schema: "session.open.request.json",
            target: Target::Rpc("session.open"),
            body: value(&SessionOpenRequest::v1_0()),
        },
        Case {
            label: "session.open full",
            schema: "session.open.request.json",
            target: Target::Rpc("session.open"),
            body: value(
                &SessionOpenRequest::v1_0()
                    .with_sandbox_tier(EnforcementTier::DevNone)
                    .with_capabilities(grants(&["proc.spawn", "tool:echo"]))
                    .with_resources(vec![host_ref])
                    .with_profiles(profiles)
                    .with_required_profiles(vec![])
                    .with_required_guarantees(vec![]),
            ),
        },
        Case {
            label: "session.delegate minimal",
            schema: "session.delegate.request.json",
            target: Target::Rpc("session.delegate"),
            body: value(&SessionDelegateRequest::new(s.clone(), &tok)),
        },
        Case {
            label: "session.delegate full",
            schema: "session.delegate.request.json",
            target: Target::Rpc("session.delegate"),
            body: value(
                &SessionDelegateRequest::new(s.clone(), &tok)
                    .with_capabilities(grants(&["proc.spawn"]))
                    .with_ttl_secs(60)
                    .with_allow_in_process_providers(false)
                    .with_resources(vec![workspace_ref(fx)]),
            ),
        },
        Case {
            label: "session.audit",
            schema: "session.audit.request.json",
            target: Target::Rpc("session.audit"),
            body: value(&SessionAuditRequest::new(s.clone(), &tok)),
        },
        Case {
            label: "session.close",
            schema: "session.close.request.json",
            target: Target::Rpc("session.close"),
            body: value(&SessionCloseRequest::new(
                SessionId(closable.0.clone()),
                &closable.1,
            )),
        },
        Case {
            label: "axp.index minimal",
            schema: "axp.index.request.json",
            target: Target::Rpc("axp.index"),
            body: value(&IndexRequest::new(s.clone(), &tok)),
        },
        Case {
            label: "axp.index full",
            schema: "axp.index.request.json",
            target: Target::Rpc("axp.index"),
            body: value(
                &IndexRequest::new(s.clone(), &tok)
                    .with_namespace("tool")
                    .with_query("echo")
                    .with_limit(10)
                    .with_cursor("0"),
            ),
        },
        Case {
            label: "axp.describe",
            schema: "axp.describe.request.json",
            target: Target::Rpc("axp.describe"),
            body: value(&DescribeRequest::new(s.clone(), &tok, "echo")),
        },
        Case {
            label: "axp.describe_batch",
            schema: "axp.describe_batch.request.json",
            target: Target::Rpc("axp.describe_batch"),
            body: value(&DescribeBatchRequest::new(
                s.clone(),
                &tok,
                vec!["echo".to_owned()],
            )),
        },
        Case {
            label: "job.start command minimal",
            schema: "job.start.request.json",
            target: Target::Rpc("job.start"),
            body: value(&JobStartRequest::new(
                s.clone(),
                &tok,
                JobPayload::Command {
                    command: "true".to_owned(),
                },
            )),
        },
        Case {
            label: "job.start command full",
            schema: "job.start.request.json",
            target: Target::Rpc("job.start"),
            body: value(
                &JobStartRequest::new(
                    s.clone(),
                    &tok,
                    JobPayload::Command {
                        command: "true".to_owned(),
                    },
                )
                .with_cwd(".")
                .with_capabilities(grants(&["proc.spawn"]))
                .with_idempotency_key("schema-key-1")
                .with_dry_run(true)
                .with_expected_revision("rev_0")
                .with_wait_ms(10),
            ),
        },
        Case {
            label: "job.start capability minimal",
            schema: "job.start.request.json",
            target: Target::Rpc("job.start"),
            body: value(&JobStartRequest::new(
                s.clone(),
                &tok,
                JobPayload::Capability {
                    name: "echo".to_owned(),
                    params: json!({}),
                },
            )),
        },
        Case {
            label: "job.start capability full",
            schema: "job.start.request.json",
            target: Target::Rpc("job.start"),
            body: value(
                &JobStartRequest::new(
                    s.clone(),
                    &tok,
                    JobPayload::Capability {
                        name: "echo".to_owned(),
                        params: json!({ "a": 1 }),
                    },
                )
                .with_cwd(".")
                .with_capabilities(grants(&["tool:echo"]))
                .with_idempotency_key("schema-key-2")
                .with_dry_run(true)
                .with_expected_revision("rev_0")
                .with_wait_ms(10),
            ),
        },
        Case {
            label: "job.status",
            schema: "job.status.request.json",
            target: Target::Rpc("job.status"),
            body: value(&JobStatusRequest::new(s.clone(), &tok, job.clone())),
        },
        Case {
            label: "job.cancel",
            schema: "job.cancel.request.json",
            target: Target::Rpc("job.cancel"),
            body: value(&JobCancelRequest::new(s.clone(), &tok, job.clone())),
        },
        Case {
            label: "job.respond minimal",
            schema: "job.respond.request.json",
            target: Target::Rpc("job.respond"),
            body: value(&JobRespondRequest::new(
                s.clone(),
                &tok,
                job.clone(),
                "apr_none",
                ApprovalDecision::Approve,
            )),
        },
        Case {
            label: "job.respond full",
            schema: "job.respond.request.json",
            target: Target::Rpc("job.respond"),
            body: value(
                &JobRespondRequest::new(
                    s.clone(),
                    &tok,
                    job.clone(),
                    "apr_none",
                    ApprovalDecision::Reject,
                )
                .with_input(json!({ "why": "test" })),
            ),
        },
        Case {
            label: "job.attach_ticket job",
            schema: "job.attach_ticket.request.json",
            target: Target::Rpc("job.attach_ticket"),
            body: ticket(AttachTicketTarget::Job {
                job_id: job.clone(),
            }),
        },
        Case {
            label: "job.attach_ticket state_subscribe minimal",
            schema: "job.attach_ticket.request.json",
            target: Target::Rpc("job.attach_ticket"),
            body: ticket(AttachTicketTarget::StateSubscribe { prefix: None }),
        },
        Case {
            label: "job.attach_ticket state_subscribe full",
            schema: "job.attach_ticket.request.json",
            target: Target::Rpc("job.attach_ticket"),
            body: ticket(AttachTicketTarget::StateSubscribe {
                prefix: Some("state://host/".to_owned()),
            }),
        },
        Case {
            label: "job/attach minimal",
            schema: "job.attach.request.json",
            target: Target::PostRoute("job/attach"),
            body: json!({ "session_id": fx.session_id, "cap_token": tok, "job_id": job_id }),
        },
        Case {
            label: "job/attach full",
            schema: "job.attach.request.json",
            target: Target::PostRoute("job/attach"),
            body: value(&JobAttachRequest::new(s.clone(), &tok, job.clone()).with_from_offset(0)),
        },
        Case {
            label: "state.list minimal",
            schema: "state.list.request.json",
            target: Target::Rpc("state.list"),
            body: value(&StateListRequest::new(s.clone(), &tok)),
        },
        Case {
            label: "state.list full",
            schema: "state.list.request.json",
            target: Target::Rpc("state.list"),
            body: value(&StateListRequest::new(s.clone(), &tok).with_prefix("state://host/")),
        },
        Case {
            label: "state.read",
            schema: "state.read.request.json",
            target: Target::Rpc("state.read"),
            body: value(&StateReadRequest::new(
                s.clone(),
                &tok,
                "state://host/presence",
            )),
        },
        Case {
            label: "state.read_batch",
            schema: "state.read_batch.request.json",
            target: Target::Rpc("state.read_batch"),
            body: value(&StateReadBatchRequest::new(
                s.clone(),
                &tok,
                vec!["state://host/presence".to_owned()],
            )),
        },
        Case {
            label: "state/subscribe minimal",
            schema: "state.subscribe.request.json",
            target: Target::PostRoute("state/subscribe"),
            body: value(&StateSubscribeRequest::new(s.clone(), &tok)),
        },
        Case {
            label: "state/subscribe full",
            schema: "state.subscribe.request.json",
            target: Target::PostRoute("state/subscribe"),
            body: value(
                &StateSubscribeRequest::new(s.clone(), &tok)
                    .with_prefix("state://host/")
                    .with_from_seq(0),
            ),
        },
    ]
}

/// Send `body` to the server. A route that streams answers with its headers only.
async fn send(fx: &Fixture, target: Target, body: &Value) -> Value {
    match target {
        Target::Rpc(method) => rpc(&fx.client, &fx.base, method, body.clone()).await,
        Target::PostRoute(route) => {
            let resp = fx
                .client
                .post(format!("{}/{route}", fx.base))
                .timeout(Duration::from_secs(10))
                .json(body)
                .send()
                .await
                .expect("route request");
            let status = resp.status();
            let is_json = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/json"));
            if status.is_success() || !is_json {
                return json!({ "status": status.as_u16() });
            }
            resp.json().await.expect("route error json")
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stable_requests_of_the_proto_types_match_their_schemas_and_pass_the_router() {
    let fx = start().await;
    let schemas = Schemas::load();
    let closable = open_extra_session(&fx).await;
    let job_id = start_job(&fx, "true").await;

    for case in cases(&fx, &job_id, &closable) {
        let validator = schemas.validator(case.schema, "");
        assert_valid(&validator, &case.body, case.label);

        let response = send(&fx, case.target, &case.body).await;
        let Some(error) = response.get("error") else {
            continue;
        };
        let reason = reason_of(&response);
        assert!(
            !reason.is_some_and(|r| SHAPE_REASONS.contains(&r)),
            "{}: the router refused a request that the schema accepts: {error}",
            case.label
        );
        assert!(
            !(error["code"] == -32602 && reason.is_none()),
            "{}: the router refused the request with no reason: {error}",
            case.label
        );
    }
}

struct Wrong {
    label: &'static str,
    schema: &'static str,
    method: &'static str,
    /// Credentials are merged in unless the method opens a session.
    authed: bool,
    body: Value,
    reason: &'static str,
    field_path: &'static str,
}

fn wrong_requests(fx: &Fixture) -> Vec<Wrong> {
    let workspace = fx.workspace.path().to_string_lossy().into_owned();
    vec![
        Wrong {
            label: "unknown field",
            schema: "axp.index.request.json",
            method: "axp.index",
            authed: true,
            body: json!({ "bogus": 1 }),
            reason: "unknown_field",
            field_path: "/bogus",
        },
        Wrong {
            label: "nested unknown field",
            schema: "session.open.request.json",
            method: "session.open",
            authed: false,
            body: json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": workspace, "bogus": true }],
            }),
            reason: "unknown_field",
            field_path: "/resources/0/bogus",
        },
        Wrong {
            label: "malformed profile version",
            schema: "session.open.request.json",
            method: "session.open",
            authed: false,
            body: json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "profiles": { "axp.core": ["1.0", "latest"] },
            }),
            reason: "unknown_value",
            field_path: "/profiles/axp.core/1",
        },
        Wrong {
            label: "unknown tier value",
            schema: "session.open.request.json",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "sandbox_tier": "bogus" }),
            reason: "unknown_value",
            field_path: "/sandbox_tier",
        },
        Wrong {
            label: "unknown decision value",
            schema: "job.respond.request.json",
            method: "job.respond",
            authed: true,
            body: json!({ "job_id": "job_x", "approval_id": "apr_x", "decision": "maybe" }),
            reason: "unknown_value",
            field_path: "/decision",
        },
        Wrong {
            label: "unknown job kind",
            schema: "job.start.request.json",
            method: "job.start",
            authed: true,
            body: json!({ "kind": "bogus" }),
            reason: "unknown_value",
            field_path: "/kind",
        },
        Wrong {
            label: "integer above 2^53-1",
            schema: "axp.index.request.json",
            method: "axp.index",
            authed: true,
            body: json!({ "limit": 9_007_199_254_740_992_u64 }),
            reason: "integer_out_of_range",
            field_path: "/limit",
        },
        Wrong {
            label: "bare tool word",
            schema: "session.open.request.json",
            method: "session.open",
            authed: false,
            body: json!({ "protocol_version": "1.0.0", "capabilities": ["read_file"] }),
            reason: "unknown_grant",
            field_path: "/capabilities/0",
        },
        Wrong {
            label: "missing params of a capability job",
            schema: "job.start.request.json",
            method: "job.start",
            authed: true,
            body: json!({ "kind": "capability", "name": "echo" }),
            reason: "missing_field",
            field_path: "/params",
        },
        Wrong {
            label: "missing command of a command job",
            schema: "job.start.request.json",
            method: "job.start",
            authed: true,
            body: json!({ "kind": "command" }),
            reason: "missing_field",
            field_path: "/command",
        },
        Wrong {
            label: "missing uri",
            schema: "state.read.request.json",
            method: "state.read",
            authed: true,
            body: json!({}),
            reason: "missing_field",
            field_path: "/uri",
        },
        Wrong {
            label: "missing id of a resource",
            schema: "session.open.request.json",
            method: "session.open",
            authed: false,
            body: json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace" }],
            }),
            reason: "missing_field",
            field_path: "/resources/0/id",
        },
        Wrong {
            label: "wrong type",
            schema: "axp.index.request.json",
            method: "axp.index",
            authed: true,
            body: json!({ "namespace": 5 }),
            reason: "invalid_type",
            field_path: "/namespace",
        },
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_requests_are_refused_by_the_schema_and_by_the_server_with_the_right_reason() {
    let fx = start().await;
    let schemas = Schemas::load();

    for wrong in wrong_requests(&fx) {
        let validator = schemas.validator(wrong.schema, "");
        let body = if wrong.authed {
            fx.with_auth(wrong.body.clone())
        } else {
            wrong.body.clone()
        };
        assert_invalid(&validator, &body, wrong.label);

        let response = fx.call(wrong.method, body).await;
        assert_eq!(
            reason_of(&response),
            Some(wrong.reason),
            "{}: {response}",
            wrong.label
        );
        assert_eq!(
            response["error"]["code"], -32602,
            "{}: {response}",
            wrong.label
        );
        assert_eq!(
            response["error"]["data"]["field_path"], wrong.field_path,
            "{}: {response}",
            wrong.label
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn x_prefixed_fields_pass_the_schema_and_the_server() {
    let fx = start().await;
    let schemas = Schemas::load();
    let workspace = fx.workspace.path().to_string_lossy().into_owned();

    let cases = [
        (
            "session.open",
            "session.open.request.json",
            false,
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "x-trace": "1",
                "resources": [{ "kind": "workspace", "id": workspace, "x-note": "n" }],
            }),
        ),
        (
            "axp.index",
            "axp.index.request.json",
            true,
            json!({ "x-vendor": { "a": 1 } }),
        ),
        (
            "job.start",
            "job.start.request.json",
            true,
            json!({ "kind": "command", "command": "true", "x-run": true }),
        ),
    ];
    for (method, schema, authed, body) in cases {
        let body = if authed { fx.with_auth(body) } else { body };
        assert_valid(&schemas.validator(schema, ""), &body, method);
        let response = fx.call(method, body).await;
        assert!(
            response.get("error").is_none(),
            "{method}: an x- field must pass: {response}"
        );
    }
}

/// The schema leaves `sandbox_tier` optional, because a server can have a default. Without one,
/// the server names the missing field.
#[tokio::test(flavor = "multi_thread")]
async fn session_open_without_a_tier_names_the_field_when_the_server_has_no_default() {
    let state = axp_transport::AppState::new()
        .try_with_policy(policy())
        .expect("valid policy");
    let base = spawn(state).await;
    let response = rpc(
        &reqwest::Client::new(),
        &base,
        "session.open",
        json!({ "protocol_version": "1.0.0" }),
    )
    .await;
    assert_eq!(response["error"]["code"], -32602, "{response}");
    assert_eq!(reason_of(&response), Some("missing_field"), "{response}");
    assert_eq!(
        response["error"]["data"]["field_path"], "/sandbox_tier",
        "{response}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_open_without_protocol_version_is_refused_by_the_schema() {
    let schemas = Schemas::load();
    let validator = schemas.validator("session.open.request.json", "");
    assert_invalid(
        &validator,
        &json!({}),
        "session.open without protocol_version",
    );
    assert_invalid(
        &validator,
        &json!({ "sandbox_tier": "dev-none" }),
        "session.open without protocol_version",
    );
}

#[test]
fn grant_pattern_accepts_the_grant_grammar_and_refuses_bare_words() {
    let schemas = Schemas::load();
    let validator = schemas.validator("common.json", "#/$defs/grant");
    for ok in [
        "proc.spawn",
        "pty.open",
        "tool:read_file",
        "fs.read($workspace)",
        "fs.write($workspace/src)",
        "net.connect(example.com:443)",
        "artifact.read(*)",
        "channel.open(terminal)",
    ] {
        assert_valid(&validator, &json!(ok), ok);
    }
    for bad in [
        "read_file",
        "tool:",
        "fs.read",
        "fs.read(a b)",
        "fs.exec(/)",
        "proc.spawn()",
        "tool:a b",
        "",
    ] {
        assert_invalid(&validator, &json!(bad), bad);
    }
}

#[test]
fn capability_job_schema_requires_params() {
    let schemas = Schemas::load();
    let validator = schemas.validator("job.start.request.json", "");
    let base = json!({ "session_id": "s", "cap_token": "t", "kind": "capability", "name": "echo" });
    assert!(
        !errors_of(&validator, &base).is_empty(),
        "a capability job without params must fail"
    );
    let mut with_params = base;
    with_params["params"] = Value::Null;
    assert_valid(&validator, &with_params, "capability job with null params");
}
