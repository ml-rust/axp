//! `schemas/v0.2/request-fields.json` against the `0.2.0` request types.

use std::collections::{BTreeMap, BTreeSet};

use axp_proto::{
    ApprovalDecision, AttachTicketTarget, ChannelAttachTicketRequest, ChannelBindingSpec,
    ChannelCloseRequest, ChannelId, ChannelListRequest, ChannelOpenRequest, ChannelRole,
    ChannelStatusRequest, DescribeBatchRequest, DescribeRequest, EnvironmentCreateRequest,
    EnvironmentId, EnvironmentListRequest, EnvironmentRemoveRequest, EnvironmentStatusRequest,
    IndexRequest, JobAttachRequest, JobAttachTicketRequest, JobCancelRequest, JobId, JobPayload,
    JobRespondRequest, JobStartRequest, JobStatusRequest, LeaseAcquireRequest, LeaseActor, LeaseId,
    LeaseMode, LeaseReleaseRequest, LeaseRenewRequest, ResourceRef, SessionAuditRequest,
    SessionCloseRequest, SessionDelegateRequest, SessionId, SessionOpenRequest, StateListRequest,
    StateReadBatchRequest, StateReadRequest, StateSubscribeRequest,
};
use serde_json::{Value, json};

use crate::support::schemas::{grants, read_json, schema_dir};

type Fields = BTreeMap<&'static str, BTreeSet<String>>;

fn keys<T: serde::Serialize>(request: &T) -> BTreeSet<String> {
    serde_json::to_value(request)
        .expect("serialize request")
        .as_object()
        .expect("request is an object")
        .keys()
        .cloned()
        .collect()
}

fn names(extra: &[&str]) -> BTreeSet<String> {
    extra.iter().map(|s| (*s).to_owned()).collect()
}

/// The keys of each request type with every field set. A route that has no typed
/// request adds the names that only its query or body carries.
fn typed_fields() -> Fields {
    let s = || SessionId("sess".to_owned());
    let tok = "tok";
    let job = || JobId("job".to_owned());
    let channel = || ChannelId("chan".to_owned());
    let resource = || ResourceRef::new("workspace", "/w").with_host("local");
    let mut out = Fields::new();

    out.insert(
        "session.open",
        keys(
            &SessionOpenRequest::v0_2()
                .with_workspace("/w")
                .with_features(vec!["f".to_owned()])
                .with_sandbox_tier(axp_proto::EnforcementTier::DevNone)
                .with_capabilities(grants(&["proc.spawn"]))
                .with_resources(vec![resource()])
                .with_profiles(BTreeMap::from([("p".to_owned(), vec![])]))
                .with_required_profiles(vec!["p".to_owned()])
                .with_required_guarantees(vec!["g".to_owned()]),
        ),
    );
    out.insert(
        "session.delegate",
        keys(
            &SessionDelegateRequest::new(s(), tok)
                .with_capabilities(grants(&["proc.spawn"]))
                .with_ttl_secs(1)
                .with_allow_in_process_providers(true)
                .with_resources(vec![resource()]),
        ),
    );
    out.insert("session.close", keys(&SessionCloseRequest::new(s(), tok)));
    out.insert("session.audit", keys(&SessionAuditRequest::new(s(), tok)));
    out.insert(
        "axp.index",
        keys(
            &IndexRequest::new(s(), tok)
                .with_namespace("n")
                .with_query("q")
                .with_limit(1)
                .with_cursor("c"),
        ),
    );
    out.insert("axp.describe", keys(&DescribeRequest::new(s(), tok, "n")));
    out.insert(
        "axp.describe_batch",
        keys(&DescribeBatchRequest::new(s(), tok, vec!["n".to_owned()])),
    );

    let start = |payload| {
        keys(
            &JobStartRequest::new(s(), tok, payload)
                .with_cwd(".")
                .with_capabilities(grants(&["proc.spawn"]))
                .with_idempotency_key("k")
                .with_dry_run(true)
                .with_expected_revision("r")
                .with_wait_ms(1),
        )
    };
    let mut job_start = start(JobPayload::Command {
        command: "true".to_owned(),
    });
    job_start.extend(start(JobPayload::Code {
        code: "1".to_owned(),
        lang: Some("python".to_owned()),
    }));
    job_start.extend(start(JobPayload::Capability {
        name: "n".to_owned(),
        params: json!({}),
    }));
    out.insert("job.start", job_start);
    out.insert("job.status", keys(&JobStatusRequest::new(s(), tok, job())));
    out.insert("job.cancel", keys(&JobCancelRequest::new(s(), tok, job())));
    out.insert(
        "job.respond",
        keys(
            &JobRespondRequest::new(s(), tok, job(), "a", ApprovalDecision::Approve)
                .with_input(json!({})),
        ),
    );

    let mut ticket = BTreeSet::new();
    for target in [
        AttachTicketTarget::Job { job_id: job() },
        AttachTicketTarget::StateSubscribe {
            prefix: Some("p".to_owned()),
        },
        AttachTicketTarget::Channel {
            channel_id: channel(),
            role: ChannelRole::Observe,
        },
    ] {
        ticket.extend(keys(
            &JobAttachTicketRequest::new(s(), target).with_cap_token(tok),
        ));
    }
    out.insert("job.attach_ticket", ticket);

    // The routes read a ticket and, on job/attach, a format. No request type has them.
    let mut job_attach = keys(&JobAttachRequest::new(s(), tok, job()).with_from_offset(1));
    job_attach.extend(names(&["ticket", "format"]));
    out.insert("job/attach", job_attach);
    let mut subscribe = keys(
        &StateSubscribeRequest::new(s(), tok)
            .with_prefix("p")
            .with_from_seq(1),
    );
    subscribe.extend(names(&["ticket"]));
    out.insert("state/subscribe", subscribe);

    out.insert(
        "state.list",
        keys(&StateListRequest::new(s(), tok).with_prefix("p")),
    );
    out.insert("state.read", keys(&StateReadRequest::new(s(), tok, "u")));
    out.insert(
        "state.read_batch",
        keys(&StateReadBatchRequest::new(s(), tok, vec!["u".to_owned()])),
    );

    out.insert(
        "channel.open",
        keys(&ChannelOpenRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            kind: "terminal".to_owned(),
            resource: Some(resource()),
            params: Some(json!({})),
            bindings: vec![ChannelBindingSpec::ws()],
            idempotency_key: Some("k".to_owned()),
        }),
    );
    out.insert(
        "channel.status",
        keys(&ChannelStatusRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            channel_id: channel(),
        }),
    );
    out.insert(
        "channel.list",
        keys(&ChannelListRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            kind: Some("terminal".to_owned()),
        }),
    );
    out.insert(
        "channel.close",
        keys(&ChannelCloseRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            channel_id: channel(),
        }),
    );
    let attach_ticket = ChannelAttachTicketRequest {
        session_id: s(),
        cap_token: tok.to_owned(),
        channel_id: channel(),
        role: ChannelRole::Control,
    };
    out.insert("channel.attach_ticket", keys(&attach_ticket));
    // The WebSocket route reads the same names, a ticket and the resume cursors.
    let mut channel_attach = keys(&attach_ticket);
    channel_attach.extend(names(&["ticket", "from_seq", "control_epoch"]));
    out.insert("channel/attach", channel_attach);

    out.insert(
        "lease.acquire",
        keys(&LeaseAcquireRequest {
            session_id: s(),
            cap_token: Some(tok.to_owned()),
            channel_id: channel(),
            mode: LeaseMode::IfFree,
            ttl_ms: Some(1),
            actor: Some(LeaseActor::Agent),
            note: Some("n".to_owned()),
        }),
    );
    out.insert(
        "lease.renew",
        keys(&LeaseRenewRequest {
            session_id: s(),
            cap_token: Some(tok.to_owned()),
            lease_id: LeaseId("lease".to_owned()),
            ttl_ms: Some(1),
        }),
    );
    out.insert(
        "lease.release",
        keys(&LeaseReleaseRequest {
            session_id: s(),
            cap_token: Some(tok.to_owned()),
            lease_id: LeaseId("lease".to_owned()),
            restore: true,
        }),
    );

    let env = || EnvironmentId("env".to_owned());
    out.insert(
        "environment.create",
        keys(&EnvironmentCreateRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            template: "t".to_owned(),
            capabilities: grants(&["proc.spawn"]),
            required_guarantees: Some(vec!["g".to_owned()]),
            idempotency_key: Some("k".to_owned()),
        }),
    );
    out.insert(
        "environment.status",
        keys(&EnvironmentStatusRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            environment_id: env(),
            wait_ms: Some(1),
        }),
    );
    out.insert(
        "environment.list",
        keys(&EnvironmentListRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
        }),
    );
    out.insert(
        "environment.remove",
        keys(&EnvironmentRemoveRequest {
            session_id: s(),
            cap_token: tok.to_owned(),
            environment_id: env(),
        }),
    );
    out
}

fn listed_fields() -> BTreeMap<String, Vec<String>> {
    let doc = read_json(&schema_dir("v0.2").join("request-fields.json"));
    doc["methods"]
        .as_object()
        .expect("methods object")
        .iter()
        .map(|(method, list)| {
            let fields = list
                .as_array()
                .unwrap_or_else(|| panic!("{method}: array"))
                .iter()
                .map(|f| f.as_str().expect("field name").to_owned())
                .collect();
            (method.clone(), fields)
        })
        .collect()
}

#[test]
fn request_fields_file_equals_the_0_2_0_request_types_in_both_directions() {
    let typed = typed_fields();
    let listed = listed_fields();

    let typed_methods: BTreeSet<&str> = typed.keys().copied().collect();
    let listed_methods: BTreeSet<&str> = listed.keys().map(String::as_str).collect();
    assert_eq!(
        typed_methods, listed_methods,
        "the file and the request types name different methods"
    );

    for (method, fields) in &listed {
        let as_set: BTreeSet<String> = fields.iter().cloned().collect();
        assert_eq!(
            as_set.len(),
            fields.len(),
            "{method}: a field is listed twice"
        );
        let expected = &typed[method.as_str()];
        let missing: Vec<&String> = expected.difference(&as_set).collect();
        let extra: Vec<&String> = as_set.difference(expected).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "{method}: the file lacks {missing:?} and lists {extra:?} that no request type has"
        );
    }
}

#[test]
fn request_fields_file_is_a_frozen_0_2_0_list() {
    let doc: Value = read_json(&schema_dir("v0.2").join("request-fields.json"));
    assert_eq!(doc["protocol_version"], "0.2.0");
}
