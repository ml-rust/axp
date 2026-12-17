//! Structure rules of the schema files, and the required keys of axp-proto responses.

use std::path::{Path, PathBuf};

use axp_proto::{
    ArtifactMeta, CapabilityDetail, DiscoveryDocument, DiscoveryEndpoints, EnforcementTier,
    ErrorDetail, ErrorKind, HostActor, HostPresence, IndexEntry, IndexResponse,
    JobAttachTicketResponse, JobCancelResponse, JobEventFrame, JobId, JobRespondResponse,
    JobStartResponse, JobStatusProto, JobStatusResponse, LocalEndpointManifest, LogStreamProto,
    SessionAuditEvent, SessionAuditResponse, SessionCloseResponse, SessionDelegateResponse,
    SessionId, SessionOpenResponse, StateChangeEvent, StateChangeKind, StateEntry,
    StateListResponse, StateSummary,
};
use reqwest::Client;
use serde_json::{Value, json};

use crate::support::schemas::{read_json, workspace_root};
use crate::support::server::{policy, rpc, spawn};

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn collect_json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read schema dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    files
}

async fn spawn_server() -> String {
    let state = axp_transport::AppState::new()
        .try_with_policy(policy())
        .expect("valid policy");
    spawn(state).await
}

fn assert_required_keys(schema_path: &Path, val: &Value) {
    let schema = read_json(schema_path);
    if let Some(req) = schema.get("required").and_then(Value::as_array) {
        for k in req {
            let key = k.as_str().expect("required key");
            assert!(
                val.get(key).is_some(),
                "{} missing required key `{key}` in {val}",
                schema_path.display()
            );
        }
    }
}

#[test]
fn schemas_parse_and_follow_draft_2020_12_and_rfc0010_rules() {
    let root = workspace_root();
    let v1_dir = root.join("schemas/v1.0");
    let v02_dir = root.join("schemas/v0.2");

    let v1_files = collect_json_files(&v1_dir);
    let v02_files = collect_json_files(&v02_dir);
    assert!(!v1_files.is_empty(), "schemas/v1.0/ must not be empty");
    assert!(!v02_files.is_empty(), "schemas/v0.2/ must not be empty");

    for path in v1_files.iter().chain(v02_files.iter()) {
        let doc = read_json(path);
        assert_eq!(
            doc.get("$schema").and_then(Value::as_str),
            Some(DRAFT_2020_12),
            "{} must declare Draft 2020-12 $schema",
            path.display()
        );
    }

    let common = read_json(&v1_dir.join("common.json"));
    assert_eq!(
        common["$defs"]["safe_u64"]["maximum"].as_u64(),
        Some(axp_proto::MAX_SAFE_INTEGER),
        "common.json safe_u64 must set maximum: 9007199254740991"
    );

    for path in &v1_files {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let doc = read_json(path);

        if name.ends_with(".request.json") {
            let rejects_unknown = doc.get("additionalProperties") == Some(&Value::Bool(false))
                || doc.get("unevaluatedProperties") == Some(&Value::Bool(false));
            assert!(
                rejects_unknown,
                "{name} must enforce unknown-field rejection (additionalProperties: false or unevaluatedProperties: false)"
            );
            assert!(
                doc.get("patternProperties")
                    .and_then(|p| p.get("^x-"))
                    .is_some(),
                "{name} must allow ^x- vendor extension fields via patternProperties"
            );
        }

        if name.ends_with(".response.json") || name.ends_with(".event.json") {
            assert_eq!(
                doc.get("additionalProperties"),
                Some(&Value::Bool(true)),
                "{name} must allow unknown fields (additionalProperties: true)"
            );
        }
    }

    let job_start = read_json(&v1_dir.join("job.start.request.json"));
    let cap_branch = job_start["oneOf"]
        .as_array()
        .expect("oneOf")
        .iter()
        .find(|b| b["properties"]["kind"]["const"] == "capability")
        .expect("capability branch");
    assert_eq!(
        cap_branch["properties"]["params"],
        json!({}),
        "capability params must be free-form {{}}"
    );

    let job_respond = read_json(&v1_dir.join("job.respond.request.json"));
    assert_eq!(
        job_respond["properties"]["input"],
        json!({}),
        "job.respond input must be free-form {{}}"
    );
}

#[test]
fn axp_proto_serialized_responses_match_schema_required_keys() {
    let v1_dir = workspace_root().join("schemas/v1.0");
    let sid = SessionId("sess_test".into());
    let jid = JobId("job_test".into());

    assert_required_keys(
        &v1_dir.join("session.open.response.json"),
        &serde_json::to_value(SessionOpenResponse::new(
            sid.clone(),
            EnforcementTier::DevNone,
            "tok",
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("session.delegate.response.json"),
        &serde_json::to_value(SessionDelegateResponse::new(
            sid.clone(),
            EnforcementTier::DevNone,
            "tok2",
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("session.close.response.json"),
        &serde_json::to_value(SessionCloseResponse::new(true)).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("session.audit.response.json"),
        &serde_json::to_value(SessionAuditResponse::new(vec![SessionAuditEvent::new(
            1,
            axp_proto::SessionAuditEventKind::SessionOpened,
        )]))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("axp.index.response.json"),
        &serde_json::to_value(IndexResponse::new(vec![IndexEntry::new(
            "fs.read",
            "Read a file",
        )]))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("axp.describe.response.json"),
        &serde_json::to_value(CapabilityDetail::new("fs.read(path)", json!({}))).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.start.response.json"),
        &serde_json::to_value(JobStartResponse::new(jid.clone())).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.status.response.json"),
        &serde_json::to_value(JobStatusResponse::new(
            jid.clone(),
            JobStatusProto::Running,
            1,
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.cancel.response.json"),
        &serde_json::to_value(JobCancelResponse::new(true)).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.respond.response.json"),
        &serde_json::to_value(JobRespondResponse::new(true)).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.attach_ticket.response.json"),
        &serde_json::to_value(JobAttachTicketResponse::new("tkt", 1234)).unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("job.event.json"),
        &serde_json::to_value(JobEventFrame::Log {
            job_id: jid,
            seq: 1,
            ts_millis: 1000,
            stream: LogStreamProto::Stdout,
            data: "hi".to_owned(),
        })
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("state.list.response.json"),
        &serde_json::to_value(StateListResponse::new(vec![StateSummary::new(
            "state://host/presence",
            "application/json",
            1,
        )]))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("state.read.response.json"),
        &serde_json::to_value(StateEntry::new(
            "state://host/presence",
            "application/json",
            1,
            json!({}),
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("state.change.event.json"),
        &serde_json::to_value(StateChangeEvent::new(
            1,
            "state://host/presence",
            1,
            StateChangeKind::Updated,
            1000,
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("discovery.json"),
        &serde_json::to_value(DiscoveryDocument::new(
            "axp",
            "1.0.0",
            "AXP",
            "Summary",
            "https://axp.dev",
            "https://axp.dev/docs",
            DiscoveryEndpoints::new("/", "/job/attach", "/artifacts", "/artifacts/{id}"),
            vec![],
        ))
        .unwrap(),
    );
    assert_required_keys(
        &v1_dir.join("local-manifest.json"),
        &serde_json::to_value(LocalEndpointManifest::new(
            "axp",
            "1.0.0",
            "test-app",
            1234,
            1000,
            "http://127.0.0.1:8080",
        ))
        .unwrap(),
    );

    let common = read_json(&v1_dir.join("common.json"));
    let meta_val = serde_json::to_value(ArtifactMeta::new("art_1", "text/plain", 42)).unwrap();
    for k in common["$defs"]["artifact_meta"]["required"]
        .as_array()
        .unwrap()
    {
        let key = k.as_str().unwrap();
        assert!(meta_val.get(key).is_some(), "artifact_meta missing `{key}`");
    }
    let presence_val =
        serde_json::to_value(HostPresence::new(HostActor::Idle, false, 1000)).unwrap();
    for k in common["$defs"]["host_presence"]["required"]
        .as_array()
        .unwrap()
    {
        let key = k.as_str().unwrap();
        assert!(
            presence_val.get(key).is_some(),
            "host_presence missing `{key}`"
        );
    }
    let err_val = serde_json::to_value(ErrorDetail::new(ErrorKind::InvalidParams)).unwrap();
    for k in common["$defs"]["error_detail"]["required"]
        .as_array()
        .unwrap()
    {
        let key = k.as_str().unwrap();
        assert!(err_val.get(key).is_some(), "error_detail missing `{key}`");
    }
}

#[tokio::test]
async fn live_server_cross_checks_against_v1_schemas() {
    let base = spawn_server().await;
    let client = Client::new();
    let v1_dir = workspace_root().join("schemas/v1.0");

    // 1. DiscoveryDocument matches discovery.json required keys.
    let disc: Value = client
        .get(format!("{base}/"))
        .send()
        .await
        .expect("GET /")
        .json()
        .await
        .expect("discovery json");
    assert_required_keys(&v1_dir.join("discovery.json"), &disc);

    // 2. Unknown field rejected with `unknown_field`.
    let err_resp = rpc(
        &client,
        &base,
        "session.open",
        json!({ "protocol_version": "1.0.0", "bogus_field": 123 }),
    )
    .await;
    assert_eq!(
        err_resp["error"]["data"]["details"]["reason"],
        "unknown_field"
    );

    // 3. `x-vendor` extension field accepted on session.open.
    let tmp = tempfile::tempdir().expect("tempdir");
    let open_resp = rpc(
        &client,
        &base,
        "session.open",
        json!({
            "protocol_version": "1.0.0",
            "sandbox_tier": "dev-none",
            "resources": [{ "kind": "workspace", "id": tmp.path() }],
            "x-vendor": "test"
        }),
    )
    .await;
    let result = &open_resp["result"];
    assert_required_keys(&v1_dir.join("session.open.response.json"), result);

    let session_id = result["session_id"].as_str().expect("session_id");
    let cap_token = result["cap_token"].as_str().expect("cap_token");

    // 4. Integer > 9007199254740991 rejected with `integer_out_of_range`.
    let range_err = rpc(
        &client,
        &base,
        "axp.index",
        json!({
            "session_id": session_id,
            "cap_token": cap_token,
            "limit": 9_007_199_254_740_992_u64
        }),
    )
    .await;
    assert_eq!(
        range_err["error"]["data"]["details"]["reason"],
        "integer_out_of_range"
    );

    // 5. `job/attach` `format` rejected on 1.0.0 with `unknown_field`.
    let attach_resp = client
        .post(format!("{base}/job/attach"))
        .json(&json!({
            "session_id": session_id,
            "cap_token": cap_token,
            "job_id": "job_nonexistent",
            "format": "structured"
        }))
        .send()
        .await
        .expect("POST /job/attach");
    assert_eq!(attach_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let attach_err: Value = attach_resp.json().await.expect("attach error json");
    assert_eq!(
        attach_err["error"]["data"]["details"]["reason"],
        "unknown_field"
    );
}
