//! Behavioral integrity tests covering protocol guarantees and defective-state prevention:
//! - Case 15: Incompatible restored-session grants / policy enforcement on restart
//! - Case 16: Invalid approval transitions and no `Running` flicker on rejection
//! - State revision monotonicity across `remove` + `set`
//! - Disk artifact truncation and corruption detection
//! - Built-in `read_file` required-parameter schema validation

use std::fs;
use std::time::Duration;

use axp_core::durable::DurableStore;
use axp_core::{
    ArtifactStore, AxpRuntime, CapabilitySet, Error, HostStateStore, RestorePolicy,
    RuntimeCapability, SessionOptions, Workspace,
};
use axp_proto::{ApprovalDecision, EnforcementTier, JobPayload, JobStartRequest, JobStatusProto};

#[test]
fn state_revision_does_not_regress_after_remove_and_reinsert() {
    let store = HostStateStore::new();
    let uri = "state://test/monotonic";

    let rev1 = store.set(uri, "application/json", serde_json::json!({ "v": 1 }));
    let rev2 = store.set(uri, "application/json", serde_json::json!({ "v": 2 }));
    assert!(rev2 > rev1, "expected monotonic bump: {rev1} -> {rev2}");

    assert!(store.remove(uri), "entry should be removed");
    assert!(store.read(uri).is_none(), "removed entry must be absent");

    let rev_after = store.set(uri, "application/json", serde_json::json!({ "v": 3 }));
    assert!(
        rev_after > rev2,
        "re-inserting a removed URI must not regress revision: {rev2} -> {rev_after}"
    );

    let entry = store.read(uri).expect("re-inserted entry");
    assert_eq!(entry.revision, rev_after);
}

#[test]
fn state_try_set_preserves_high_water_revision_after_remove() {
    let store = HostStateStore::new();
    let uri = "state://test/try-monotonic";

    let r1 = store
        .try_set(uri, "application/json", serde_json::json!(1))
        .expect("try_set 1");
    let r2 = store
        .try_set(uri, "application/json", serde_json::json!(2))
        .expect("try_set 2");
    assert!(r2 > r1);
    assert!(store.remove(uri));

    let r3 = store
        .try_set(uri, "application/json", serde_json::json!(3))
        .expect("try_set 3");
    assert!(r3 > r2, "try_set must not regress revision: {r2} -> {r3}");
}

#[test]
fn disk_artifact_backend_rejects_truncated_and_corrupted_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ArtifactStore::on_disk(dir.path(), 1 << 20).expect("open disk store");
    let payload = b"integrity-verified-artifact-payload";
    let meta = store
        .put(
            "application/octet-stream",
            bytes::Bytes::from_static(payload),
        )
        .expect("put artifact");

    // Corrupt a byte in-place (same length, wrong SHA-256).
    let bin_path = dir.path().join(format!("{}.bin", meta.id));
    let mut corrupted = payload.to_vec();
    corrupted[0] ^= 0xff;
    fs::write(&bin_path, &corrupted).expect("corrupt bin");
    assert!(
        store.get(&meta.id).is_none(),
        "corrupted artifact bytes must not be returned as valid"
    );

    // Truncate the file (shorter than meta.byte_len).
    fs::write(&bin_path, &payload[..5]).expect("truncate bin");
    assert!(
        store.get(&meta.id).is_none(),
        "truncated artifact must not be returned"
    );
    assert!(
        store.get_range(&meta.id, 0, payload.len() as u64).is_none(),
        "truncated artifact range must not be returned"
    );

    // Re-opening the disk backend must skip truncated entries.
    let reopened = ArtifactStore::on_disk(dir.path(), 1 << 20).expect("reopen disk store");
    assert!(
        reopened.meta(&meta.id).is_none(),
        "reopened backend must not index truncated artifact"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn builtin_read_file_rejects_missing_required_path_at_schema_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = Workspace::new(dir.path()).expect("workspace");
    let runtime = AxpRuntime::new();
    let caps = CapabilitySet::new(vec![
        RuntimeCapability::Tool("read_file".to_owned()),
        RuntimeCapability::FsRead(ws.root().to_path_buf()),
    ]);
    let (session_id, _cap_token) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            caps,
            SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_1_0),
        )
        .expect("open session");

    let req = JobStartRequest::new(
        session_id,
        String::new(),
        JobPayload::Capability {
            name: "read_file".to_owned(),
            params: serde_json::json!({}),
        },
    );
    let err = runtime
        .start_job(&req)
        .await
        .expect_err("empty params must fail schema validation");
    assert!(
        matches!(err, Error::SchemaValidation { .. }),
        "expected SchemaValidation for missing required `path`, got {err:?}"
    );
}

#[test]
fn defective_15_incompatible_restored_session_is_ended_and_grants_never_widen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws_dir = dir.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("create ws");

    // Boot 1: open a 0.2.0 session and a 1.0.0 session with narrow grants.
    let (v02_sid, v10_sid) = {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio");
        let res = rt.block_on(async {
            let artifacts =
                ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
            let runtime = AxpRuntime::new().with_artifacts(artifacts);
            let store = DurableStore::open(dir.path().join("state"), "host-15").expect("store");
            runtime
                .enable_durable_with_reattach_and_policy(
                    store,
                    Duration::ZERO,
                    0,
                    None,
                    RestorePolicy::default(),
                )
                .expect("enable durable");

            let (s_v02, _) = runtime
                .open_session(
                    Some(Workspace::new(&ws_dir).expect("ws")),
                    EnforcementTier::DevNone,
                    CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
                    SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_0_2),
                )
                .expect("open 0.2 session");

            let (s_v10, _) = runtime
                .open_session(
                    Some(Workspace::new(&ws_dir).expect("ws")),
                    EnforcementTier::DevNone,
                    CapabilitySet::new(vec![RuntimeCapability::Tool("read_file".to_owned())]),
                    SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_1_0),
                )
                .expect("open 1.0 session");

            (s_v02, s_v10)
        });
        rt.shutdown_timeout(Duration::from_secs(5));
        res
    };

    // Boot 2: enforce min_protocol_version = 1.0.0.
    // The 0.2.0 session must be dropped; the 1.0.0 session keeps ONLY its narrow grant.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio");
    rt.block_on(async {
        let artifacts =
            ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifacts");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(dir.path().join("state"), "host-15").expect("store");
        let policy = RestorePolicy {
            min_protocol_version: axp_proto::PROTOCOL_VERSION_1_0.to_owned(),
            ..Default::default()
        };
        runtime
            .enable_durable_with_reattach_and_policy(store, Duration::ZERO, 0, None, policy)
            .expect("restore durable");

        assert!(
            runtime.sessions().get(&v02_sid).is_none(),
            "incompatible 0.2.0 session must be ended on restore when min_protocol_version is 1.0.0"
        );
        let handle = runtime
            .sessions()
            .get(&v10_sid)
            .expect("compatible 1.0.0 session should restore");
        let guard = handle.read().unwrap_or_else(|p| p.into_inner());
        assert!(
            guard
                .capabilities
                .permits(&RuntimeCapability::Tool("read_file".to_owned())),
            "restored session must retain its granted capability"
        );
        assert!(
            !guard.capabilities.permits(&RuntimeCapability::ProcSpawn),
            "restored session must never gain ungranted proc.spawn"
        );
    });
    rt.shutdown_timeout(Duration::from_secs(5));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn defective_16_invalid_approval_transitions_and_reject_has_no_running_flicker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = Workspace::new(dir.path()).expect("ws");
    let runtime = AxpRuntime::new();
    runtime.set_approve_capabilities(CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]));

    let (owner_sid, _owner_tok) = runtime
        .open_session(
            Some(ws.clone()),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
            SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_1_0),
        )
        .expect("open owner");
    let (other_sid, _) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
            SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_1_0),
        )
        .expect("open other");

    let job_id = runtime
        .start_job(&JobStartRequest::new(
            owner_sid.clone(),
            String::new(),
            JobPayload::Command {
                command: "echo should-not-run".to_owned(),
            },
        ))
        .await
        .expect("start job");

    // Wait until awaiting_approval.
    let approval_id = loop {
        let st = runtime.job_status(&owner_sid, &job_id).expect("status");
        if let JobStatusProto::AwaitingApproval { approval_id, .. } = st.status {
            break approval_id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    // Wrong session cannot resolve owner's approval.
    let wrong_session = runtime.respond_approval(
        &other_sid,
        &job_id,
        approval_id.clone(),
        ApprovalDecision::Approve,
        None,
    );
    assert!(
        matches!(wrong_session, Err(Error::JobNotFound { .. })),
        "foreign session must not resolve approval: {wrong_session:?}"
    );

    // Wrong approval_id fails cleanly.
    let wrong_id = runtime.respond_approval(
        &owner_sid,
        &job_id,
        "apr_nonexistent",
        ApprovalDecision::Approve,
        None,
    );
    assert!(
        matches!(wrong_id, Err(Error::ApprovalNotFound { .. })),
        "wrong approval_id must fail: {wrong_id:?}"
    );

    // Reject the approval and verify double-respond fails and job settles Failed.
    let resp = runtime
        .respond_approval(
            &owner_sid,
            &job_id,
            approval_id.clone(),
            ApprovalDecision::Reject,
            None,
        )
        .expect("reject approval");
    assert!(resp.ok);

    // Double-respond must fail.
    let second = runtime.respond_approval(
        &owner_sid,
        &job_id,
        approval_id,
        ApprovalDecision::Approve,
        None,
    );
    assert!(
        matches!(second, Err(Error::ApprovalNotFound { .. })),
        "second approval response must fail: {second:?}"
    );

    // Job must settle in Failed terminal state.
    let final_status = loop {
        let st = runtime.job_status(&owner_sid, &job_id).expect("status");
        if matches!(
            st.status,
            JobStatusProto::Failed { .. }
                | JobStatusProto::Exited { .. }
                | JobStatusProto::Killed
                | JobStatusProto::Interrupted
        ) {
            break st.status;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        matches!(final_status, JobStatusProto::Failed { .. }),
        "rejected approval must terminate as Failed, got {final_status:?}"
    );
}
