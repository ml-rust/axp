//! Durable host restarts (RFC 0002 §5, RFC 0003 host restart).
//!
//! Each boot runs on its own Tokio runtime. Dropping that runtime ends every
//! task without a graceful shutdown, as a crash does. The next boot opens the
//! same state directory.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

use axp_core::durable::{DurableStore, SessionRecord};
use axp_core::{
    ArtifactStore, AxpRuntime, CapToken, CapabilitySet, Error, RestorePolicy, RestoredState,
    RuntimeCapability, SessionOptions, TokenDigest, Workspace,
};
use axp_proto::{EnforcementTier, NegotiatedProfile, SessionId};
#[cfg(unix)]
use axp_proto::{JobId, JobPayload, JobStartRequest, JobStatusProto};

fn v02_options() -> SessionOptions {
    SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_0_2)
}

const HOST_ID: &str = "durable-test-host";

/// Run one host boot on `dir` and return what `body` returns.
fn boot<T, F, Fut>(dir: &Path, body: F) -> T
where
    F: FnOnce(AxpRuntime, RestoredState) -> Fut,
    Fut: Future<Output = T>,
{
    boot_with_policy(dir, RestorePolicy::default(), body)
}

fn boot_with_policy<T, F, Fut>(dir: &Path, policy: RestorePolicy, body: F) -> T
where
    F: FnOnce(AxpRuntime, RestoredState) -> Fut,
    Fut: Future<Output = T>,
{
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let out = tokio.block_on(async {
        let artifacts =
            ArtifactStore::on_disk(dir.join("artifacts"), 1 << 20).expect("artifact store");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(dir.join("state"), HOST_ID).expect("open durable store");
        let restored = runtime
            .enable_durable_with_reattach_and_policy(store, Duration::ZERO, 0, None, policy)
            .expect("enable durable state");
        body(runtime, restored).await
    });
    tokio.shutdown_timeout(Duration::from_secs(10));
    out
}

fn number(id: &str) -> u64 {
    id.split_once('_')
        .and_then(|(_, n)| n.parse().ok())
        .expect("numbered id")
}

#[cfg(unix)]
fn command(sid: &SessionId, command: &str, key: Option<&str>) -> JobStartRequest {
    let mut req = JobStartRequest::new(
        sid.clone(),
        String::new(),
        JobPayload::Command {
            command: command.to_owned(),
        },
    );
    req.idempotency_key = key.map(str::to_owned);
    req
}

#[cfg(unix)]
async fn wait_status(
    runtime: &AxpRuntime,
    sid: &SessionId,
    jid: &JobId,
    done: impl Fn(&JobStatusProto) -> bool,
) -> JobStatusProto {
    for _ in 0..400 {
        let status = runtime.job_status(sid, jid).expect("job.status").status;
        if done(&status) {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("job {} did not reach the expected status", jid.as_str());
}

fn spawn_session(runtime: &AxpRuntime, ws: &Path, options: SessionOptions) -> (SessionId, String) {
    let (sid, token) = runtime
        .open_session(
            Some(Workspace::new(ws).expect("workspace")),
            EnforcementTier::DevNone,
            CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]),
            options,
        )
        .expect("open session");
    (sid, token.expose().to_owned())
}

#[cfg(unix)]
struct FirstBoot {
    sid: SessionId,
    token: String,
    closed: (SessionId, String),
    child: (SessionId, String),
    ended_job: JobId,
    running_job: JobId,
    artifact_id: String,
    state_seq: u64,
}

#[cfg(unix)]
#[test]
fn sessions_jobs_idempotency_artifacts_and_seq_survive_a_crash() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws_dir = tempfile::tempdir().expect("workspace");
    let ws = ws_dir.path();

    let first = boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.is_empty());
        let (sid, token) = spawn_session(&runtime, ws, v02_options());
        let closed = spawn_session(&runtime, ws, v02_options());
        runtime.close_session(&closed.0).expect("close session");
        let (child_sid, _, child_token) = runtime
            .delegate_session(&sid, &[], None, None)
            .expect("delegate");

        let ended_job = runtime
            .start_job(&command(&sid, "echo durable-hello", Some("k-ended")))
            .await
            .expect("start ended job");
        let status = wait_status(&runtime, &sid, &ended_job, |s| {
            matches!(s, JobStatusProto::Exited { .. })
        })
        .await;
        assert_eq!(status, JobStatusProto::Exited { code: 0 });

        let running_job = runtime
            .start_job(&command(&sid, "sleep 30", Some("k-running")))
            .await
            .expect("start running job");
        wait_status(&runtime, &sid, &running_job, |s| {
            matches!(s, JobStatusProto::Running)
        })
        .await;

        let artifact = runtime
            .artifacts()
            .put(
                "text/plain",
                bytes::Bytes::from_static(b"kept across restart"),
            )
            .expect("put artifact");
        let state_seq = runtime.state().notify_removed("test://durable", 1);

        FirstBoot {
            sid,
            token,
            closed,
            child: (child_sid, child_token.expose().to_owned()),
            ended_job,
            running_job,
            artifact_id: artifact.id,
            state_seq,
        }
    });

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&first.sid));
        assert!(restored.session_ids.contains(&first.child.0));
        assert!(!restored.session_ids.contains(&first.closed.0));
        assert_eq!(restored.jobs, 2);
        assert_eq!(restored.interrupted_jobs, 1);

        let sessions = runtime.sessions();
        assert!(sessions.authorize(&first.sid, &first.token));
        assert!(!sessions.authorize(&first.sid, "not-the-token"));
        assert!(sessions.authorize(&first.child.0, &first.child.1));
        assert!(!sessions.authorize(&first.closed.0, &first.closed.1));

        let ended = runtime
            .job_status(&first.sid, &first.ended_job)
            .expect("ended job status");
        assert_eq!(ended.status, JobStatusProto::Exited { code: 0 });
        let mut logs = runtime
            .attach_job(&first.sid, &first.ended_job, 0)
            .expect("attach ended job");
        let mut output = Vec::new();
        while let Some(frame) = logs.next().await {
            output.extend_from_slice(&frame.data);
        }
        assert!(
            String::from_utf8_lossy(&output).contains("durable-hello"),
            "log after restart: {:?}",
            String::from_utf8_lossy(&output)
        );

        let interrupted = runtime
            .job_status(&first.sid, &first.running_job)
            .expect("running job status");
        assert_eq!(interrupted.status, JobStatusProto::Interrupted);

        let retried = runtime
            .start_job(&command(&first.sid, "sleep 30", Some("k-running")))
            .await
            .expect("idempotent retry");
        assert_eq!(retried, first.running_job, "a retry starts no new work");
        let conflict = runtime
            .start_job(&command(&first.sid, "sleep 31", Some("k-running")))
            .await
            .expect_err("a changed request under the same key conflicts");
        assert!(
            matches!(conflict, Error::IdempotencyConflict),
            "{conflict:?}"
        );

        let artifact = runtime
            .artifacts()
            .get(&first.artifact_id)
            .expect("artifact after restart");
        assert_eq!(artifact.data.as_ref(), b"kept across restart");

        let seq = runtime.state().notify_removed("test://durable", 2);
        assert!(
            seq > first.state_seq,
            "state seq {seq} <= {}",
            first.state_seq
        );

        let (new_sid, _) = spawn_session(&runtime, ws, v02_options());
        let highest_old = [&first.sid, &first.closed.0, &first.child.0]
            .iter()
            .map(|s| number(s.as_str()))
            .max()
            .unwrap_or(0);
        assert!(number(new_sid.as_str()) > highest_old, "session id reused");
        let new_job = runtime
            .start_job(&command(&first.sid, "true", None))
            .await
            .expect("new job");
        assert!(
            number(new_job.as_str()) > number(first.running_job.as_str()),
            "job id reused"
        );
    });
}

#[cfg(unix)]
#[test]
fn graceful_shutdown_reports_running_jobs_interrupted() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws_dir = tempfile::tempdir().expect("workspace");
    let ws = ws_dir.path();

    let (sid, jid) = boot(dir.path(), |runtime, _| async move {
        let (sid, _) = spawn_session(&runtime, ws, v02_options());
        let jid = runtime
            .start_job(&command(&sid, "sleep 30", None))
            .await
            .expect("start job");
        wait_status(&runtime, &sid, &jid, |s| {
            matches!(s, JobStatusProto::Running)
        })
        .await;
        runtime.shutdown();
        let status = wait_status(&runtime, &sid, &jid, |s| {
            !matches!(s, JobStatusProto::Running | JobStatusProto::Pending)
        })
        .await;
        assert_eq!(status, JobStatusProto::Interrupted);
        (sid, jid)
    });

    boot(dir.path(), |runtime, restored| async move {
        assert_eq!(restored.jobs, 1);
        assert_eq!(
            restored.interrupted_jobs, 0,
            "the job ended before the restart"
        );
        let status = runtime.job_status(&sid, &jid).expect("job status");
        assert_eq!(status.status, JobStatusProto::Interrupted);
    });
}

#[test]
fn idle_and_non_durable_sessions_end_and_their_ids_never_repeat() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws_dir = tempfile::tempdir().expect("workspace");
    let ws = ws_dir.path();

    let (idle, ephemeral) = boot(dir.path(), |runtime, _| async move {
        let idle = spawn_session(
            &runtime,
            ws,
            SessionOptions {
                idle_timeout: Some(Duration::from_millis(200)),
                ..v02_options()
            },
        );
        let ephemeral = spawn_session(
            &runtime,
            ws,
            SessionOptions {
                durable: false,
                ..v02_options()
            },
        );
        (idle, ephemeral)
    });
    std::thread::sleep(Duration::from_millis(400));

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.is_empty(), "{restored:?}");
        assert_eq!(restored.ended_sessions, 1, "the idle session ended");
        assert!(!runtime.sessions().authorize(&idle.0, &idle.1));
        assert!(!runtime.sessions().authorize(&ephemeral.0, &ephemeral.1));
        let (sid, _) = spawn_session(&runtime, ws, v02_options());
        assert!(
            number(sid.as_str()) > number(ephemeral.0.as_str()),
            "a non-durable session's id was issued again"
        );
    });
}

#[test]
fn a_second_runtime_another_host_id_and_memory_artifacts_are_refused() {
    let dir = tempfile::tempdir().expect("state dir");
    let first = DurableStore::open(dir.path(), HOST_ID).expect("first open");
    let second = DurableStore::open(dir.path(), HOST_ID).expect_err("second open");
    assert!(matches!(second, Error::DurableState { .. }), "{second:?}");
    drop(first);

    let other = DurableStore::open(dir.path(), "another-host").expect_err("host id mismatch");
    assert!(
        other.to_string().contains(HOST_ID),
        "the error names the stored host id: {other}"
    );

    let store = DurableStore::open(dir.path(), HOST_ID).expect("reopen");
    let err = AxpRuntime::new()
        .enable_durable(store)
        .expect_err("in-memory artifacts are refused");
    assert!(err.to_string().contains("artifact"), "{err}");
}

#[cfg(unix)]
mod channels {
    use std::collections::BTreeMap;

    use axp_core::{ChannelLimitsPolicy, RuntimeCapability};
    use axp_proto::{
        ChannelBindingSpec, ChannelCloseReason, ChannelState, NegotiatedProfile, PROTOCOL_VERSION,
    };

    use super::*;

    fn terminal_options() -> SessionOptions {
        let mut profiles = BTreeMap::new();
        for (name, version) in [
            (axp_proto::PROFILE_CORE, "0.2"),
            (axp_proto::PROFILE_CHANNEL, "0.1"),
            (axp_proto::PROFILE_TERMINAL, "0.1"),
        ] {
            profiles.insert(name.to_owned(), NegotiatedProfile::new(version.to_owned()));
        }
        SessionOptions {
            protocol_version: PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: profiles,
            ..SessionOptions::default()
        }
    }

    fn terminal_caps() -> CapabilitySet {
        CapabilitySet::new(vec![
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
            RuntimeCapability::ChannelObserve {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ])
    }

    fn params(script: &str) -> serde_json::Value {
        serde_json::json!({
            "argv": ["/bin/sh", "-c", script],
            "cwd": "$workspace",
            "cols": 80,
            "rows": 24,
        })
    }

    #[test]
    fn open_channels_restore_closed_as_interrupted_and_keep_their_idempotency() {
        let dir = tempfile::tempdir().expect("state dir");
        let ws_dir = tempfile::tempdir().expect("workspace");
        let ws = ws_dir.path();

        let (sid, open_id, exited_id, exited_reason) = boot(dir.path(), |runtime, _| async move {
            let runtime = runtime.with_channel_policy(ChannelLimitsPolicy {
                close_grace_ms: 200,
                ..ChannelLimitsPolicy::default()
            });
            let (sid, _) = runtime
                .open_session(
                    Some(Workspace::new(ws).expect("workspace")),
                    EnforcementTier::DevNone,
                    terminal_caps(),
                    terminal_options(),
                )
                .expect("open session");
            let open = runtime
                .open_channel(
                    &sid,
                    "terminal",
                    None,
                    Some(params("sleep 30")),
                    vec![ChannelBindingSpec::ws()],
                    Some("chan-key"),
                )
                .await
                .expect("open long terminal");
            let exited = runtime
                .open_channel(
                    &sid,
                    "terminal",
                    None,
                    Some(params("exit 0")),
                    vec![ChannelBindingSpec::ws()],
                    None,
                )
                .await
                .expect("open short terminal");
            let mut reason = None;
            for _ in 0..400 {
                let status = runtime
                    .channel_status(&sid, &exited.channel_id)
                    .expect("channel status");
                if status.state == ChannelState::Closed {
                    reason = status.close_reason;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let reason = reason.expect("the short terminal closed");
            (sid, open.channel_id, exited.channel_id, reason)
        });

        boot(dir.path(), |runtime, restored| async move {
            assert_eq!(restored.channels, 2);
            assert_eq!(restored.interrupted_channels, 1);

            let open = runtime
                .channel_status(&sid, &open_id)
                .expect("status of the interrupted channel");
            assert_eq!(open.state, ChannelState::Closed);
            assert_eq!(open.close_reason, Some(ChannelCloseReason::Interrupted));

            let exited = runtime
                .channel_status(&sid, &exited_id)
                .expect("status of the exited channel");
            assert_eq!(exited.state, ChannelState::Closed);
            assert_eq!(exited.close_reason, Some(exited_reason));

            let retried = runtime
                .open_channel(
                    &sid,
                    "terminal",
                    None,
                    Some(params("sleep 30")),
                    vec![ChannelBindingSpec::ws()],
                    Some("chan-key"),
                )
                .await
                .expect("idempotent retry");
            assert_eq!(retried.channel_id, open_id, "a retry starts nothing");
            assert_eq!(retried.state, ChannelState::Closed);

            let fresh = runtime
                .open_channel(
                    &sid,
                    "terminal",
                    None,
                    Some(params("exit 0")),
                    vec![ChannelBindingSpec::ws()],
                    None,
                )
                .await
                .expect("open a new terminal");
            assert!(
                number(fresh.channel_id.as_str()) > number(exited_id.as_str()),
                "channel id reused"
            );
        });
    }
}

#[test]
fn open_session_rejects_grants_overlapping_state_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().to_path_buf();
    let ws = parent.join("ws");
    std::fs::create_dir_all(&ws).expect("create ws");
    let state_dir = parent.join("state");

    boot(dir.path(), |runtime, _restored| async move {
        let err = runtime
            .open_session(
                Some(Workspace::new(&ws).expect("ws")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::FsRead(
                    state_dir.join("keepers/j_1/key"),
                )]),
                v02_options(),
            )
            .expect_err("open_session with state_dir grant must fail");
        assert!(
            matches!(
                &err,
                Error::GrantUnenforced {
                    cause: Some(c),
                    ..
                } if c == "reserved_path"
            ),
            "expected reserved_path GrantUnenforced, got {err:?}"
        );

        let parent_err = runtime
            .open_session(
                Some(Workspace::new(&ws).expect("ws")),
                EnforcementTier::DevNone,
                CapabilitySet::new(vec![RuntimeCapability::FsWrite(parent.clone())]),
                v02_options(),
            )
            .expect_err("open_session with parent-of-state_dir grant must fail");
        assert!(
            matches!(
                &parent_err,
                Error::GrantUnenforced {
                    cause: Some(c),
                    ..
                } if c == "reserved_path"
            ),
            "expected reserved_path GrantUnenforced, got {parent_err:?}"
        );
    });
}

#[test]
fn enable_durable_ends_restored_session_with_grant_overlapping_state_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).expect("create ws");
    let state_dir = dir.path().join("state");
    let legacy_sid = SessionId("s_99".to_owned());
    let token = CapToken::generate().expect("token");

    {
        let store = DurableStore::open(&state_dir, HOST_ID).expect("open store");
        let now_ms = 1_700_000_000_000_u64;
        let record = SessionRecord {
            id: legacy_sid.clone(),
            parent_session_id: None,
            token_digest: TokenDigest::of(&token).as_hex().to_owned(),
            workspace: Some(Workspace::new(&ws).expect("ws").root().to_path_buf()),
            tier: EnforcementTier::DevNone,
            capabilities: vec![format!(
                "fs.read({})",
                state_dir.join("keepers/j_1/key").display()
            )],
            allow_in_process_providers: false,
            protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: Default::default(),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            created_at_ms: now_ms,
            expires_at_ms: None,
            idle_timeout_ms: None,
            last_activity_ms: now_ms,
            max_egress_audit_events: 0,
            bound_environment: None,
            ephemeral_workspace: None,
            ended: false,
            audit_truncated: false,
            next_audit_seq: 0,
            extensions: Default::default(),
        };
        store
            .insert_session_for_test(&record)
            .expect("seed legacy session");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert_eq!(
            restored.ended_sessions, 1,
            "legacy session must end at restart"
        );
        assert!(
            !runtime.sessions().authorize(&legacy_sid, token.expose()),
            "legacy session must not be active after restore"
        );
    });
}

fn seeded_session(
    id: &str,
    parent_session_id: Option<SessionId>,
    ws: &Path,
    protocol_version: &str,
    negotiated_profiles: std::collections::BTreeMap<String, NegotiatedProfile>,
    capabilities: Vec<String>,
) -> (SessionRecord, CapToken) {
    let token = CapToken::generate().expect("token");
    let now_ms = 1_700_000_000_000_u64;
    let record = SessionRecord {
        id: SessionId(id.to_owned()),
        parent_session_id,
        token_digest: TokenDigest::of(&token).as_hex().to_owned(),
        workspace: Some(Workspace::new(ws).expect("ws").root().to_path_buf()),
        tier: EnforcementTier::DevNone,
        capabilities,
        allow_in_process_providers: false,
        protocol_version: protocol_version.to_owned(),
        negotiated_profiles,
        resources: Vec::new(),
        opaque_workspace: false,
        current_revision: None,
        created_at_ms: now_ms,
        expires_at_ms: None,
        idle_timeout_ms: None,
        last_activity_ms: now_ms,
        max_egress_audit_events: 0,
        bound_environment: None,
        ephemeral_workspace: None,
        ended: false,
        audit_truncated: false,
        next_audit_seq: 0,
        extensions: Default::default(),
    };
    (record, token)
}

#[test]
fn v01_session_ends_on_restore_and_cascades_children() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (v01_parent, v01_token, v01_child, v01_child_token, ok_02, ok_02_token) =
        boot(dir.path(), |runtime, _| async move {
            // A runtime refuses to open a 0.1.0 session, so the host opens a current one
            // and the test rewrites its stored record to 0.1.0 before the restart.
            let (v01_parent, v01_token) =
                spawn_session(&runtime, ws_path, SessionOptions::default());
            let (v01_child, _, v01_child_token) = runtime
                .delegate_session(&v01_parent, &[], None, None)
                .expect("delegate child");
            #[cfg(unix)]
            {
                let jid = runtime
                    .start_job(&command(&v01_parent, "echo v01-ended", None))
                    .await
                    .expect("start job on 0.1.0 session");
                let _ = wait_status(&runtime, &v01_parent, &jid, |s| {
                    matches!(s, JobStatusProto::Exited { .. })
                })
                .await;
            }

            let (ok_02, ok_02_token) = spawn_session(&runtime, ws_path, v02_options());
            (
                v01_parent,
                v01_token,
                v01_child,
                v01_child_token.expose().to_owned(),
                ok_02,
                ok_02_token,
            )
        });

    {
        let store = DurableStore::open(dir.path().join("state"), HOST_ID).expect("reopen store");
        for (id, parent, token) in [
            (&v01_parent, None, &v01_token),
            (&v01_child, Some(v01_parent.clone()), &v01_child_token),
        ] {
            let (mut record, _) = seeded_session(
                id.as_str(),
                parent,
                ws_path,
                axp_proto::PROTOCOL_VERSION_0_1,
                Default::default(),
                Vec::new(),
            );
            record.token_digest = TokenDigest::of(&CapToken::from_raw(token).expect("token"))
                .as_hex()
                .to_owned();
            store
                .insert_session_for_test(&record)
                .expect("rewrite stored session as 0.1.0");
        }
    }

    let (v1_child_rec, v1_child_token) = seeded_session(
        "s_1001",
        Some(v01_parent.clone()),
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        Default::default(),
        Vec::new(),
    );
    let v1_child = v1_child_rec.id.clone();
    let v1_child_token = v1_child_token.expose().to_owned();
    {
        let store = DurableStore::open(dir.path().join("state"), HOST_ID).expect("reopen store");
        store
            .insert_session_for_test(&v1_child_rec)
            .expect("seed 1.0.0 child");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(!restored.session_ids.contains(&v01_parent));
        assert!(!restored.session_ids.contains(&v01_child));
        assert!(!restored.session_ids.contains(&v1_child));
        assert!(restored.session_ids.contains(&ok_02));
        assert_eq!(restored.jobs, 0, "jobs of ended 0.1.0 session must end");
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &v01_parent && r == "unsupported_protocol_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &v01_child && r == "unsupported_protocol_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &v1_child && r == "parent_ended"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(!runtime.sessions().authorize(&v01_parent, &v01_token));
        assert!(!runtime.sessions().authorize(&v01_child, &v01_child_token));
        assert!(!runtime.sessions().authorize(&v1_child, &v1_child_token));
        assert!(runtime.sessions().authorize(&ok_02, &ok_02_token));
    });
}

#[test]
fn unrecognised_v1_minor_session_ends_on_restore() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (future_rec, future_tok) = seeded_session(
        "s_1990",
        None,
        ws_path,
        "1.99.0",
        Default::default(),
        Vec::new(),
    );
    let (child_rec, child_tok) = seeded_session(
        "s_1991",
        Some(future_rec.id.clone()),
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        Default::default(),
        Vec::new(),
    );
    let (valid_rec, valid_tok) = seeded_session(
        "s_1000",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        Default::default(),
        Vec::new(),
    );

    {
        let store = DurableStore::open(dir.path().join("state"), HOST_ID).expect("open store");
        store
            .insert_session_for_test(&future_rec)
            .expect("seed 1.99.0");
        store
            .insert_session_for_test(&child_rec)
            .expect("seed child");
        store
            .insert_session_for_test(&valid_rec)
            .expect("seed 1.0.0");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(!restored.session_ids.contains(&future_rec.id));
        assert!(!restored.session_ids.contains(&child_rec.id));
        assert!(restored.session_ids.contains(&valid_rec.id));
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &future_rec.id && r == "unsupported_protocol_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &child_rec.id && r == "parent_ended"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            !runtime
                .sessions()
                .authorize(&future_rec.id, future_tok.expose())
        );
        assert!(
            !runtime
                .sessions()
                .authorize(&child_rec.id, child_tok.expose())
        );
        assert!(
            runtime
                .sessions()
                .authorize(&valid_rec.id, valid_tok.expose())
        );
    });
}

#[test]
fn v02_session_ends_when_min_protocol_version_is_v1() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (v02_sid, v02_tok, v1_sid, v1_tok) = boot(dir.path(), |runtime, _| async move {
        let (v02_sid, v02_tok) = spawn_session(&runtime, ws_path, v02_options());
        let (v1_sid, v1_tok) = spawn_session(
            &runtime,
            ws_path,
            SessionOptions {
                protocol_version: axp_proto::PROTOCOL_VERSION_1_0.to_owned(),
                ..SessionOptions::default()
            },
        );
        (v02_sid, v02_tok, v1_sid, v1_tok)
    });

    let policy = RestorePolicy {
        min_protocol_version: axp_proto::PROTOCOL_VERSION_1_0.to_owned(),
        max_v1_minor: axp_proto::MAX_V1_MINOR,
        allow_code_jobs: false,
        ..Default::default()
    };
    boot_with_policy(dir.path(), policy, |runtime, restored| async move {
        assert!(!restored.session_ids.contains(&v02_sid));
        assert!(restored.session_ids.contains(&v1_sid));
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &v02_sid && r == "unsupported_protocol_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(!runtime.sessions().authorize(&v02_sid, &v02_tok));
        assert!(runtime.sessions().authorize(&v1_sid, &v1_tok));
    });
}

#[test]
fn unsupported_preview_profile_version_ends_on_restore() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let mut bad_v1_profiles = std::collections::BTreeMap::new();
    bad_v1_profiles.insert(
        axp_proto::PROFILE_TERMINAL.to_owned(),
        NegotiatedProfile::new("0.99"),
    );
    let (bad_v1, bad_v1_tok) = seeded_session(
        "s_prev_v1",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        bad_v1_profiles,
        Vec::new(),
    );

    let mut bad_v02_profiles = std::collections::BTreeMap::new();
    bad_v02_profiles.insert(
        axp_proto::PROFILE_CODE.to_owned(),
        NegotiatedProfile::new("0.1"),
    );
    let (bad_v02, bad_v02_tok) = seeded_session(
        "s_prev_v02",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_0_2,
        bad_v02_profiles,
        Vec::new(),
    );

    let mut ok_v1_profiles = std::collections::BTreeMap::new();
    ok_v1_profiles.insert(
        axp_proto::PROFILE_TERMINAL.to_owned(),
        NegotiatedProfile::new("0.1"),
    );
    let (ok_v1, ok_v1_tok) = seeded_session(
        "s_prev_ok",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        ok_v1_profiles,
        Vec::new(),
    );

    {
        let store = DurableStore::open(dir.path().join("state"), HOST_ID).expect("open store");
        store.insert_session_for_test(&bad_v1).expect("seed bad_v1");
        store
            .insert_session_for_test(&bad_v02)
            .expect("seed bad_v02");
        store.insert_session_for_test(&ok_v1).expect("seed ok_v1");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(!restored.session_ids.contains(&bad_v1.id));
        assert!(!restored.session_ids.contains(&bad_v02.id));
        assert!(restored.session_ids.contains(&ok_v1.id));
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &bad_v1.id && r == "unsupported_preview_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &bad_v02.id && r == "unsupported_preview_version"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(
            !runtime
                .sessions()
                .authorize(&bad_v1.id, bad_v1_tok.expose())
        );
        assert!(
            !runtime
                .sessions()
                .authorize(&bad_v02.id, bad_v02_tok.expose())
        );
        assert!(runtime.sessions().authorize(&ok_v1.id, ok_v1_tok.expose()));
    });
}

#[test]
fn allow_code_jobs_false_strips_code_profile_and_member_while_keeping_session() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (v1_sid, v02_sid) = boot(dir.path(), |runtime, _| async move {
        let mut v1_profiles = std::collections::BTreeMap::new();
        v1_profiles.insert(
            axp_proto::PROFILE_CORE.to_owned(),
            NegotiatedProfile::new("1.0"),
        );
        v1_profiles.insert(
            axp_proto::PROFILE_EXECUTION.to_owned(),
            NegotiatedProfile::new("1.0")
                .with_optional(vec!["command".to_owned(), "capability".to_owned()]),
        );
        v1_profiles.insert(
            axp_proto::PROFILE_CODE.to_owned(),
            NegotiatedProfile::new("0.1"),
        );
        let (v1_sid, _) = spawn_session(
            &runtime,
            ws_path,
            SessionOptions {
                protocol_version: axp_proto::PROTOCOL_VERSION_1_0.to_owned(),
                negotiated_profiles: v1_profiles,
                ..SessionOptions::default()
            },
        );

        let mut v02_profiles = std::collections::BTreeMap::new();
        v02_profiles.insert(
            axp_proto::PROFILE_CORE.to_owned(),
            NegotiatedProfile::new("0.2"),
        );
        v02_profiles.insert(
            axp_proto::PROFILE_EXECUTION.to_owned(),
            NegotiatedProfile::new("0.2").with_optional(vec![
                "command".to_owned(),
                "capability".to_owned(),
                "code".to_owned(),
            ]),
        );
        let (v02_sid, _) = spawn_session(
            &runtime,
            ws_path,
            SessionOptions {
                negotiated_profiles: v02_profiles,
                ..v02_options()
            },
        );
        (v1_sid, v02_sid)
    });

    let v1_sid_check = v1_sid.clone();
    let v02_sid_check = v02_sid.clone();
    boot_with_policy(
        dir.path(),
        RestorePolicy {
            allow_code_jobs: false,
            ..RestorePolicy::default()
        },
        |runtime, restored| async move {
            assert_eq!(restored.ended_sessions, 0);
            assert!(restored.session_ids.contains(&v1_sid_check));
            assert!(restored.session_ids.contains(&v02_sid_check));

            let v1_handle = runtime.sessions().get(&v1_sid_check).expect("v1 session");
            let v1 = v1_handle.read().expect("read v1");
            assert!(!v1.supports_code_jobs());
            assert!(!v1.has_profile(axp_proto::PROFILE_CODE));
            assert!(v1.has_profile(axp_proto::PROFILE_EXECUTION));
            drop(v1);

            let v02_handle = runtime
                .sessions()
                .get(&v02_sid_check)
                .expect("v0.2 session");
            let v02 = v02_handle.read().expect("read v0.2");
            assert!(!v02.supports_code_jobs());
            assert!(!v02.supports_execution_member("code"));
            assert!(v02.supports_execution_member("command"));
            assert!(v02.supports_execution_member("capability"));
        },
    );

    boot_with_policy(
        dir.path(),
        RestorePolicy {
            allow_code_jobs: true,
            ..RestorePolicy::default()
        },
        |runtime, restored| async move {
            assert_eq!(restored.ended_sessions, 0);
            let v1_handle = runtime.sessions().get(&v1_sid).expect("v1 session");
            assert!(v1_handle.read().expect("read v1").supports_code_jobs());
            let v02_handle = runtime.sessions().get(&v02_sid).expect("v0.2 session");
            assert!(v02_handle.read().expect("read v0.2").supports_code_jobs());
        },
    );
}

#[test]
fn rebuild_parts_enforces_strict_grants_on_v1_and_permissive_on_v02() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (v02_bare, v02_tok) = seeded_session(
        "s_v02_bare",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_0_2,
        Default::default(),
        vec!["read_file".to_owned()],
    );
    let (v1_strict, v1_strict_tok) = seeded_session(
        "s_v1_strict",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        Default::default(),
        vec!["tool:read_file".to_owned()],
    );
    let (v1_bare, v1_bare_tok) = seeded_session(
        "s_v1_bare",
        None,
        ws_path,
        axp_proto::PROTOCOL_VERSION_1_0,
        Default::default(),
        vec!["read_file".to_owned()],
    );

    {
        let store = DurableStore::open(dir.path().join("state"), HOST_ID).expect("open store");
        store
            .insert_session_for_test(&v02_bare)
            .expect("seed v02 bare");
        store
            .insert_session_for_test(&v1_strict)
            .expect("seed v1 strict");
        store
            .insert_session_for_test(&v1_bare)
            .expect("seed v1 bare");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&v02_bare.id));
        assert!(restored.session_ids.contains(&v1_strict.id));
        assert!(!restored.session_ids.contains(&v1_bare.id));
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, r)| id == &v1_bare.id && r == "invalid_record"),
            "{:?}",
            restored.ended_session_reasons
        );
        assert!(runtime.sessions().authorize(&v02_bare.id, v02_tok.expose()));
        assert!(
            runtime
                .sessions()
                .authorize(&v1_strict.id, v1_strict_tok.expose())
        );
        assert!(
            !runtime
                .sessions()
                .authorize(&v1_bare.id, v1_bare_tok.expose())
        );
    });
}

#[test]
fn session_extensions_inherit_on_delegate_and_survive_durable_restore() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path().to_path_buf();

    let mut exts = std::collections::BTreeMap::new();
    exts.insert("x-client-name".to_owned(), serde_json::json!("alpha"));
    exts.insert("x-trace-id".to_owned(), serde_json::json!("t_123"));
    let exts = std::sync::Arc::new(exts);

    let (parent_id, child_id) = boot(dir.path(), |runtime, _restored| {
        let ws_path = ws_path.clone();
        let exts = std::sync::Arc::clone(&exts);
        async move {
            let parent_id = SessionId("s_ext_parent".to_owned());
            let token = CapToken::generate().expect("token");
            let workspace = Workspace::new(&ws_path).expect("workspace");
            let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("whoami".to_owned())]);
            runtime
                .sessions()
                .open_with_options_and_extensions(
                    parent_id.clone(),
                    Some(workspace),
                    EnforcementTier::DevNone,
                    caps,
                    token,
                    v02_options(),
                    exts,
                )
                .expect("open parent");
            let (child_id, _, _) = runtime
                .delegate_session(&parent_id, &[], None, None)
                .expect("delegate child");
            let child_exts = runtime.sessions().session_extensions(&child_id);
            assert_eq!(
                child_exts.get("x-client-name"),
                Some(&serde_json::json!("alpha"))
            );
            assert_eq!(
                child_exts.get("x-trace-id"),
                Some(&serde_json::json!("t_123"))
            );
            (parent_id, child_id)
        }
    });

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&parent_id));
        assert!(restored.session_ids.contains(&child_id));
        let parent_exts = runtime.sessions().session_extensions(&parent_id);
        let child_exts = runtime.sessions().session_extensions(&child_id);
        assert_eq!(
            parent_exts.get("x-client-name"),
            Some(&serde_json::json!("alpha"))
        );
        assert_eq!(
            child_exts.get("x-client-name"),
            Some(&serde_json::json!("alpha"))
        );
        assert_eq!(
            child_exts.get("x-trace-id"),
            Some(&serde_json::json!("t_123"))
        );
    });
}
