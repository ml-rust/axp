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
    ArtifactStore, AxpRuntime, CapToken, CapabilitySet, Error, RestoredState, RuntimeCapability,
    SessionOptions, TokenDigest, Workspace,
};
use axp_proto::{EnforcementTier, SessionId};
#[cfg(unix)]
use axp_proto::{JobId, JobPayload, JobStartRequest, JobStatusProto};

const HOST_ID: &str = "durable-test-host";

/// Run one host boot on `dir` and return what `body` returns.
fn boot<T, F, Fut>(dir: &Path, body: F) -> T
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
        let restored = runtime.enable_durable(store).expect("enable durable state");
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
    JobStartRequest {
        session_id: sid.clone(),
        cap_token: String::new(),
        payload: JobPayload::Command {
            command: command.to_owned(),
        },
        cwd: None,
        capabilities: Vec::new(),
        idempotency_key: key.map(str::to_owned),
        dry_run: false,
        expected_revision: None,
        wait_ms: None,
    }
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
        let (sid, token) = spawn_session(&runtime, ws, SessionOptions::default());
        let closed = spawn_session(&runtime, ws, SessionOptions::default());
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

        let (new_sid, _) = spawn_session(&runtime, ws, SessionOptions::default());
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
        let (sid, _) = spawn_session(&runtime, ws, SessionOptions::default());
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
                ..SessionOptions::default()
            },
        );
        let ephemeral = spawn_session(
            &runtime,
            ws,
            SessionOptions {
                durable: false,
                ..SessionOptions::default()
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
        let (sid, _) = spawn_session(&runtime, ws, SessionOptions::default());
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
            profiles.insert(
                name.to_owned(),
                NegotiatedProfile {
                    version: version.to_owned(),
                    optional: Vec::new(),
                },
            );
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
                SessionOptions::default(),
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
                SessionOptions::default(),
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
