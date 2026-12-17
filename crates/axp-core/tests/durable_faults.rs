//! Fault-injection and corruption tests for durable host state (RFC 0002 §5).

use std::fs::OpenOptions;
use std::future::Future;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axp_core::durable::{DurableStore, SessionRecord};
use axp_core::{
    ArtifactStore, AxpRuntime, CapabilitySet, Error, RestoredState, RuntimeCapability,
    SessionOptions, Workspace,
};
use axp_proto::{EnforcementTier, SessionId};
#[cfg(unix)]
use axp_proto::{JobId, JobPayload, JobStartRequest, JobStatusProto};
use redb::{Database, ReadableTable, TableDefinition};

const HOST_ID: &str = "durable-fault-host";
const META_SCHEMA: &str = "schema_version";
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
const JOBS: TableDefinition<&str, &[u8]> = TableDefinition::new("jobs");
const IDEMPOTENCY: TableDefinition<&str, &[u8]> = TableDefinition::new("idempotency");

fn v02_options() -> SessionOptions {
    SessionOptions {
        protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
        ..SessionOptions::default()
    }
}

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

fn try_enable_durable(dir: &Path) -> axp_core::Result<RestoredState> {
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let out = tokio.block_on(async {
        let artifacts =
            ArtifactStore::on_disk(dir.join("artifacts"), 1 << 20).expect("artifact store");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store = DurableStore::open(dir.join("state"), HOST_ID)?;
        runtime.enable_durable(store)
    });
    tokio.shutdown_timeout(Duration::from_secs(10));
    out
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
fn command(sid: &SessionId, command: &str) -> JobStartRequest {
    JobStartRequest::new(
        sid.clone(),
        String::new(),
        JobPayload::Command {
            command: command.to_owned(),
        },
    )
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

fn db_path(dir: &Path) -> PathBuf {
    dir.join("state").join("axp-state.redb")
}

#[cfg(unix)]
fn is_root(probe_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(probe_path).is_ok_and(|m| m.uid() == 0)
}

#[cfg(unix)]
struct ModeGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl ModeGuard {
    fn set(path: PathBuf, temp_mode: u32, restore_mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(temp_mode))
            .expect("set temporary permissions");
        Self {
            path,
            mode: restore_mode,
        }
    }
}

#[cfg(unix)]
impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
    }
}

#[test]
fn corrupt_garbage_db_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    let path = db_path(dir.path());
    std::fs::write(&path, vec![0xDE_u8; 4096]).expect("overwrite db with garbage");

    let err = try_enable_durable(dir.path()).expect_err("garbage db must fail open");
    assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
}

#[test]
fn truncated_midfile_db_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    let path = db_path(dir.path());
    let len = std::fs::metadata(&path).expect("db metadata").len();
    assert!(len > 128, "expected non-trivial db length, got {len}");
    OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open db for truncate")
        .set_len(len / 2)
        .expect("truncate db to half");

    let err = try_enable_durable(dir.path()).expect_err("mid-file truncated db must fail open");
    assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
}

#[test]
fn truncated_zero_byte_db_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    let path = db_path(dir.path());
    OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open db for zero-byte truncate")
        .set_len(0)
        .expect("truncate db to 0 bytes");

    let err = try_enable_durable(dir.path()).expect_err("0-byte db must fail open");
    assert!(
        matches!(&err, Error::DurableState { reason, .. } if reason.contains("0 bytes")),
        "expected 0-byte truncation DurableState error, got {err:?}"
    );
}

#[test]
fn corrupt_meta_counter_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    {
        let db = Database::open(db_path(dir.path())).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META).expect("open meta");
            meta.insert("session_id_floor", [1u8, 2, 3].as_slice())
                .expect("write corrupt counter");
        }
        txn.commit().expect("commit");
    }

    let err = try_enable_durable(dir.path()).expect_err("corrupt meta counter must fail open");
    assert!(
        matches!(&err, Error::DurableState { reason, .. } if reason.contains("corrupt metadata counter")),
        "expected corrupt metadata counter error, got {err:?}"
    );
}

#[test]
fn malformed_idempotency_key_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    {
        let db = Database::open(db_path(dir.path())).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut idem = txn.open_table(IDEMPOTENCY).expect("open idempotency");
            idem.insert("missing-nul-separator", b"{}".as_slice())
                .expect("write malformed idempotency key");
        }
        txn.commit().expect("commit");
    }

    let err = try_enable_durable(dir.path()).expect_err("malformed idempotency key must fail open");
    assert!(
        matches!(&err, Error::DurableState { reason, .. } if reason.contains("malformed idempotency key")),
        "expected malformed idempotency key error, got {err:?}"
    );
}

#[test]
fn invalid_json_in_sessions_table_fails_open() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    let (sid, token) = boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options())
    });

    {
        let db = Database::open(db_path(dir.path())).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut sessions = txn.open_table(SESSIONS).expect("open sessions");
            sessions
                .insert(sid.as_str(), b"{not valid json".as_slice())
                .expect("write invalid json");
        }
        txn.commit().expect("commit");
    }

    let tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    tokio.block_on(async {
        let artifacts =
            ArtifactStore::on_disk(dir.path().join("artifacts"), 1 << 20).expect("artifact store");
        let runtime = AxpRuntime::new().with_artifacts(artifacts);
        let store =
            DurableStore::open(dir.path().join("state"), HOST_ID).expect("open durable store");
        let err = runtime
            .enable_durable(store)
            .expect_err("invalid session JSON must fail enable_durable");
        assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
        assert!(
            !runtime.sessions().authorize(&sid, &token),
            "no sessions may be restored when enable_durable fails"
        );
    });
    tokio.shutdown_timeout(Duration::from_secs(10));
}

#[test]
fn tampered_unknown_grant_ends_session_and_cascades_children_without_restoring_wrong_grant() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (ok_sid, ok_token, bad_sid, bad_token, child_sid, child_token) =
        boot(dir.path(), |runtime, _| async move {
            let (ok_sid, ok_token) = spawn_session(&runtime, ws_path, v02_options());
            let (bad_sid, bad_token) = spawn_session(&runtime, ws_path, v02_options());
            let (child_sid, _, child_token) = runtime
                .delegate_session(&bad_sid, &[], None, None)
                .expect("delegate child session");
            (
                ok_sid,
                ok_token,
                bad_sid,
                bad_token,
                child_sid,
                child_token.expose().to_owned(),
            )
        });

    {
        let db = Database::open(db_path(dir.path())).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut sessions = txn.open_table(SESSIONS).expect("open sessions");
            let raw = {
                let guard = sessions
                    .get(bad_sid.as_str())
                    .expect("read bad session")
                    .expect("bad session present");
                guard.value().to_vec()
            };
            let mut record: SessionRecord =
                serde_json::from_slice(&raw).expect("decode bad session");
            record.capabilities.push("fs.read()".to_owned());
            let encoded = serde_json::to_vec(&record).expect("encode bad session");
            sessions
                .insert(bad_sid.as_str(), encoded.as_slice())
                .expect("write tampered session");
        }
        txn.commit().expect("commit");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&ok_sid));
        assert!(!restored.session_ids.contains(&bad_sid));
        assert!(!restored.session_ids.contains(&child_sid));
        assert_eq!(restored.ended_sessions, 2);
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, reason)| id == &bad_sid && reason == "invalid_record"),
            "expected bad session invalid_record reason: {:?}",
            restored.ended_session_reasons
        );
        assert!(
            restored
                .ended_session_reasons
                .iter()
                .any(|(id, reason)| id == &child_sid && reason == "parent_ended"),
            "expected child session parent_ended reason: {:?}",
            restored.ended_session_reasons
        );

        let sessions = runtime.sessions();
        assert!(sessions.authorize(&ok_sid, &ok_token));
        assert!(!sessions.authorize(&bad_sid, &bad_token));
        assert!(!sessions.authorize(&child_sid, &child_token));
    });
}

#[test]
fn tampered_token_digest_ends_session() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (sid, token) = boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws_path, v02_options())
    });

    {
        let db = Database::open(db_path(dir.path())).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut sessions = txn.open_table(SESSIONS).expect("open sessions");
            let raw = {
                let guard = sessions
                    .get(sid.as_str())
                    .expect("read session")
                    .expect("session present");
                guard.value().to_vec()
            };
            let mut record: SessionRecord = serde_json::from_slice(&raw).expect("decode session");
            record.token_digest = "not-valid-hex".to_owned();
            let encoded = serde_json::to_vec(&record).expect("encode session");
            sessions
                .insert(sid.as_str(), encoded.as_slice())
                .expect("write tampered digest");
        }
        txn.commit().expect("commit");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(!restored.session_ids.contains(&sid));
        assert_eq!(restored.ended_sessions, 1);
        assert!(!runtime.sessions().authorize(&sid, &token));
    });
}

#[cfg(unix)]
#[test]
fn corrupt_job_log_and_event_tails_recover_prefix() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (sid, job_id) = boot(dir.path(), |runtime, _| async move {
        let (sid, _token) = spawn_session(&runtime, ws_path, v02_options());
        let job_id = runtime
            .start_job(&command(&sid, "echo prefix-ok-line"))
            .await
            .expect("start job");
        let status = wait_status(&runtime, &sid, &job_id, |s| {
            matches!(s, JobStatusProto::Exited { .. })
        })
        .await;
        assert_eq!(status, JobStatusProto::Exited { code: 0 });
        (sid, job_id)
    });

    let jobs_dir = dir.path().join("state").join("jobs");
    let log_path = jobs_dir.join(format!("{}.log", job_id.as_str()));
    let events_path = jobs_dir.join(format!("{}.events", job_id.as_str()));

    OpenOptions::new()
        .append(true)
        .open(&log_path)
        .expect("open job log")
        .write_all(b"\xff\xfe\xfdpartial-torn-log-frame")
        .expect("append torn log tail");
    OpenOptions::new()
        .append(true)
        .open(&events_path)
        .expect("open job events")
        .write_all(b"deadbeef {\"truncated\":\n")
        .expect("append torn event tail");

    boot(dir.path(), |runtime, restored| async move {
        assert_eq!(restored.jobs, 1);
        let status = runtime
            .job_status(&sid, &job_id)
            .expect("recovered job status")
            .status;
        assert_eq!(status, JobStatusProto::Exited { code: 0 });

        let mut logs = runtime
            .attach_job(&sid, &job_id, 0)
            .expect("attach recovered job log");
        let mut output = Vec::new();
        while let Some(frame) = logs.next().await {
            output.extend_from_slice(&frame.data);
        }
        assert!(
            String::from_utf8_lossy(&output).contains("prefix-ok-line"),
            "expected valid prefix in recovered log, got: {:?}",
            String::from_utf8_lossy(&output)
        );
    });
}

#[cfg(unix)]
#[test]
fn read_only_state_dir_and_db_fail_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    if is_root(dir.path()) {
        return;
    }

    // 1. Fresh state dir under a read-only parent directory (0o500).
    let ro_parent = dir.path().join("ro_parent");
    std::fs::create_dir_all(&ro_parent).expect("create ro_parent");
    {
        let _guard = ModeGuard::set(ro_parent.clone(), 0o500, 0o700);
        let err = DurableStore::open(ro_parent.join("state"), HOST_ID)
            .expect_err("opening store inside read-only directory must fail");
        assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
    }

    // 2. Existing axp-state.redb set read-only (0o400).
    let dir2 = tempfile::tempdir().expect("tempdir 2");
    let ws = tempfile::tempdir().expect("workspace");
    boot(dir2.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });
    let path = db_path(dir2.path());
    {
        let _guard = ModeGuard::set(path, 0o400, 0o600);
        let err = try_enable_durable(dir2.path())
            .expect_err("opening read-only axp-state.redb must fail");
        assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn full_disk_write_failure_on_dev_full_does_not_corrupt_or_panic() {
    if OpenOptions::new().write(true).open("/dev/full").is_ok() {
        let err = axp_core::FileJobReplayLog::open("/dev/full")
            .expect_err("writing replay log header to /dev/full must fail with ENOSPC");
        assert!(
            matches!(
                &err,
                Error::ReplayLogIo { source, .. }
                    if source.kind() == std::io::ErrorKind::StorageFull
                        || source.raw_os_error() == Some(28)
            ),
            "expected ENOSPC ReplayLogIo, got {err:?}"
        );
    }

    let dir = tempfile::tempdir().expect("tempdir");
    if is_root(dir.path()) {
        return;
    }
    let art_dir = dir.path().join("artifacts");
    let store = ArtifactStore::on_disk(&art_dir, 1 << 20).expect("open disk artifact store");
    {
        let _guard = ModeGuard::set(art_dir.clone(), 0o500, 0o700);
        let err = store
            .put("text/plain", bytes::Bytes::from_static(b"must-not-write"))
            .expect_err("writing artifact to read-only dir must fail");
        assert!(matches!(err, Error::InvalidWorkspace { .. }), "got {err:?}");
    }
    assert!(store.is_empty(), "failed put must not index an artifact");
    let remaining: Vec<_> = std::fs::read_dir(&art_dir)
        .expect("read artifact dir")
        .collect();
    assert!(
        remaining.is_empty(),
        "failed artifact write must leave no partial files, found: {remaining:?}"
    );
}

#[test]
fn v1_to_v2_atomic_migration_preserves_records_and_bumps_schema() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    #[cfg(unix)]
    let (sid, token, child_sid, child_token, jid) = boot(dir.path(), |runtime, _| async move {
        let (sid, token) = spawn_session(&runtime, ws_path, v02_options());
        let (child_sid, _, child_token) = runtime
            .delegate_session(&sid, &[], None, None)
            .expect("delegate child");
        let mut req = command(&sid, "echo v1-migrated-job");
        req.idempotency_key = Some("v1-key".to_owned());
        let jid = runtime.start_job(&req).await.expect("start job");
        let status = wait_status(&runtime, &sid, &jid, |s| {
            matches!(s, JobStatusProto::Exited { .. })
        })
        .await;
        assert_eq!(status, JobStatusProto::Exited { code: 0 });
        (sid, token, child_sid, child_token.expose().to_owned(), jid)
    });
    #[cfg(not(unix))]
    let (sid, token, child_sid, child_token) = boot(dir.path(), |runtime, _| async move {
        let (sid, token) = spawn_session(&runtime, ws_path, v02_options());
        let (child_sid, _, child_token) = runtime
            .delegate_session(&sid, &[], None, None)
            .expect("delegate child");
        (sid, token, child_sid, child_token.expose().to_owned())
    });

    // Stamp the database as schema v1 to simulate upgrading from 0.10.x.
    let path = db_path(dir.path());
    {
        let db = Database::open(&path).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META).expect("open meta");
            meta.insert(META_SCHEMA, 1u64.to_le_bytes().as_slice())
                .expect("write schema 1");
        }
        txn.commit().expect("commit");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&sid));
        assert!(restored.session_ids.contains(&child_sid));
        assert!(runtime.sessions().authorize(&sid, &token));
        assert!(runtime.sessions().authorize(&child_sid, &child_token));
        #[cfg(unix)]
        {
            assert_eq!(restored.jobs, 1);
            let mut retry_req = command(&sid, "echo v1-migrated-job");
            retry_req.idempotency_key = Some("v1-key".to_owned());
            let retried = runtime
                .start_job(&retry_req)
                .await
                .expect("idempotent retry across migration");
            assert_eq!(retried, jid);
        }
    });

    let db = Database::open(&path).expect("open redb after migration");
    let txn = db.begin_read().expect("begin read");
    let meta = txn.open_table(META).expect("open meta");
    let raw = meta
        .get("schema_version")
        .expect("read schema")
        .expect("schema present");
    let version = u64::from_le_bytes(raw.value().try_into().expect("8-byte u64"));
    assert_eq!(version, 2);
}

#[test]
fn corrupt_v1_record_aborts_migration_without_bumping_schema() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    let path = db_path(dir.path());
    {
        let db = Database::open(&path).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META).expect("open meta");
            meta.insert(META_SCHEMA, 1u64.to_le_bytes().as_slice())
                .expect("write schema 1");
            let mut jobs = txn.open_table(JOBS).expect("open jobs");
            jobs.insert("j_corrupt", b"{not valid json".as_slice())
                .expect("write corrupt job");
        }
        txn.commit().expect("commit");
    }

    let err =
        try_enable_durable(dir.path()).expect_err("corrupt v1 record must abort migration cleanly");
    assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");

    let db = Database::open(&path).expect("reopen redb after aborted migration");
    let txn = db.begin_read().expect("begin read");
    let meta = txn.open_table(META).expect("open meta");
    let raw = meta
        .get("schema_version")
        .expect("read schema")
        .expect("schema present");
    let version = u64::from_le_bytes(raw.value().try_into().expect("8-byte u64"));
    assert_eq!(
        version, 1,
        "failed migration must not bump schema_version from 1"
    );
}

#[test]
fn v3_downgrade_refusal_leaves_database_bytes_and_schema_untouched() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");

    boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws.path(), v02_options());
    });

    let path = db_path(dir.path());
    {
        let db = Database::open(&path).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META).expect("open meta");
            meta.insert(META_SCHEMA, 3u64.to_le_bytes().as_slice())
                .expect("write schema 3");
        }
        txn.commit().expect("commit");
    }
    let bytes_before = std::fs::read(&path).expect("read v3 db bytes");

    let err = DurableStore::open(dir.path().join("state"), HOST_ID)
        .expect_err("v3 database must be refused");
    assert!(
        matches!(&err, Error::DurableState { reason, .. } if reason.contains("schema version 3")),
        "expected schema version 3 refusal, got {err:?}"
    );
    let bytes_after = std::fs::read(&path).expect("read db bytes after refusal");
    assert_eq!(
        bytes_before, bytes_after,
        "downgrade refusal must not modify any database bytes"
    );

    let db = Database::open(&path).expect("open redb");
    let txn = db.begin_read().expect("begin read");
    let meta = txn.open_table(META).expect("open meta");
    let raw = meta
        .get("schema_version")
        .expect("read schema")
        .expect("schema present");
    let version = u64::from_le_bytes(raw.value().try_into().expect("8-byte u64"));
    assert_eq!(version, 3);
}

#[cfg(unix)]
#[test]
fn read_only_state_dir_fails_closed_without_corrupting_store() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();
    let state_dir = dir.path().join("state");

    let (sid, token) = boot(dir.path(), |runtime, _| async move {
        spawn_session(&runtime, ws_path, v02_options())
    });

    if is_root(&state_dir) {
        return;
    }

    let path = db_path(dir.path());
    {
        let _dir_guard = ModeGuard::set(state_dir.clone(), 0o500, 0o700);
        let _db_guard = ModeGuard::set(path, 0o400, 0o600);

        let err = try_enable_durable(dir.path())
            .expect_err("read-only durable state dir must fail closed");
        assert!(matches!(err, Error::DurableState { .. }), "got {err:?}");
    }

    boot(dir.path(), |runtime, restored| async move {
        assert!(restored.session_ids.contains(&sid));
        assert!(runtime.sessions().authorize(&sid, &token));
    });
}

#[cfg(unix)]
#[test]
fn v1_to_v2_migration_preserves_idempotency_fingerprint_and_rejects_mismatch() {
    let dir = tempfile::tempdir().expect("state dir");
    let ws = tempfile::tempdir().expect("workspace");
    let ws_path = ws.path();

    let (sid, jid) = boot(dir.path(), |runtime, _| async move {
        let (sid, _) = spawn_session(&runtime, ws_path, v02_options());
        let mut req = command(&sid, "echo v1-idem-original");
        req.idempotency_key = Some("v1-idem-key".to_owned());
        let jid = runtime.start_job(&req).await.expect("start job");
        let status = wait_status(&runtime, &sid, &jid, |s| {
            matches!(s, JobStatusProto::Exited { .. })
        })
        .await;
        assert_eq!(status, JobStatusProto::Exited { code: 0 });
        (sid, jid)
    });

    let path = db_path(dir.path());
    {
        let db = Database::open(&path).expect("open redb");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META).expect("open meta");
            meta.insert(META_SCHEMA, 1u64.to_le_bytes().as_slice())
                .expect("write schema 1");
        }
        txn.commit().expect("commit");
    }

    boot(dir.path(), |runtime, _| async move {
        let mut retry_req = command(&sid, "echo v1-idem-original");
        retry_req.idempotency_key = Some("v1-idem-key".to_owned());
        let retried = runtime
            .start_job(&retry_req)
            .await
            .expect("identical retry must deduplicate after v1->v2 migration");
        assert_eq!(retried, jid);

        let mut conflict_req = command(&sid, "echo v1-idem-different");
        conflict_req.idempotency_key = Some("v1-idem-key".to_owned());
        let err = runtime
            .start_job(&conflict_req)
            .await
            .expect_err("conflicting retry must be rejected after v1->v2 migration");
        assert!(
            matches!(err, Error::IdempotencyConflict),
            "expected IdempotencyConflict, got {err:?}"
        );
    });
}
