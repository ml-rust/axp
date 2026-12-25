//! Restart state machine, stop-by-identity, stale binary sweep, and offline
//! state stop (RFC 0009 §§3, 12).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use axp_proto::{JobEventFrame, JobStatusProto};

use super::job_runner::exit_record_to_job_status;
use super::records::KeeperExitReason;
use super::records::{
    KeeperRef, is_keeper_identity_alive, read_and_verify_exit, read_and_verify_key, read_identity,
};
use axp_proto::ChannelCloseReason;

use crate::durable::{DurableStore, JobEventFile, to_millis};
use crate::error::Result;
use crate::job::{DEFAULT_LOG_BYTE_CAP, FileJobReplayLog};

/// Summary returned by [`stop_state_dir`] after stopping all kept process trees.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StateStopReport {
    /// Live keeper processes stopped.
    pub stopped_keepers: usize,
    /// Remaining Unix process groups killed via spawn logs.
    pub killed_groups: usize,
    /// Unfinished jobs finalized with a terminal event frame.
    pub finalized_jobs: usize,
    /// Open channels finalized as `interrupted`.
    pub finalized_channels: usize,
}

/// Stop the keeper identified by `<keeper_dir>/identity` and any process groups
/// recorded in `spawn_log_owner_path`.
///
/// Returns `true` if a live matching keeper process was signaled.
pub fn stop_keeper_by_identity(
    keeper_dir: &Path,
    spawn_log_owner_path: Option<&Path>,
    grace: Duration,
) -> bool {
    let mut signaled = false;
    if let Ok(Some(id)) = read_identity(keeper_dir) {
        #[cfg(unix)]
        {
            signaled = axp_sandbox::stop_unix_process_by_identity(
                id.pid,
                id.start_time,
                &id.boot_id,
                grace,
            );
        }
        #[cfg(windows)]
        {
            let _ = grace;
            signaled = axp_sandbox::stop_windows_process_by_identity(id.pid, id.start_time);
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (id, grace);
        }
    }

    if let Some(spawn_path) = spawn_log_owner_path
        && spawn_path.exists()
    {
        #[cfg(unix)]
        {
            for pg in axp_sandbox::read_spawn_log(spawn_path) {
                if let Err(err) = axp_sandbox::kill_orphaned_process_group(&pg) {
                    crate::durable::log_line(&format!(
                        "cannot kill process group {} from `{}`: {err}",
                        pg.pgid,
                        spawn_path.display()
                    ));
                }
            }
        }
        let _ = std::fs::remove_file(spawn_path);
    }

    signaled
}

/// Run [`stop_keeper_by_identity`] on the blocking pool, for async callers.
pub async fn stop_keeper_by_identity_async(
    keeper_dir: &Path,
    spawn_log_owner_path: Option<&Path>,
    grace: Duration,
) -> bool {
    let dir = keeper_dir.to_path_buf();
    let spawn = spawn_log_owner_path.map(Path::to_path_buf);
    tokio::task::spawn_blocking(move || stop_keeper_by_identity(&dir, spawn.as_deref(), grace))
        .await
        .unwrap_or(false)
}

/// Stop the keeper identified by `<keeper_dir>/identity` AND any recorded
/// process group in `<spawn_dir>/spawn/<owner>` so frozen children cannot
/// survive (RFC 0009 §12).
pub fn stop_keeper_and_tree(
    keeper_dir: &Path,
    spawn_dir: Option<&Path>,
    owner: &str,
    grace: Duration,
) -> bool {
    let spawn_log_owner_path = spawn_dir.map(|dir| {
        let nested = dir.join("spawn").join(owner);
        if nested.exists() || dir.file_name().is_none_or(|n| n != "spawn") {
            nested
        } else {
            dir.join(owner)
        }
    });
    stop_keeper_by_identity(keeper_dir, spawn_log_owner_path.as_deref(), grace)
}

/// Gracefully stop a keeper by retrying `KeeperControl::Kill` over its
/// authenticated link with exponential backoff (`250ms` -> `2s`) up to
/// `retry_window`, falling back to [`stop_keeper_by_identity`] with
/// `kill_grace` if the keeper is still alive (RFC 0009 §12).
pub async fn stop_keeper_graceful_with_retry(
    keeper_dir: &Path,
    key: Option<&[u8; 32]>,
    spawn_log_owner_path: Option<&Path>,
    retry_window: Duration,
    kill_grace: Duration,
) -> bool {
    if let Some(k) = key
        && !retry_window.is_zero()
    {
        let deadline = std::time::Instant::now() + retry_window;
        let mut backoff = Duration::from_millis(250);
        let max_backoff = Duration::from_secs(2);
        loop {
            let dir = keeper_dir.to_path_buf();
            let key_copy = *k;
            let sent = tokio::task::spawn_blocking(move || {
                let mut link = super::link::connect_and_authenticate_with_timeout(
                    &dir,
                    &key_copy,
                    Duration::from_secs(2),
                )?;
                let io_timeout = Duration::from_secs(2);
                let _ = link.set_write_timeout(Some(io_timeout));
                let _ = link.set_read_timeout(Some(io_timeout));
                link.send_control(&super::protocol::KeeperControl::Kill {
                    reason: super::records::KeeperExitReason::Interrupted,
                })
            })
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .is_some();

            if sent {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(backoff.min(deadline.saturating_duration_since(now))).await;
            backoff = (backoff * 2).min(max_backoff);
        }
    }

    stop_keeper_by_identity_async(keeper_dir, spawn_log_owner_path, kill_grace).await
}

/// Remove stale `<state_dir>/bin/axp-*` binaries that are neither `current_exe`
/// nor referenced by any live keeper PID (RFC 0009 §12).
///
/// On platforms without `/proc/<pid>/exe`, skips removal whenever
/// `live_keeper_pids` is non-empty so a running keeper's binary is never
/// unlinked.
#[must_use]
pub fn sweep_stale_keeper_binaries(
    state_dir: &Path,
    current_exe: Option<&Path>,
    live_keeper_pids: &[u32],
) -> usize {
    let bin_dir = state_dir.join("bin");
    if !bin_dir.is_dir() {
        return 0;
    }

    #[cfg(not(target_os = "linux"))]
    if !live_keeper_pids.is_empty() {
        return 0;
    }

    #[cfg(target_os = "linux")]
    let live_exes: HashSet<PathBuf> = {
        let paths = axp_sandbox::live_exe_paths_for_pids(live_keeper_pids);
        if !live_keeper_pids.is_empty() && paths.is_empty() {
            return 0;
        }
        let mut expanded = HashSet::with_capacity(paths.len() * 2);
        for p in paths {
            if let Ok(canon) = std::fs::canonicalize(&p) {
                expanded.insert(canon);
            }
            expanded.insert(p);
        }
        expanded
    };
    #[cfg(not(target_os = "linux"))]
    let live_exes: HashSet<PathBuf> = HashSet::new();

    let current_canon = current_exe.and_then(|p| std::fs::canonicalize(p).ok());
    let Ok(entries) = std::fs::read_dir(&bin_dir) else {
        return 0;
    };

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("axp-") || !path.is_file() {
            continue;
        }
        if current_exe == Some(path.as_path()) {
            continue;
        }
        let path_canon = std::fs::canonicalize(&path).ok();
        if current_canon.is_some() && current_canon == path_canon {
            continue;
        }
        if live_exes.contains(&path)
            || path_canon
                .as_ref()
                .is_some_and(|canon| live_exes.contains(canon))
        {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Most keepers [`stop_state_dir`] stops at once.
const OFFLINE_STOP_CONCURRENCY: usize = 32;

/// Stop one keeper while no server runs: `Kill` over its link, then by
/// identity if it does not end within 500 ms. Returns `true` if a live
/// keeper was stopped.
async fn try_stop_keeper_ref(state_dir: PathBuf, kref: KeeperRef) -> bool {
    let spawn_path = state_dir.join("spawn").join(&kref.owner);
    let id_dir = kref.dir.clone();
    let identity = tokio::task::spawn_blocking(move || read_identity(&id_dir).ok().flatten())
        .await
        .ok()
        .flatten();
    let Some(id) = identity else {
        return false;
    };
    if !is_keeper_identity_alive(&id) {
        stop_keeper_by_identity_async(&kref.dir, Some(&spawn_path), Duration::from_millis(50))
            .await;
        return false;
    }

    let link_dir = kref.dir.clone();
    let key_sha = kref.key_sha256.clone();
    let killed = tokio::task::spawn_blocking(move || {
        let Ok(key) = read_and_verify_key(&link_dir, &key_sha) else {
            return false;
        };
        let io_timeout = Duration::from_secs(2);
        let Ok(mut link) =
            super::link::connect_and_authenticate_with_timeout(&link_dir, &key, io_timeout)
        else {
            return false;
        };
        let _ = link.set_write_timeout(Some(io_timeout));
        let _ = link.set_read_timeout(Some(io_timeout));
        if link
            .send_control(&super::protocol::KeeperControl::Kill {
                reason: KeeperExitReason::Interrupted,
            })
            .is_err()
        {
            return false;
        }
        while let Ok(msg) = link.recv_control() {
            if matches!(msg, super::protocol::KeeperControl::Exited { .. }) {
                break;
            }
        }
        true
    })
    .await
    .unwrap_or(false);

    if killed {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while tokio::time::Instant::now() < deadline {
            if !is_keeper_identity_alive(&id) {
                let _ = std::fs::remove_file(&spawn_path);
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    stop_keeper_by_identity_async(&kref.dir, Some(&spawn_path), Duration::from_secs(5)).await
}

/// Stop every kept process tree under `state_dir` while no server holds the
/// store lock, finalize unfinished jobs and channels, and sweep stale binaries
/// (RFC 0009 §3, §12).
///
/// # Errors
///
/// Returns [`Error::DurableState`](crate::Error::DurableState) naming the store
/// lock if an `axp serve` process currently holds `state_dir`, or on I/O or
/// database failure.
pub async fn stop_state_dir(state_dir: &Path) -> Result<StateStopReport> {
    let store = DurableStore::open_for_maintenance(state_dir)?;
    let stored = store.load()?;
    let mut report = StateStopReport::default();

    let mut seen_keepers = HashSet::new();
    let mut stops = tokio::task::JoinSet::new();
    for kref in stored
        .jobs
        .iter()
        .filter_map(|j| j.keeper.as_ref())
        .chain(stored.channels.iter().filter_map(|c| c.keeper.as_ref()))
    {
        if !seen_keepers.insert(kref.owner.clone()) {
            continue;
        }
        if stops.len() >= OFFLINE_STOP_CONCURRENCY
            && let Some(Ok(true)) = stops.join_next().await
        {
            report.stopped_keepers += 1;
        }
        stops.spawn(try_stop_keeper_ref(state_dir.to_path_buf(), kref.clone()));
    }
    while let Some(res) = stops.join_next().await {
        if matches!(res, Ok(true)) {
            report.stopped_keepers += 1;
        }
    }

    report.killed_groups = store.kill_spawned_groups();

    for record in &stored.jobs {
        let events_path = store.job_events_path(&record.id)?;
        let (mut event_file, frames) = JobEventFile::open_recovering(&events_path)?;
        let already_terminal = frames
            .iter()
            .any(|f| matches!(f, JobEventFrame::Terminal { .. }));
        if already_terminal {
            continue;
        }

        let mut next_seq = frames.last().map_or(1, |f| f.seq().saturating_add(1));
        if record.released_log_seq.is_none()
            && let Ok(log_path) = store.job_log_path(&record.id)
            && log_path.exists()
            && let Ok(log) = FileJobReplayLog::open_recovering(&log_path, DEFAULT_LOG_BYTE_CAP)
        {
            // why: a keeper writes only the raw log. A restore of a job with no
            // terminal frame adds the missing `log` frames before it
            // (`push_missing_structured_logs`), but a restore of a job that has one
            // does not, so they are added here, before the terminal frame.
            let logged = frames
                .iter()
                .filter(|f| matches!(f, JobEventFrame::Log { .. }))
                .count() as u64;
            for event in log.since(logged) {
                event_file.append(&crate::job::structured_log_frame(
                    &record.id, next_seq, event,
                ))?;
                next_seq = next_seq.saturating_add(1);
            }
        }

        let status = record
            .keeper
            .as_ref()
            .and_then(|kref| {
                let key = read_and_verify_key(&kref.dir, &kref.key_sha256).ok()?;
                let exit = read_and_verify_exit(&kref.dir, &key, &kref.owner).ok()??;
                Some(JobStatusProto::from(exit_record_to_job_status(&exit)))
            })
            .unwrap_or(JobStatusProto::Interrupted);

        event_file.append(&JobEventFrame::Terminal {
            job_id: record.id.clone(),
            seq: next_seq,
            ts_millis: to_millis(SystemTime::now()),
            status,
        })?;
        event_file.sync()?;
        report.finalized_jobs += 1;
    }

    for record in &stored.channels {
        if record.close_reason.is_none() {
            store.close_channel(
                record.id(),
                ChannelCloseReason::Interrupted,
                None,
                record.down_seq,
                record.up_seq,
            )?;
            report.finalized_channels += 1;
        }
    }

    let current_exe = std::env::current_exe().ok();
    let _ = sweep_stale_keeper_binaries(state_dir, current_exe.as_deref(), &[]);

    Ok(report)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::collections::BTreeMap;

    #[cfg(unix)]
    use axp_proto::{EnforcementTier, JobId, JobPayload, SessionId};

    use super::*;
    #[cfg(unix)]
    use crate::durable::{JobRecord, SessionRecord};
    #[cfg(unix)]
    use crate::keeper::records::{
        KeeperIdentity, create_keeper_dir, generate_keeper_key, sha256_hex, write_identity_atomic,
        write_key_file,
    };

    #[cfg(unix)]
    fn test_session(id: &str) -> SessionRecord {
        SessionRecord {
            id: SessionId(id.to_owned()),
            parent_session_id: None,
            token_digest: "0".repeat(64),
            workspace: None,
            tier: EnforcementTier::DevNone,
            capabilities: Vec::new(),
            allow_in_process_providers: false,
            protocol_version: "0.2.0".to_owned(),
            negotiated_profiles: BTreeMap::new(),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            created_at_ms: 1,
            expires_at_ms: None,
            idle_timeout_ms: None,
            last_activity_ms: 1,
            max_egress_audit_events: 16,
            bound_environment: None,
            ephemeral_workspace: None,
            ended: false,
            audit_truncated: false,
            next_audit_seq: 0,
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn sweep_stale_keeper_binaries_preserves_current_and_live_binaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir bin");

        let current = bin_dir.join("axp-current");
        let stale = bin_dir.join("axp-stale");
        let unrelated = bin_dir.join("other-tool");
        std::fs::write(&current, b"cur").expect("write current");
        std::fs::write(&stale, b"old").expect("write stale");
        std::fs::write(&unrelated, b"keep").expect("write unrelated");

        let removed = sweep_stale_keeper_binaries(dir.path(), Some(&current), &[]);
        assert_eq!(removed, 1);
        assert!(current.exists());
        assert!(!stale.exists());
        assert!(unrelated.exists());

        // With a live keeper PID, non-Linux skips sweep; Linux preserves `/proc/<pid>/exe`.
        let stale2 = bin_dir.join("axp-stale-2");
        std::fs::write(&stale2, b"old2").expect("write stale2");
        let removed_with_live =
            sweep_stale_keeper_binaries(dir.path(), Some(&current), &[std::process::id()]);
        #[cfg(target_os = "linux")]
        assert_eq!(removed_with_live, 1);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(removed_with_live, 0);
    }

    #[tokio::test]
    async fn stop_state_dir_fails_when_store_lock_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _store = DurableStore::open(dir.path(), "host-a").expect("open store");

        let err = stop_state_dir(dir.path())
            .await
            .expect_err("must fail while store lock is held");
        let msg = err.to_string();
        assert!(
            msg.contains("store lock") || msg.contains("Database already open"),
            "unexpected error: {msg}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_state_dir_adds_the_keeper_log_frames_before_the_terminal_frame() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = JobId("j_1".to_owned());
        {
            let store = DurableStore::open(dir.path(), "host-a").expect("open store");
            store
                .put_session(&test_session("s_1"))
                .expect("put session");
            let record = JobRecord {
                id: id.clone(),
                session_id: SessionId("s_1".to_owned()),
                payload: JobPayload::Command {
                    command: "true".to_owned(),
                },
                cwd: PathBuf::new(),
                created_at_ms: 1,
                environment_binding: None,
                idempotency: None,
                released_log_seq: None,
                keeper: None,
                env_tree_id: None,
                net_grants: None,
            };
            store.admit_job(&record).expect("admit job");
            // A keeper writes only the raw log while no server runs.
            let log_path = store.job_log_path(&id).expect("log path");
            let mut log =
                FileJobReplayLog::with_cap(&log_path, DEFAULT_LOG_BYTE_CAP).expect("raw log");
            for data in [&b"one"[..], &b"two"[..]] {
                crate::job::JobReplayLog::append(
                    &mut log,
                    crate::job::AppendLogEvent {
                        stream: crate::job::LogStream::Stdout,
                        data: bytes::Bytes::copy_from_slice(data),
                        timestamp: SystemTime::now(),
                    },
                )
                .expect("append raw log");
            }
        }

        let report = stop_state_dir(dir.path()).await.expect("stop_state_dir");
        assert_eq!(report.finalized_jobs, 1);

        let store = DurableStore::open(dir.path(), "host-a").expect("reopen store");
        let events_path = store.job_events_path(&id).expect("events path");
        let (_ef, frames) = JobEventFile::open_recovering(&events_path).expect("read events");
        let logs = frames
            .iter()
            .filter(|f| matches!(f, JobEventFrame::Log { .. }))
            .count();
        assert_eq!(logs, 2, "every raw log event has a log frame: {frames:?}");
        assert!(matches!(
            frames.last(),
            Some(JobEventFrame::Terminal { .. })
        ));
        assert!(
            frames.windows(2).all(|w| w[0].seq() < w[1].seq()),
            "{frames:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_state_dir_stops_live_keeper_and_finalizes_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();

        #[cfg_attr(target_os = "linux", allow(unused_variables))]
        let (cur_pid, cur_start, boot_id) =
            axp_sandbox::current_unix_process_identity().expect("self identity");
        assert_ne!(cur_pid, pid);

        let keeper_dir = create_keeper_dir(dir.path(), "j_1").expect("keeper dir");
        let key = generate_keeper_key().expect("key");
        write_key_file(&keeper_dir, &key).expect("write key");

        // Read the spawned child's start_time on Linux/macOS by using a short helper
        // or checking `is_unix_process_alive` after reading `/proc/<pid>/stat` on Linux.
        // For portability across Unix, spawn a short-lived shell or read proc_start via
        // `KeeperIdentity` if Linux, or skip if start_time is unavailable.
        #[cfg(target_os = "linux")]
        let child_start = {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("proc stat");
            let close = stat.iter().rposition(|&b| b == b')').expect("rparen");
            let mut fields = stat[close + 1..]
                .split(|b| b.is_ascii_whitespace())
                .filter(|f| !f.is_empty());
            let _state = fields.next().expect("state");
            std::str::from_utf8(fields.nth(18).expect("starttime"))
                .expect("utf8")
                .parse::<u64>()
                .expect("u64")
        };
        #[cfg(not(target_os = "linux"))]
        let child_start = cur_start;

        let identity = KeeperIdentity {
            pid,
            start_time: child_start,
            boot_id,
        };
        write_identity_atomic(&keeper_dir, &identity).expect("write identity");

        {
            let store = DurableStore::open(dir.path(), "host-a").expect("open store");
            let sess = test_session("s_1");
            store.put_session(&sess).expect("put session");
            let record = JobRecord {
                id: JobId("j_1".to_owned()),
                session_id: SessionId("s_1".to_owned()),
                payload: JobPayload::Command {
                    command: "sleep 30".to_owned(),
                },
                cwd: PathBuf::new(),
                created_at_ms: 1,
                environment_binding: None,
                idempotency: None,
                released_log_seq: None,
                keeper: Some(KeeperRef {
                    owner: "j_1".to_owned(),
                    dir: keeper_dir.clone(),
                    key_sha256: sha256_hex(&key),
                    pipe_name: None,
                    windows_profile: None,
                }),
                env_tree_id: None,
                net_grants: None,
            };
            store.admit_job(&record).expect("admit job");
        }

        let report = stop_state_dir(dir.path()).await.expect("stop_state_dir");
        #[cfg(target_os = "linux")]
        assert_eq!(report.stopped_keepers, 1);
        assert_eq!(report.finalized_jobs, 1);

        let _ = child.wait();
        assert!(!is_keeper_identity_alive(&identity));

        let store = DurableStore::open(dir.path(), "host-a").expect("reopen store");
        let events_path = store
            .job_events_path(&JobId("j_1".to_owned()))
            .expect("events path");
        let (_ef, frames) = JobEventFile::open_recovering(&events_path).expect("read events");
        assert!(matches!(
            frames.last(),
            Some(JobEventFrame::Terminal {
                status: JobStatusProto::Interrupted,
                ..
            })
        ));
    }
}
