//! In-memory job store and working-directory resolver.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{JobEventFrame, JobId, JobPayload, SessionId};
use base64::{Engine as _, engine::general_purpose};

use super::engine::stream_to_proto;
use super::log::JobReplayLog;
use crate::{Error, Result, job::JobStatus, workspace::Workspace};

// ── Job ───────────────────────────────────────────────────────────────────────

/// A live job bound to a session, with its runtime state and injected replay log.
///
/// `Job` is intentionally not `Clone` — it always lives behind
/// `Arc<RwLock<Job>>` in the [`JobStore`] so all readers share the same
/// instance.
#[derive(Debug)]
pub struct Job {
    /// The unique identifier for this job.
    pub id: JobId,
    /// The session this job belongs to.
    pub session_id: SessionId,
    /// The payload (command or code) this job executes.
    ///
    /// [`release_output`](Self::release_output) clears the payload contents in
    /// place when a finished keyed job's output is released by retention.
    pub payload: JobPayload,
    /// The resolved working directory within the workspace.
    pub cwd: PathBuf,
    /// Current lifecycle status of the job.
    pub status: JobStatus,
    /// Wall-clock time at which this job was created.
    pub created_at: SystemTime,
    /// Wall-clock time at which the process started, if it has started.
    pub started_at: Option<SystemTime>,
    /// Wall-clock time at which the process finished, if it has finished.
    pub finished_at: Option<SystemTime>,
    /// Accumulated stdout/stderr log chunks owned by the job.
    pub replay_log: Box<dyn JobReplayLog>,
    /// Ordered structured frames emitted by the job (`seq` starts at 1).
    /// Replace them through [`Job::set_structured_events`] so the log frame
    /// count stays right.
    pub structured_events: Vec<JobEventFrame>,
    /// Number of `log` frames in `structured_events`.
    pub(crate) log_frame_count: u64,
    /// Wake handle notified whenever a structured frame is appended or job stops.
    pub structured_notify: Arc<tokio::sync::Notify>,
    /// Next sequence number assigned to a pushed structured frame (starts at 1).
    pub next_event_seq: u64,
    /// Bound `(environment_id, generation)` if this job runs inside an execution environment.
    pub environment_binding: Option<(String, u64)>,
    /// The file that keeps every structured frame on a durable host.
    pub(crate) event_file: Option<crate::durable::JobEventFile>,
    /// The job started under an idempotency key. A retry under the key
    /// returns this job for the whole session (RFC 0002 §5), so retention
    /// never evicts it.
    pub(crate) keyed: bool,
    /// Retention released the output of this finished keyed job: its log and
    /// structured frames are gone, its status and sequence numbers stay.
    pub(crate) released: bool,
    /// Whether a keeper process supervises this job across a host restart.
    pub reattachable: bool,
    /// The kept tree in the bound environment that a keeper supervises.
    pub(crate) env_tree_id: Option<String>,
    /// The stored `net.connect` targets of a job restored with its keeper.
    pub(crate) net_grants: Option<Vec<String>>,
}

/// Maximum serialized byte size of a retained `JobEventFrame::Result` value
/// kept by [`Job::release_output`]. Oversized result frames are dropped while
/// `Artifact` and `Terminal` frames remain intact.
const MAX_RELEASED_RESULT_BYTES: usize = 64 * 1024;

struct LimitWriter {
    limit: usize,
    written: usize,
}

impl std::io::Write for LimitWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_value_exceeds_bytes(value: &serde_json::Value, limit: usize) -> bool {
    let mut w = LimitWriter { limit, written: 0 };
    serde_json::to_writer(&mut w, value).is_err()
}

/// The structured `log` frame of one raw log event. The frame keeps the time of the event.
pub(crate) fn structured_log_frame(
    job_id: &JobId,
    seq: u64,
    event: &super::log::LogEvent,
) -> JobEventFrame {
    JobEventFrame::Log {
        job_id: job_id.clone(),
        seq,
        ts_millis: system_time_to_millis(event.timestamp),
        stream: stream_to_proto(event.stream),
        data: general_purpose::STANDARD.encode(&event.data),
    }
}

fn system_time_to_millis(timestamp: SystemTime) -> u64 {
    let millis = timestamp
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    u64::try_from(millis).unwrap_or(u64::MAX)
}

impl Job {
    /// Create a new job in the [`JobStatus::Pending`] state.
    ///
    /// The caller is responsible for supplying a `cwd` that has already been
    /// validated against the workspace (see [`resolve_cwd`]), plus the replay
    /// log the job should own for its lifetime.
    pub fn new(
        id: JobId,
        session_id: SessionId,
        payload: JobPayload,
        cwd: PathBuf,
        replay_log: Box<dyn JobReplayLog>,
    ) -> Self {
        Self {
            id,
            session_id,
            payload,
            cwd,
            status: JobStatus::Pending,
            created_at: SystemTime::now(),
            started_at: None,
            finished_at: None,
            replay_log,
            structured_events: Vec::new(),
            log_frame_count: 0,
            structured_notify: Arc::new(tokio::sync::Notify::new()),
            next_event_seq: 1,
            environment_binding: None,
            event_file: None,
            keyed: false,
            released: false,
            reattachable: false,
            env_tree_id: None,
            net_grants: None,
        }
    }

    /// Drop the output of a finished job and keep its outcome: its status,
    /// its last `result` frame (when within [`MAX_RELEASED_RESULT_BYTES`]), its
    /// `artifact` frames and its `terminal` frame. Also replaces `payload` with
    /// an empty placeholder and clears `net_grants`. Log and event stream reads
    /// fail with `replay_gap` from then on. Returns the kept frames.
    pub(crate) fn release_output(&mut self) -> Vec<JobEventFrame> {
        self.replay_log = Box::new(super::log::ReleasedJobLog::new(self.replay_log.next_seq()));
        self.payload = match &self.payload {
            JobPayload::Command { .. } => JobPayload::Command {
                command: String::new(),
            },
            JobPayload::Code { .. } => JobPayload::Code {
                code: String::new(),
                lang: None,
            },
            JobPayload::Capability { .. } => JobPayload::Capability {
                name: String::new(),
                params: serde_json::Value::Null,
            },
            _ => JobPayload::Command {
                command: String::new(),
            },
        };
        self.net_grants = None;
        let last_result = self
            .structured_events
            .iter()
            .rposition(|f| matches!(f, JobEventFrame::Result { .. }));
        let frames = std::mem::take(&mut self.structured_events);
        self.structured_events = frames
            .into_iter()
            .enumerate()
            .filter(|(i, f)| match f {
                JobEventFrame::Result { value, .. } => {
                    Some(*i) == last_result
                        && !json_value_exceeds_bytes(value, MAX_RELEASED_RESULT_BYTES)
                }
                JobEventFrame::Artifact { .. } | JobEventFrame::Terminal { .. } => true,
                _ => false,
            })
            .map(|(_, f)| f)
            .collect();
        self.log_frame_count = 0;
        self.event_file = None;
        self.released = true;
        self.structured_events.clone()
    }

    /// The `replay_gap` error for a read from `from_seq` of a released job's
    /// output, or `None` when the read is inside what the job still holds.
    pub(crate) fn released_gap(&self, from_seq: u64, next_seq: u64) -> Option<crate::Error> {
        (self.released && from_seq < next_seq).then(|| crate::Error::ReplayGap {
            earliest_seq: next_seq,
            latest_seq: next_seq.saturating_sub(1),
        })
    }

    /// Assign the next monotonic sequence number, construct a structured frame,
    /// append it, and wake structured-stream subscribers.
    pub fn push_structured_event(
        &mut self,
        build: impl FnOnce(&JobId, u64, u64) -> JobEventFrame,
    ) -> u64 {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        let ts_millis = system_time_to_millis(SystemTime::now());
        let frame = build(&self.id, seq, ts_millis);
        if let Some(file) = self.event_file.as_mut()
            && let Err(err) = file.append(&frame)
        {
            crate::durable::log_line(&format!(
                "cannot store event {seq} of job `{}`: {err}",
                self.id.as_str()
            ));
        }
        if matches!(frame, JobEventFrame::Log { .. }) {
            self.log_frame_count = self.log_frame_count.saturating_add(1);
        }
        self.structured_events.push(frame);
        self.structured_notify.notify_waiters();
        seq
    }

    /// Push the structured `log` frame of one raw log event that a keeper wrote. The frame keeps
    /// the time of the event.
    #[cfg(any(unix, windows))]
    pub(crate) fn push_structured_log(&mut self, event: &super::log::LogEvent) {
        self.push_structured_event(|job_id, seq, _| structured_log_frame(job_id, seq, event));
    }

    /// Push the structured frames of raw log events that have none yet.
    ///
    /// A keeper writes only the raw log. Output from the time when no server ran reaches the
    /// structured stream here. Call it before the terminal frame.
    #[cfg(any(unix, windows))]
    pub(crate) fn push_missing_structured_logs(&mut self) {
        let missing = self
            .replay_log
            .replay_from(self.log_frame_count)
            .events()
            .to_vec();
        for event in &missing {
            self.push_structured_log(event);
        }
    }

    /// Replace the structured frames, as a restore does, and recount the
    /// `log` frames among them.
    pub(crate) fn set_structured_events(&mut self, frames: Vec<JobEventFrame>) {
        self.log_frame_count = frames
            .iter()
            .filter(|f| matches!(f, JobEventFrame::Log { .. }))
            .count() as u64;
        self.structured_events = frames;
    }

    /// Return all structured frames with `seq >= from_seq` in ascending order.
    pub fn structured_since(&self, from_seq: u64) -> &[JobEventFrame] {
        let start = self
            .structured_events
            .partition_point(|frame| frame.seq() < from_seq);
        &self.structured_events[start..]
    }
}

// ── JobStore ──────────────────────────────────────────────────────────────────

/// What retention does to a finished job that started under an idempotency
/// key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyedJobs {
    /// Keep the job and release its output: the session goes on.
    Release,
    /// Remove the job: the session ended.
    Remove,
}

/// A keyed job whose output retention released.
#[derive(Debug)]
pub(crate) struct ReleasedJob {
    pub(crate) id: JobId,
    /// The log's next sequence number when it was released.
    pub(crate) log_next_seq: u64,
    /// The outcome frames the job keeps, which a restart reads it from.
    pub(crate) kept_frames: Vec<JobEventFrame>,
}

/// What one retention pass did.
#[derive(Debug, Default)]
pub(crate) struct Eviction {
    /// Jobs removed.
    pub(crate) removed: Vec<JobId>,
    /// Keyed jobs kept without their output.
    pub(crate) released: Vec<ReleasedJob>,
}

/// Both job indices, held under a single lock so inserts and removals update
/// them atomically.
#[derive(Debug, Default)]
struct Indices {
    /// Jobs keyed by id.
    jobs: HashMap<JobId, Arc<RwLock<Job>>>,
    /// Secondary index: the job ids belonging to each session.
    by_session: HashMap<SessionId, Vec<JobId>>,
}

/// Thread-safe, in-memory store of live [`Job`]s, indexed by id and session.
///
/// Cheap to clone — all clones share the same underlying indices via [`Arc`].
///
/// # Concurrency model
///
/// All operations are **synchronous** (no async, no tokio).  Both indices live
/// under a single `std::sync::RwLock`, so inserts and removals update them
/// atomically and a concurrent reader never sees them disagree.
///
/// # Panic policy
///
/// No method calls `unwrap`, `expect`, or `panic!`.  Poisoned locks are
/// recovered with `unwrap_or_else(|p| p.into_inner())`.  Every critical section
/// performs only infallible operations (`HashMap` insert/remove/get, `Arc`
/// clone), so a panic inside the lock cannot leave the indices in a broken state.
#[derive(Debug, Default, Clone)]
pub struct JobStore {
    inner: Arc<RwLock<Indices>>,
}

impl JobStore {
    /// Create a new, empty `JobStore`.
    pub fn new() -> Self {
        Self::default()
    }

    // ── Poison-recovery helpers ───────────────────────────────────────────────
    //
    // If a thread panics while holding the lock it becomes "poisoned".  We
    // recover the guard instead of propagating the poison because every
    // critical section in this module is infallible (HashMap insert/remove/get,
    // Arc clone) — a panic inside those sections cannot leave the indices in a
    // logically broken state.  Recovering avoids both panicking-in-library-code
    // (which would abort callers) and polluting every return type with a poison
    // error.

    fn read(&self) -> RwLockReadGuard<'_, Indices> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Indices> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Insert a job into the store and return a shared handle to it.
    ///
    /// The job is indexed both by its [`JobId`] and under its [`SessionId`]; both
    /// indices are updated under a single lock so a concurrent reader never sees
    /// them disagree.
    pub fn insert(&self, job: Job) -> Arc<RwLock<Job>> {
        let id = job.id.clone();
        let session_id = job.session_id.clone();
        let handle = Arc::new(RwLock::new(job));
        let mut idx = self.write();
        idx.jobs.insert(id.clone(), Arc::clone(&handle));
        idx.by_session.entry(session_id).or_default().push(id);
        handle
    }

    /// Look up a job by its [`JobId`], returning a shared handle or `None`.
    pub fn get(&self, id: &JobId) -> Option<Arc<RwLock<Job>>> {
        self.read().jobs.get(id).map(Arc::clone)
    }

    /// Return all job ids that belong to `sid`, or an empty vec if unknown.
    pub fn list_for_session(&self, sid: &SessionId) -> Vec<JobId> {
        self.read().by_session.get(sid).cloned().unwrap_or_default()
    }

    /// Remove the job with `id` from the store, returning its handle if present.
    ///
    /// Also removes the id from the session index, atomically with the primary
    /// removal.  Returns `None` if no job with `id` exists.
    ///
    /// Lock ordering: the store lock is acquired first, then the individual
    /// job's lock (to read its `session_id`).  This ordering is never reversed
    /// elsewhere (other code locks a job WITHOUT holding the store lock), so the
    /// nested acquisition cannot deadlock.
    pub fn remove(&self, id: &JobId) -> Option<Arc<RwLock<Job>>> {
        let mut idx = self.write();
        let handle = idx.jobs.remove(id)?;
        let session_id = handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .session_id
            .clone();
        if let Some(ids) = idx.by_session.get_mut(&session_id) {
            ids.retain(|jid| jid != id);
            if ids.is_empty() {
                idx.by_session.remove(&session_id);
            }
        }
        Some(handle)
    }

    /// Evict the oldest terminal jobs for `sid` when the session's retained
    /// job count exceeds `max_retained`.
    ///
    /// Preserves lock ordering (store lock first, then job read lock). Never
    /// evicts `Pending` or `Running` jobs, and removes the `by_session` entry
    /// if all jobs for `sid` are removed. Returns the number of evicted jobs.
    pub fn evict_terminal_for_session(&self, sid: &SessionId, max_retained: usize) -> usize {
        self.evict_terminal_ids_for_session(sid, max_retained, KeyedJobs::Remove)
            .removed
            .len()
    }

    /// Bring the session's jobs that still hold output down to
    /// `max_retained`, oldest finished first.
    ///
    /// A finished job without an idempotency key is removed. A finished
    /// keyed job has its output released and stays, because a retry under
    /// its key returns it for the whole session (RFC 0002 §5). With
    /// [`KeyedJobs::Remove`], keyed jobs are removed as well: the session
    /// ended. Never touches `Pending` or `Running` jobs.
    pub(crate) fn evict_terminal_ids_for_session(
        &self,
        sid: &SessionId,
        max_retained: usize,
        keyed: KeyedJobs,
    ) -> Eviction {
        let mut idx = self.write();
        let mut out = Eviction::default();
        let Some(ids) = idx.by_session.get(sid) else {
            return out;
        };
        if ids.is_empty() {
            idx.by_session.remove(sid);
            return out;
        }

        let mut holding = 0usize;
        let mut terminal: Vec<(JobId, Option<SystemTime>, SystemTime)> = Vec::new();
        for jid in ids {
            if let Some(handle) = idx.jobs.get(jid) {
                let job = handle.read().unwrap_or_else(|p| p.into_inner());
                let counts = !job.released || keyed == KeyedJobs::Remove;
                if counts {
                    holding += 1;
                    if job.status.is_terminal() {
                        terminal.push((jid.clone(), job.finished_at, job.created_at));
                    }
                }
            }
        }
        if holding <= max_retained || terminal.is_empty() {
            return out;
        }

        terminal.sort_by_key(|(_, finished_at, created_at)| (*finished_at, *created_at));
        let mut remove_ids = HashSet::new();
        for (jid, _, _) in terminal.into_iter().take(holding - max_retained) {
            let Some(handle) = idx.jobs.get(&jid) else {
                continue;
            };
            let mut job = handle.write().unwrap_or_else(|p| p.into_inner());
            if job.keyed && keyed == KeyedJobs::Release {
                let log_next_seq = job.replay_log.next_seq();
                let kept_frames = job.release_output();
                out.released.push(ReleasedJob {
                    id: jid,
                    log_next_seq,
                    kept_frames,
                });
            } else {
                remove_ids.insert(jid);
            }
        }

        for jid in &remove_ids {
            if idx.jobs.remove(jid).is_some() {
                out.removed.push(jid.clone());
            }
        }
        if let Some(ids) = idx.by_session.get_mut(sid) {
            ids.retain(|jid| !remove_ids.contains(jid));
            if ids.is_empty() {
                idx.by_session.remove(sid);
            }
        }
        out
    }

    /// Remove all jobs (including terminal entries) associated with `sid`.
    ///
    /// Returns the number of jobs removed from the store.
    pub fn remove_for_session(&self, sid: &SessionId) -> usize {
        let mut idx = self.write();
        let Some(ids) = idx.by_session.remove(sid) else {
            return 0;
        };
        let mut removed = 0usize;
        for jid in ids {
            if idx.jobs.remove(&jid).is_some() {
                removed += 1;
            }
        }
        removed
    }
}

// ── resolve_cwd ───────────────────────────────────────────────────────────────

/// Resolve an optional relative working directory against a [`Workspace`] root.
///
/// - `None` → workspace root.
/// - `Some(r)` → must be relative with no `..` (`Component::ParentDir`), then
///   joined onto `workspace.root()` and canonicalized.
///
/// Returns [`Error::WorkspaceViolation`] if:
/// - `r` is absolute or contains `..` (`Component::ParentDir`),
/// - the path does not exist (canonicalize fails),
/// - the canonical path falls outside the workspace root, or
/// - the canonical path is not a directory.
pub fn resolve_cwd(requested: Option<&str>, workspace: &Workspace) -> Result<PathBuf> {
    resolve_cwd_with_opacity(requested, workspace, false)
}

pub(crate) fn resolve_cwd_with_opacity(
    requested: Option<&str>,
    workspace: &Workspace,
    opaque_workspace: bool,
) -> Result<PathBuf> {
    let violation_path = |base: PathBuf| -> PathBuf {
        if opaque_workspace {
            PathBuf::from(requested.unwrap_or("$workspace"))
        } else {
            base
        }
    };
    let base = match requested {
        None => workspace.root().to_path_buf(),
        Some(r) => {
            let rel_path = Path::new(r);
            if rel_path.is_absolute()
                || rel_path
                    .components()
                    .any(|component| component == Component::ParentDir)
            {
                return Err(Error::WorkspaceViolation {
                    path: PathBuf::from(r),
                });
            }
            workspace.root().join(rel_path)
        }
    };
    let Ok(canonical) = std::fs::canonicalize(&base) else {
        return Err(Error::WorkspaceViolation {
            path: violation_path(base),
        });
    };
    #[cfg(target_os = "windows")]
    let canonical = axp_sandbox::windows::process::strip_verbatim_drive_prefix(&canonical);
    if !workspace.contains(&canonical) || !canonical.is_dir() {
        return Err(Error::WorkspaceViolation {
            path: violation_path(base),
        });
    }
    Ok(canonical)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::super::log::InMemoryJobReplayLog;
    use super::*;
    use axp_proto::JobPayload;

    fn make_workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        (dir, ws)
    }

    fn make_job(id: &str, session: &str, ws: &Workspace) -> Job {
        Job::new(
            JobId(id.to_owned()),
            SessionId(session.to_owned()),
            JobPayload::Command {
                command: "echo hi".into(),
            },
            ws.root().to_path_buf(),
            Box::new(InMemoryJobReplayLog::new()),
        )
    }

    // ── resolve_cwd ──────────────────────────────────────────────────────────

    #[test]
    fn resolve_cwd_none_returns_canonical_root() {
        let (dir, ws) = make_workspace();
        let result = resolve_cwd(None, &ws).unwrap();
        let expected = crate::workspace::canonicalize(dir.path()).unwrap();
        assert_eq!(result, expected);
    }

    #[test]
    fn resolve_cwd_existing_subdir_is_within_workspace() {
        let (dir, ws) = make_workspace();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let result = resolve_cwd(Some("sub"), &ws).unwrap();
        assert!(ws.contains(&result));
    }

    #[test]
    fn resolve_cwd_nonexistent_subdir_returns_violation() {
        let (_dir, ws) = make_workspace();
        let result = resolve_cwd(Some("nonexistent"), &ws);
        assert!(
            matches!(result, Err(Error::WorkspaceViolation { .. })),
            "expected WorkspaceViolation, got {result:?}"
        );
    }

    #[test]
    fn resolve_cwd_absolute_escape_returns_violation() {
        let (_dir, ws) = make_workspace();
        // Joining an absolute path replaces the base entirely via std::path::Path::join.
        let result = resolve_cwd(Some("/etc"), &ws);
        assert!(
            matches!(result, Err(Error::WorkspaceViolation { .. })),
            "expected WorkspaceViolation for /etc escape, got {result:?}"
        );
    }

    #[test]
    fn resolve_cwd_parent_dir_returns_violation() {
        let (dir, ws) = make_workspace();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for invalid in ["..", "sub/..", "sub/../../etc"] {
            let result = resolve_cwd(Some(invalid), &ws);
            assert!(
                matches!(result, Err(Error::WorkspaceViolation { ref path }) if path == Path::new(invalid)),
                "expected WorkspaceViolation({invalid}) for `..`, got {result:?}"
            );
        }
    }

    #[test]
    fn resolve_cwd_regular_file_returns_violation() {
        let (dir, ws) = make_workspace();
        std::fs::write(dir.path().join("file.txt"), "data").unwrap();
        let result = resolve_cwd(Some("file.txt"), &ws);
        assert!(
            matches!(result, Err(Error::WorkspaceViolation { .. })),
            "expected WorkspaceViolation for regular file, got {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_cwd_symlink_outside_workspace_does_not_leak_target() {
        let (dir, ws) = make_workspace();
        let outside = tempfile::tempdir().expect("outside tempdir");
        let outside_canon = std::fs::canonicalize(outside.path()).unwrap();
        let link = dir.path().join("escape");
        std::os::unix::fs::symlink(&outside_canon, &link).unwrap();

        let err = resolve_cwd(Some("escape"), &ws).unwrap_err();
        match err {
            Error::WorkspaceViolation { path } => {
                assert_eq!(path, ws.root().join("escape"));
                assert_ne!(path, outside_canon);
            }
            other => panic!("expected WorkspaceViolation, got {other:?}"),
        }
    }

    #[test]
    fn resolve_cwd_opaque_workspace_hides_root_on_violation() {
        let (dir, ws) = make_workspace();
        std::fs::write(dir.path().join("file.txt"), "data").unwrap();
        let ws_root_str = ws.root().to_string_lossy().into_owned();

        let err_missing = resolve_cwd_with_opacity(Some("nonexistent"), &ws, true).unwrap_err();
        match err_missing {
            Error::WorkspaceViolation { path } => {
                assert_eq!(path, PathBuf::from("nonexistent"));
                assert!(!path.to_string_lossy().contains(&ws_root_str));
            }
            other => panic!("expected WorkspaceViolation, got {other:?}"),
        }

        let err_file = resolve_cwd_with_opacity(Some("file.txt"), &ws, true).unwrap_err();
        match err_file {
            Error::WorkspaceViolation { path } => {
                assert_eq!(path, PathBuf::from("file.txt"));
                assert!(!path.to_string_lossy().contains(&ws_root_str));
            }
            other => panic!("expected WorkspaceViolation, got {other:?}"),
        }
    }

    // ── JobStore ──────────────────────────────────────────────────────────────

    #[test]
    fn insert_and_get_returns_handle() {
        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        let job = make_job("j_1", "s_1", &ws);
        let handle = store.insert(job);
        let got = store
            .get(&JobId("j_1".into()))
            .expect("job must be present");
        assert_eq!(handle.read().unwrap().id, got.read().unwrap().id);
    }

    #[test]
    fn get_unknown_id_returns_none() {
        let store = JobStore::new();
        assert!(store.get(&JobId("j_unknown".into())).is_none());
    }

    #[test]
    fn list_for_session_groups_jobs_under_session() {
        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        store.insert(make_job("j_1", "s_1", &ws));
        store.insert(make_job("j_2", "s_1", &ws));
        store.insert(make_job("j_3", "s_2", &ws));

        let mut ids = store.list_for_session(&SessionId("s_1".into()));
        ids.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(ids, vec![JobId("j_1".into()), JobId("j_2".into())]);
    }

    #[test]
    fn list_for_session_unknown_session_returns_empty() {
        let store = JobStore::new();
        let ids = store.list_for_session(&SessionId("s_unknown".into()));
        assert!(ids.is_empty());
    }

    #[test]
    fn remove_returns_handle_and_subsequent_get_is_none() {
        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        store.insert(make_job("j_1", "s_1", &ws));

        let removed = store.remove(&JobId("j_1".into()));
        assert!(removed.is_some());
        assert!(store.get(&JobId("j_1".into())).is_none());
    }

    #[test]
    fn remove_updates_session_index() {
        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        store.insert(make_job("j_1", "s_1", &ws));
        store.insert(make_job("j_2", "s_1", &ws));

        store.remove(&JobId("j_1".into()));
        let ids = store.list_for_session(&SessionId("s_1".into()));
        assert!(!ids.contains(&JobId("j_1".into())));
        assert!(ids.contains(&JobId("j_2".into())));
    }

    #[test]
    fn remove_deletes_empty_session_index_entry() {
        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        let sid = SessionId("s_empty".into());
        store.insert(make_job("j_1", "s_empty", &ws));

        store.remove(&JobId("j_1".into()));
        assert!(!store.read().by_session.contains_key(&sid));
    }

    #[test]
    fn evict_terminal_for_session_evicts_oldest_and_preserves_running() {
        use std::time::{Duration, UNIX_EPOCH};

        let (_dir, ws) = make_workspace();
        let store = JobStore::new();
        let sid = SessionId("s_evict".into());

        let mut running = make_job("j_run", "s_evict", &ws);
        running.status = JobStatus::Running;
        running.created_at = UNIX_EPOCH + Duration::from_secs(1);
        store.insert(running);

        let mut j1 = make_job("j_1", "s_evict", &ws);
        j1.status = JobStatus::Exited { code: 0 };
        j1.created_at = UNIX_EPOCH + Duration::from_secs(10);
        j1.finished_at = Some(UNIX_EPOCH + Duration::from_secs(11));
        store.insert(j1);

        let mut j2 = make_job("j_2", "s_evict", &ws);
        j2.status = JobStatus::Killed;
        j2.created_at = UNIX_EPOCH + Duration::from_secs(20);
        j2.finished_at = Some(UNIX_EPOCH + Duration::from_secs(21));
        store.insert(j2);

        let mut j3 = make_job("j_3", "s_evict", &ws);
        j3.status = JobStatus::Failed {
            reason: "boom".into(),
            detail: None,
        };
        j3.created_at = UNIX_EPOCH + Duration::from_secs(30);
        j3.finished_at = Some(UNIX_EPOCH + Duration::from_secs(31));
        store.insert(j3);

        let evicted = store.evict_terminal_for_session(&sid, 2);
        assert_eq!(evicted, 2);

        assert!(store.get(&JobId("j_run".into())).is_some());
        assert!(store.get(&JobId("j_1".into())).is_none());
        assert!(store.get(&JobId("j_2".into())).is_none());
        assert!(store.get(&JobId("j_3".into())).is_some());

        let remaining = store.list_for_session(&sid);
        assert_eq!(remaining.len(), 2);

        let evicted_rest = store.evict_terminal_for_session(&sid, 0);
        assert_eq!(evicted_rest, 1);
        assert!(store.get(&JobId("j_run".into())).is_some());
        assert!(store.get(&JobId("j_3".into())).is_none());
    }

    #[test]
    fn remove_for_session_clears_all_session_jobs_and_leaves_others_intact() {
        let store = JobStore::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");
        store.insert(make_job("j_a1", "s_a", &ws));
        store.insert(make_job("j_a2", "s_a", &ws));
        store.insert(make_job("j_b1", "s_b", &ws));

        assert_eq!(store.remove_for_session(&SessionId("s_a".into())), 2);
        assert_eq!(store.remove_for_session(&SessionId("s_a".into())), 0);
        assert!(store.get(&JobId("j_a1".into())).is_none());
        assert!(store.get(&JobId("j_a2".into())).is_none());
        assert!(store.get(&JobId("j_b1".into())).is_some());
    }

    #[test]
    fn release_output_clears_payload_net_grants_and_caps_result_frame() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::new(dir.path()).expect("workspace");

        // Command job with oversized Result frame (> 64 KiB).
        let mut job = make_job("j_rel_big", "s_rel", &ws);
        job.payload = JobPayload::Command {
            command: "x".repeat(128 * 1024),
        };
        job.net_grants = Some(vec!["example.com:443".into()]);
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Result {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            value: serde_json::json!({ "blob": "a".repeat(MAX_RELEASED_RESULT_BYTES + 1) }),
            revision: None,
            undo_token: None,
        });
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Artifact {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            artifact_id: "a".repeat(64),
            media_type: "text/plain".into(),
            byte_len: 12,
            inline_base64: None,
        });
        job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Terminal {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            status: axp_proto::JobStatusProto::Exited { code: 0 },
        });

        let kept = job.release_output();
        assert_eq!(
            job.payload,
            JobPayload::Command {
                command: String::new()
            }
        );
        assert!(job.net_grants.is_none());
        assert!(job.released);
        assert_eq!(kept.len(), 2);
        assert!(matches!(kept[0], JobEventFrame::Artifact { .. }));
        assert!(matches!(kept[1], JobEventFrame::Terminal { .. }));

        // Capability job with small Result frame keeps the result while clearing payload.
        let mut cap_job = make_job("j_rel_small", "s_rel", &ws);
        cap_job.payload = JobPayload::Capability {
            name: "read_file".into(),
            params: serde_json::json!({ "data": "y".repeat(4096) }),
        };
        cap_job.net_grants = Some(vec!["api.example.com:443".into()]);
        cap_job.push_structured_event(|job_id, seq, ts_millis| JobEventFrame::Result {
            job_id: job_id.clone(),
            seq,
            ts_millis,
            value: serde_json::json!({ "ok": true }),
            revision: None,
            undo_token: None,
        });
        let kept_small = cap_job.release_output();
        assert_eq!(
            cap_job.payload,
            JobPayload::Capability {
                name: String::new(),
                params: serde_json::Value::Null,
            }
        );
        assert!(cap_job.net_grants.is_none());
        assert_eq!(kept_small.len(), 1);
        assert!(matches!(kept_small[0], JobEventFrame::Result { .. }));
    }

    #[test]
    fn json_value_exceeds_bytes_short_circuits_at_limit() {
        let small = serde_json::json!({"a": 1});
        assert!(!json_value_exceeds_bytes(&small, 64));
        assert!(json_value_exceeds_bytes(&small, 4));
        let exact = serde_json::to_vec(&small).expect("serialize");
        assert!(!json_value_exceeds_bytes(&small, exact.len()));
        assert!(json_value_exceeds_bytes(&small, exact.len() - 1));
    }
}
