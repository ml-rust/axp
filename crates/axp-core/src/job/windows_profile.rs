//! Windows AppContainer profiles owned by the job engine (RFC 0007 §§2, 5).
//!
//! A session owns one profile for its fs set. A job whose fs set differs gets
//! its own profile. Every holder of a [`SharedProfile`] keeps it alive, so the
//! teardown runs after the last tree that uses it has ended.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axp_sandbox::windows::acl::{
    GrantAccess, GrantSpec, ReservedPathsConfig, WindowsProfileHandle,
};
use axp_sandbox::windows::journal::AclJournal;
use axp_sandbox::windows::process::WindowsAppContainerLaunch;
use axp_sandbox::windows::{GrantPartialCounts, WindowsSandboxError};
use tokio::sync::watch;

use axp_proto::SessionId;

use crate::{Error, Result};

/// The fs set a profile grants, compared without case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FsKey {
    read: BTreeSet<String>,
    write: BTreeSet<String>,
}

impl FsKey {
    pub(crate) fn new(read: &[PathBuf], write: &[PathBuf]) -> Self {
        let norm = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|p| p.to_string_lossy().to_lowercase())
                .collect::<BTreeSet<_>>()
        };
        Self {
            read: norm(read),
            write: norm(write),
        }
    }
}

/// One AppContainer profile shared by every tree that uses it.
pub(crate) struct SharedProfile {
    handle: Mutex<Option<WindowsProfileHandle>>,
    pub(crate) launch: WindowsAppContainerLaunch,
    pub(crate) temp_dir: String,
    pub(crate) partial_counts: Vec<GrantPartialCounts>,
    pub(crate) grants: Vec<GrantSpec>,
    pub(crate) fs_key: FsKey,
    /// Keeps the parent session profile, and its ephemeral workspace, alive.
    _parent: Option<Arc<SharedProfile>>,
}

impl std::fmt::Debug for SharedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedProfile")
            .field("temp_dir", &self.temp_dir)
            .finish_non_exhaustive()
    }
}

impl SharedProfile {
    /// Run the teardown on a blocking thread when this is the last holder.
    ///
    /// Another holder keeps the profile alive, and its own release finishes the
    /// teardown. A teardown error stays in the journal for the next sweep.
    pub(crate) async fn release(self: Arc<Self>) {
        let Some(mut inner) = Arc::into_inner(self) else {
            return;
        };
        let handle = inner.take_handle();
        if let Some(mut handle) = handle {
            let joined = tokio::task::spawn_blocking(move || {
                let res = handle.teardown();
                (handle, res)
            })
            .await;
            match joined {
                Ok((_handle, Ok(()))) => {}
                Ok((_handle, Err(err))) => axp_sandbox::windows::log_line(&format!(
                    "profile teardown error, the next sweep retries it: {err}"
                )),
                Err(err) => {
                    axp_sandbox::windows::log_line(&format!("profile teardown task error: {err}"))
                }
            }
        }
    }

    fn take_handle(&mut self) -> Option<WindowsProfileHandle> {
        self.handle
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }
}

impl Drop for SharedProfile {
    fn drop(&mut self) {
        // A holder that is not `release`d (an early return) lands here. The
        // teardown blocks, so it runs on its own thread.
        if let Some(handle) = self.take_handle() {
            let spawned = std::thread::Builder::new()
                .name("axp-profile-teardown".to_owned())
                .spawn(move || drop(handle));
            if let Err(err) = spawned {
                axp_sandbox::windows::log_line(&format!(
                    "cannot start the profile teardown thread: {err}"
                ));
            }
        }
    }
}

/// Sends the cancel signal when the future that owns it drops.
struct CancelOnDrop(watch::Sender<bool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

static JOURNAL: OnceLock<Mutex<Option<Arc<AclJournal>>>> = OnceLock::new();

/// The one ACL journal handle of this runtime.
pub(crate) fn shared_journal() -> Result<Arc<AclJournal>> {
    let cell = JOURNAL.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(journal) = guard.as_ref() {
        return Ok(Arc::clone(journal));
    }
    let (_axp_root, journal_dir, state_root) = axp_sandbox::windows::journal::default_axp_dirs()
        .map_err(|e| super::engine::map_windows_sandbox_error("fs.read", e))?;
    let journal = Arc::new(
        AclJournal::open(journal_dir, state_root)
            .map_err(|e| super::engine::map_windows_sandbox_error("fs.read", e))?,
    );
    *guard = Some(Arc::clone(&journal));
    Ok(journal)
}

fn grant_label(err: &WindowsSandboxError, grants: &[GrantSpec]) -> &'static str {
    let path = match err {
        WindowsSandboxError::GrantUnenforced { path, .. } => path.as_deref(),
        WindowsSandboxError::PathReserved { path } => Some(path.as_path()),
        _ => None,
    };
    if let Some(path) = path {
        let hit = |g: &GrantSpec| path.starts_with(&g.path) || g.path.starts_with(path);
        if grants
            .iter()
            .any(|g| g.access == GrantAccess::Write && hit(g))
        {
            return "fs.write";
        }
        if grants
            .iter()
            .any(|g| g.access == GrantAccess::Read && hit(g))
        {
            return "fs.read";
        }
    }
    if grants.iter().any(|g| g.access == GrantAccess::Write)
        && !grants.iter().any(|g| g.access == GrantAccess::Read)
    {
        "fs.write"
    } else {
        "fs.read"
    }
}

/// Create a profile for `read` and `write`, off the async threads.
///
/// Dropping the returned future cancels the ACL walk.
pub(crate) async fn create_profile(
    read: &[PathBuf],
    write: &[PathBuf],
    session_id: &str,
    job_id: Option<&str>,
    ephemeral_workspace: Option<PathBuf>,
    parent: Option<Arc<SharedProfile>>,
    lpac: bool,
) -> Result<Arc<SharedProfile>> {
    let journal = shared_journal()?;
    let host = crate::windows_host::windows_host_config();
    let (_axp_root, journal_dir, state_root) = axp_sandbox::windows::journal::default_axp_dirs()
        .map_err(|e| super::engine::map_windows_sandbox_error("fs.read", e))?;
    let mut grants = Vec::new();
    for p in read {
        grants.push(GrantSpec {
            path: p.clone(),
            access: GrantAccess::Read,
        });
    }
    for p in write {
        grants.push(GrantSpec {
            path: p.clone(),
            access: GrantAccess::Write,
        });
    }
    let reserved = ReservedPathsConfig {
        state_root,
        journal_dir,
        extra_dirs: host.reserved_extra_dirs.clone(),
        skip_reserved_checks: false,
    };

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let _cancel_guard = CancelOnDrop(cancel_tx);
    let session = session_id.to_owned();
    let job = job_id.map(str::to_owned);
    let grants_for_task = grants.clone();
    let host_id = host.host_id.clone();
    let max_walk = host.max_grant_walk_objects;
    let durable = host.durable_host;
    let created = tokio::task::spawn_blocking(move || {
        WindowsProfileHandle::create_and_apply(
            journal,
            &host_id,
            &session,
            job.as_deref(),
            durable && job.is_none(),
            ephemeral_workspace,
            &grants_for_task,
            &reserved,
            max_walk,
            Some(&cancel_rx),
        )
    })
    .await
    .map_err(|e| Error::JobSpawn {
        reason: format!("profile creation task error: {e}"),
    })?;
    let handle = created.map_err(|e| {
        let label = grant_label(&e, &grants);
        super::engine::map_windows_sandbox_error(label, e)
    })?;

    let launch = WindowsAppContainerLaunch::from_profile(handle.profile(), lpac);
    let temp_dir = handle.temp_dir().to_string_lossy().into_owned();
    let partial_counts = handle.partial_counts().to_vec();
    Ok(Arc::new(SharedProfile {
        launch,
        temp_dir,
        partial_counts,
        fs_key: FsKey::new(read, write),
        grants,
        handle: Mutex::new(Some(handle)),
        _parent: parent,
    }))
}

/// Per-session scratch directory of a `dev-none` session (RFC 0007 §3).
pub(crate) struct DevNoneTmp {
    dir: PathBuf,
}

impl DevNoneTmp {
    /// Create `tmp\<owner_pid>-<owner_start_time>-<session_id>` under the state root.
    pub(crate) fn create(session_id: &SessionId) -> Result<Self> {
        let (_axp_root, _journal_dir, state_root) =
            axp_sandbox::windows::journal::default_axp_dirs()
                .map_err(|e| super::engine::map_windows_sandbox_error("proc.spawn", e))?;
        let (pid, start) = axp_sandbox::windows::journal::current_process_identity()
            .map_err(|e| super::engine::map_windows_sandbox_error("proc.spawn", e))?;
        let dir = state_root
            .join("tmp")
            .join(format!("{pid}-{start}-{}", session_id.as_str()));
        std::fs::create_dir_all(&dir).map_err(|e| Error::JobSpawn {
            reason: format!(
                "cannot create session temp directory `{}`: {e}",
                dir.display()
            ),
        })?;
        axp_sandbox::windows::journal::ensure_protected_owner_system_dacl(&dir, true)
            .map_err(|e| super::engine::map_windows_sandbox_error("proc.spawn", e))?;
        Ok(Self { dir })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for DevNoneTmp {
    fn drop(&mut self) {
        if let Err(err) = axp_sandbox::windows::profile::delete_tree_safe(&self.dir) {
            axp_sandbox::windows::log_line(&format!(
                "cannot remove session temp directory `{}`: {err}",
                self.dir.display()
            ));
        }
    }
}

/// What a session holds for its sandbox.
#[derive(Default)]
pub(crate) struct SessionSandbox {
    pub(crate) profile: Option<Arc<SharedProfile>>,
    pub(crate) tmp: Option<Arc<DevNoneTmp>>,
}

/// Sessions with a sandbox, keyed by session id.
pub(crate) type SessionSandboxes = Arc<Mutex<HashMap<SessionId, SessionSandbox>>>;
