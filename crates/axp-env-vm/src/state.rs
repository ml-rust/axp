//! Per-environment state directories, host-managed id locks, monotonic generation
//! counters, and startup sweep coordination (RFC 0008 §§5, 9).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use axp_core::{Error, Result};
use axp_env_agent::protocol::hex_encode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sys::{
    FileLock, LockMode, clear_immutable_and_remove, set_owner_only_dir, set_owner_only_file,
    sync_file_stable,
};

/// Ownership kind persisted in `<env_dir>/owner.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvOwnerKind {
    Session,
    Host,
}

/// Ownership metadata written into `<state_root>/envs/<token>/owner.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvOwnerRecord {
    pub host_id: String,
    pub environment_id: String,
    pub generation: u64,
    pub owner: EnvOwnerKind,
}

/// Active locked per-environment state directory (`<state_root>/envs/<token>`).
#[derive(Debug)]
pub struct EnvStateDir {
    path: PathBuf,
    lock: Option<FileLock>,
    record: EnvOwnerRecord,
}

impl EnvStateDir {
    /// Path to this per-environment state directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Recorded ownership metadata for this directory.
    pub fn record(&self) -> &EnvOwnerRecord {
        &self.record
    }

    /// Remove all contents (clearing immutable flags), release the `lock` handle,
    /// remove `lock`, and remove the directory itself.
    pub fn remove(mut self) -> Result<()> {
        let lock = self.lock.take();
        remove_env_dir_with_lock(&self.path, lock).map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to remove environment state directory `{}`: {e}",
                self.path.display()
            ),
        })
    }
}

/// Summary produced by [`VmStateManager::sweep_stale_dirs`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub removed_envs: Vec<EnvOwnerRecord>,
    pub removed_corrupt: usize,
    pub skipped_locked: usize,
    pub skipped_other_host: usize,
    pub kept_failed: Vec<(PathBuf, String)>,
}

/// Manages `<state_root>/{envs,host-managed,sweep.lock,generations.json}`.
#[derive(Debug, Clone)]
pub struct VmStateManager {
    state_root: PathBuf,
}

impl VmStateManager {
    /// Open or initialize state coordination directories under `state_root`.
    pub fn open(state_root: impl AsRef<Path>) -> Result<Self> {
        let state_root = state_root.as_ref().to_path_buf();
        let mgr = Self { state_root };
        for dir in [
            mgr.state_root.as_path(),
            mgr.envs_dir().as_path(),
            mgr.host_managed_dir().as_path(),
        ] {
            std::fs::create_dir_all(dir).map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to create state directory `{}`: {e}", dir.display()),
            })?;
            set_owner_only_dir(dir).map_err(|e| Error::ExecutionFailed {
                reason: format!(
                    "failed to set owner-only permissions on `{}`: {e}",
                    dir.display()
                ),
            })?;
        }
        Ok(mgr)
    }

    /// Return the state root path.
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Return `<state_root>/envs`.
    pub fn envs_dir(&self) -> PathBuf {
        self.state_root.join("envs")
    }

    /// Return `<state_root>/host-managed`.
    pub fn host_managed_dir(&self) -> PathBuf {
        self.state_root.join("host-managed")
    }

    /// Return `<state_root>/sweep.lock`.
    pub fn sweep_lock_path(&self) -> PathBuf {
        self.state_root.join("sweep.lock")
    }

    /// Return `<state_root>/generations.json`.
    pub fn generations_path(&self) -> PathBuf {
        self.state_root.join("generations.json")
    }

    /// Compute the safe host-managed lock path `<state_root>/host-managed/<sha256(id)>.lock`.
    ///
    /// Hashing keeps Windows reserved device names (`con`, `nul`, etc.) out of filenames.
    pub fn host_managed_lock_path(&self, environment_id: &str) -> PathBuf {
        let hash = hex_encode(&Sha256::digest(environment_id.as_bytes()));
        self.host_managed_dir().join(format!("{hash}.lock"))
    }

    /// Create and lock a fresh per-environment state directory while holding `sweep.lock` shared
    /// (RFC 0008 §5).
    pub fn create_env_dir(&self, record: &EnvOwnerRecord) -> Result<EnvStateDir> {
        let sweep_lock = FileLock::lock_blocking(&self.sweep_lock_path(), LockMode::Shared)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to acquire shared sweep.lock: {e}"),
            })?;

        let mut env_dir = None;
        for _ in 0..8 {
            let candidate = self.envs_dir().join(random_token_16());
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    env_dir = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    drop(sweep_lock);
                    return Err(Error::ExecutionFailed {
                        reason: format!(
                            "failed to create env state directory `{}`: {e}",
                            candidate.display()
                        ),
                    });
                }
            }
        }
        let dir = env_dir.ok_or_else(|| Error::ExecutionFailed {
            reason: "failed to allocate unique random env directory token".to_owned(),
        })?;

        let init_res = (|| -> io::Result<FileLock> {
            set_owner_only_dir(&dir)?;
            let lock = FileLock::try_lock(&dir.join("lock"), LockMode::Exclusive)?;
            let owner_path = dir.join("owner.json");
            let mut owner_file = open_owner_only_rw(&owner_path, true)?;
            let bytes = serde_json::to_vec_pretty(record)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            owner_file.write_all(&bytes)?;
            sync_file_stable(&owner_file)?;
            Ok(lock)
        })();

        drop(sweep_lock);

        match init_res {
            Ok(lock) => Ok(EnvStateDir {
                path: dir,
                lock: Some(lock),
                record: record.clone(),
            }),
            Err(e) => {
                let _ = remove_env_dir_with_lock(&dir, None);
                Err(Error::ExecutionFailed {
                    reason: format!(
                        "failed to initialize env state directory `{}`: {e}",
                        dir.display()
                    ),
                })
            }
        }
    }

    /// Acquire the non-blocking exclusive lock for a host-managed `environment_id`.
    ///
    /// Fails with `"lock"` in the error message when another runtime holds it.
    pub fn acquire_host_managed_lock(&self, environment_id: &str) -> Result<FileLock> {
        let lock_path = self.host_managed_lock_path(environment_id);
        FileLock::try_lock(&lock_path, LockMode::Exclusive).map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to acquire host-managed lock `{}` for `{environment_id}`: {e}",
                lock_path.display()
            ),
        })
    }

    /// Allocate the next monotonic generation counter for `environment_id` (starting at `1`),
    /// flushing `generations.json` to stable storage before releasing the lock (RFC 0008 §5).
    pub fn next_generation(&self, environment_id: &str) -> Result<u64> {
        self.next_generation_at_least(environment_id, 1)
    }

    /// Allocate the next monotonic generation counter for `env_id` that is at least `min_gen`,
    /// flushing `generations.json` to stable storage before releasing the lock (RFC 0008 §5).
    pub fn next_generation_at_least(&self, env_id: &str, min_gen: u64) -> Result<u64> {
        let path = self.generations_path();
        let file = open_owner_only_rw(&path, false).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to open `{}`: {e}", path.display()),
        })?;
        let mut lock =
            FileLock::lock_file(file, LockMode::Exclusive).map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to lock `{}`: {e}", path.display()),
            })?;

        let mut raw = String::new();
        lock.file_mut()
            .read_to_string(&mut raw)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to read `{}`: {e}", path.display()),
            })?;

        let mut map: BTreeMap<String, u64> = if raw.trim().is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_str(&raw).map_err(|e| Error::ExecutionFailed {
                reason: format!("corrupt generations file `{}`: {e}", path.display()),
            })?
        };

        let prev = map.get(env_id).copied().unwrap_or(0);
        let next = prev.saturating_add(1).max(min_gen);
        map.insert(env_id.to_owned(), next);

        let updated = serde_json::to_vec_pretty(&map).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to serialize generations map: {e}"),
        })?;

        {
            let f = lock.file_mut();
            f.seek(SeekFrom::Start(0))
                .and_then(|_| f.set_len(0))
                .and_then(|_| f.write_all(&updated))
                .and_then(|_| sync_file_stable(f))
                .map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed to persist `{}`: {e}", path.display()),
                })?;
        }
        drop(lock);
        Ok(next)
    }

    /// Sweep stale per-environment directories while holding `sweep.lock` exclusively (RFC 0008 §§5, 9).
    ///
    /// - Locked directories (held by another live runtime) are left untouched.
    /// - Directories for `host_id` invoke `on_env(&record)`. If `on_env` fails, the directory,
    ///   its grant records, and `lock` are kept for retry; if `on_env` succeeds, the directory
    ///   is deleted (clearing immutable flags first).
    pub fn sweep_stale_dirs(
        &self,
        host_id: &str,
        mut on_env: impl FnMut(&EnvOwnerRecord) -> Result<()>,
    ) -> Result<SweepReport> {
        let sweep_lock = FileLock::lock_blocking(&self.sweep_lock_path(), LockMode::Exclusive)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to acquire exclusive sweep.lock: {e}"),
            })?;

        let mut report = SweepReport::default();
        let entries = std::fs::read_dir(self.envs_dir()).map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to read envs dir `{}`: {e}",
                self.envs_dir().display()
            ),
        })?;

        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let lock_path = dir.join("lock");
            let lock = match FileLock::try_lock(&lock_path, LockMode::Exclusive) {
                Ok(l) => l,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    report.skipped_locked += 1;
                    continue;
                }
                Err(e) => {
                    report.kept_failed.push((dir, e.to_string()));
                    continue;
                }
            };

            let owner_path = dir.join("owner.json");
            let owner_record = std::fs::read(&owner_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<EnvOwnerRecord>(&bytes).ok());

            match owner_record {
                None => {
                    // Missing or unreadable `owner.json` while holding exclusive lock -> remove.
                    if remove_env_dir_with_lock(&dir, Some(lock)).is_ok() {
                        report.removed_corrupt += 1;
                    }
                }
                Some(rec) if rec.host_id != host_id => {
                    report.skipped_other_host += 1;
                    drop(lock);
                }
                Some(rec) => {
                    if let Err(err) = on_env(&rec) {
                        report.kept_failed.push((dir, err.to_string()));
                        drop(lock);
                    } else if let Err(err) = remove_env_dir_with_lock(&dir, Some(lock)) {
                        report.kept_failed.push((dir, err.to_string()));
                    } else {
                        report.removed_envs.push(rec);
                    }
                }
            }
        }

        drop(sweep_lock);
        Ok(report)
    }

    /// List host-managed environment records for `host_id` whose `lock` file is currently
    /// held by another live runtime (`WouldBlock` on non-blocking exclusive lock).
    pub fn list_locked_host_managed(&self, host_id: &str) -> Vec<EnvOwnerRecord> {
        let Ok(entries) = std::fs::read_dir(self.envs_dir()) else {
            return Vec::new();
        };
        let mut locked = Vec::new();
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let lock_path = dir.join("lock");
            match FileLock::try_lock(&lock_path, LockMode::Exclusive) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let owner_path = dir.join("owner.json");
                    if let Some(rec) = std::fs::read(&owner_path)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<EnvOwnerRecord>(&bytes).ok())
                        && rec.host_id == host_id
                        && rec.owner == EnvOwnerKind::Host
                    {
                        locked.push(rec);
                    }
                }
                _ => {}
            }
        }
        locked
    }

    /// Attempt a non-blocking exclusive lock on `host-managed/<sha256(id)>.lock`.
    pub fn try_lock_host_managed(&self, environment_id: &str) -> io::Result<FileLock> {
        let lock_path = self.host_managed_lock_path(environment_id);
        FileLock::try_lock(&lock_path, LockMode::Exclusive)
    }
}

fn open_owner_only_rw(path: &Path, truncate: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    if truncate {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    set_owner_only_file(path)?;
    Ok(f)
}

fn remove_env_dir_with_lock(dir: &Path, lock: Option<FileLock>) -> io::Result<()> {
    let lock_path = dir.join("lock");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p == lock_path {
                continue;
            }
            if p.is_dir() {
                remove_dir_recursive_clearing_immutable(&p)?;
            } else {
                match clear_immutable_and_remove(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }

    // Close lock handle before removing `lock` and the directory (required on Windows).
    drop(lock);
    match std::fs::remove_file(&lock_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

fn remove_dir_recursive_clearing_immutable(dir: &Path) -> io::Result<()> {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                remove_dir_recursive_clearing_immutable(&p)?;
            } else {
                match clear_immutable_and_remove(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
    std::fs::remove_dir(dir)
}

fn random_token_16() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::getrandom(&mut buf);
    hex_encode(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::set_read_only_immutable;
    use tempfile::tempdir;

    #[test]
    fn host_managed_lock_handles_windows_reserved_names_and_exclusivity() {
        let dir = tempdir().unwrap();
        let mgr = VmStateManager::open(dir.path()).unwrap();

        let lock_path = mgr.host_managed_lock_path("con");
        let file_name = lock_path.file_name().unwrap().to_str().unwrap();
        assert_ne!(file_name, "con.lock");
        assert!(file_name.ends_with(".lock"));
        assert_eq!(file_name.len(), 64 + 5);

        let guard = mgr.acquire_host_managed_lock("con").unwrap();
        let err = mgr.acquire_host_managed_lock("con").unwrap_err();
        assert!(err.to_string().to_ascii_lowercase().contains("lock"));
        drop(guard);

        let guard2 = mgr.acquire_host_managed_lock("con").unwrap();
        drop(guard2);
    }

    #[test]
    fn generation_counter_starts_at_one_and_is_strictly_monotonic() {
        let dir = tempdir().unwrap();
        let mgr = VmStateManager::open(dir.path()).unwrap();

        assert_eq!(mgr.next_generation("dev-vm").unwrap(), 1);
        assert_eq!(mgr.next_generation("dev-vm").unwrap(), 2);
        assert_eq!(mgr.next_generation("dev-vm").unwrap(), 3);
        assert_eq!(mgr.next_generation("other-vm").unwrap(), 1);
        assert_eq!(mgr.next_generation("dev-vm").unwrap(), 4);
    }

    #[test]
    fn sweep_skips_locked_dirs_and_keeps_dirs_when_on_env_fails() {
        let dir = tempdir().unwrap();
        let mgr = VmStateManager::open(dir.path()).unwrap();

        let rec_active = EnvOwnerRecord {
            host_id: "host-a".to_owned(),
            environment_id: "env_active".to_owned(),
            generation: 1,
            owner: EnvOwnerKind::Session,
        };
        let active_dir = mgr.create_env_dir(&rec_active).unwrap();

        let rec_stale_ok = EnvOwnerRecord {
            host_id: "host-a".to_owned(),
            environment_id: "env_stale_ok".to_owned(),
            generation: 1,
            owner: EnvOwnerKind::Session,
        };
        let stale_ok = mgr.create_env_dir(&rec_stale_ok).unwrap();
        let clone_path = stale_ok.path().join("rootfs.clone");
        std::fs::write(&clone_path, b"clone").unwrap();
        set_read_only_immutable(&clone_path).unwrap();
        let stale_ok_path = stale_ok.path().to_path_buf();
        drop(stale_ok);

        let rec_stale_fail = EnvOwnerRecord {
            host_id: "host-a".to_owned(),
            environment_id: "env_stale_fail".to_owned(),
            generation: 2,
            owner: EnvOwnerKind::Host,
        };
        let stale_fail = mgr.create_env_dir(&rec_stale_fail).unwrap();
        let stale_fail_path = stale_fail.path().to_path_buf();
        drop(stale_fail);

        let rec_other_host = EnvOwnerRecord {
            host_id: "host-b".to_owned(),
            environment_id: "env_other".to_owned(),
            generation: 1,
            owner: EnvOwnerKind::Session,
        };
        let other_dir = mgr.create_env_dir(&rec_other_host).unwrap();
        let other_path = other_dir.path().to_path_buf();
        drop(other_dir);

        // Create a corrupt dir without owner.json.
        let corrupt_dir = mgr.envs_dir().join("corrupt-dir");
        std::fs::create_dir_all(&corrupt_dir).unwrap();

        let report = mgr
            .sweep_stale_dirs("host-a", |rec| {
                if rec.environment_id == "env_stale_fail" {
                    Err(Error::ExecutionFailed {
                        reason: "compute system terminate failed".to_owned(),
                    })
                } else {
                    Ok(())
                }
            })
            .unwrap();

        assert_eq!(report.skipped_locked, 1);
        assert_eq!(report.skipped_other_host, 1);
        assert_eq!(report.removed_corrupt, 1);
        assert_eq!(report.removed_envs, vec![rec_stale_ok]);
        assert_eq!(report.kept_failed.len(), 1);

        assert!(active_dir.path().exists());
        assert!(!stale_ok_path.exists());
        assert!(stale_fail_path.exists());
        assert!(other_path.exists());
        assert!(!corrupt_dir.exists());

        // Retry sweep after transient failure resolves.
        let report2 = mgr.sweep_stale_dirs("host-a", |_rec| Ok(())).unwrap();
        assert_eq!(report2.removed_envs, vec![rec_stale_fail]);
        assert!(!stale_fail_path.exists());

        active_dir.remove().unwrap();
    }
}
