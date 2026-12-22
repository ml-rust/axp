//! The durable host state store: one `redb` database plus a log file and an
//! event file per job (RFC 0002 §5).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use axp_proto::{ChannelCloseReason, ChannelId, JobId, SessionId};
use redb::{Database, Durability, MultimapTableDefinition, ReadableTable, TableDefinition};

use super::records::{ChannelRecord, IdempotencyRecord, JobRecord, SessionRecord};
use crate::{Error, Result};

/// Version of the stored layout. Stores at versions 1 and 2 migrate atomically
/// to 3; stores with any other version are refused without modifying the database.
const SCHEMA_VERSION: u64 = 3;

const DB_FILE: &str = "axp-state.redb";
const JOBS_DIR: &str = "jobs";
const SESSIONS_DIR: &str = "sessions";
/// One spawn log per job or channel, named by its id. The leader of each
/// process group the host starts writes its identity there before `exec`.
const SPAWN_DIR: &str = "spawn";

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
const JOBS: TableDefinition<&str, &[u8]> = TableDefinition::new("jobs");
const SESSION_JOBS: MultimapTableDefinition<&str, &str> =
    MultimapTableDefinition::new("session_jobs");
/// Keyed by `<session_id>\0<idempotency_key>`.
const IDEMPOTENCY: TableDefinition<&str, &[u8]> = TableDefinition::new("idempotency");
const CHANNELS: TableDefinition<&str, &[u8]> = TableDefinition::new("channels");
const SESSION_CHANNELS: MultimapTableDefinition<&str, &str> =
    MultimapTableDefinition::new("session_channels");

const META_SCHEMA: &str = "schema_version";
const META_HOST_ID: &str = "host_id";
/// How many ids of one kind the store reserves per write.
const ID_BLOCK: u64 = 1024;

/// A kind of id that stays unique across restarts of a durable host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdKind {
    /// `s_<n>`
    Session,
    /// `j_<n>`
    Job,
    /// `c_<n>`
    Channel,
    /// `l_<n>`
    Lease,
}

impl StoredState {
    /// The first id number of `kind` this boot may issue.
    pub(crate) fn id_floor(&self, kind: IdKind) -> u64 {
        self.id_floors[kind.index()]
    }
}

impl IdKind {
    const ALL: [Self; 4] = [Self::Session, Self::Job, Self::Channel, Self::Lease];

    fn index(self) -> usize {
        match self {
            Self::Session => 0,
            Self::Job => 1,
            Self::Channel => 2,
            Self::Lease => 3,
        }
    }

    fn meta_key(self) -> &'static str {
        match self {
            Self::Session => "session_id_floor",
            Self::Job => "job_id_floor",
            Self::Channel => "channel_id_floor",
            Self::Lease => "lease_id_floor",
        }
    }
}
const META_STATE_SEQ_FLOOR: &str = "state_seq_floor";

/// Everything a durable store holds, read at startup.
#[derive(Debug, Default)]
pub struct StoredState {
    /// Every stored session.
    pub sessions: Vec<SessionRecord>,
    /// Every stored job.
    pub jobs: Vec<JobRecord>,
    /// Every stored idempotency entry as `(session_id, key, record)`.
    pub idempotency: Vec<(SessionId, String, IdempotencyRecord)>,
    /// Every stored channel.
    pub channels: Vec<ChannelRecord>,
    /// Per [`IdKind`], the first id number this boot may issue: every lower
    /// number may have been issued before.
    pub(crate) id_floors: [u64; 4],
    /// The first state-event `seq` the next boot may issue.
    pub state_seq_floor: u64,
}

/// The durable host state store under one state directory.
///
/// `redb` locks the database file, so a second runtime cannot open the same
/// directory while the first holds it.
#[derive(Debug)]
pub struct DurableStore {
    dir: PathBuf,
    db: Database,
    /// Per [`IdKind`], the id numbers below this bound are reserved in the
    /// store, so a later boot never issues them again.
    reserved: [AtomicU64; 4],
    reserve_lock: Mutex<()>,
}

fn db_err(path: &Path, err: impl std::fmt::Display) -> Error {
    Error::DurableState {
        path: path.to_path_buf(),
        reason: err.to_string(),
    }
}

fn idempotency_key(session_id: &SessionId, key: &str) -> String {
    format!("{}\0{key}", session_id.as_str())
}

fn encode<T: serde::Serialize>(path: &Path, value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| db_err(path, format!("cannot encode a record: {e}")))
}

fn decode<T: serde::de::DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| db_err(path, format!("cannot decode a record: {e}")))
}

fn read_u64(path: &Path, bytes: &[u8]) -> Result<u64> {
    <[u8; 8]>::try_from(bytes)
        .map(u64::from_le_bytes)
        .map_err(|_| {
            db_err(
                path,
                format!(
                    "corrupt metadata counter length: expected 8 bytes, got {}",
                    bytes.len()
                ),
            )
        })
}

fn check_not_truncated_db(db_path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(db_path) {
        if meta.file_type().is_symlink() {
            return Err(db_err(db_path, "database path must not be a symlink"));
        }
        if meta.len() == 0 {
            return Err(db_err(db_path, "database file is truncated (0 bytes)"));
        }
    }
    Ok(())
}

fn open_redb_catching_panic<F>(db_path: &Path, f: F) -> Result<Database>
where
    F: FnOnce() -> std::result::Result<Database, redb::DatabaseError>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(db)) => Ok(db),
        Ok(Err(err @ redb::DatabaseError::DatabaseAlreadyOpen)) => Err(db_err(
            db_path,
            format!(
                "cannot acquire store lock on `{}`: another server holds it ({err})",
                db_path.display()
            ),
        )),
        Ok(Err(err)) => Err(db_err(db_path, err)),
        Err(_) => Err(db_err(db_path, "database file is corrupt")),
    }
}

/// Whether `id` is safe as a file name: ASCII letters, digits, `_` and `-`.
fn is_file_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Create `path` if needed and, on Unix, give it mode `0700`, also when it
/// existed before with a wider mode.
fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| db_err(path, format!("cannot create the directory: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            db_err(
                path,
                format!("cannot restrict the directory to its owner: {e}"),
            )
        })?;
    }
    Ok(())
}

/// Create the database file if needed and, on Unix, give it mode `0600`
/// before `redb` writes anything to it.
fn create_private_file(path: &Path) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| db_err(path, format!("cannot create the database file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            db_err(
                path,
                format!("cannot restrict the database file to its owner: {e}"),
            )
        })?;
    }
    Ok(())
}

fn migrate_schema_if_needed(
    db_path: &Path,
    txn: &redb::WriteTransaction,
    schema: Option<u64>,
) -> Result<()> {
    match schema {
        None => {
            let mut meta = txn.open_table(META).map_err(|e| db_err(db_path, e))?;
            meta.insert(META_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())
                .map_err(|e| db_err(db_path, e))?;
            Ok(())
        }
        Some(SCHEMA_VERSION) => Ok(()),
        Some(1 | 2) => {
            {
                let sessions = txn.open_table(SESSIONS).map_err(|e| db_err(db_path, e))?;
                for entry in sessions.iter().map_err(|e| db_err(db_path, e))? {
                    let (_, v) = entry.map_err(|e| db_err(db_path, e))?;
                    let _: SessionRecord = decode(db_path, v.value())?;
                }
            }
            {
                let jobs = txn.open_table(JOBS).map_err(|e| db_err(db_path, e))?;
                for entry in jobs.iter().map_err(|e| db_err(db_path, e))? {
                    let (_, v) = entry.map_err(|e| db_err(db_path, e))?;
                    let _: JobRecord = decode(db_path, v.value())?;
                }
            }
            {
                let channels = txn.open_table(CHANNELS).map_err(|e| db_err(db_path, e))?;
                for entry in channels.iter().map_err(|e| db_err(db_path, e))? {
                    let (_, v) = entry.map_err(|e| db_err(db_path, e))?;
                    let _: ChannelRecord = decode(db_path, v.value())?;
                }
            }
            {
                let idem = txn
                    .open_table(IDEMPOTENCY)
                    .map_err(|e| db_err(db_path, e))?;
                for entry in idem.iter().map_err(|e| db_err(db_path, e))? {
                    let (k, v) = entry.map_err(|e| db_err(db_path, e))?;
                    if !k.value().contains('\0') {
                        return Err(db_err(
                            db_path,
                            format!("malformed idempotency key: {:?}", k.value()),
                        ));
                    }
                    let _: IdempotencyRecord = decode(db_path, v.value())?;
                }
            }
            let mut meta = txn.open_table(META).map_err(|e| db_err(db_path, e))?;
            meta.insert(META_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())
                .map_err(|e| db_err(db_path, e))?;
            Ok(())
        }
        Some(other) => Err(db_err(
            db_path,
            format!(
                "the store has schema version {other}; this runtime reads version {SCHEMA_VERSION}"
            ),
        )),
    }
}

impl DurableStore {
    /// Open or create the store in `dir` for the host `host_id`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the directory or database cannot be
    /// opened, another runtime holds it, its schema version is unknown, or it
    /// belongs to another host id.
    pub fn open(dir: impl AsRef<Path>, host_id: &str) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        create_private_dir(&dir)?;
        create_private_dir(&dir.join(JOBS_DIR))?;
        create_private_dir(&dir.join(SESSIONS_DIR))?;
        create_private_dir(&dir.join(SPAWN_DIR))?;
        let db_path = dir.join(DB_FILE);
        check_not_truncated_db(&db_path)?;
        create_private_file(&db_path)?;
        let db = open_redb_catching_panic(&db_path, || Database::create(&db_path))?;

        let txn = db.begin_write().map_err(|e| db_err(&db_path, e))?;
        {
            let schema = {
                let meta = txn.open_table(META).map_err(|e| db_err(&db_path, e))?;
                meta.get(META_SCHEMA)
                    .map_err(|e| db_err(&db_path, e))?
                    .map(|v| read_u64(&db_path, v.value()))
                    .transpose()?
            };
            migrate_schema_if_needed(&db_path, &txn, schema)?;

            let mut meta = txn.open_table(META).map_err(|e| db_err(&db_path, e))?;
            txn.open_table(SESSIONS).map_err(|e| db_err(&db_path, e))?;
            txn.open_table(JOBS).map_err(|e| db_err(&db_path, e))?;
            txn.open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&db_path, e))?;
            txn.open_table(IDEMPOTENCY)
                .map_err(|e| db_err(&db_path, e))?;
            txn.open_table(CHANNELS).map_err(|e| db_err(&db_path, e))?;
            txn.open_multimap_table(SESSION_CHANNELS)
                .map_err(|e| db_err(&db_path, e))?;

            let stored_host = meta
                .get(META_HOST_ID)
                .map_err(|e| db_err(&db_path, e))?
                .map(|v| String::from_utf8_lossy(v.value()).into_owned());
            match stored_host {
                None => {
                    meta.insert(META_HOST_ID, host_id.as_bytes())
                        .map_err(|e| db_err(&db_path, e))?;
                }
                Some(stored) if stored == host_id => {}
                Some(stored) => {
                    return Err(db_err(
                        &db_path,
                        format!(
                            "the store belongs to host id `{stored}`, not `{host_id}`; start with host id `{stored}` or use another state directory"
                        ),
                    ));
                }
            }
        }
        txn.commit().map_err(|e| db_err(&db_path, e))?;
        Ok(Self {
            dir,
            db,
            reserved: Default::default(),
            reserve_lock: Mutex::new(()),
        })
    }

    /// Open an existing or new store for offline maintenance (such as
    /// `axp state stop`), taking the exclusive `redb` store lock without
    /// enforcing a `host_id` match.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] naming the store lock if another
    /// runtime holds the database, or if the schema version is unknown.
    pub(crate) fn open_for_maintenance(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let db_path = dir.join(DB_FILE);
        if !dir.is_dir() || !db_path.is_file() {
            return Err(db_err(
                &db_path,
                format!("state directory `{}` is not initialized", dir.display()),
            ));
        }
        check_not_truncated_db(&db_path)?;
        create_private_dir(&dir)?;
        create_private_dir(&dir.join(JOBS_DIR))?;
        create_private_dir(&dir.join(SESSIONS_DIR))?;
        create_private_dir(&dir.join(SPAWN_DIR))?;
        create_private_file(&db_path)?;
        let db = open_redb_catching_panic(&db_path, || Database::open(&db_path))?;

        let txn = db.begin_write().map_err(|e| db_err(&db_path, e))?;
        {
            let schema = {
                let meta = txn.open_table(META).map_err(|e| db_err(&db_path, e))?;
                meta.get(META_SCHEMA)
                    .map_err(|e| db_err(&db_path, e))?
                    .map(|v| read_u64(&db_path, v.value()))
                    .transpose()?
            };
            migrate_schema_if_needed(&db_path, &txn, schema)?;

            txn.open_table(SESSIONS).map_err(|e| db_err(&db_path, e))?;
            txn.open_table(JOBS).map_err(|e| db_err(&db_path, e))?;
            txn.open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&db_path, e))?;
            txn.open_table(IDEMPOTENCY)
                .map_err(|e| db_err(&db_path, e))?;
            txn.open_table(CHANNELS).map_err(|e| db_err(&db_path, e))?;
            txn.open_multimap_table(SESSION_CHANNELS)
                .map_err(|e| db_err(&db_path, e))?;
        }
        txn.commit().map_err(|e| db_err(&db_path, e))?;
        Ok(Self {
            dir,
            db,
            reserved: Default::default(),
            reserve_lock: Mutex::new(()),
        })
    }

    /// Start this boot's id numbers of `kind` at `floor`, and reserve the first
    /// block above it.
    pub(crate) fn start_ids(&self, kind: IdKind, floor: u64) -> Result<()> {
        let bound = floor.saturating_add(ID_BLOCK);
        self.write_id_bound(kind, bound)?;
        self.reserved[kind.index()].store(bound, Ordering::SeqCst);
        Ok(())
    }

    /// Check that id number `n` of `kind` is reserved before it is issued.
    /// Every `ID_BLOCK` ids, this writes a new reservation, so a restart never
    /// issues `n` again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the reservation cannot be written.
    /// The id must then not be issued.
    pub(crate) fn note_issued(&self, kind: IdKind, n: u64) -> Result<()> {
        let slot = &self.reserved[kind.index()];
        if n < slot.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _guard = self.reserve_lock.lock().unwrap_or_else(|p| p.into_inner());
        if n < slot.load(Ordering::SeqCst) {
            return Ok(());
        }
        let bound = n.saturating_add(ID_BLOCK);
        self.write_id_bound(kind, bound)?;
        slot.store(bound, Ordering::SeqCst);
        Ok(())
    }

    fn write_id_bound(&self, kind: IdKind, bound: u64) -> Result<()> {
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut meta = txn.open_table(META).map_err(|e| db_err(&path, e))?;
            raise_counter(&path, &mut meta, kind.meta_key(), bound)?;
        }
        self.commit(txn)
    }

    /// Begin a write transaction. Waiting for another writer runs as
    /// blocking I/O.
    fn begin(&self) -> Result<redb::WriteTransaction> {
        let path = self.db_path();
        super::blocking(|| self.db.begin_write().map_err(|e| db_err(&path, e)))
    }

    /// Commit a write transaction. The disk sync runs as blocking I/O.
    fn commit(&self, txn: redb::WriteTransaction) -> Result<()> {
        let path = self.db_path();
        super::blocking(|| txn.commit().map_err(|e| db_err(&path, e)))
    }

    /// The state directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join(DB_FILE)
    }

    fn job_file(&self, job_id: &JobId, ext: &str) -> Result<PathBuf> {
        if !is_file_safe_id(job_id.as_str()) {
            return Err(db_err(
                &self.dir,
                format!("job id `{}` is not a safe file name", job_id.as_str()),
            ));
        }
        Ok(self
            .dir
            .join(JOBS_DIR)
            .join(format!("{}.{ext}", job_id.as_str())))
    }

    /// The path of a job's stdout/stderr replay log.
    pub(crate) fn job_log_path(&self, job_id: &JobId) -> Result<PathBuf> {
        self.job_file(job_id, "log")
    }

    /// The path of a job's structured event file.
    pub(crate) fn job_events_path(&self, job_id: &JobId) -> Result<PathBuf> {
        self.job_file(job_id, "events")
    }

    /// The path of a session's durable audit log file.
    pub(crate) fn session_audit_path(&self, session_id: &SessionId) -> Result<PathBuf> {
        if !is_file_safe_id(session_id.as_str()) {
            return Err(db_err(
                &self.dir,
                format!(
                    "session id `{}` is not a safe file name",
                    session_id.as_str()
                ),
            ));
        }
        Ok(self
            .dir
            .join(SESSIONS_DIR)
            .join(format!("{}.audit", session_id.as_str())))
    }

    fn remove_session_audit_files(&self, ids: &[SessionId]) {
        for id in ids {
            if let Ok(path) = self.session_audit_path(id) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn spawn_log_path(&self, owner: &str) -> Result<PathBuf> {
        if !is_file_safe_id(owner) {
            return Err(db_err(
                &self.dir,
                format!("id `{owner}` is not a safe file name"),
            ));
        }
        Ok(self.dir.join(SPAWN_DIR).join(owner))
    }

    /// The spawn log of the job or channel `owner`. Install it on each command
    /// the owner starts, so a restart can kill the group after a crash.
    /// Returns `None` on a platform whose process trees end with the host.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the log cannot be opened. The
    /// process must then not start: a crash would leave it running unseen.
    #[cfg(unix)]
    pub(crate) fn spawn_log(&self, owner: &str) -> Result<Option<axp_sandbox::SpawnLog>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let path = self.spawn_log_path(owner)?;
            axp_sandbox::SpawnLog::open(&path)
                .map(Some)
                .map_err(|e| db_err(&path, format!("cannot open the spawn log: {e}")))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = owner;
            Ok(None)
        }
    }

    /// Remove the spawn logs of jobs or channels whose rows are gone. A log
    /// that names a running leader stays: without the row it is the only trace
    /// of that process, and the next start or `axp state stop` ends it.
    fn remove_spawn_logs<'a>(&self, owners: impl IntoIterator<Item = &'a str>) {
        for owner in owners {
            let Ok(path) = self.spawn_log_path(owner) else {
                continue;
            };
            if axp_sandbox::read_spawn_log(&path)
                .iter()
                .any(axp_sandbox::process_group_leader_runs)
            {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    crate::durable::log_line(&format!("cannot remove `{}`: {e}", path.display()))
                }
            }
        }
    }

    /// Kill every process group a spawn log names that still runs, then
    /// remove every spawn log. Run this once at startup, before any job or
    /// channel starts: no group of the previous host is wanted afterward.
    /// Returns how many groups were killed.
    pub(crate) fn kill_spawned_groups(&self) -> usize {
        self.kill_spawned_groups_excluding(&std::collections::HashSet::new())
    }

    /// Kill every process group a spawn log names whose owner stem is not in
    /// `alive_owners`, removing only those swept spawn logs (RFC 0009 §12).
    /// Returns how many groups were killed.
    pub fn kill_spawned_groups_excluding(
        &self,
        alive_owners: &std::collections::HashSet<String>,
    ) -> usize {
        let dir = self.dir.join(SPAWN_DIR);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return 0;
        };
        let mut killed = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| alive_owners.contains(stem))
            {
                continue;
            }
            let owner = entry.file_name().to_string_lossy().into_owned();
            for identity in axp_sandbox::read_spawn_log(&path) {
                match axp_sandbox::kill_orphaned_process_group(&identity) {
                    Ok(true) => {
                        killed += 1;
                        crate::durable::log_line(&format!(
                            "killed process group {} of `{owner}`, left running by the previous host",
                            identity.pgid
                        ));
                    }
                    Ok(false) => {}
                    Err(err) => crate::durable::log_line(&format!(
                        "cannot kill process group {} of `{owner}`: {err}",
                        identity.pgid
                    )),
                }
            }
            if let Err(e) = std::fs::remove_file(&path) {
                crate::durable::log_line(&format!("cannot remove `{}`: {e}", path.display()));
            }
        }
        killed
    }

    /// Seed a session record directly into the store for restart tests.
    #[doc(hidden)]
    pub fn insert_session_for_test(&self, record: &SessionRecord) -> Result<()> {
        self.put_session(record)
    }

    /// Store a session that just opened.
    pub(crate) fn put_session(&self, record: &SessionRecord) -> Result<()> {
        let path = self.db_path();
        let bytes = encode(&path, record)?;
        let txn = self.begin()?;
        {
            let mut sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            sessions
                .insert(record.id.as_str(), bytes.as_slice())
                .map_err(|e| db_err(&path, e))?;
        }
        self.commit(txn)
    }

    /// Overwrite a stored session, if it is still stored and not closing.
    ///
    /// With `lazy`, the commit skips the disk sync: a crash can lose it, and
    /// the next synced commit makes it durable. Activity writes use it,
    /// because a lost one only makes the stored activity older.
    pub(crate) fn update_session(&self, record: &SessionRecord, lazy: bool) -> Result<()> {
        let path = self.db_path();
        let bytes = encode(&path, record)?;
        let mut txn = self.begin()?;
        if lazy {
            txn.set_durability(Durability::Eventual);
        }
        {
            let mut sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            let stored: Option<SessionRecord> = sessions
                .get(record.id.as_str())
                .map_err(|e| db_err(&path, e))?
                .map(|v| decode(&path, v.value()))
                .transpose()?;
            if stored.is_some_and(|s| !s.ended) {
                sessions
                    .insert(record.id.as_str(), bytes.as_slice())
                    .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)
    }

    /// Mark sessions as closing in one transaction. Their jobs, channels and
    /// keys stay until [`Self::remove_sessions`], so a restart after a crash
    /// still kills what they left running. A restart never revives them.
    pub(crate) fn end_sessions(&self, ids: &[SessionId]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            for id in ids {
                let stored: Option<SessionRecord> = sessions
                    .get(id.as_str())
                    .map_err(|e| db_err(&path, e))?
                    .map(|v| decode(&path, v.value()))
                    .transpose()?;
                if let Some(mut record) = stored.filter(|r| !r.ended) {
                    record.ended = true;
                    let bytes = encode(&path, &record)?;
                    sessions
                        .insert(id.as_str(), bytes.as_slice())
                        .map_err(|e| db_err(&path, e))?;
                }
            }
        }
        self.commit(txn)
    }

    /// Remove every job, channel and idempotency row whose session is not
    /// stored, then the files of jobs that no row owns. Returns the removed
    /// job ids.
    pub(crate) fn prune_rows_without_session(&self) -> Result<Vec<JobId>> {
        let path = self.db_path();
        let mut removed_jobs = Vec::new();
        let mut removed_channels = Vec::new();
        let mut stored_sessions = std::collections::HashSet::new();
        let txn = self.begin()?;
        {
            let sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            for entry in sessions.iter().map_err(|e| db_err(&path, e))? {
                let (k, _) = entry.map_err(|e| db_err(&path, e))?;
                stored_sessions.insert(k.value().to_owned());
            }
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            let mut session_jobs = txn
                .open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&path, e))?;
            let mut orphan_jobs: Vec<(String, String)> = Vec::new();
            for entry in jobs.iter().map_err(|e| db_err(&path, e))? {
                let (k, v) = entry.map_err(|e| db_err(&path, e))?;
                let record: JobRecord = decode(&path, v.value())?;
                if !stored_sessions.contains(record.session_id.as_str()) {
                    orphan_jobs.push((k.value().to_owned(), record.session_id.0));
                }
            }
            for (job, sid) in orphan_jobs {
                jobs.remove(job.as_str()).map_err(|e| db_err(&path, e))?;
                session_jobs
                    .remove(sid.as_str(), job.as_str())
                    .map_err(|e| db_err(&path, e))?;
                removed_jobs.push(JobId(job));
            }
            let mut idem = txn.open_table(IDEMPOTENCY).map_err(|e| db_err(&path, e))?;
            let mut orphan_keys = Vec::new();
            for entry in idem.iter().map_err(|e| db_err(&path, e))? {
                let (k, _) = entry.map_err(|e| db_err(&path, e))?;
                let key = k.value();
                let sid = key.split_once('\0').map_or(key, |(sid, _)| sid);
                if !stored_sessions.contains(sid) {
                    orphan_keys.push(key.to_owned());
                }
            }
            for key in orphan_keys {
                idem.remove(key.as_str()).map_err(|e| db_err(&path, e))?;
            }
            let mut channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
            let mut session_channels = txn
                .open_multimap_table(SESSION_CHANNELS)
                .map_err(|e| db_err(&path, e))?;
            let mut orphan_channels: Vec<(String, String)> = Vec::new();
            for entry in channels.iter().map_err(|e| db_err(&path, e))? {
                let (k, v) = entry.map_err(|e| db_err(&path, e))?;
                let record: ChannelRecord = decode(&path, v.value())?;
                if !stored_sessions.contains(record.owner_session_id.as_str()) {
                    orphan_channels.push((k.value().to_owned(), record.owner_session_id.0));
                }
            }
            for (channel, sid) in orphan_channels {
                channels
                    .remove(channel.as_str())
                    .map_err(|e| db_err(&path, e))?;
                session_channels
                    .remove(sid.as_str(), channel.as_str())
                    .map_err(|e| db_err(&path, e))?;
                removed_channels.push(channel);
            }
        }
        self.commit(txn)?;
        self.remove_job_files(&removed_jobs);
        self.remove_spawn_logs(removed_channels.iter().map(String::as_str));
        if let Ok(entries) = std::fs::read_dir(self.dir.join(SESSIONS_DIR)) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                if let Some(name) = file_name.to_str()
                    && let Some(sid) = name.strip_suffix(".audit")
                    && !stored_sessions.contains(sid)
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(removed_jobs)
    }

    /// Remove sessions with their jobs and idempotency entries in one
    /// transaction, then remove the jobs' files. A removed session never
    /// returns at restart.
    pub(crate) fn remove_sessions(&self, ids: &[SessionId]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let path = self.db_path();
        let mut removed_jobs = Vec::new();
        let mut removed_channels = Vec::new();
        let txn = self.begin()?;
        {
            let mut sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            let mut session_jobs = txn
                .open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&path, e))?;
            let mut idem = txn.open_table(IDEMPOTENCY).map_err(|e| db_err(&path, e))?;
            let mut channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
            let mut session_channels = txn
                .open_multimap_table(SESSION_CHANNELS)
                .map_err(|e| db_err(&path, e))?;
            for id in ids {
                sessions.remove(id.as_str()).map_err(|e| db_err(&path, e))?;
                let channel_ids: Vec<String> = session_channels
                    .remove_all(id.as_str())
                    .map_err(|e| db_err(&path, e))?
                    .map(|v| v.map(|g| g.value().to_owned()))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|e| db_err(&path, e))?;
                for channel in channel_ids {
                    channels
                        .remove(channel.as_str())
                        .map_err(|e| db_err(&path, e))?;
                    removed_channels.push(channel);
                }
                let job_ids: Vec<String> = session_jobs
                    .remove_all(id.as_str())
                    .map_err(|e| db_err(&path, e))?
                    .map(|v| v.map(|g| g.value().to_owned()))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|e| db_err(&path, e))?;
                for job in job_ids {
                    jobs.remove(job.as_str()).map_err(|e| db_err(&path, e))?;
                    removed_jobs.push(JobId(job));
                }
                let start = format!("{}\0", id.as_str());
                let end = format!("{}\u{1}", id.as_str());
                let keys: Vec<String> = idem
                    .range(start.as_str()..end.as_str())
                    .map_err(|e| db_err(&path, e))?
                    .map(|r| r.map(|(k, _)| k.value().to_owned()))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|e| db_err(&path, e))?;
                for key in keys {
                    idem.remove(key.as_str()).map_err(|e| db_err(&path, e))?;
                }
            }
        }
        self.commit(txn)?;
        self.remove_session_audit_files(ids);
        self.remove_job_files(&removed_jobs);
        self.remove_spawn_logs(removed_channels.iter().map(String::as_str));
        Ok(())
    }

    /// Store a job before it starts, with its idempotency entry, in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SessionNotFound`] when the job's session is no longer
    /// stored or is closing, and [`Error::DurableState`] when the commit
    /// fails. The job must then not start.
    pub(crate) fn admit_job(&self, record: &JobRecord) -> Result<()> {
        let path = self.db_path();
        let bytes = encode(&path, record)?;
        let idem_bytes = match &record.idempotency {
            Some((_, fingerprint)) => Some(encode(
                &path,
                &IdempotencyRecord {
                    job_id: record.id.clone(),
                    fingerprint: fingerprint.clone(),
                },
            )?),
            None => None,
        };
        let txn = self.begin()?;
        {
            let sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            let open = sessions
                .get(record.session_id.as_str())
                .map_err(|e| db_err(&path, e))?
                .map(|v| decode::<SessionRecord>(&path, v.value()))
                .transpose()?
                .is_some_and(|s| !s.ended);
            if !open {
                return Err(Error::SessionNotFound(record.session_id.clone()));
            }
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            jobs.insert(record.id.as_str(), bytes.as_slice())
                .map_err(|e| db_err(&path, e))?;
            let mut session_jobs = txn
                .open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&path, e))?;
            session_jobs
                .insert(record.session_id.as_str(), record.id.as_str())
                .map_err(|e| db_err(&path, e))?;
            if let (Some((key, _)), Some(idem_bytes)) = (&record.idempotency, idem_bytes) {
                let mut idem = txn.open_table(IDEMPOTENCY).map_err(|e| db_err(&path, e))?;
                idem.insert(
                    idempotency_key(&record.session_id, key).as_str(),
                    idem_bytes.as_slice(),
                )
                .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)
    }

    /// Undo an admission whose job never started: remove the job and its
    /// idempotency entry, so a retry under the same key can start new work.
    pub(crate) fn discard_admission(&self, record: &JobRecord) -> Result<()> {
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            jobs.remove(record.id.as_str())
                .map_err(|e| db_err(&path, e))?;
            let mut session_jobs = txn
                .open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&path, e))?;
            session_jobs
                .remove(record.session_id.as_str(), record.id.as_str())
                .map_err(|e| db_err(&path, e))?;
            if let Some((key, _)) = &record.idempotency {
                let mut idem = txn.open_table(IDEMPOTENCY).map_err(|e| db_err(&path, e))?;
                idem.remove(idempotency_key(&record.session_id, key).as_str())
                    .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)?;
        self.remove_job_files(std::slice::from_ref(&record.id));
        Ok(())
    }

    /// Remove jobs that the engine evicted, with their files. Their
    /// idempotency entries stay for the session's lifetime.
    pub(crate) fn remove_jobs(&self, session_id: &SessionId, ids: &[JobId]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            let mut session_jobs = txn
                .open_multimap_table(SESSION_JOBS)
                .map_err(|e| db_err(&path, e))?;
            for id in ids {
                jobs.remove(id.as_str()).map_err(|e| db_err(&path, e))?;
                session_jobs
                    .remove(session_id.as_str(), id.as_str())
                    .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)?;
        self.remove_job_files(ids);
        Ok(())
    }

    /// Mark keyed jobs whose output retention released, then cut their files
    /// down to the outcome they keep. A crash between the two leaves full
    /// files that the restart reads and cuts.
    pub(crate) fn release_job_outputs(&self, released: &[crate::job::ReleasedJob]) -> Result<()> {
        if released.is_empty() {
            return Ok(());
        }
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
            for job in released {
                let stored: Option<JobRecord> = jobs
                    .get(job.id.as_str())
                    .map_err(|e| db_err(&path, e))?
                    .map(|v| decode(&path, v.value()))
                    .transpose()?;
                if let Some(mut record) = stored {
                    record.released_log_seq = Some(job.log_next_seq);
                    let bytes = encode(&path, &record)?;
                    jobs.insert(job.id.as_str(), bytes.as_slice())
                        .map_err(|e| db_err(&path, e))?;
                }
            }
        }
        self.commit(txn)?;
        for job in released {
            self.write_kept_frames(&job.id, &job.kept_frames)?;
        }
        Ok(())
    }

    /// Replace a released job's event file with its kept frames, and remove
    /// its log file.
    pub(crate) fn write_kept_frames(
        &self,
        id: &JobId,
        frames: &[axp_proto::JobEventFrame],
    ) -> Result<()> {
        let events = self.job_events_path(id)?;
        let tmp = self.job_file(id, "events.tmp")?;
        let mut file = super::JobEventFile::create(&tmp)?;
        for frame in frames {
            file.append(frame)?;
        }
        file.sync()?;
        drop(file);
        std::fs::rename(&tmp, &events).map_err(|e| db_err(&events, e))?;
        if let Ok(log) = self.job_log_path(id) {
            match std::fs::remove_file(&log) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(db_err(&log, e)),
            }
        }
        Ok(())
    }

    fn remove_job_files(&self, ids: &[JobId]) {
        self.remove_spawn_logs(ids.iter().map(JobId::as_str));
        for id in ids {
            for path in [self.job_log_path(id), self.job_events_path(id)]
                .into_iter()
                .flatten()
            {
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => crate::durable::log_line(&format!(
                        "cannot remove `{}`: {e}",
                        path.display()
                    )),
                }
            }
        }
    }

    /// Remove job files in the jobs directory that no stored job owns, such as
    /// files a crash left behind between an admission and its discard.
    pub(crate) fn remove_orphan_job_files(&self, stored: &std::collections::HashSet<JobId>) {
        let dir = self.dir.join(JOBS_DIR);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !stored.contains(&JobId(stem.to_owned()))
                && let Err(e) = std::fs::remove_file(&path)
            {
                crate::durable::log_line(&format!("cannot remove `{}`: {e}", path.display()));
            }
        }
    }

    /// Store a channel that just opened.
    pub(crate) fn put_channel(&self, record: &ChannelRecord) -> Result<()> {
        let path = self.db_path();
        let bytes = encode(&path, record)?;
        let txn = self.begin()?;
        {
            // A session that ended or began to close keeps no channel record.
            let sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
            let owner_stored = sessions
                .get(record.owner_session_id.as_str())
                .map_err(|e| db_err(&path, e))?
                .map(|v| decode::<SessionRecord>(&path, v.value()))
                .transpose()?
                .is_some_and(|s| !s.ended);
            if owner_stored {
                let mut channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
                channels
                    .insert(record.id().as_str(), bytes.as_slice())
                    .map_err(|e| db_err(&path, e))?;
                let mut session_channels = txn
                    .open_multimap_table(SESSION_CHANNELS)
                    .map_err(|e| db_err(&path, e))?;
                session_channels
                    .insert(record.owner_session_id.as_str(), record.id().as_str())
                    .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)
    }

    /// Remove the record of a channel that never opened.
    pub(crate) fn remove_channel(&self, owner: &SessionId, id: &ChannelId) -> Result<()> {
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
            channels.remove(id.as_str()).map_err(|e| db_err(&path, e))?;
            let mut session_channels = txn
                .open_multimap_table(SESSION_CHANNELS)
                .map_err(|e| db_err(&path, e))?;
            session_channels
                .remove(owner.as_str(), id.as_str())
                .map_err(|e| db_err(&path, e))?;
        }
        self.commit(txn)?;
        self.remove_spawn_logs([id.as_str()]);
        Ok(())
    }

    /// Record how a stored channel closed. A channel whose record is gone,
    /// because its session ended, stays gone.
    pub(crate) fn close_channel(
        &self,
        id: &ChannelId,
        reason: ChannelCloseReason,
        detail: Option<serde_json::Value>,
        down_seq: u64,
        up_seq: u64,
    ) -> Result<()> {
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
            let stored: Option<ChannelRecord> = channels
                .get(id.as_str())
                .map_err(|e| db_err(&path, e))?
                .map(|v| decode(&path, v.value()))
                .transpose()?;
            if let Some(mut record) = stored {
                record.open.state = axp_proto::ChannelState::Closed;
                record.close_reason = Some(reason);
                record.detail = detail;
                record.down_seq = down_seq;
                record.up_seq = up_seq;
                let bytes = encode(&path, &record)?;
                channels
                    .insert(id.as_str(), bytes.as_slice())
                    .map_err(|e| db_err(&path, e))?;
            }
        }
        self.commit(txn)
    }

    /// Reserve state-event sequence numbers up to `floor` for this boot: the
    /// next boot starts at `floor` or later.
    pub(crate) fn reserve_state_seq(&self, floor: u64) -> Result<()> {
        let path = self.db_path();
        let txn = self.begin()?;
        {
            let mut meta = txn.open_table(META).map_err(|e| db_err(&path, e))?;
            raise_counter(&path, &mut meta, META_STATE_SEQ_FLOOR, floor)?;
        }
        self.commit(txn)
    }

    /// Read everything the store holds.
    pub(crate) fn load(&self) -> Result<StoredState> {
        let path = self.db_path();
        let txn = self.db.begin_read().map_err(|e| db_err(&path, e))?;
        let meta = txn.open_table(META).map_err(|e| db_err(&path, e))?;
        let counter = |key: &str| -> Result<u64> {
            meta.get(key)
                .map_err(|e| db_err(&path, e))?
                .map_or(Ok(0), |v| read_u64(&path, v.value()))
        };
        let mut id_floors = [0; 4];
        for kind in IdKind::ALL {
            id_floors[kind.index()] = counter(kind.meta_key())?;
        }
        let mut state = StoredState {
            id_floors,
            state_seq_floor: counter(META_STATE_SEQ_FLOOR)?,
            ..StoredState::default()
        };

        let sessions = txn.open_table(SESSIONS).map_err(|e| db_err(&path, e))?;
        for entry in sessions.iter().map_err(|e| db_err(&path, e))? {
            let (_, v) = entry.map_err(|e| db_err(&path, e))?;
            state.sessions.push(decode(&path, v.value())?);
        }
        let jobs = txn.open_table(JOBS).map_err(|e| db_err(&path, e))?;
        for entry in jobs.iter().map_err(|e| db_err(&path, e))? {
            let (_, v) = entry.map_err(|e| db_err(&path, e))?;
            state.jobs.push(decode(&path, v.value())?);
        }
        let idem = txn.open_table(IDEMPOTENCY).map_err(|e| db_err(&path, e))?;
        for entry in idem.iter().map_err(|e| db_err(&path, e))? {
            let (k, v) = entry.map_err(|e| db_err(&path, e))?;
            let Some((sid, key)) = k.value().split_once('\0') else {
                return Err(db_err(
                    &path,
                    format!("malformed idempotency key: {:?}", k.value()),
                ));
            };
            state.idempotency.push((
                SessionId(sid.to_owned()),
                key.to_owned(),
                decode(&path, v.value())?,
            ));
        }
        let channels = txn.open_table(CHANNELS).map_err(|e| db_err(&path, e))?;
        for entry in channels.iter().map_err(|e| db_err(&path, e))? {
            let (_, v) = entry.map_err(|e| db_err(&path, e))?;
            state.channels.push(decode(&path, v.value())?);
        }
        Ok(state)
    }
}

fn raise_counter(
    path: &Path,
    meta: &mut redb::Table<'_, &'static str, &'static [u8]>,
    key: &'static str,
    value: u64,
) -> Result<()> {
    let current = meta
        .get(key)
        .map_err(|e| db_err(path, e))?
        .map_or(Ok(0), |v| read_u64(path, v.value()))?;
    if value > current {
        meta.insert(key, value.to_le_bytes().as_slice())
            .map_err(|e| db_err(path, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axp_proto::{
        ChannelBindingSpec, ChannelDirections, ChannelOpenResponse, ChannelState, EnforcementTier,
        JobPayload,
    };

    use super::*;

    fn session(id: &str) -> SessionRecord {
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

    fn job(id: &str, sid: &str, key: Option<&str>) -> JobRecord {
        JobRecord {
            id: JobId(id.to_owned()),
            session_id: SessionId(sid.to_owned()),
            payload: JobPayload::Command {
                command: "true".to_owned(),
            },
            cwd: PathBuf::new(),
            created_at_ms: 1,
            environment_binding: None,
            idempotency: key.map(|k| (k.to_owned(), "fp".to_owned())),
            released_log_seq: None,
            keeper: None,
            env_tree_id: None,
            net_grants: None,
        }
    }

    fn channel(id: &str, sid: &str) -> ChannelRecord {
        ChannelRecord {
            owner_session_id: SessionId(sid.to_owned()),
            open: ChannelOpenResponse {
                channel_id: ChannelId(id.to_owned()),
                kind: "terminal".to_owned(),
                state: ChannelState::Open,
                directions: ChannelDirections {
                    down: None,
                    up: None,
                },
                binding: ChannelBindingSpec::ws(),
                limits: crate::ChannelLimitsPolicy::default().to_proto_limits(),
            },
            resource: None,
            environment_binding: None,
            idempotency: None,
            close_reason: None,
            detail: None,
            down_seq: 0,
            up_seq: 0,
            keeper: None,
            env_tree_id: None,
        }
    }

    #[test]
    fn id_floors_cover_every_issued_id_across_a_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let store = DurableStore::open(dir.path(), "h").expect("open");
            store.start_ids(IdKind::Job, 1).expect("start");
            store.note_issued(IdKind::Job, 1).expect("reserve 1");
            store
                .note_issued(IdKind::Job, ID_BLOCK + 5)
                .expect("reserve the next block");
        }
        let store = DurableStore::open(dir.path(), "h").expect("reopen");
        let floor = store.load().expect("load").id_floor(IdKind::Job);
        assert!(floor > ID_BLOCK + 5, "floor {floor} covers the issued id");
        assert_eq!(store.load().expect("load").id_floor(IdKind::Lease), 0);
    }

    #[test]
    fn a_closing_session_keeps_its_jobs_and_refuses_new_work() {
        let dir = tempfile::tempdir().expect("dir");
        let store = DurableStore::open(dir.path(), "h").expect("open");
        store.put_session(&session("s_1")).expect("session");
        store
            .admit_job(&job("j_1", "s_1", Some("k")))
            .expect("job before the close");
        store
            .end_sessions(&[SessionId("s_1".to_owned())])
            .expect("end");

        let refused = store
            .admit_job(&job("j_2", "s_1", None))
            .expect_err("a closing session admits nothing");
        assert!(matches!(refused, Error::SessionNotFound(_)), "{refused:?}");
        store
            .put_channel(&channel("c_1", "s_1"))
            .expect("channel of a closing session");
        let mut later = session("s_1");
        later.current_revision = Some("r".to_owned());
        store
            .update_session(&later, true)
            .expect("update of a closing session");

        let state = store.load().expect("load");
        assert_eq!(state.sessions.len(), 1);
        assert!(state.sessions[0].ended, "the update kept the mark");
        assert_eq!(state.sessions[0].current_revision, None);
        assert_eq!(state.jobs.len(), 1, "the job stays until its process ends");
        assert!(state.channels.is_empty(), "{:?}", state.channels);
    }

    #[test]
    fn rows_whose_session_is_gone_are_pruned_with_their_files() {
        let dir = tempfile::tempdir().expect("dir");
        let store = DurableStore::open(dir.path(), "h").expect("open");
        store.put_session(&session("s_1")).expect("session 1");
        store.put_session(&session("s_2")).expect("session 2");
        store
            .admit_job(&job("j_1", "s_1", Some("k")))
            .expect("job 1");
        store
            .admit_job(&job("j_2", "s_2", Some("k")))
            .expect("job 2");
        store
            .put_channel(&channel("c_1", "s_1"))
            .expect("channel 1");
        let log = store
            .job_log_path(&JobId("j_1".to_owned()))
            .expect("log path");
        std::fs::write(&log, b"out").expect("write log");

        // Drop only the session row, as a crash between two writes can.
        {
            let txn = store.begin().expect("begin");
            {
                let mut sessions = txn.open_table(SESSIONS).expect("sessions");
                sessions.remove("s_1").expect("remove s_1");
            }
            store.commit(txn).expect("commit");
        }
        let pruned = store.prune_rows_without_session().expect("prune");
        assert_eq!(pruned, vec![JobId("j_1".to_owned())]);
        assert!(!log.exists(), "the job's log goes with it");

        let state = store.load().expect("load");
        assert_eq!(state.jobs.len(), 1);
        assert_eq!(state.jobs[0].id, JobId("j_2".to_owned()));
        assert!(state.channels.is_empty());
        assert_eq!(state.idempotency.len(), 1);
        assert_eq!(state.idempotency[0].0, SessionId("s_2".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn the_database_and_directory_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let state = dir.path().join("state");
        std::fs::create_dir(&state).expect("state dir");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let _store = DurableStore::open(&state, "h").expect("open");
        let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(&state.join(DB_FILE)), 0o600);
        assert_eq!(mode(&state.join(JOBS_DIR)), 0o700);
    }

    #[test]
    fn removing_a_session_removes_its_jobs_channels_and_keys_for_good() {
        let dir = tempfile::tempdir().expect("dir");
        let store = DurableStore::open(dir.path(), "h").expect("open");
        store.put_session(&session("s_1")).expect("session 1");
        store.put_session(&session("s_2")).expect("session 2");
        store
            .admit_job(&job("j_1", "s_1", Some("k")))
            .expect("job 1");
        store
            .admit_job(&job("j_2", "s_2", Some("k")))
            .expect("job 2");
        store
            .put_channel(&channel("c_1", "s_1"))
            .expect("channel 1");
        store
            .put_channel(&channel("c_2", "s_2"))
            .expect("channel 2");

        store
            .remove_sessions(&[SessionId("s_1".to_owned())])
            .expect("remove");
        store
            .close_channel(
                &ChannelId("c_1".to_owned()),
                axp_proto::ChannelCloseReason::Client,
                None,
                3,
                4,
            )
            .expect("close of a removed channel");
        store
            .put_channel(&channel("c_3", "s_1"))
            .expect("channel of a removed session");

        let state = store.load().expect("load");
        let ids = |v: Vec<String>| v.into_iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            ids(state.sessions.iter().map(|s| s.id.0.clone()).collect()),
            ids(vec!["s_2".into()])
        );
        assert_eq!(
            ids(state.jobs.iter().map(|j| j.id.0.clone()).collect()),
            ids(vec!["j_2".into()])
        );
        assert_eq!(
            ids(state.channels.iter().map(|c| c.id().0.clone()).collect()),
            ids(vec!["c_2".into()])
        );
        assert_eq!(state.idempotency.len(), 1);
        assert_eq!(state.idempotency[0].0, SessionId("s_2".to_owned()));
    }

    #[test]
    fn a_closed_channel_keeps_its_reason_and_seqs() {
        let dir = tempfile::tempdir().expect("dir");
        let store = DurableStore::open(dir.path(), "h").expect("open");
        store.put_session(&session("s_1")).expect("session");
        store.put_channel(&channel("c_1", "s_1")).expect("channel");
        store
            .close_channel(
                &ChannelId("c_1".to_owned()),
                axp_proto::ChannelCloseReason::SourceEnded,
                Some(serde_json::json!({ "exit_code": 0 })),
                7,
                2,
            )
            .expect("close");
        let state = store.load().expect("load");
        let record = &state.channels[0];
        assert_eq!(record.open.state, ChannelState::Closed);
        assert_eq!(
            record.close_reason,
            Some(axp_proto::ChannelCloseReason::SourceEnded)
        );
        assert_eq!(record.down_seq, 7);
        assert_eq!(record.up_seq, 2);
    }

    #[test]
    fn open_for_maintenance_migrates_v1_and_v2_and_refuses_v0_or_v4_without_modifying_bytes() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let store = DurableStore::open(dir.path(), "h").expect("open");
            store.put_session(&session("s_1")).expect("session");
            store.admit_job(&job("j_1", "s_1", Some("k"))).expect("job");
            store.put_channel(&channel("c_1", "s_1")).expect("channel");
        }

        let db_path = dir.path().join(DB_FILE);
        {
            let db = Database::open(&db_path).expect("open redb");
            let txn = db.begin_write().expect("begin write");
            {
                let mut meta = txn.open_table(META).expect("meta");
                meta.insert(META_SCHEMA, 1u64.to_le_bytes().as_slice())
                    .expect("set schema 1");
            }
            txn.commit().expect("commit");
        }

        {
            let store = DurableStore::open_for_maintenance(dir.path()).expect("maintenance open");
            let state = store.load().expect("load migrated");
            assert_eq!(state.sessions.len(), 1);
            assert_eq!(state.jobs.len(), 1);
            assert_eq!(state.channels.len(), 1);
            assert_eq!(state.idempotency.len(), 1);
        }
        {
            let db = Database::open(&db_path).expect("open redb");
            let txn = db.begin_read().expect("read");
            let meta = txn.open_table(META).expect("meta");
            let schema = read_u64(
                &db_path,
                meta.get(META_SCHEMA)
                    .expect("get schema")
                    .expect("schema present")
                    .value(),
            )
            .expect("read u64");
            assert_eq!(schema, 3);
        }

        // Also verify v2 -> v3 migration.
        {
            let db = Database::open(&db_path).expect("open redb");
            let txn = db.begin_write().expect("begin write");
            {
                let mut meta = txn.open_table(META).expect("meta");
                meta.insert(META_SCHEMA, 2u64.to_le_bytes().as_slice())
                    .expect("set schema 2");
            }
            txn.commit().expect("commit");
        }
        {
            let store =
                DurableStore::open_for_maintenance(dir.path()).expect("maintenance open v2");
            let state = store.load().expect("load migrated v2");
            assert_eq!(state.sessions.len(), 1);
            assert!(state.sessions[0].extensions.is_empty());
        }
        {
            let db = Database::open(&db_path).expect("open redb");
            let txn = db.begin_read().expect("read");
            let meta = txn.open_table(META).expect("meta");
            let schema = read_u64(
                &db_path,
                meta.get(META_SCHEMA)
                    .expect("get schema")
                    .expect("schema present")
                    .value(),
            )
            .expect("read u64");
            assert_eq!(schema, 3);
        }

        for unsupported in [0u64, 4u64] {
            {
                let db = Database::open(&db_path).expect("open redb");
                let txn = db.begin_write().expect("write");
                {
                    let mut meta = txn.open_table(META).expect("meta");
                    meta.insert(META_SCHEMA, unsupported.to_le_bytes().as_slice())
                        .expect("set unsupported schema");
                }
                txn.commit().expect("commit");
            }
            let before = std::fs::read(&db_path).expect("read bytes before");
            let err = DurableStore::open(dir.path(), "h")
                .expect_err("open must refuse unsupported schema");
            assert!(
                err.to_string()
                    .contains(&format!("schema version {unsupported}")),
                "unexpected error: {err}"
            );
            let err_maint = DurableStore::open_for_maintenance(dir.path())
                .expect_err("maintenance open must refuse unsupported schema");
            assert!(
                err_maint
                    .to_string()
                    .contains(&format!("schema version {unsupported}")),
                "unexpected maintenance error: {err_maint}"
            );
            let after = std::fs::read(&db_path).expect("read bytes after");
            assert_eq!(
                before, after,
                "schema {unsupported} refusal altered DB bytes"
            );
        }
    }
}
