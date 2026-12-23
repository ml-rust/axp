//! Content-addressed, bounded artifact storage with pluggable [`ArtifactBackend`]s.
//!
//! Ships with:
//! - [`InMemoryArtifactBackend`]: zero-copy [`Bytes`]-backed store (default for local/embedded use).
//! - [`DiskArtifactBackend`]: restart-persistent directory store (`<dir>/<sha256>.bin` +
//!   `<dir>/<sha256>.meta.json`) with `seek`/`take` byte-range reads and `0700`/`0600` Unix modes.
//! - Custom backends (e.g. S3/R2/GCS for cloud deployments) implement [`ArtifactBackend`].

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bytes::Bytes;

use crate::{Error, Result};

/// Default maximum total payload bytes retained across all stored artifacts (256 MiB).
pub const DEFAULT_ARTIFACT_MAX_BYTES: usize = 256 * 1024 * 1024;

pub use axp_proto::ArtifactMeta;

static DISK_TMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Returns `true` if `id` is a valid lowercase 64-character SHA-256 hex digest.
#[must_use]
pub fn is_valid_artifact_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_filename(filename: Option<String>) -> Result<Option<String>> {
    let Some(raw) = filename else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('"')
        || trimmed.contains(';')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(Error::InvalidParams {
            reason: format!("invalid artifact filename `{raw}`"),
        });
    }
    Ok(Some(trimmed.to_owned()))
}

/// Stored artifact pairing [`ArtifactMeta`] with [`Bytes`] payload data.
#[derive(Debug, Clone)]
pub struct Artifact {
    /// Artifact metadata.
    pub meta: ArtifactMeta,
    /// Reference-counted immutable payload bytes.
    pub data: Bytes,
}

/// Pluggable storage backend for [`ArtifactStore`].
pub trait ArtifactBackend: Send + Sync + std::fmt::Debug {
    /// Store `data` under its SHA-256 digest and return its metadata.
    fn put(
        &self,
        media_type: String,
        filename: Option<String>,
        data: Bytes,
    ) -> Result<ArtifactMeta>;

    /// Fetch metadata for artifact `id` without loading its payload bytes.
    fn meta(&self, id: &str) -> Option<ArtifactMeta>;

    /// Fetch an artifact by content-addressed `id`.
    fn get(&self, id: &str) -> Option<Artifact>;

    /// Fetch a byte range `[start, end_exclusive)` of artifact `id`.
    fn get_range(&self, id: &str, start: u64, end_exclusive: u64) -> Option<Bytes>;

    /// Remove an artifact by `id`, returning `true` if present.
    fn remove(&self, id: &str) -> bool;

    /// Total payload bytes currently retained.
    fn total_bytes(&self) -> usize;

    /// Number of artifacts currently retained.
    fn len(&self) -> usize;

    /// Returns `true` when no artifacts are retained.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether stored artifacts survive a restart of the host. A durable
    /// host (RFC 0002 §5) needs a backend that returns `true`.
    fn is_persistent(&self) -> bool {
        false
    }
}

/// Thread-safe, content-addressed artifact store handle backed by an [`ArtifactBackend`].
///
/// Cheap to clone — all clones share the same underlying backend via [`Arc`].
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    backend: Arc<dyn ArtifactBackend>,
}

impl ArtifactStore {
    /// Create an empty in-memory store bounded by [`DEFAULT_ARTIFACT_MAX_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_ARTIFACT_MAX_BYTES)
    }

    /// Create an empty in-memory store retaining at most `max_total_bytes` of payloads.
    #[must_use]
    pub fn with_max_bytes(max_total_bytes: usize) -> Self {
        Self::with_backend(Arc::new(InMemoryArtifactBackend::with_max_bytes(
            max_total_bytes,
        )))
    }

    /// Create or open a disk-backed store rooted at `root` bounded by `max_total_bytes`.
    pub fn on_disk(root: impl AsRef<Path>, max_total_bytes: usize) -> Result<Self> {
        Ok(Self::with_backend(Arc::new(DiskArtifactBackend::open(
            root,
            max_total_bytes,
        )?)))
    }

    /// Wrap a custom [`ArtifactBackend`] (e.g. object storage in cloud deployments).
    #[must_use]
    pub fn with_backend(backend: Arc<dyn ArtifactBackend>) -> Self {
        Self { backend }
    }

    /// Store `data` under its SHA-256 digest and return its metadata.
    pub fn put(&self, media_type: impl Into<String>, data: Bytes) -> Result<ArtifactMeta> {
        self.put_with_filename(media_type, None, data)
    }

    /// Store `data` under its SHA-256 digest with an optional suggested `filename`.
    pub fn put_with_filename(
        &self,
        media_type: impl Into<String>,
        filename: Option<String>,
        data: Bytes,
    ) -> Result<ArtifactMeta> {
        let filename = validate_filename(filename)?;
        self.backend.put(media_type.into(), filename, data)
    }

    /// Fetch metadata for artifact `id` without loading its payload bytes.
    #[must_use]
    pub fn meta(&self, id: &str) -> Option<ArtifactMeta> {
        self.backend.meta(id)
    }

    /// Fetch an artifact by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<Artifact> {
        self.backend.get(id)
    }

    /// Fetch a byte range `[start, end_exclusive)`.
    #[must_use]
    pub fn get_range(&self, id: &str, start: u64, end_exclusive: u64) -> Option<Bytes> {
        self.backend.get_range(id, start, end_exclusive)
    }

    /// Remove an artifact by id, returning `true` if an entry was removed.
    pub fn remove(&self, id: &str) -> bool {
        self.backend.remove(id)
    }

    /// Whether stored artifacts survive a restart of the host.
    pub fn is_persistent(&self) -> bool {
        self.backend.is_persistent()
    }

    /// Total payload bytes currently retained across all stored artifacts.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.backend.total_bytes()
    }

    /// Number of artifacts currently retained in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.backend.len()
    }

    /// Returns `true` if no artifacts are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.backend.is_empty()
    }
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::new()
    }
}

// ── In-memory backend ──────────────────────────────────────────────────────────

#[derive(Debug)]
struct StoreInner {
    entries: HashMap<String, Artifact>,
    order: VecDeque<String>,
    total_bytes: usize,
}

/// Bounded in-memory [`ArtifactBackend`] backed by zero-copy [`Bytes`].
#[derive(Debug)]
pub struct InMemoryArtifactBackend {
    max_total_bytes: usize,
    inner: RwLock<StoreInner>,
}

impl InMemoryArtifactBackend {
    /// Create a new empty in-memory backend bounded by `max_total_bytes`.
    #[must_use]
    pub fn with_max_bytes(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            inner: RwLock::new(StoreInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                total_bytes: 0,
            }),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, StoreInner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, StoreInner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }
}

impl ArtifactBackend for InMemoryArtifactBackend {
    fn put(
        &self,
        media_type: String,
        filename: Option<String>,
        data: Bytes,
    ) -> Result<ArtifactMeta> {
        if data.len() > self.max_total_bytes {
            return Err(Error::LogBufferOverflow {
                cap: self.max_total_bytes,
            });
        }

        // Compute digest outside the write lock so hashing does not block readers/writers.
        let id = sha256_hex(&data);
        let byte_len = u64::try_from(data.len()).unwrap_or(u64::MAX);

        let mut inner = self.write();
        if let Some(existing) = inner.entries.get(&id) {
            return Ok(existing.meta.clone());
        }

        let limit = self.max_total_bytes - data.len();
        while inner.total_bytes > limit {
            let Some(oldest_id) = inner.order.pop_front() else {
                break;
            };
            if let Some(evicted) = inner.entries.remove(&oldest_id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(evicted.data.len());
            }
        }

        let mut meta = ArtifactMeta::new(id.clone(), media_type, byte_len);
        meta.filename = filename;
        let added_bytes = data.len();
        let artifact = Artifact {
            meta: meta.clone(),
            data,
        };
        inner.entries.insert(id.clone(), artifact);
        inner.order.push_back(id);
        inner.total_bytes += added_bytes;
        Ok(meta)
    }

    fn meta(&self, id: &str) -> Option<ArtifactMeta> {
        self.read().entries.get(id).map(|a| a.meta.clone())
    }

    fn get(&self, id: &str) -> Option<Artifact> {
        self.read().entries.get(id).cloned()
    }

    fn get_range(&self, id: &str, start: u64, end_exclusive: u64) -> Option<Bytes> {
        if start > end_exclusive {
            return None;
        }
        let start_idx = usize::try_from(start).ok()?;
        let end_idx = usize::try_from(end_exclusive).ok()?;
        let inner = self.read();
        let artifact = inner.entries.get(id)?;
        if end_idx > artifact.data.len() {
            return None;
        }
        Some(artifact.data.slice(start_idx..end_idx))
    }

    fn remove(&self, id: &str) -> bool {
        let mut inner = self.write();
        let Some(removed) = inner.entries.remove(id) else {
            return false;
        };
        inner.total_bytes = inner.total_bytes.saturating_sub(removed.data.len());
        inner.order.retain(|existing| existing != id);
        true
    }

    fn total_bytes(&self) -> usize {
        self.read().total_bytes
    }

    fn len(&self) -> usize {
        self.read().entries.len()
    }
}

// ── Disk-backed backend ────────────────────────────────────────────────────────

#[derive(Debug)]
struct DiskIndex {
    entries: HashMap<String, ArtifactMeta>,
    order: VecDeque<String>,
    total_bytes: usize,
}

/// Restart-persistent, FIFO-bounded filesystem [`ArtifactBackend`].
///
/// Stores each artifact atomically as `<root>/<sha256>.bin` and `<root>/<sha256>.meta.json`
/// with `0700` directory and `0600` file permissions on Unix. Range reads use `seek` + `take`
/// without loading the whole file into memory.
///
/// # Integrity Guarantees
/// - `open`: verifies `<id>.meta.json` parses, `meta.id == stem`, and `<id>.bin` exists with
///   exact `metadata.len() == meta.byte_len` (O(1) `stat` per file; does not hash on startup).
/// - `put` (deduplication): verifies the existing `<id>.bin` matches the incoming payload bytes
///   and atomically repairs `<id>.bin` if missing or corrupted.
/// - `get`: verifies exact `data.len() == meta.byte_len` AND full SHA-256 digest == `meta.id`.
/// - `get_range`: verifies `fstat` file length == `meta.byte_len` and exact `buf.len() == end - start`.
///   It does **not** re-hash the entire file on every small Range read; same-length silent
///   backing-file modification is detected by full `get`, not by partial `get_range`.
#[derive(Debug)]
pub struct DiskArtifactBackend {
    root: PathBuf,
    max_total_bytes: usize,
    index: RwLock<DiskIndex>,
}

impl DiskArtifactBackend {
    /// Open or create a disk-backed artifact store at `root` bounded by `max_total_bytes`.
    pub fn open(root: impl AsRef<Path>, max_total_bytes: usize) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        ensure_private_dir(&root).map_err(|err| Error::InvalidWorkspace {
            path: root.clone(),
            reason: format!("failed to initialize artifact directory: {err}"),
        })?;

        let mut entries = HashMap::new();
        let mut loaded: Vec<(std::time::SystemTime, ArtifactMeta)> = Vec::new();
        if let Ok(dir_entries) = fs::read_dir(&root) {
            for entry in dir_entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(stem) = name.strip_suffix(".meta.json") else {
                    continue;
                };
                if !is_valid_artifact_id(stem) {
                    continue;
                }
                let bin_path = root.join(format!("{stem}.bin"));
                if !bin_path.is_file() {
                    continue;
                }
                let Ok(raw) = fs::read(&path) else {
                    continue;
                };
                let Ok(meta) = serde_json::from_slice::<ArtifactMeta>(&raw) else {
                    continue;
                };
                if meta.id != stem {
                    continue;
                }
                let Ok(bin_meta) = fs::metadata(&bin_path) else {
                    continue;
                };
                if bin_meta.len() != meta.byte_len {
                    continue;
                }
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                loaded.push((modified, meta));
            }
        }
        loaded.sort_by(|(t1, m1), (t2, m2)| t1.cmp(t2).then_with(|| m1.id.cmp(&m2.id)));

        let mut order = VecDeque::new();
        let mut total_bytes = 0usize;
        for (_, meta) in loaded {
            let len = usize::try_from(meta.byte_len).unwrap_or(usize::MAX);
            total_bytes = total_bytes.saturating_add(len);
            order.push_back(meta.id.clone());
            entries.insert(meta.id.clone(), meta);
        }

        let backend = Self {
            root,
            max_total_bytes,
            index: RwLock::new(DiskIndex {
                entries,
                order,
                total_bytes,
            }),
        };
        backend.evict_to_limit(max_total_bytes);
        Ok(backend)
    }

    fn bin_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.meta.json"))
    }

    fn read_idx(&self) -> RwLockReadGuard<'_, DiskIndex> {
        self.index.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write_idx(&self) -> RwLockWriteGuard<'_, DiskIndex> {
        self.index.write().unwrap_or_else(|p| p.into_inner())
    }

    fn evict_to_limit(&self, limit: usize) {
        let mut evicted_ids = Vec::new();
        {
            let mut idx = self.write_idx();
            while idx.total_bytes > limit {
                let Some(oldest_id) = idx.order.pop_front() else {
                    break;
                };
                if let Some(meta) = idx.entries.remove(&oldest_id) {
                    let len = usize::try_from(meta.byte_len).unwrap_or(usize::MAX);
                    idx.total_bytes = idx.total_bytes.saturating_sub(len);
                    evicted_ids.push(oldest_id);
                }
            }
        }
        for id in evicted_ids {
            let _ = fs::remove_file(self.bin_path(&id));
            let _ = fs::remove_file(self.meta_path(&id));
        }
    }
}

impl ArtifactBackend for DiskArtifactBackend {
    fn is_persistent(&self) -> bool {
        true
    }

    fn put(
        &self,
        media_type: String,
        filename: Option<String>,
        data: Bytes,
    ) -> Result<ArtifactMeta> {
        if data.len() > self.max_total_bytes {
            return Err(Error::LogBufferOverflow {
                cap: self.max_total_bytes,
            });
        }

        let id = sha256_hex(&data);
        let byte_len = u64::try_from(data.len()).unwrap_or(u64::MAX);

        // Hold the write lock across dedup check, disk writes, and FIFO eviction so concurrent
        // puts/removals cannot overwrite metadata or unlink freshly re-inserted files.
        let mut idx = self.write_idx();
        if let Some(existing) = idx.entries.get(&id).cloned() {
            let bin_path = self.bin_path(&id);
            let intact = fs::read(&bin_path)
                .map(|on_disk| on_disk.as_slice() == data.as_ref())
                .unwrap_or(false);
            if !intact {
                atomic_write_private(&bin_path, &data).map_err(|e| Error::InvalidWorkspace {
                    path: bin_path,
                    reason: format!("failed to repair corrupted artifact payload: {e}"),
                })?;
            }
            return Ok(existing);
        }

        let mut meta = ArtifactMeta::new(id.clone(), media_type, byte_len);
        meta.filename = filename;
        let meta_bytes = serde_json::to_vec(&meta).map_err(|e| Error::InvalidParams {
            reason: format!("failed to serialize artifact metadata: {e}"),
        })?;

        let bin_path = self.bin_path(&id);
        let meta_path = self.meta_path(&id);
        atomic_write_private(&bin_path, &data).map_err(|e| Error::InvalidWorkspace {
            path: bin_path.clone(),
            reason: format!("failed to write artifact payload: {e}"),
        })?;
        if let Err(e) = atomic_write_private(&meta_path, &meta_bytes) {
            let _ = fs::remove_file(&bin_path);
            return Err(Error::InvalidWorkspace {
                path: meta_path,
                reason: format!("failed to write artifact metadata: {e}"),
            });
        }

        let limit = self.max_total_bytes - data.len();
        while idx.total_bytes > limit {
            let Some(oldest_id) = idx.order.pop_front() else {
                break;
            };
            if let Some(old_meta) = idx.entries.remove(&oldest_id) {
                let old_len = usize::try_from(old_meta.byte_len).unwrap_or(usize::MAX);
                idx.total_bytes = idx.total_bytes.saturating_sub(old_len);
                let _ = fs::remove_file(self.bin_path(&oldest_id));
                let _ = fs::remove_file(self.meta_path(&oldest_id));
            }
        }
        idx.entries.insert(id.clone(), meta.clone());
        idx.order.push_back(id);
        idx.total_bytes = idx.total_bytes.saturating_add(data.len());
        Ok(meta)
    }

    fn meta(&self, id: &str) -> Option<ArtifactMeta> {
        if !is_valid_artifact_id(id) {
            return None;
        }
        self.read_idx().entries.get(id).cloned()
    }

    fn get(&self, id: &str) -> Option<Artifact> {
        if !is_valid_artifact_id(id) {
            return None;
        }
        let idx = self.read_idx();
        let meta = idx.entries.get(id)?.clone();
        let data = fs::read(self.bin_path(id)).ok()?;
        if data.len() as u64 != meta.byte_len || sha256_hex(&data) != meta.id {
            return None;
        }
        Some(Artifact {
            meta,
            data: Bytes::from(data),
        })
    }

    fn get_range(&self, id: &str, start: u64, end_exclusive: u64) -> Option<Bytes> {
        if !is_valid_artifact_id(id) || start > end_exclusive {
            return None;
        }
        let idx = self.read_idx();
        let byte_len = idx.entries.get(id)?.byte_len;
        if end_exclusive > byte_len {
            return None;
        }
        let len = usize::try_from(end_exclusive - start).ok()?;
        let mut file = File::open(self.bin_path(id)).ok()?;
        let actual_len = file.metadata().ok()?.len();
        if actual_len != byte_len {
            return None;
        }
        file.seek(SeekFrom::Start(start)).ok()?;
        let mut buf = Vec::with_capacity(len);
        file.take(end_exclusive - start)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() != len {
            return None;
        }
        Some(Bytes::from(buf))
    }

    fn remove(&self, id: &str) -> bool {
        if !is_valid_artifact_id(id) {
            return false;
        }
        let mut idx = self.write_idx();
        let Some(meta) = idx.entries.remove(id) else {
            return false;
        };
        let len = usize::try_from(meta.byte_len).unwrap_or(usize::MAX);
        idx.total_bytes = idx.total_bytes.saturating_sub(len);
        idx.order.retain(|existing| existing != id);
        let _ = fs::remove_file(self.bin_path(id));
        let _ = fs::remove_file(self.meta_path(id));
        true
    }

    fn total_bytes(&self) -> usize {
        self.read_idx().total_bytes
    }

    fn len(&self) -> usize {
        self.read_idx().entries.len()
    }
}

fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to use symlinked directory {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(path)?;
            }
        }
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid filename"))?;
    let nonce = DISK_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

// ── Pure-Rust FIPS 180-4 SHA-256 ──────────────────────────────────────────────

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute the lowercase 64-character FIPS 180-4 SHA-256 hex digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state = SHA256_INIT;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress_block(&mut state, block);
    }

    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress_block(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_block(&mut state, &tail);

    let mut out = String::with_capacity(64);
    for word in state {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn put_deduplicates_and_get_returns_content_addressed_bytes() {
        let store = ArtifactStore::new();
        let meta1 = store
            .put("text/plain", Bytes::from_static(b"hello artifact"))
            .expect("put1");
        let meta2 = store
            .put("text/plain", Bytes::from_static(b"hello artifact"))
            .expect("put2");
        assert_eq!(meta1, meta2);
        assert_eq!(meta1.id, sha256_hex(b"hello artifact"));
        assert_eq!(meta1.byte_len, 14);
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_bytes(), 14);

        let fetched = store.get(&meta1.id).expect("artifact present");
        assert_eq!(fetched.data.as_ref(), b"hello artifact");
        assert_eq!(
            store.get_range(&meta1.id, 6, 14).expect("range").as_ref(),
            b"artifact"
        );
    }

    #[test]
    fn disk_artifact_backend_persists_across_reopen_supports_range_and_evicts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ArtifactStore::on_disk(dir.path(), 20).expect("open disk store");
        let m1 = store
            .put_with_filename(
                "model/step",
                Some("bracket.step".into()),
                Bytes::from_static(b"0123456789"),
            )
            .expect("put m1");
        assert_eq!(m1.filename.as_deref(), Some("bracket.step"));
        assert_eq!(
            store.get_range(&m1.id, 2, 6).expect("range").as_ref(),
            b"2345"
        );

        // Reopen from disk and verify persistence.
        let reopened = ArtifactStore::on_disk(dir.path(), 20).expect("reopen");
        let fetched = reopened.get(&m1.id).expect("persisted artifact");
        assert_eq!(fetched.meta.filename.as_deref(), Some("bracket.step"));
        assert_eq!(fetched.data.as_ref(), b"0123456789");

        // Trigger FIFO eviction (> 20 bytes total).
        let m2 = reopened
            .put(
                "application/octet-stream",
                Bytes::from_static(b"aaaaaaaaaa"),
            )
            .expect("put m2");
        let m3 = reopened
            .put(
                "application/octet-stream",
                Bytes::from_static(b"bbbbbbbbbb"),
            )
            .expect("put m3");
        assert!(reopened.get(&m1.id).is_none(), "m1 should be evicted");
        assert!(reopened.get(&m2.id).is_some());
        assert!(reopened.get(&m3.id).is_some());

        // Reject invalid filenames and traversal IDs.
        assert!(
            reopened
                .put_with_filename(
                    "text/plain",
                    Some("../evil.txt".into()),
                    Bytes::from_static(b"x")
                )
                .is_err()
        );
        assert!(reopened.get("../etc/passwd").is_none());
    }
}
