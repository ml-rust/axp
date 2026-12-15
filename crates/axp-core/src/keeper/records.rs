//! Keeper identity, authentication keys, and HMAC-signed exit records
//! (RFC 0009 §§4, 5, 6, 7).

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::durable::KeeperRef;
use crate::error::{Error, Result};

const EXIT_HMAC_DOMAIN: &[u8] = b"axp-keeper exit";
const HMAC_BLOCK_BYTES: usize = 64;

/// Process identity recorded by a keeper at startup (RFC 0009 §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperIdentity {
    /// Operating-system process identifier.
    pub pid: u32,
    /// Process start timestamp in OS-native units (clock ticks since boot on
    /// Linux, microseconds since Unix epoch on macOS, 100ns `FILETIME` on Windows).
    pub start_time: u64,
    /// Kernel boot identifier preventing PID reuse across reboots (Unix only).
    #[cfg(unix)]
    pub boot_id: String,
}

impl KeeperIdentity {
    /// Capture the running process's [`KeeperIdentity`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExecutionFailed`] if the platform process start time or
    /// boot identifier cannot be queried.
    pub fn current() -> Result<Self> {
        #[cfg(unix)]
        {
            let (pid, start_time, boot_id) =
                axp_sandbox::current_unix_process_identity().map_err(|e| {
                    Error::ExecutionFailed {
                        reason: format!("failed to read current Unix keeper identity: {e}"),
                    }
                })?;
            Ok(Self {
                pid,
                start_time,
                boot_id,
            })
        }
        #[cfg(windows)]
        {
            let (pid, start_time) = axp_sandbox::windows::journal::current_process_identity()
                .map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed to read current Windows keeper identity: {e}"),
                })?;
            Ok(Self { pid, start_time })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(Error::ExecutionFailed {
                reason: "keeper identity is unsupported on this platform".to_owned(),
            })
        }
    }
}

/// Terminal reason recorded by a keeper when its process tree ends (RFC 0009 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeeperExitReason {
    /// First process exited normally or via a signal.
    Exited,
    /// Stopped via `job.cancel`, `channel.close`, or session termination.
    Killed,
    /// Job timeout elapsed.
    TimedOut,
    /// Owning session expired or idled out.
    SessionExpired,
    /// Job log reached its configured byte cap.
    LogOverflow,
    /// Reattach window expired or keeper received an external `SIGTERM`.
    Interrupted,
}

impl KeeperExitReason {
    const fn canonical_tag(self) -> &'static [u8] {
        match self {
            Self::Exited => b"exited",
            Self::Killed => b"killed",
            Self::TimedOut => b"timed_out",
            Self::SessionExpired => b"session_expired",
            Self::LogOverflow => b"log_overflow",
            Self::Interrupted => b"interrupted",
        }
    }
}

/// HMAC-authenticated exit summary written by a keeper before exiting (RFC 0009 §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperExitRecord {
    /// Owning job (`j_N`) or channel (`c_N`) identifier.
    pub owner: String,
    /// Exit status code when the tree exited normally.
    pub exit_code: Option<i32>,
    /// Terminating signal number on Unix when killed by a signal.
    pub signal: Option<i32>,
    /// Outcome classification.
    pub reason: KeeperExitReason,
    /// Unconfirmed terminal downstream frames retained at close.
    pub retained_frames: Vec<Vec<u8>>,
    /// Lowercase hex HMAC-SHA256 under the keeper key (`axp-keeper exit` domain).
    pub hmac_hex: String,
}

/// Generate a fresh 32-byte keeper authentication key from the OS CSPRNG.
///
/// # Errors
///
/// Returns [`Error::Entropy`] if the OS entropy source fails.
pub fn generate_keeper_key() -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|_| Error::Entropy)?;
    Ok(key)
}

/// Compute lowercase hexadecimal SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

/// Encode `bytes` as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode 64 hex characters into 32 bytes.
pub(crate) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time comparison of two equal-length byte slices.
#[must_use]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Compute RFC 2104 HMAC-SHA256 over `parts` using a 32-byte `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; HMAC_BLOCK_BYTES];
    let mut opad = [0x5cu8; HMAC_BLOCK_BYTES];
    for (i, &k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time comparison of two 32-byte HMAC tags.
#[must_use]
pub fn verify_hmac(expected: &[u8; 32], actual: &[u8; 32]) -> bool {
    ct_eq(expected, actual)
}

fn durable_err(path: &Path, reason: impl Into<String>) -> Error {
    Error::DurableState {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir_file = File::open(dir)
            .map_err(|e| durable_err(dir, format!("open keeper dir for sync failed: {e}")))?;
        dir_file
            .sync_all()
            .map_err(|e| durable_err(dir, format!("sync keeper dir failed: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Atomically write `<dir>/<name>` via a mode `0600` temp file and `rename`.
pub(crate) fn write_atomic_file(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    sync_file: bool,
    sync_parent_dir: bool,
) -> Result<()> {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Entropy)?;
    let tmp_name = format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        u64::from_le_bytes(nonce)
    );
    let tmp_path = dir.join(tmp_name);
    let target_path = dir.join(name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        if sync_file {
            file.sync_all()?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(durable_err(
            &target_path,
            format!("write temp file `{}` failed: {e}", tmp_path.display()),
        ));
    }

    if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(durable_err(
            &target_path,
            format!("rename temp file `{}` failed: {e}", tmp_path.display()),
        ));
    }

    if sync_parent_dir {
        sync_dir(dir)?;
    }
    Ok(())
}

fn is_safe_owner_name(owner: &str) -> bool {
    !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| durable_err(path, format!("create keeper dir failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| durable_err(path, format!("set mode 0700 on keeper dir failed: {e}")))?;
    }
    Ok(())
}

/// Return `<state_dir>/keepers/<owner>` after validating `owner` is file-safe.
///
/// # Errors
///
/// Returns [`Error::DurableState`] if `owner` contains invalid path characters.
pub fn keeper_dir_for(state_dir: &Path, owner: &str) -> Result<PathBuf> {
    if !is_safe_owner_name(owner) {
        return Err(durable_err(
            state_dir,
            format!("keeper owner `{owner}` is not a safe directory name"),
        ));
    }
    Ok(state_dir.join("keepers").join(owner))
}

/// Create `<state_dir>/keepers/<owner>` with mode `0700` on Unix (RFC 0009 §4).
///
/// # Errors
///
/// Returns [`Error::DurableState`] on directory creation or permission error.
pub fn create_keeper_dir(state_dir: &Path, owner: &str) -> Result<PathBuf> {
    let root = state_dir.join("keepers");
    ensure_private_dir(&root)?;
    let dir = keeper_dir_for(state_dir, owner)?;
    ensure_private_dir(&dir)?;
    Ok(dir)
}

/// Create the keeper directory of `owner` with a fresh key in it, off the async
/// runtime. A failed key write removes the directory.
///
/// # Errors
///
/// Returns an error if the key cannot be generated, or the directory or the
/// key file cannot be written.
pub(crate) async fn prepare_keeper_dir(
    state_dir: &Path,
    owner: &str,
) -> Result<(PathBuf, [u8; 32])> {
    let state_dir = state_dir.to_path_buf();
    let owner = owner.to_owned();
    tokio::task::spawn_blocking(move || {
        let key = generate_keeper_key()?;
        let dir = create_keeper_dir(&state_dir, &owner)?;
        if let Err(err) = write_key_file(&dir, &key) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(err);
        }
        Ok((dir, key))
    })
    .await
    .map_err(|e| Error::ExecutionFailed {
        reason: format!("keeper directory setup task failed: {e}"),
    })?
}

/// Write the 32-byte keeper authentication key to `<keeper_dir>/key` with mode `0600`.
///
/// # Errors
///
/// Returns [`Error::DurableState`] or [`Error::Entropy`] on write/sync/rename failure.
pub fn write_key_file(keeper_dir: &Path, key: &[u8; 32]) -> Result<()> {
    write_atomic_file(keeper_dir, "key", key, true, true)
}

/// Read the 32-byte keeper authentication key from `<keeper_dir>/key`.
///
/// # Errors
///
/// Returns [`Error::DurableState`] if reading fails or [`Error::InvalidToken`]
/// if the key length is not 32 bytes.
pub fn read_key_file(keeper_dir: &Path) -> Result<[u8; 32]> {
    let key_path = keeper_dir.join("key");
    let mut file = File::open(&key_path)
        .map_err(|e| durable_err(&key_path, format!("open keeper key failed: {e}")))?;
    let mut bytes = Vec::with_capacity(33);
    file.read_to_end(&mut bytes)
        .map_err(|e| durable_err(&key_path, format!("read keeper key failed: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| Error::InvalidToken {
        reason: format!("keeper key length {} does not equal 32 bytes", v.len()),
    })
}

/// Read `<keeper_dir>/key` and verify its SHA-256 matches `expected_sha256`.
///
/// # Errors
///
/// Returns [`Error::DurableState`] if reading fails or [`Error::InvalidToken`]
/// if the key length or SHA-256 digest does not match.
pub fn read_and_verify_key(keeper_dir: &Path, expected_sha256: &str) -> Result<[u8; 32]> {
    let key = read_key_file(keeper_dir)?;
    let actual = sha256_hex(&key);
    let expected_norm = expected_sha256.to_ascii_lowercase();
    if !ct_eq(actual.as_bytes(), expected_norm.as_bytes()) {
        return Err(Error::InvalidToken {
            reason: "keeper key SHA-256 digest mismatch".to_owned(),
        });
    }
    Ok(key)
}

/// Atomically write `<keeper_dir>/identity` (temp + `sync_all` + rename) (RFC 0009 §4).
///
/// # Errors
///
/// Returns [`Error::DurableState`] or [`Error::ExecutionFailed`] on serialization
/// or disk failure.
pub fn write_identity_atomic(keeper_dir: &Path, id: &KeeperIdentity) -> Result<()> {
    let json = serde_json::to_vec(id).map_err(|e| Error::ExecutionFailed {
        reason: format!("serialize keeper identity failed: {e}"),
    })?;
    write_atomic_file(keeper_dir, "identity", &json, true, false)
}

/// Read `<keeper_dir>/identity`, returning `Ok(None)` if absent.
///
/// # Errors
///
/// Returns [`Error::DurableState`] on I/O or JSON parse failure.
pub fn read_identity(keeper_dir: &Path) -> Result<Option<KeeperIdentity>> {
    let path = keeper_dir.join("identity");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(durable_err(&path, format!("read identity failed: {e}"))),
    };
    let id = serde_json::from_slice(&bytes)
        .map_err(|e| durable_err(&path, format!("parse keeper identity failed: {e}")))?;
    Ok(Some(id))
}

/// Return whether the keeper process described by `id` is alive (RFC 0009 §12).
#[must_use]
pub fn is_keeper_identity_alive(id: &KeeperIdentity) -> bool {
    #[cfg(unix)]
    {
        axp_sandbox::is_unix_process_alive(id.pid, id.start_time, &id.boot_id)
    }
    #[cfg(windows)]
    {
        axp_sandbox::windows::journal::is_owner_process_alive(id.pid, id.start_time)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = id;
        false
    }
}

fn compute_exit_hmac(key: &[u8; 32], record: &KeeperExitRecord) -> [u8; 32] {
    let mut canonical = Vec::with_capacity(64 + record.owner.len());
    canonical.extend_from_slice(&(record.owner.len() as u64).to_be_bytes());
    canonical.extend_from_slice(record.owner.as_bytes());
    match record.exit_code {
        Some(code) => {
            canonical.push(1);
            canonical.extend_from_slice(&code.to_be_bytes());
        }
        None => canonical.push(0),
    }
    match record.signal {
        Some(sig) => {
            canonical.push(1);
            canonical.extend_from_slice(&sig.to_be_bytes());
        }
        None => canonical.push(0),
    }
    let tag = record.reason.canonical_tag();
    canonical.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    canonical.extend_from_slice(tag);
    canonical.extend_from_slice(&(record.retained_frames.len() as u64).to_be_bytes());
    for frame in &record.retained_frames {
        canonical.extend_from_slice(&(frame.len() as u64).to_be_bytes());
        canonical.extend_from_slice(frame);
    }
    hmac_sha256(key, &[EXIT_HMAC_DOMAIN, &canonical])
}

/// Sign `record` with HMAC-SHA256 and atomically write `<keeper_dir>/exit`
/// (temp + `sync_all` + rename + directory sync) (RFC 0009 §7).
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] or [`Error::DurableState`] on failure.
pub fn write_exit_atomic(
    keeper_dir: &Path,
    key: &[u8; 32],
    record: &mut KeeperExitRecord,
) -> Result<()> {
    record.hmac_hex = encode_hex(&compute_exit_hmac(key, record));
    let json = serde_json::to_vec(record).map_err(|e| Error::ExecutionFailed {
        reason: format!("serialize keeper exit record failed: {e}"),
    })?;
    write_atomic_file(keeper_dir, "exit", &json, true, true)
}

/// Read `<keeper_dir>/exit` and verify both `owner == expected_owner` and the
/// HMAC-SHA256 signature under `key` (RFC 0009 §7).
///
/// Returns `Ok(None)` when the exit file is missing, malformed, has an owner
/// mismatch, or fails HMAC verification.
///
/// # Errors
///
/// Returns [`Error::DurableState`] on unexpected filesystem read errors.
pub fn read_and_verify_exit(
    keeper_dir: &Path,
    key: &[u8; 32],
    expected_owner: &str,
) -> Result<Option<KeeperExitRecord>> {
    let path = keeper_dir.join("exit");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(durable_err(&path, format!("read exit record failed: {e}"))),
    };
    let Ok(record) = serde_json::from_slice::<KeeperExitRecord>(&bytes) else {
        return Ok(None);
    };
    if record.owner != expected_owner {
        return Ok(None);
    }
    let Some(actual_hmac) = decode_hex_32(&record.hmac_hex) else {
        return Ok(None);
    };
    let expected_hmac = compute_exit_hmac(key, &record);
    if !verify_hmac(&expected_hmac, &actual_hmac) {
        return Ok(None);
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trip_and_mismatch_rejection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let digest = sha256_hex(&key);
        write_key_file(dir.path(), &key).expect("write key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("key"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = read_and_verify_key(dir.path(), &digest).expect("verify");
        assert_eq!(loaded, key);

        let bad_digest = "0".repeat(64);
        assert!(read_and_verify_key(dir.path(), &bad_digest).is_err());

        std::fs::write(dir.path().join("key"), b"short").expect("overwrite short");
        assert!(read_and_verify_key(dir.path(), &digest).is_err());
    }

    #[test]
    fn hmac_sha256_domain_and_constant_time_verify() {
        let key = [0x42u8; 32];
        let tag1 = hmac_sha256(&key, &[b"axp-keeper exit", b"j_1"]);
        let tag2 = hmac_sha256(&key, &[b"axp-keeper exit", b"j_1"]);
        assert!(verify_hmac(&tag1, &tag2));

        let mut flipped = tag2;
        flipped[31] ^= 1;
        assert!(!verify_hmac(&tag1, &flipped));

        let diff_domain = hmac_sha256(&key, &[b"axp-keeper other", b"j_1"]);
        assert!(!verify_hmac(&tag1, &diff_domain));

        let diff_key = [0x43u8; 32];
        assert!(!verify_hmac(
            &tag1,
            &hmac_sha256(&diff_key, &[b"axp-keeper exit", b"j_1"])
        ));
    }

    #[test]
    fn exit_record_hmac_round_trip_and_tamper_rejection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut record = KeeperExitRecord {
            owner: "j_7".to_owned(),
            exit_code: Some(0),
            signal: None,
            reason: KeeperExitReason::Exited,
            retained_frames: vec![b"hello".to_vec(), b"world".to_vec()],
            hmac_hex: String::new(),
        };
        write_exit_atomic(dir.path(), &key, &mut record).expect("write exit");
        assert_eq!(record.hmac_hex.len(), 64);

        let verified = read_and_verify_exit(dir.path(), &key, "j_7")
            .expect("read exit")
            .expect("valid exit");
        assert_eq!(verified, record);

        // Wrong expected owner is rejected as None.
        assert!(
            read_and_verify_exit(dir.path(), &key, "j_8")
                .expect("read wrong owner")
                .is_none()
        );

        // Wrong key is rejected as None.
        let other_key = generate_keeper_key().expect("other key");
        assert!(
            read_and_verify_exit(dir.path(), &other_key, "j_7")
                .expect("read wrong key")
                .is_none()
        );

        // Tampered exit_code is rejected as None.
        let mut tampered = record.clone();
        tampered.exit_code = Some(1);
        std::fs::write(
            dir.path().join("exit"),
            serde_json::to_vec(&tampered).expect("json"),
        )
        .expect("write tampered");
        assert!(
            read_and_verify_exit(dir.path(), &key, "j_7")
                .expect("read tampered")
                .is_none()
        );

        // Missing file returns None.
        let empty = tempfile::tempdir().expect("empty");
        assert!(
            read_and_verify_exit(empty.path(), &key, "j_7")
                .expect("read missing")
                .is_none()
        );
    }

    #[test]
    fn identity_atomic_write_read_and_liveness() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(read_identity(dir.path()).expect("missing").is_none());

        let id = KeeperIdentity::current().expect("current identity");
        write_identity_atomic(dir.path(), &id).expect("write identity");
        let loaded = read_identity(dir.path())
            .expect("read identity")
            .expect("present");
        assert_eq!(loaded, id);
        assert!(is_keeper_identity_alive(&loaded));

        let mut stale = loaded;
        stale.start_time = stale.start_time.saturating_add(1);
        assert!(!is_keeper_identity_alive(&stale));
    }
}
