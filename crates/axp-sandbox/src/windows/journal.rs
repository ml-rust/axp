//! Crash-safe CRC-32 ACL journal, overlapped Win32 lock coordination, atomic
//! compaction, and startup orphan sweep (RFC 0007 §§4, 5, 9).
//!
//! Pure-Rust journal record types, CRC-32 line encoding/decoding, torn-tail
//! handling, non-tail corruption rejection, compaction, and sweep
//! classification compile and are unit-tested on all host platforms.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use crate::EnforcementTier;
use crate::windows::acl::{FileIdentity, serde_u128_hex};
use crate::windows::{WindowsGrantCause, WindowsProfileId, WindowsSandboxError};

/// Maximum wait for the ACL journal lock before failing a request with
/// `grant_unenforced` / `acl_journal` (RFC 0007 §4).
pub const JOURNAL_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum wait per batch for a volume lock during a request walk before
/// failing with `grant_unenforced` / `acl_busy` (RFC 0007 §4).
pub const VOLUME_LOCK_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum wait per batch for a volume lock during startup sweep before
/// deferring that profile to the next startup (RFC 0007 §4).
pub const SWEEP_VOLUME_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Lifecycle state recorded for a profile entry in the ACL journal (RFC 0007 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    /// Appended before `CreateAppContainerProfile` (and before any ephemeral workspace mkdir).
    Creating,
}

/// Profile record persisted in the ACL journal (RFC 0007 §5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProfileJournalRecord {
    /// Validated `axp.<12hex>.<32hex>` profile name.
    pub profile_name: WindowsProfileId,
    /// Runtime host identifier.
    pub host_id: String,
    /// Owning session identifier.
    pub session_id: String,
    /// Owning job identifier (present for job-scoped profiles only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// `true` for session profiles created on a durable host.
    pub durable: bool,
    /// PID of the AXP runtime that owns this profile.
    pub owner_pid: u32,
    /// Process creation timestamp (`FILETIME` 100ns ticks) of `owner_pid`.
    pub owner_start_time: u64,
    /// Current lifecycle state (`creating`).
    pub state: ProfileState,
    /// Optional `DefaultWorkspace::PerSessionSubdir` owned by this session profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_workspace: Option<PathBuf>,
}

impl ProfileJournalRecord {
    /// Return this record with `owner_pid` and `owner_start_time` updated to
    /// name a keeper process as owner (RFC 0009 §14).
    #[must_use]
    pub fn record_with_owner(mut self, owner_pid: u32, owner_start_time: u64) -> Self {
        self.owner_pid = owner_pid;
        self.owner_start_time = owner_start_time;
        self
    }
}

/// Lifecycle state recorded for a grant root in the ACL journal (RFC 0007 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    /// Appended immediately before walking this grant root.
    Applying,
    /// Appended once the grant root's walk completes.
    Applied,
}

/// Grant-root record persisted in the ACL journal (RFC 0007 §5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrantJournalRecord {
    /// Profile identifier that owns this grant.
    pub profile_name: WindowsProfileId,
    /// String form of the AppContainer SID (`S-1-15-2-...`).
    pub profile_sid: String,
    /// Resolved root path (`\\?\` drive prefix stripped).
    pub root_path: PathBuf,
    /// Canonical volume GUID path (`\\?\Volume{...}\`).
    pub root_volume_guid: String,
    /// 128-bit file identifier of `root_path`.
    #[serde(with = "serde_u128_hex")]
    pub root_file_id: u128,
    /// Win32 access mask granted by this root walk.
    pub rights: u32,
    /// Current walk state (`applying` or `applied`).
    pub state: GrantState,
}

/// Per-object identity record appended before each batch of ACL writes
/// (RFC 0007 §5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectJournalRecord {
    /// Profile identifier that owns this modified object entry.
    pub profile_name: WindowsProfileId,
    /// Canonical volume GUID path (`\\?\Volume{...}\`).
    pub volume_guid: String,
    /// 128-bit file identifier on that volume.
    #[serde(with = "serde_u128_hex")]
    pub file_id: u128,
}

impl ObjectJournalRecord {
    /// Convert into a [`FileIdentity`].
    pub fn to_file_identity(&self) -> FileIdentity {
        FileIdentity::new(&self.volume_guid, self.file_id)
    }
}

/// Record stored on a single CRC-32-protected line of the ACL journal or a
/// profile's object file (RFC 0007 §5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalEntry {
    /// Profile creation/ownership record.
    Profile(ProfileJournalRecord),
    /// Grant root record (`applying` or `applied`).
    Grant(GrantJournalRecord),
    /// Modified object `(volume_guid, file_id)` batch entry.
    Object(ObjectJournalRecord),
    /// Tombstone retiring a profile once all ACLs, storage, and profile objects are deleted.
    RetireProfile {
        /// Retired profile name.
        profile_name: WindowsProfileId,
    },
}

enum LineDecodeError {
    /// Incomplete write, truncated UTF-8/JSON, missing/invalid CRC-32 (torn if on last line).
    SyntaxOrCrc(String),
    /// Valid CRC-32, but forged/corrupt schema (e.g. invalid `profile_name`), always fatal.
    SchemaOrForged(String),
}

fn decode_line_classified(line: &str) -> Result<JournalEntry, LineDecodeError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(LineDecodeError::SyntaxOrCrc(
            "empty journal line".to_string(),
        ));
    }
    let (json_part, crc_hex) = trimmed.rsplit_once(' ').ok_or_else(|| {
        LineDecodeError::SyntaxOrCrc("journal line missing trailing CRC-32 delimiter".to_string())
    })?;
    if crc_hex.len() != 8 || !crc_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LineDecodeError::SyntaxOrCrc(format!(
            "invalid CRC-32 hex suffix `{crc_hex}`"
        )));
    }
    let expected_crc = u32::from_str_radix(crc_hex, 16)
        .map_err(|e| LineDecodeError::SyntaxOrCrc(format!("invalid CRC-32 hex: {e}")))?;
    let actual_crc = crc32fast::hash(json_part.as_bytes());
    if actual_crc != expected_crc {
        return Err(LineDecodeError::SyntaxOrCrc(format!(
            "CRC-32 mismatch: expected {expected_crc:08x}, got {actual_crc:08x}"
        )));
    }

    // Checksum matched: the line was completely written, so any schema or
    // profile-name failure indicates a forged or corrupted record even at EOF.
    let entry: JournalEntry = serde_json::from_str(json_part)
        .map_err(|e| LineDecodeError::SchemaOrForged(format!("invalid journal JSON: {e}")))?;

    if let JournalEntry::Profile(p) = &entry
        && p.job_id.is_some()
        && p.ephemeral_workspace.is_some()
    {
        return Err(LineDecodeError::SchemaOrForged(
            "job profile record must not carry ephemeral_workspace".to_string(),
        ));
    }

    Ok(entry)
}

/// Encode a [`JournalEntry`] as a single compact JSON line with a trailing
/// 8-hex-digit CRC-32 and `\n` (RFC 0007 §5).
pub fn encode_journal_line(entry: &JournalEntry) -> Result<String, WindowsSandboxError> {
    let json = serde_json::to_string(entry).map_err(|e| WindowsSandboxError::GrantUnenforced {
        cause: WindowsGrantCause::AclJournal,
        path: None,
        message: Some(format!("failed to serialize journal entry: {e}")),
    })?;
    let crc = crc32fast::hash(json.as_bytes());
    Ok(format!("{json} {crc:08x}\n"))
}

/// Decode and CRC-verify a single journal line (RFC 0007 §5).
pub fn decode_journal_line(line: &str) -> Result<JournalEntry, WindowsSandboxError> {
    match decode_line_classified(line) {
        Ok(entry) => Ok(entry),
        Err(LineDecodeError::SyntaxOrCrc(reason) | LineDecodeError::SchemaOrForged(reason)) => {
            Err(WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!("corrupt ACL journal line: {reason}"),
            })
        }
    }
}

/// Aggregated state produced by replaying journal bytes (RFC 0007 §5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JournalReplay {
    /// Active (un-retired) profile records keyed by profile name.
    pub profiles: BTreeMap<WindowsProfileId, ProfileJournalRecord>,
    /// Active grant records per profile (deduplicated on `(root_volume_guid, root_file_id, rights)`).
    pub grants: BTreeMap<WindowsProfileId, Vec<GrantJournalRecord>>,
    /// Active modified-object identities per profile.
    pub objects: BTreeMap<WindowsProfileId, Vec<FileIdentity>>,
    /// Byte length of the valid prefix ending after the last complete valid line.
    pub valid_prefix_len: usize,
    /// `true` if an incomplete or syntactically/CRC-torn final tail was dropped.
    pub had_torn_tail: bool,
    /// Count of valid records replayed.
    pub entry_count: usize,
    /// Identities already stored in `objects`, so a replay dedupes in O(1) per record.
    object_seen:
        std::collections::HashMap<WindowsProfileId, std::collections::HashSet<FileIdentity>>,
    /// Raw volume strings seen in object records, mapped to one shared canonical value.
    volume_interner: std::collections::HashMap<String, std::sync::Arc<str>>,
}

impl JournalReplay {
    /// Apply a decoded entry to the in-memory replay state.
    pub fn apply_entry(&mut self, entry: JournalEntry) {
        self.entry_count = self.entry_count.saturating_add(1);
        match entry {
            JournalEntry::Profile(p) => {
                self.profiles.insert(p.profile_name.clone(), p);
            }
            JournalEntry::Grant(g) => {
                let list = self.grants.entry(g.profile_name.clone()).or_default();
                let new_root_id = FileIdentity::new(&g.root_volume_guid, g.root_file_id);
                if let Some(existing) = list.iter_mut().find(|cur| {
                    cur.rights == g.rights
                        && FileIdentity::new(&cur.root_volume_guid, cur.root_file_id)
                            .same_identity(&new_root_id)
                }) {
                    *existing = g;
                } else {
                    list.push(g);
                }
            }
            JournalEntry::Object(obj) => {
                let volume = match self.volume_interner.get(&obj.volume_guid) {
                    Some(shared) => std::sync::Arc::clone(shared),
                    None => {
                        let shared = FileIdentity::new(&obj.volume_guid, 0).volume_guid;
                        self.volume_interner
                            .insert(obj.volume_guid.clone(), std::sync::Arc::clone(&shared));
                        shared
                    }
                };
                let id = FileIdentity::in_volume(&volume, obj.file_id);
                let seen = self
                    .object_seen
                    .entry(obj.profile_name.clone())
                    .or_default();
                if seen.insert(id.clone()) {
                    self.objects
                        .entry(obj.profile_name.clone())
                        .or_default()
                        .push(id);
                }
            }
            JournalEntry::RetireProfile { profile_name } => {
                self.profiles.remove(&profile_name);
                self.grants.remove(&profile_name);
                self.objects.remove(&profile_name);
                self.object_seen.remove(&profile_name);
            }
        }
    }

    /// Return the live entries representing the compacted journal state:
    /// retired profiles, their grants/objects, and tombstones are dropped.
    pub fn compacted_entries(&self) -> Vec<JournalEntry> {
        let mut out = Vec::new();
        for (name, profile) in &self.profiles {
            out.push(JournalEntry::Profile(profile.clone()));
            if let Some(grants) = self.grants.get(name) {
                for g in grants {
                    out.push(JournalEntry::Grant(g.clone()));
                }
            }
            if let Some(objs) = self.objects.get(name) {
                for id in objs {
                    out.push(JournalEntry::Object(ObjectJournalRecord {
                        profile_name: name.clone(),
                        volume_guid: id.volume_guid.to_string(),
                        file_id: id.file_id,
                    }));
                }
            }
        }
        out
    }

    /// Encode the compacted journal state as UTF-8 bytes ready for atomic
    /// `MoveFileExW` replacement.
    pub fn encode_compacted(&self) -> Result<Vec<u8>, WindowsSandboxError> {
        let mut out = Vec::new();
        for entry in self.compacted_entries() {
            let line = encode_journal_line(&entry)?;
            out.extend_from_slice(line.as_bytes());
        }
        Ok(out)
    }

    /// Active profiles belonging to `host_id`.
    pub fn active_profiles_for_host(&self, host_id: &str) -> Vec<&ProfileJournalRecord> {
        self.profiles
            .values()
            .filter(|p| p.host_id == host_id)
            .collect()
    }

    /// Active profiles whose `WindowsProfileId::host_hash()` matches `host_hash`.
    pub fn active_profiles_for_host_hash(&self, host_hash: &str) -> Vec<&ProfileJournalRecord> {
        self.profiles
            .values()
            .filter(|p| p.profile_name.host_hash().eq_ignore_ascii_case(host_hash))
            .collect()
    }
}

/// Replay raw journal bytes (RFC 0007 §5).
///
/// - Drops a torn final line (missing trailing `\n`, truncated UTF-8/JSON, or
///   bad CRC on the last line) and sets `had_torn_tail = true` and
///   `valid_prefix_len` to the byte offset right after the last valid line.
/// - Returns `WindowsSandboxError::Unavailable` on any non-tail corruption or
///   any valid-CRC forged/invalid-schema record (even on the last line).
pub fn replay_journal_bytes(bytes: &[u8]) -> Result<JournalReplay, WindowsSandboxError> {
    let mut replay = JournalReplay::default();
    if bytes.is_empty() {
        return Ok(replay);
    }

    let mut pos = 0usize;
    let mut line_no = 0usize;

    while pos < bytes.len() {
        line_no = line_no.saturating_add(1);
        let rel_nl = bytes[pos..].iter().position(|&b| b == b'\n');
        let (line_end, has_nl, is_last) = match rel_nl {
            Some(off) => {
                let end = pos + off + 1;
                (end, true, end == bytes.len())
            }
            None => (bytes.len(), false, true),
        };

        let slice = &bytes[pos..line_end];
        let line_str = match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(err) => {
                if is_last {
                    replay.had_torn_tail = true;
                    break;
                }
                return Err(WindowsSandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    reason: format!("ACL journal line {line_no} is not valid UTF-8: {err}"),
                });
            }
        };

        if !has_nl {
            // Line never received its terminating `\n`: treat as torn tail even if
            // prefix bytes happened to form valid text.
            replay.had_torn_tail = true;
            break;
        }

        match decode_line_classified(line_str) {
            Ok(entry) => {
                replay.apply_entry(entry);
                replay.valid_prefix_len = line_end;
                pos = line_end;
            }
            Err(LineDecodeError::SyntaxOrCrc(msg)) => {
                if is_last {
                    replay.had_torn_tail = true;
                    break;
                }
                return Err(WindowsSandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    reason: format!("corrupt ACL journal at line {line_no}: {msg}"),
                });
            }
            Err(LineDecodeError::SchemaOrForged(msg)) => {
                return Err(WindowsSandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    reason: format!("invalid ACL journal record at line {line_no}: {msg}"),
                });
            }
        }
    }

    Ok(replay)
}

/// Number of trailing bytes that an append reads to check the last journal line.
pub const JOURNAL_TAIL_WINDOW: usize = 64 * 1024;

/// Outcome of checking only the last line of a journal before an append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailCheck {
    /// The journal is empty or ends with a complete, valid line.
    Clean,
    /// The last line is torn. Truncate the file to this byte length.
    TruncateTo(u64),
    /// The tail window holds no line start. Replay the whole file instead.
    NeedsFullReplay,
}

/// Check the last line of a journal without replaying every record.
///
/// `window` holds the last bytes of the file, which starts at byte
/// `window_start` of a file `total_len` bytes long. The result follows the
/// torn-tail rule of [`replay_journal_bytes`].
pub fn check_journal_tail(
    window: &[u8],
    window_start: u64,
    total_len: u64,
) -> Result<TailCheck, WindowsSandboxError> {
    if total_len == 0 || window.is_empty() {
        return Ok(TailCheck::Clean);
    }
    let ends_with_newline = window.last() == Some(&b'\n');
    let body = if ends_with_newline {
        &window[..window.len() - 1]
    } else {
        window
    };
    let prev_newline = body.iter().rposition(|&b| b == b'\n');
    let line_start = match prev_newline {
        Some(pos) => pos + 1,
        None if window_start == 0 => 0,
        None => return Ok(TailCheck::NeedsFullReplay),
    };
    let abs_line_start = window_start + line_start as u64;
    if !ends_with_newline {
        return Ok(TailCheck::TruncateTo(abs_line_start));
    }
    let Ok(line) = std::str::from_utf8(&window[line_start..]) else {
        return Ok(TailCheck::TruncateTo(abs_line_start));
    };
    match decode_line_classified(line) {
        Ok(_) => Ok(TailCheck::Clean),
        Err(LineDecodeError::SyntaxOrCrc(_)) => Ok(TailCheck::TruncateTo(abs_line_start)),
        Err(LineDecodeError::SchemaOrForged(msg)) => Err(WindowsSandboxError::Unavailable {
            tier: EnforcementTier::ProcessToken,
            reason: format!("invalid ACL journal record at end of file: {msg}"),
        }),
    }
}

/// Decision made by startup sweep for a single [`ProfileJournalRecord`]
/// (RFC 0007 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepAction {
    /// Owner process is alive (or access denied checking it): leave untouched.
    KeepLiveOwner,
    /// Durable session profile belonging to a different `host_id`: leave untouched.
    KeepOtherDurableHost,
    /// Durable session profile on this `host_id` that this runtime is restoring.
    RestoreDurableSession,
    /// Orphaned profile: remove ACLs, ephemeral workspace (if session), and delete profile.
    RemoveOrphan,
}

/// Pure-Rust sweep classification for a profile record (RFC 0007 §5).
pub fn classify_profile_for_sweep(
    record: &ProfileJournalRecord,
    current_host_id: &str,
    durable_host: bool,
    restored_session_ids: &BTreeSet<String>,
    owner_alive: bool,
) -> SweepAction {
    if record.durable && record.host_id != current_host_id {
        return SweepAction::KeepOtherDurableHost;
    }
    if owner_alive {
        return SweepAction::KeepLiveOwner;
    }
    if record.durable
        && record.host_id == current_host_id
        && durable_host
        && record.job_id.is_none()
        && restored_session_ids.contains(&record.session_id)
    {
        return SweepAction::RestoreDurableSession;
    }
    SweepAction::RemoveOrphan
}

/// What [`AclJournal::remove_dead_owner_job_profile`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobProfileRemoval {
    /// The ACL entries, the profile and its record are gone.
    Removed,
    /// The owner process still runs. Nothing changed.
    OwnerRunning,
    /// No job-scoped record of the profile exists. Nothing changed.
    NotJobProfile,
}

/// Parse `<owner_pid>-<owner_start_time>-<session_id>` from a `state\tmp\`
/// directory name (RFC 0007 §§3, 5).
pub fn parse_tmp_dir_owner(name: &str) -> Option<(u32, u64)> {
    let mut parts = name.splitn(3, '-');
    let pid = parts.next()?.parse::<u32>().ok()?;
    let start_time = parts.next()?.parse::<u64>().ok()?;
    let session_id = parts.next()?;
    if session_id.is_empty() {
        return None;
    }
    Some((pid, start_time))
}

/// Parse `scratch-<owner_pid>-<owner_start_time>-<random>` from a startup
/// check scratch directory name under `state_root` (RFC 0007 §§5, 8).
pub fn parse_scratch_dir_owner(name: &str) -> Option<(u32, u64)> {
    let rest = name.strip_prefix("scratch-")?;
    parse_tmp_dir_owner(rest)
}

/// Deterministic filename inside `acl-journal\` for a volume lock file
/// (RFC 0007 §4).
pub fn volume_lock_filename(volume_guid: &str) -> String {
    if let Some(start) = volume_guid.find('{')
        && let Some(end_rel) = volume_guid[start + 1..].find('}')
    {
        let inner = &volume_guid[start + 1..start + 1 + end_rel];
        if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return format!("vol-{}.lock", inner.to_ascii_lowercase());
        }
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(volume_guid.as_bytes());
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("vol-{hex}.lock")
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::{BTreeSet, HashSet};
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::mem::{offset_of, size_of};
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, FILETIME, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetSecurityInfo,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetKernelObjectSecurity,
        GetLengthSid, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        InitializeSecurityDescriptor, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LockFileEx,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING,
        READ_CONTROL, UnlockFileEx, WRITE_DAC,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetProcessTimes, INFINITE, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
    use windows_sys::core::PWSTR;

    use super::{
        JOURNAL_LOCK_TIMEOUT, JOURNAL_TAIL_WINDOW, JobProfileRemoval, JournalEntry, JournalReplay,
        ObjectJournalRecord, ProfileJournalRecord, SweepAction, TailCheck, check_journal_tail,
        classify_profile_for_sweep, encode_journal_line, parse_scratch_dir_owner,
        parse_tmp_dir_owner, replay_journal_bytes, volume_lock_filename,
    };
    use crate::EnforcementTier;
    use crate::windows::acl::{
        FileIdentity, GrantAccess, PinnedGrantRoot, remove_profile_acls, reopen_and_pin_root,
    };
    use crate::windows::profile::{
        OwnedHandle, OwnedSid, delete_profile_by_name, delete_tree_safe, path_to_wide_nul,
    };
    use crate::windows::win_util::known_folder_path;
    use crate::windows::{WindowsGrantCause, WindowsProfileId, WindowsSandboxError};

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer returned by `SetEntriesInAclW`.
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    /// Return default `(axp_root, journal_dir, state_root)` paths under
    /// `%LOCALAPPDATA%\axp` (RFC 0007 §5).
    pub fn default_axp_dirs() -> Result<(PathBuf, PathBuf, PathBuf), WindowsSandboxError> {
        let local_app_data = if let Some(path) = known_folder_path(&FOLDERID_LocalAppData) {
            path
        } else {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .ok_or_else(|| WindowsSandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    reason: "unable to locate LOCALAPPDATA".to_string(),
                })?
        };
        let axp_root = local_app_data.join("axp");
        let journal_dir = axp_root.join("acl-journal");
        let state_root = axp_root.join("state");
        Ok((axp_root, journal_dir, state_root))
    }

    struct ProtectedSecurity {
        _user: OwnedSid,
        _system: OwnedSid,
        _acl_guard: LocalMemGuard,
        sd: SECURITY_DESCRIPTOR,
    }

    impl ProtectedSecurity {
        fn new(inherit_children: bool) -> Result<Self, WindowsSandboxError> {
            let user = OwnedSid::current_process_user()?;
            let system = OwnedSid::local_system()?;
            let inheritance = if inherit_children {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                NO_INHERITANCE
            };
            let entries = [
                EXPLICIT_ACCESS_W {
                    grfAccessPermissions: FILE_ALL_ACCESS_MASK,
                    grfAccessMode: GRANT_ACCESS,
                    grfInheritance: inheritance,
                    Trustee: TRUSTEE_W {
                        pMultipleTrustee: ptr::null_mut(),
                        MultipleTrusteeOperation: 0,
                        TrusteeForm: TRUSTEE_IS_SID,
                        TrusteeType: TRUSTEE_IS_USER,
                        ptstrName: user.as_psid() as PWSTR,
                    },
                },
                EXPLICIT_ACCESS_W {
                    grfAccessPermissions: FILE_ALL_ACCESS_MASK,
                    grfAccessMode: GRANT_ACCESS,
                    grfInheritance: inheritance,
                    Trustee: TRUSTEE_W {
                        pMultipleTrustee: ptr::null_mut(),
                        MultipleTrusteeOperation: 0,
                        TrusteeForm: TRUSTEE_IS_SID,
                        TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                        ptstrName: system.as_psid() as PWSTR,
                    },
                },
            ];
            let mut acl: *mut ACL = ptr::null_mut();
            // SAFETY: `user` and `system` SIDs outlive `SetEntriesInAclW`.
            let err = unsafe {
                SetEntriesInAclW(
                    entries.len() as u32,
                    entries.as_ptr(),
                    ptr::null(),
                    &mut acl,
                )
            };
            if err != 0 || acl.is_null() {
                return Err(WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: None,
                    message: Some(format!(
                        "SetEntriesInAclW for protected owner+SYSTEM DACL failed: win32={err}"
                    )),
                });
            }
            let acl_guard = LocalMemGuard(acl.cast::<c_void>());
            let mut sd = SECURITY_DESCRIPTOR::default();
            let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
            // SAFETY: `sd` is stack storage for `SECURITY_DESCRIPTOR`.
            if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "InitializeSecurityDescriptor failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: `acl` stays alive inside `_acl_guard` for the lifetime of `ProtectedSecurity`.
            if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl, 0) } == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetSecurityDescriptorDacl failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            Ok(Self {
                _user: user,
                _system: system,
                _acl_guard: acl_guard,
                sd,
            })
        }

        fn acl_ptr(&self) -> *mut ACL {
            self._acl_guard.0.cast::<ACL>()
        }

        fn security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut self.sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                bInheritHandle: 0,
            }
        }
    }

    fn dacl_matches_owner_system(
        handle: HANDLE,
        user_sid: &OwnedSid,
        system_sid: &OwnedSid,
        expected_inherit_flags: u8,
    ) -> bool {
        let mut needed: u32 = 0;
        // SAFETY: probe buffer length for `DACL_SECURITY_INFORMATION`.
        unsafe {
            let _ = GetKernelObjectSecurity(
                handle,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return false;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned with `needed` capacity.
        if unsafe {
            GetKernelObjectSecurity(
                handle,
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return false;
        }
        let sd_ptr: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast::<c_void>();
        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        // SAFETY: `sd_ptr` is valid.
        if unsafe { GetSecurityDescriptorControl(sd_ptr, &mut control, &mut rev) } == 0 {
            return false;
        }
        if (control & SE_DACL_PROTECTED) == 0 {
            return false;
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is valid.
        if unsafe { GetSecurityDescriptorDacl(sd_ptr, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return false;
        }
        let mut size_info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` is valid.
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return false;
        }
        if size_info.AceCount != 2 {
            return false;
        }
        // SAFETY: `user_sid` and `system_sid` are valid.
        let min_len = offset_of!(ACCESS_ALLOWED_ACE, SidStart)
            + unsafe { GetLengthSid(user_sid.as_psid()).min(GetLengthSid(system_sid.as_psid())) }
                as usize;
        let mut saw_user = false;
        let mut saw_system = false;
        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return false;
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER`.
            let hdr = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE
                || hdr.AceFlags != expected_inherit_flags
                || (hdr.AceSize as usize) < min_len
            {
                return false;
            }
            // SAFETY: `ace_ptr` is `ACCESS_ALLOWED_ACE`.
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            if (ace.Mask & FILE_ALL_ACCESS_MASK) != FILE_ALL_ACCESS_MASK {
                return false;
            }
            let psid = (&ace.SidStart as *const u32) as PSID;
            // SAFETY: `psid`, `user_sid`, and `system_sid` are valid SIDs.
            unsafe {
                if EqualSid(psid, user_sid.as_psid()) != 0 {
                    saw_user = true;
                } else if EqualSid(psid, system_sid.as_psid()) != 0 {
                    saw_system = true;
                } else {
                    return false;
                }
            }
        }
        saw_user && saw_system
    }

    /// Ensure `path` carries a `PROTECTED_DACL_SECURITY_INFORMATION` DACL
    /// admitting ONLY the current AXP user and `SYSTEM`, resetting it if
    /// widened or unprotected (RFC 0007 §§5, 10).
    pub fn ensure_protected_owner_system_dacl(
        path: &Path,
        inherit_children: bool,
    ) -> Result<(), WindowsSandboxError> {
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclJournal,
            path: Some(path.to_path_buf()),
            message: Some(format!(
                "CreateFileW(WRITE_DAC) failed on `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            )),
        })?;

        let user = OwnedSid::current_process_user()?;
        let system = OwnedSid::local_system()?;
        let expected_flags = if inherit_children {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT as u8
        } else {
            0
        };
        if dacl_matches_owner_system(handle.as_raw(), &user, &system, expected_flags) {
            return Ok(());
        }

        let sec = ProtectedSecurity::new(inherit_children)?;
        // SAFETY: `handle` is open with `WRITE_DAC` and `sec.acl_ptr()` is valid.
        let err = unsafe {
            SetSecurityInfo(
                handle.as_raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                sec.acl_ptr(),
                ptr::null(),
            )
        };
        if err != 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclJournal,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "SetSecurityInfo(owner+SYSTEM protected DACL) failed on `{}`: win32={err}",
                    path.display()
                )),
            });
        }
        Ok(())
    }

    /// Owner+SYSTEM security descriptor for new journal files, built once.
    struct SharedProtectedSecurity(Option<ProtectedSecurity>);

    // SAFETY: the descriptor holds raw pointers to memory it owns. Every use
    // happens under the mutex that wraps it, so no two threads touch it at once.
    unsafe impl Send for SharedProtectedSecurity {}

    static FILE_SECURITY: Mutex<SharedProtectedSecurity> =
        Mutex::new(SharedProtectedSecurity(None));

    fn open_protected_file(
        path: &Path,
        desired_access: u32,
        creation_disposition: u32,
        flags_and_attrs: u32,
        cause_on_fail: WindowsGrantCause,
    ) -> Result<OwnedHandle, WindowsSandboxError> {
        let mut shared = FILE_SECURITY.lock().unwrap_or_else(|p| p.into_inner());
        if shared.0.is_none() {
            shared.0 = Some(ProtectedSecurity::new(false)?);
        }
        let Some(sec) = shared.0.as_mut() else {
            return Err(WindowsSandboxError::Apply {
                reason: "journal security descriptor missing".to_string(),
            });
        };
        let sa = sec.security_attributes();
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is NUL-terminated UTF-16 and `sa` owns valid SD + ACL for this call.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &sa,
                creation_disposition,
                flags_and_attrs,
                ptr::null_mut(),
            )
        };
        OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::GrantUnenforced {
            cause: cause_on_fail,
            path: Some(path.to_path_buf()),
            message: Some(format!(
                "CreateFileW(`{}`) failed: {}",
                path.display(),
                io::Error::last_os_error()
            )),
        })
    }

    /// RAII exclusive byte-range lock guard backed by overlapped `LockFileEx`
    /// on a dedicated lock file in `acl-journal\` (RFC 0007 §4).
    #[derive(Debug)]
    pub struct FileLockGuard {
        handle: OwnedHandle,
    }

    impl Drop for FileLockGuard {
        fn drop(&mut self) {
            let mut ov = OVERLAPPED::default();
            // SAFETY: `self.handle` holds an exclusive lock on byte `[0, 1)`.
            unsafe {
                let _ = UnlockFileEx(self.handle.as_raw(), 0, 1, 0, &mut ov);
            }
        }
    }

    fn acquire_overlapped_lock(
        lock_path: &Path,
        timeout: Option<Duration>,
        timeout_cause: WindowsGrantCause,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<FileLockGuard, WindowsSandboxError> {
        if let Some(rx) = cancel
            && *rx.borrow()
        {
            return Err(WindowsSandboxError::Apply {
                reason: "lock acquisition cancelled".to_string(),
            });
        }

        let file_h = open_protected_file(
            lock_path,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            WindowsGrantCause::AclJournal,
        )?;

        // SAFETY: manual-reset, initially unsignaled unnamed Win32 event.
        let raw_ev = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let ov_event =
            OwnedHandle::new(raw_ev).ok_or_else(|| WindowsSandboxError::GrantUnenforced {
                cause: timeout_cause,
                path: Some(lock_path.to_path_buf()),
                message: Some(format!(
                    "CreateEventW failed: {}",
                    io::Error::last_os_error()
                )),
            })?;

        let mut ov = OVERLAPPED {
            hEvent: ov_event.as_raw(),
            ..Default::default()
        };

        // SAFETY: `file_h` was opened with `FILE_FLAG_OVERLAPPED`; `ov` stays pinned
        // on this stack frame until either synchronous completion or `GetOverlappedResult(..., TRUE)`.
        let ok = unsafe { LockFileEx(file_h.as_raw(), LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut ov) };
        if ok != 0 {
            return Ok(FileLockGuard { handle: file_h });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: timeout_cause,
                path: Some(lock_path.to_path_buf()),
                message: Some(format!("LockFileEx failed: {err}")),
            });
        }

        // Optional instant cancellation bridge when inside a Tokio runtime.
        let mut cancel_event_opt: Option<Arc<OwnedHandle>> = None;
        let mut cancel_task_opt: Option<tokio::task::JoinHandle<()>> = None;
        if let Some(rx) = cancel
            && let Ok(rt) = tokio::runtime::Handle::try_current()
            && let Some(ev) = OwnedHandle::new(unsafe {
                // SAFETY: manual-reset unnamed Win32 event.
                CreateEventW(ptr::null(), 1, 0, ptr::null())
            })
        {
            let mut rx_clone = rx.clone();
            // The task owns one reference to the event. The event closes only
            // after both this function and the task drop it, so an aborted task
            // can never signal a closed handle.
            let ev = Arc::new(ev);
            let task_ev = Arc::clone(&ev);
            let jh = rt.spawn(async move {
                loop {
                    if *rx_clone.borrow() {
                        // SAFETY: `task_ev` keeps the event handle open for this call.
                        unsafe {
                            let _ = SetEvent(task_ev.as_raw());
                        }
                        break;
                    }
                    if rx_clone.changed().await.is_err() {
                        break;
                    }
                }
            });
            cancel_event_opt = Some(ev);
            cancel_task_opt = Some(jh);
        }

        let start = Instant::now();
        let outcome = loop {
            if let Some(rx) = cancel
                && *rx.borrow()
            {
                break Err(WindowsSandboxError::Apply {
                    reason: "lock acquisition cancelled".to_string(),
                });
            }

            let wait_ms = match timeout {
                None => {
                    if cancel.is_some() && cancel_event_opt.is_none() {
                        50
                    } else {
                        INFINITE
                    }
                }
                Some(limit) => {
                    let elapsed = start.elapsed();
                    if elapsed >= limit {
                        break Err(WindowsSandboxError::GrantUnenforced {
                            cause: timeout_cause,
                            path: Some(lock_path.to_path_buf()),
                            message: Some(format!(
                                "timed out after {}s waiting for lock `{}`",
                                limit.as_secs(),
                                lock_path.display()
                            )),
                        });
                    }
                    let rem = limit - elapsed;
                    let slice = if cancel.is_some() && cancel_event_opt.is_none() {
                        rem.min(Duration::from_millis(50))
                    } else {
                        rem
                    };
                    slice.as_millis().min(u32::MAX as u128 - 1) as u32
                }
            };

            let wait_res = if let Some(cancel_ev) = &cancel_event_opt {
                let handles = [ov_event.as_raw(), cancel_ev.as_raw()];
                // SAFETY: both event handles are valid and stay alive across wait.
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) }
            } else {
                // SAFETY: `ov_event` is valid.
                unsafe { WaitForSingleObject(ov_event.as_raw(), wait_ms) }
            };

            if wait_res == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                // SAFETY: `ov` completed (`ov_event` signaled); query final overlapped status.
                let res = unsafe { GetOverlappedResult(file_h.as_raw(), &ov, &mut transferred, 1) };
                if res != 0 {
                    break Ok(());
                }
                break Err(WindowsSandboxError::GrantUnenforced {
                    cause: timeout_cause,
                    path: Some(lock_path.to_path_buf()),
                    message: Some(format!(
                        "GetOverlappedResult failed: {}",
                        io::Error::last_os_error()
                    )),
                });
            } else if wait_res == WAIT_OBJECT_0 + 1 {
                break Err(WindowsSandboxError::Apply {
                    reason: "lock acquisition cancelled".to_string(),
                });
            } else if wait_res == WAIT_TIMEOUT {
                if let Some(limit) = timeout
                    && start.elapsed() >= limit
                {
                    break Err(WindowsSandboxError::GrantUnenforced {
                        cause: timeout_cause,
                        path: Some(lock_path.to_path_buf()),
                        message: Some(format!(
                            "timed out after {}s waiting for lock `{}`",
                            limit.as_secs(),
                            lock_path.display()
                        )),
                    });
                }
                continue;
            } else {
                break Err(WindowsSandboxError::GrantUnenforced {
                    cause: timeout_cause,
                    path: Some(lock_path.to_path_buf()),
                    message: Some(format!(
                        "WaitForMultipleObjects failed ({wait_res}): {}",
                        io::Error::last_os_error()
                    )),
                });
            }
        };

        if let Some(jh) = cancel_task_opt {
            jh.abort();
        }

        match outcome {
            Ok(()) => Ok(FileLockGuard { handle: file_h }),
            Err(err) => {
                // SAFETY: `ov` is still pending on this stack frame; cancel it and wait
                // synchronously for completion BEFORE returning so kernel never writes to
                // freed stack memory. If it raced and succeeded, immediately unlock.
                unsafe {
                    let _ = CancelIoEx(file_h.as_raw(), &ov);
                    let mut transferred: u32 = 0;
                    if GetOverlappedResult(file_h.as_raw(), &ov, &mut transferred, 1) != 0 {
                        let mut unlock_ov = OVERLAPPED::default();
                        let _ = UnlockFileEx(file_h.as_raw(), 0, 1, 0, &mut unlock_ov);
                    }
                }
                Err(err)
            }
        }
    }

    /// Acquire the exclusive volume lock for `volume_guid` using overlapped
    /// `LockFileEx` + `CancelIoEx` (RFC 0007 §4).
    ///
    /// - Request walks pass `Some(Duration::from_secs(120))` -> `AclBusy`.
    /// - Startup sweep passes `Some(Duration::from_secs(30))` -> `AclBusy`.
    /// - Background removal passes `None` (unlimited).
    pub fn acquire_volume_lock(
        journal_dir: &Path,
        volume_guid: &str,
        timeout: Option<Duration>,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<FileLockGuard, WindowsSandboxError> {
        let lock_path = journal_dir.join(volume_lock_filename(volume_guid));
        acquire_overlapped_lock(&lock_path, timeout, WindowsGrantCause::AclBusy, cancel)
    }

    /// Acquire the exclusive ACL journal lock using overlapped `LockFileEx` +
    /// `CancelIoEx` (RFC 0007 §4).
    ///
    /// Default request timeout is 30 seconds -> `AclJournal`.
    pub fn acquire_journal_lock(
        journal_dir: &Path,
        timeout: Option<Duration>,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<FileLockGuard, WindowsSandboxError> {
        let lock_path = journal_dir.join("journal.lock");
        acquire_overlapped_lock(&lock_path, timeout, WindowsGrantCause::AclJournal, cancel)
    }

    /// Return `(std::process::id(), owner_start_time_100ns)` for the running AXP process.
    pub fn current_process_identity() -> Result<(u32, u64), WindowsSandboxError> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; outputs are valid stack `FILETIME`s.
        if unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetProcessTimes(current) failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        let start = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        Ok((std::process::id(), start))
    }

    /// Determine whether `(pid, expected_start_time)` is still running
    /// (RFC 0007 §5).
    ///
    /// Dead when: `pid == 0`, no process has `pid`, the process at `pid` has a
    /// different creation timestamp (PID reuse), or that process has exited.
    /// When `OpenProcess` returns `ERROR_ACCESS_DENIED`, counts as alive.
    pub fn is_owner_process_alive(pid: u32, expected_start_time: u64) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: queries limited process metadata for `pid`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let Some(handle) = OwnedHandle::new(raw) else {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_ACCESS_DENIED {
                return true;
            }
            if code == ERROR_INVALID_PARAMETER {
                return false;
            }
            return true;
        };

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe {
            GetProcessTimes(
                handle.as_raw(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return true;
        }
        let actual_start =
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        if actual_start != expected_start_time {
            return false;
        }
        // An exited process stays openable while any handle to it is open.
        // Its exit time is then set. `PROCESS_QUERY_LIMITED_INFORMATION`
        // carries no `SYNCHRONIZE` right, so a wait on the handle would fail.
        exit.dwHighDateTime == 0 && exit.dwLowDateTime == 0
    }

    fn open_shared_file_std(path: &Path, write: bool) -> Result<File, WindowsSandboxError> {
        let access = FILE_GENERIC_READ | if write { FILE_GENERIC_WRITE } else { 0 };
        let h = open_protected_file(
            path,
            access,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            WindowsGrantCause::AclJournal,
        )?;
        let raw = h.as_raw();
        std::mem::forget(h);
        // SAFETY: ownership of valid open handle transfers exclusively to `File`.
        Ok(unsafe { File::from_raw_handle(raw as RawHandle) })
    }

    fn read_file_if_exists(path: &Path) -> Result<Option<Vec<u8>>, WindowsSandboxError> {
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is NUL-terminated UTF-16; always shares delete/read/write.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if code == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND
                || code == windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND
            {
                return Ok(None);
            }
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclJournal,
                path: Some(path.to_path_buf()),
                message: Some(format!("failed to read `{}`: {err}", path.display())),
            });
        }
        let h = OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclJournal,
            path: Some(path.to_path_buf()),
            message: Some("invalid file handle reading journal".to_string()),
        })?;
        let raw_h = h.as_raw();
        std::mem::forget(h);
        // SAFETY: ownership transfers to `File`.
        let mut f = unsafe { File::from_raw_handle(raw_h as RawHandle) };
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|e| WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclJournal,
                path: Some(path.to_path_buf()),
                message: Some(format!("read failed on `{}`: {e}", path.display())),
            })?;
        Ok(Some(buf))
    }

    /// Truncate a torn last line and position `file` at its end for an append.
    ///
    /// Reads only the last [`JOURNAL_TAIL_WINDOW`] bytes. It replays the whole
    /// file only when the last line is longer than the window.
    fn prepare_append(file: &mut File, path: &Path) -> Result<(), WindowsSandboxError> {
        let io_err = |what: &str, e: io::Error| WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclJournal,
            path: Some(path.to_path_buf()),
            message: Some(format!("{what} failed on `{}`: {e}", path.display())),
        };
        let total_len = file.metadata().map_err(|e| io_err("stat", e))?.len();
        let window_len = total_len.min(JOURNAL_TAIL_WINDOW as u64);
        let window_start = total_len - window_len;
        file.seek(SeekFrom::Start(window_start))
            .map_err(|e| io_err("seek", e))?;
        let mut window = vec![0u8; window_len as usize];
        file.read_exact(&mut window)
            .map_err(|e| io_err("read", e))?;
        let new_len = match check_journal_tail(&window, window_start, total_len)? {
            TailCheck::Clean => total_len,
            TailCheck::TruncateTo(len) => len,
            TailCheck::NeedsFullReplay => {
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| io_err("seek", e))?;
                let mut existing = Vec::new();
                file.read_to_end(&mut existing)
                    .map_err(|e| io_err("read", e))?;
                replay_journal_bytes(&existing)?.valid_prefix_len as u64
            }
        };
        if new_len != total_len {
            file.set_len(new_len)
                .map_err(|e| io_err("truncate of torn tail", e))?;
        }
        file.seek(SeekFrom::Start(new_len))
            .map_err(|e| io_err("seek", e))?;
        Ok(())
    }

    /// Durable session profile inspected during [`AclJournal::startup_sweep`].
    #[derive(Debug)]
    pub struct RestoredSessionProfile {
        /// Profile identifier (`axp.<12hex>.<32hex>`).
        pub profile_name: WindowsProfileId,
        /// Restored session identifier.
        pub session_id: String,
        /// Derived AppContainer SID.
        pub sid: OwnedSid,
        /// Ephemeral workspace kept by the restored session, if any.
        pub ephemeral_workspace: Option<PathBuf>,
        /// Outcome of re-opening and re-pinning every grant root by `(volume_guid, file_id)`.
        pub grants_result: Result<Vec<PinnedGrantRoot>, WindowsSandboxError>,
    }

    /// Summary returned by [`AclJournal::startup_sweep`].
    #[derive(Debug, Default)]
    pub struct SweepReport {
        /// Durable session profiles matched against `restored_session_ids`.
        pub restored_profiles: Vec<RestoredSessionProfile>,
        /// Orphaned profiles completely removed and retired.
        pub removed_profiles: Vec<WindowsProfileId>,
        /// Orphaned profiles deferred (e.g. 30s volume lock timeout) for next startup.
        pub deferred_profiles: Vec<WindowsProfileId>,
        /// Number of dead-owner `state\tmp\*` directories deleted.
        pub removed_tmp_dirs: usize,
        /// Number of dead-owner `state\scratch-*` directories deleted.
        pub removed_scratch_dirs: usize,
    }

    /// Persistent ACL journal manager (`%LOCALAPPDATA%\axp\acl-journal\`) with
    /// owner + `SYSTEM` protected DACLs and atomic compaction (RFC 0007 §§4, 5).
    #[derive(Debug)]
    pub struct AclJournal {
        journal_dir: PathBuf,
        state_root: PathBuf,
        validated_object_files: Mutex<HashSet<WindowsProfileId>>,
        retired_since_compact: std::sync::atomic::AtomicUsize,
    }

    /// Compact the journal after this many retirements by one runtime.
    const COMPACT_AFTER_RETIREMENTS: usize = 256;

    impl AclJournal {
        /// Open or create the default per-user journal and state directories
        /// under `%LOCALAPPDATA%\axp`, enforcing owner + `SYSTEM` protected DACLs.
        pub fn open_default() -> Result<Self, WindowsSandboxError> {
            let (axp_root, journal_dir, state_root) = default_axp_dirs()?;
            Self::ensure_protected_tree(&axp_root, &journal_dir, &state_root)?;
            Ok(Self {
                journal_dir,
                state_root,
                validated_object_files: Mutex::new(HashSet::new()),
                retired_since_compact: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        /// Open or create an [`AclJournal`] at explicit `journal_dir` and
        /// `state_root` paths (for custom deployments or isolated tests).
        pub fn open(
            journal_dir: PathBuf,
            state_root: PathBuf,
        ) -> Result<Self, WindowsSandboxError> {
            let axp_root = journal_dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(&journal_dir)
                .to_path_buf();
            Self::ensure_protected_tree(&axp_root, &journal_dir, &state_root)?;
            Ok(Self {
                journal_dir,
                state_root,
                validated_object_files: Mutex::new(HashSet::new()),
                retired_since_compact: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn ensure_protected_tree(
            axp_root: &Path,
            journal_dir: &Path,
            state_root: &Path,
        ) -> Result<(), WindowsSandboxError> {
            for dir in [axp_root, journal_dir, state_root] {
                std::fs::create_dir_all(dir).map_err(|e| WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: Some(dir.to_path_buf()),
                    message: Some(format!(
                        "failed to create protected directory `{}`: {e}",
                        dir.display()
                    )),
                })?;
                ensure_protected_owner_system_dacl(dir, true)?;
            }
            Ok(())
        }

        /// Directory storing `journal.jsonl`, lock files, and per-profile object logs.
        pub fn journal_dir(&self) -> &Path {
            &self.journal_dir
        }

        /// State root (`%LOCALAPPDATA%\axp\state\`).
        pub fn state_root(&self) -> &Path {
            &self.state_root
        }

        fn main_journal_path(&self) -> PathBuf {
            self.journal_dir.join("journal.jsonl")
        }

        fn object_file_path(&self, profile_name: &WindowsProfileId) -> PathBuf {
            self.journal_dir
                .join(format!("{}.objects.jsonl", profile_name.as_str()))
        }

        /// Append and flush `entries` to `journal.jsonl` under the journal lock,
        /// first truncating any torn final line left by a crashed runtime
        /// (RFC 0007 §5).
        pub fn append_entries(&self, entries: &[JournalEntry]) -> Result<(), WindowsSandboxError> {
            if entries.is_empty() {
                return Ok(());
            }
            let mut encoded = String::new();
            for e in entries {
                encoded.push_str(&encode_journal_line(e)?);
            }

            let _lock = acquire_journal_lock(&self.journal_dir, Some(JOURNAL_LOCK_TIMEOUT), None)?;
            let path = self.main_journal_path();
            let mut file = open_shared_file_std(&path, true)?;
            prepare_append(&mut file, &path)?;
            file.write_all(encoded.as_bytes()).map_err(|e| {
                WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: Some(path.clone()),
                    message: Some(format!("write failed on `{}`: {e}", path.display())),
                }
            })?;
            file.sync_all()
                .map_err(|e| WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: Some(path.clone()),
                    message: Some(format!("fsync failed on `{}`: {e}", path.display())),
                })?;
            drop(file);
            Ok(())
        }

        /// Append and flush a batch of modified-object identities to
        /// `<profile_name>.objects.jsonl` under the journal lock before any
        /// ACL write in the batch occurs (RFC 0007 §5).
        pub fn append_object_batch(
            &self,
            profile_name: &WindowsProfileId,
            objects: &[FileIdentity],
        ) -> Result<(), WindowsSandboxError> {
            if objects.is_empty() {
                return Ok(());
            }
            let mut encoded = String::new();
            for id in objects {
                let entry = JournalEntry::Object(ObjectJournalRecord {
                    profile_name: profile_name.clone(),
                    volume_guid: id.volume_guid.to_string(),
                    file_id: id.file_id,
                });
                encoded.push_str(&encode_journal_line(&entry)?);
            }

            let _lock = acquire_journal_lock(&self.journal_dir, Some(JOURNAL_LOCK_TIMEOUT), None)?;
            let path = self.object_file_path(profile_name);
            let already_validated = self
                .validated_object_files
                .lock()
                .map(|s| s.contains(profile_name))
                .unwrap_or(false);

            let mut file = open_shared_file_std(&path, true)?;
            if !already_validated {
                prepare_append(&mut file, &path)?;
                if let Ok(mut set) = self.validated_object_files.lock() {
                    set.insert(profile_name.clone());
                }
            } else {
                file.seek(SeekFrom::End(0))
                    .map_err(|e| WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclJournal,
                        path: Some(path.clone()),
                        message: Some(format!("seek failed on `{}`: {e}", path.display())),
                    })?;
            }

            file.write_all(encoded.as_bytes()).map_err(|e| {
                WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: Some(path.clone()),
                    message: Some(format!("write failed on `{}`: {e}", path.display())),
                }
            })?;
            file.sync_all()
                .map_err(|e| WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclJournal,
                    path: Some(path.clone()),
                    message: Some(format!("fsync failed on `{}`: {e}", path.display())),
                })?;
            drop(file);
            Ok(())
        }

        /// Read and replay `journal.jsonl` under the journal lock, releasing
        /// the file handle before dropping the lock.
        pub fn read_replay(&self) -> Result<JournalReplay, WindowsSandboxError> {
            let _lock = acquire_journal_lock(&self.journal_dir, Some(JOURNAL_LOCK_TIMEOUT), None)?;
            let path = self.main_journal_path();
            let Some(bytes) = read_file_if_exists(&path)? else {
                return Ok(JournalReplay::default());
            };
            replay_journal_bytes(&bytes)
        }

        /// Read all recorded modified-object identities for `profile_name`
        /// (merging `<profile_name>.objects.jsonl` and any `Object` lines in
        /// `journal.jsonl`).
        pub fn read_profile_objects(
            &self,
            profile_name: &WindowsProfileId,
        ) -> Result<Vec<FileIdentity>, WindowsSandboxError> {
            let _lock = acquire_journal_lock(&self.journal_dir, Some(JOURNAL_LOCK_TIMEOUT), None)?;
            let mut out: Vec<FileIdentity> = Vec::new();
            let obj_path = self.object_file_path(profile_name);
            if let Some(bytes) = read_file_if_exists(&obj_path)? {
                let replay = replay_journal_bytes(&bytes)?;
                if let Some(list) = replay.objects.get(profile_name) {
                    out.extend(list.iter().cloned());
                }
            }
            if let Some(main_bytes) = read_file_if_exists(&self.main_journal_path())? {
                let main_replay = replay_journal_bytes(&main_bytes)?;
                if let Some(list) = main_replay.objects.get(profile_name) {
                    let mut seen: HashSet<FileIdentity> = out.iter().cloned().collect();
                    for id in list {
                        if seen.insert(id.clone()) {
                            out.push(id.clone());
                        }
                    }
                }
            }
            Ok(out)
        }

        /// Append a `RetireProfile` tombstone and remove `<profile_name>.objects.jsonl`
        /// after all ACLs, ephemeral workspace, and AppContainer profile artifacts
        /// have been deleted (RFC 0007 §5 step 5).
        pub fn retire_profile(
            &self,
            profile_name: &WindowsProfileId,
        ) -> Result<(), WindowsSandboxError> {
            self.append_entries(&[JournalEntry::RetireProfile {
                profile_name: profile_name.clone(),
            }])?;
            if let Ok(mut set) = self.validated_object_files.lock() {
                set.remove(profile_name);
            }
            let obj_path = self.object_file_path(profile_name);
            let _ = std::fs::remove_file(obj_path);
            let retired = self
                .retired_since_compact
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if retired >= COMPACT_AFTER_RETIREMENTS {
                self.retired_since_compact
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                self.compact()?;
            }
            Ok(())
        }

        /// Name a keeper process as the owner of `profile_name`
        /// (RFC 0009 §14). The startup sweep keeps the profile while that
        /// process lives. Returns `false` when the journal holds no record of
        /// the profile.
        ///
        /// # Errors
        ///
        /// Returns a journal read or write error.
        pub fn reassign_profile_owner(
            &self,
            profile_name: &WindowsProfileId,
            owner_pid: u32,
            owner_start_time: u64,
        ) -> Result<bool, WindowsSandboxError> {
            let replay = self.read_replay()?;
            let Some(record) = replay.profiles.get(profile_name) else {
                return Ok(false);
            };
            let updated = record
                .clone()
                .record_with_owner(owner_pid, owner_start_time);
            self.append_entries(&[JournalEntry::Profile(updated)])?;
            Ok(true)
        }

        /// Remove a job-scoped profile whose owner process has ended: its
        /// ACL entries, the profile, then its record (RFC 0007 §5 steps 2,
        /// 3 and 5). Changes nothing when the owner still runs, the record
        /// is a session profile, or no record exists.
        ///
        /// # Errors
        ///
        /// Returns an error when ACL removal, profile deletion or the
        /// journal write fails. The record stays for the next sweep.
        pub fn remove_dead_owner_job_profile(
            &self,
            profile_name: &WindowsProfileId,
        ) -> Result<JobProfileRemoval, WindowsSandboxError> {
            let replay = self.read_replay()?;
            let Some(record) = replay.profiles.get(profile_name) else {
                return Ok(JobProfileRemoval::NotJobProfile);
            };
            if record.job_id.is_none() {
                return Ok(JobProfileRemoval::NotJobProfile);
            }
            if is_owner_process_alive(record.owner_pid, record.owner_start_time) {
                return Ok(JobProfileRemoval::OwnerRunning);
            }
            let sid = OwnedSid::derive_from_profile_name(profile_name.as_str())?;
            let roots: Vec<FileIdentity> = replay
                .grants
                .get(profile_name)
                .map(|gs| {
                    gs.iter()
                        .map(|g| FileIdentity::new(&g.root_volume_guid, g.root_file_id))
                        .collect()
                })
                .unwrap_or_default();
            let objects = self.read_profile_objects(profile_name)?;
            remove_profile_acls(&self.journal_dir, &sid, &roots, &objects, true)?;
            delete_profile_by_name(profile_name.as_str(), None)?;
            self.retire_profile(profile_name)?;
            Ok(JobProfileRemoval::Removed)
        }

        /// Atomically compact `journal.jsonl` via `MoveFileExW` with
        /// `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` (RFC 0007 §5).
        pub fn compact(&self) -> Result<(), WindowsSandboxError> {
            let _lock = acquire_journal_lock(&self.journal_dir, Some(JOURNAL_LOCK_TIMEOUT), None)?;
            let main_path = self.main_journal_path();
            let Some(bytes) = read_file_if_exists(&main_path)? else {
                return Ok(());
            };
            let replay = replay_journal_bytes(&bytes)?;
            let compacted = replay.encode_compacted()?;

            let tmp_path = self
                .journal_dir
                .join(format!("journal.{}.compact.tmp", std::process::id()));
            let write_res = (|| -> Result<(), WindowsSandboxError> {
                let mut f = open_shared_file_std(&tmp_path, true)?;
                f.set_len(0)
                    .map_err(|e| WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclJournal,
                        path: Some(tmp_path.clone()),
                        message: Some(format!("truncate failed on `{}`: {e}", tmp_path.display())),
                    })?;
                f.write_all(&compacted)
                    .map_err(|e| WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclJournal,
                        path: Some(tmp_path.clone()),
                        message: Some(format!("write failed on `{}`: {e}", tmp_path.display())),
                    })?;
                f.sync_all()
                    .map_err(|e| WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclJournal,
                        path: Some(tmp_path.clone()),
                        message: Some(format!("fsync failed on `{}`: {e}", tmp_path.display())),
                    })?;
                drop(f);

                let tmp_w = path_to_wide_nul(&tmp_path);
                let main_w = path_to_wide_nul(&main_path);
                // SAFETY: both paths are NUL-terminated UTF-16 in `journal_dir`.
                let ok = unsafe {
                    MoveFileExW(
                        tmp_w.as_ptr(),
                        main_w.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if ok == 0 {
                    return Err(WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclJournal,
                        path: Some(main_path.clone()),
                        message: Some(format!(
                            "MoveFileExW compaction failed: {}",
                            io::Error::last_os_error()
                        )),
                    });
                }
                Ok(())
            })();

            if let Err(err) = write_res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }

            // Prune stale `.objects.jsonl` files for retired profiles.
            if let Ok(entries) = std::fs::read_dir(&self.journal_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if let Some(name_str) = name.to_str()
                        && let Some(prof_str) = name_str.strip_suffix(".objects.jsonl")
                        && let Ok(prof_id) = WindowsProfileId::parse(prof_str)
                        && !replay.profiles.contains_key(&prof_id)
                    {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
            Ok(())
        }

        /// Run startup DACL verification and orphan/durable recovery sweep
        /// (RFC 0007 §5).
        ///
        /// - Resets widened DACLs on `axp`, `acl-journal`, and `state`.
        /// - Reads the journal under the journal lock, then releases it before
        ///   taking per-volume locks (30s timeout per batch -> defer).
        /// - Sweeps dead-owner orphaned profiles (steps 2–5), deferring
        ///   `ephemeral_workspace` removal until all profiles referencing that
        ///   session/workspace have completed ACL removal.
        /// - Re-pins and updates owner metadata for restored durable session
        ///   profiles whose `session_id` is in `restored_session_ids`.
        /// - Removes dead-owner `state\tmp\*` and `state\scratch-*` directories.
        /// - Compacts the journal on completion.
        pub fn startup_sweep(
            &self,
            host_id: &str,
            durable_host: bool,
            restored_session_ids: &BTreeSet<String>,
        ) -> Result<SweepReport, WindowsSandboxError> {
            let axp_root = self
                .journal_dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(&self.journal_dir);
            Self::ensure_protected_tree(axp_root, &self.journal_dir, &self.state_root)?;

            let replay = self.read_replay()?;
            let mut report = SweepReport::default();

            let mut orphans: Vec<ProfileJournalRecord> = Vec::new();
            let mut durable_restores: Vec<ProfileJournalRecord> = Vec::new();
            let mut protected_sessions: HashSet<String> = HashSet::new();
            let mut protected_workspaces: HashSet<PathBuf> = HashSet::new();

            for record in replay.profiles.values() {
                let alive = is_owner_process_alive(record.owner_pid, record.owner_start_time);
                match classify_profile_for_sweep(
                    record,
                    host_id,
                    durable_host,
                    restored_session_ids,
                    alive,
                ) {
                    SweepAction::KeepLiveOwner | SweepAction::KeepOtherDurableHost => {
                        protected_sessions.insert(record.session_id.clone());
                        if let Some(ws) = &record.ephemeral_workspace {
                            protected_workspaces.insert(ws.clone());
                        }
                    }
                    SweepAction::RestoreDurableSession => {
                        protected_sessions.insert(record.session_id.clone());
                        if let Some(ws) = &record.ephemeral_workspace {
                            protected_workspaces.insert(ws.clone());
                        }
                        durable_restores.push(record.clone());
                    }
                    SweepAction::RemoveOrphan => {
                        orphans.push(record.clone());
                    }
                }
            }

            // Phase 1: Remove ACL entries (steps 2 & 3) for every orphaned profile
            // BEFORE removing any ephemeral workspace or deleting profiles.
            let mut acls_cleaned: Vec<ProfileJournalRecord> = Vec::new();
            for orphan in orphans {
                let sid = match OwnedSid::derive_from_profile_name(orphan.profile_name.as_str()) {
                    Ok(s) => s,
                    Err(_) => {
                        report.deferred_profiles.push(orphan.profile_name.clone());
                        protected_sessions.insert(orphan.session_id.clone());
                        if let Some(ws) = &orphan.ephemeral_workspace {
                            protected_workspaces.insert(ws.clone());
                        }
                        continue;
                    }
                };
                let roots: Vec<FileIdentity> = replay
                    .grants
                    .get(&orphan.profile_name)
                    .map(|gs| {
                        gs.iter()
                            .map(|g| FileIdentity::new(&g.root_volume_guid, g.root_file_id))
                            .collect()
                    })
                    .unwrap_or_default();
                let recorded_objects = match self.read_profile_objects(&orphan.profile_name) {
                    Ok(objs) => objs,
                    Err(err @ WindowsSandboxError::Unavailable { .. }) => return Err(err),
                    Err(_) => {
                        report.deferred_profiles.push(orphan.profile_name.clone());
                        protected_sessions.insert(orphan.session_id.clone());
                        if let Some(ws) = &orphan.ephemeral_workspace {
                            protected_workspaces.insert(ws.clone());
                        }
                        continue;
                    }
                };

                match remove_profile_acls(
                    &self.journal_dir,
                    &sid,
                    &roots,
                    &recorded_objects,
                    true, // 30s sweep timeout
                ) {
                    Ok(()) => {
                        acls_cleaned.push(orphan);
                    }
                    Err(_) => {
                        // Sweep defers profile on 30s volume lock timeout or non-not-found error.
                        report.deferred_profiles.push(orphan.profile_name.clone());
                        protected_sessions.insert(orphan.session_id.clone());
                        if let Some(ws) = &orphan.ephemeral_workspace {
                            protected_workspaces.insert(ws.clone());
                        }
                    }
                }
            }

            // Phase 2: Step 4 (ephemeral_workspace) & Step 5 (delete profile + retire record).
            for orphan in acls_cleaned {
                if orphan.job_id.is_none()
                    && let Some(ws) = &orphan.ephemeral_workspace
                    && !protected_sessions.contains(&orphan.session_id)
                    && !protected_workspaces.contains(ws)
                    && delete_tree_safe(ws).is_err()
                {
                    report.deferred_profiles.push(orphan.profile_name.clone());
                    continue;
                }

                if delete_profile_by_name(orphan.profile_name.as_str(), None).is_err() {
                    report.deferred_profiles.push(orphan.profile_name.clone());
                    continue;
                }
                if self.retire_profile(&orphan.profile_name).is_err() {
                    report.deferred_profiles.push(orphan.profile_name.clone());
                    continue;
                }
                report.removed_profiles.push(orphan.profile_name);
            }

            // Phase 3: Re-pin and rewrite owner fields for restored durable sessions.
            if !durable_restores.is_empty() {
                let (new_pid, new_start) = current_process_identity()?;
                for mut rec in durable_restores {
                    rec.owner_pid = new_pid;
                    rec.owner_start_time = new_start;
                    self.append_entries(&[JournalEntry::Profile(rec.clone())])?;

                    let sid = OwnedSid::derive_from_profile_name(rec.profile_name.as_str())?;
                    let grants = replay
                        .grants
                        .get(&rec.profile_name)
                        .cloned()
                        .unwrap_or_default();
                    let pins_res = (|| -> Result<Vec<PinnedGrantRoot>, WindowsSandboxError> {
                        let mut pins = Vec::with_capacity(grants.len());
                        for g in &grants {
                            let id = FileIdentity::new(&g.root_volume_guid, g.root_file_id);
                            let access = if g.rights == GrantAccess::Write.access_mask() {
                                GrantAccess::Write
                            } else {
                                GrantAccess::Read
                            };
                            pins.push(reopen_and_pin_root(&id, &g.root_path, access)?);
                        }
                        Ok(pins)
                    })();

                    report.restored_profiles.push(RestoredSessionProfile {
                        profile_name: rec.profile_name,
                        session_id: rec.session_id,
                        sid,
                        ephemeral_workspace: rec.ephemeral_workspace,
                        grants_result: pins_res,
                    });
                }
            }

            // Phase 4: Clean dead-owner `state\tmp\*` and `state\scratch-*` dirs.
            let tmp_root = self.state_root.join("tmp");
            if let Ok(entries) = std::fs::read_dir(&tmp_root) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && let Some((pid, start)) = parse_tmp_dir_owner(name)
                        && !is_owner_process_alive(pid, start)
                        && delete_tree_safe(&entry.path()).is_ok()
                    {
                        report.removed_tmp_dirs = report.removed_tmp_dirs.saturating_add(1);
                    }
                }
            }

            if let Ok(entries) = std::fs::read_dir(&self.state_root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if protected_workspaces.contains(&path) {
                        continue;
                    }
                    if let Some(name) = entry.file_name().to_str()
                        && let Some((pid, start)) = parse_scratch_dir_owner(name)
                        && !is_owner_process_alive(pid, start)
                        && delete_tree_safe(&path).is_ok()
                    {
                        report.removed_scratch_dirs = report.removed_scratch_dirs.saturating_add(1);
                    }
                }
            }

            let _ = self.compact();
            Ok(report)
        }
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    AclJournal, FileLockGuard, RestoredSessionProfile, SweepReport, acquire_journal_lock,
    acquire_volume_lock, current_process_identity, default_axp_dirs,
    ensure_protected_owner_system_dacl, is_owner_process_alive,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::acl::{FILE_READ_GRANT_MASK, FILE_WRITE_GRANT_MASK};

    #[cfg(target_os = "windows")]
    #[test]
    fn an_exited_owner_is_dead_while_a_handle_keeps_it_openable() {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;

        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "set /p x="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn cmd.exe");
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `child` keeps its process handle open for this call.
        let ok = unsafe {
            GetProcessTimes(
                child.as_raw_handle() as _,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        assert_ne!(ok, 0, "GetProcessTimes on the child");
        let start = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        let pid = child.id();
        assert!(is_owner_process_alive(pid, start), "a running owner");
        assert!(!is_owner_process_alive(pid, start + 1), "a reused pid");

        child
            .stdin
            .take()
            .expect("child stdin")
            .write_all(b"x\r\n")
            .expect("answer set /p");
        child.wait().expect("wait for cmd.exe");
        // `child` still holds its process handle, so the process stays openable.
        assert!(
            !is_owner_process_alive(pid, start),
            "an exited owner counts as dead"
        );
    }

    fn sample_profile(host_id: &str, session_id: &str, durable: bool) -> ProfileJournalRecord {
        ProfileJournalRecord {
            profile_name: WindowsProfileId::generate(host_id).expect("generate profile id"),
            host_id: host_id.to_owned(),
            session_id: session_id.to_owned(),
            job_id: None,
            durable,
            owner_pid: 4242,
            owner_start_time: 133_500_000_000_000_000,
            state: ProfileState::Creating,
            ephemeral_workspace: None,
        }
    }

    #[test]
    fn encode_and_decode_roundtrip_all_variants_and_u128_max() {
        let p = ProfileJournalRecord {
            ephemeral_workspace: Some(PathBuf::from(r"C:\Users\me\AppData\Local\axp\state\ws-1")),
            ..sample_profile("host-a", "sess-1", true)
        };
        let g = GrantJournalRecord {
            profile_name: p.profile_name.clone(),
            profile_sid: "S-1-15-2-1-2-3-4".to_owned(),
            root_path: PathBuf::from(r"C:\ws"),
            root_volume_guid: r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".to_owned(),
            root_file_id: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
            rights: FILE_WRITE_GRANT_MASK,
            state: GrantState::Applying,
        };
        let o = ObjectJournalRecord {
            profile_name: p.profile_name.clone(),
            volume_guid: g.root_volume_guid.clone(),
            file_id: u128::MAX,
        };
        let r = JournalEntry::RetireProfile {
            profile_name: p.profile_name.clone(),
        };

        for entry in [
            JournalEntry::Profile(p),
            JournalEntry::Grant(g),
            JournalEntry::Object(o),
            r,
        ] {
            let line = encode_journal_line(&entry).expect("encode");
            assert!(line.ends_with('\n'));
            let decoded = decode_journal_line(&line).expect("decode");
            assert_eq!(decoded, entry);
        }
    }

    #[test]
    fn replay_drops_torn_tail_and_preserves_valid_prefix() {
        let p1 = sample_profile("host-a", "sess-1", false);
        let p2 = sample_profile("host-a", "sess-2", false);
        let l1 = encode_journal_line(&JournalEntry::Profile(p1.clone())).unwrap();
        let l2 = encode_journal_line(&JournalEntry::Profile(p2.clone())).unwrap();
        let valid_len = l1.len() + l2.len();

        // Case 1: Mid-line crash without trailing newline.
        let mut torn_no_nl = format!("{l1}{l2}{{\"profile\":{{\"profile_name\":\"axp.");
        let replay1 = replay_journal_bytes(torn_no_nl.as_bytes()).expect("torn tail allowed");
        assert!(replay1.had_torn_tail);
        assert_eq!(replay1.valid_prefix_len, valid_len);
        assert_eq!(replay1.profiles.len(), 2);

        // Case 2: Bad CRC on the final line (with newline).
        torn_no_nl.clear();
        torn_no_nl.push_str(&l1);
        torn_no_nl.push_str(&l2);
        torn_no_nl.push_str("{\"profile\":{}} deadbeef\n");
        let replay2 = replay_journal_bytes(torn_no_nl.as_bytes()).expect("bad crc at tail dropped");
        assert!(replay2.had_torn_tail);
        assert_eq!(replay2.valid_prefix_len, valid_len);
        assert_eq!(replay2.profiles.len(), 2);

        // Truncating to valid_prefix_len and appending another valid line replays cleanly.
        let p3 = sample_profile("host-a", "sess-3", false);
        let l3 = encode_journal_line(&JournalEntry::Profile(p3.clone())).unwrap();
        let mut repaired = torn_no_nl.as_bytes()[..replay2.valid_prefix_len].to_vec();
        repaired.extend_from_slice(l3.as_bytes());
        let replay3 = replay_journal_bytes(&repaired).expect("repaired log");
        assert!(!replay3.had_torn_tail);
        assert_eq!(replay3.valid_prefix_len, repaired.len());
        assert_eq!(replay3.profiles.len(), 3);
    }

    #[test]
    fn replay_rejects_non_tail_corruption_and_forged_profile_names() {
        let p1 = sample_profile("host-a", "sess-1", false);
        let p2 = sample_profile("host-a", "sess-2", false);
        let l1 = encode_journal_line(&JournalEntry::Profile(p1)).unwrap();
        let l2 = encode_journal_line(&JournalEntry::Profile(p2)).unwrap();

        // Corrupt line BEFORE the last line -> Unavailable.
        let non_tail = format!("{l1}corrupt_before_last deadbeef\n{l2}");
        let err = replay_journal_bytes(non_tail.as_bytes()).expect_err("non-tail corruption");
        assert!(matches!(
            err,
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                ..
            }
        ));

        // Blank line BEFORE the last line -> Unavailable.
        let blank_mid = format!("{l1}\n{l2}");
        let err = replay_journal_bytes(blank_mid.as_bytes()).expect_err("blank mid line");
        assert!(matches!(
            err,
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                ..
            }
        ));

        // Valid CRC-32 forged record whose `profile_name` violates `axp.<12hex>.<32hex>` even on the LAST line -> Unavailable.
        let forged_json = r#"{"profile":{"profile_name":"not-a-valid-axp-name","host_id":"h","session_id":"s","durable":false,"owner_pid":1,"owner_start_time":1,"state":"creating"}}"#;
        let forged_crc = crc32fast::hash(forged_json.as_bytes());
        let forged_buf = format!("{l1}{forged_json} {forged_crc:08x}\n");
        let err = replay_journal_bytes(forged_buf.as_bytes()).expect_err("forged profile name");
        assert!(matches!(
            err,
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                ..
            }
        ));
    }

    #[test]
    fn replay_compaction_drops_retired_and_deduplicates_grants_and_objects() {
        let p_active = sample_profile("host-a", "sess-active", false);
        let p_retired = sample_profile("host-a", "sess-retired", false);
        let vol = r"\\?\Volume{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\";

        let entries = vec![
            JournalEntry::Profile(p_retired.clone()),
            JournalEntry::Grant(GrantJournalRecord {
                profile_name: p_retired.profile_name.clone(),
                profile_sid: "S-1-15-2-99".to_owned(),
                root_path: PathBuf::from(r"C:\old"),
                root_volume_guid: vol.to_owned(),
                root_file_id: 10,
                rights: FILE_READ_GRANT_MASK,
                state: GrantState::Applying,
            }),
            JournalEntry::Object(ObjectJournalRecord {
                profile_name: p_retired.profile_name.clone(),
                volume_guid: vol.to_owned(),
                file_id: 11,
            }),
            JournalEntry::RetireProfile {
                profile_name: p_retired.profile_name.clone(),
            },
            JournalEntry::Profile(p_active.clone()),
            JournalEntry::Grant(GrantJournalRecord {
                profile_name: p_active.profile_name.clone(),
                profile_sid: "S-1-15-2-42".to_owned(),
                root_path: PathBuf::from(r"C:\ws"),
                root_volume_guid: vol.to_owned(),
                root_file_id: 100,
                rights: FILE_WRITE_GRANT_MASK,
                state: GrantState::Applying,
            }),
            JournalEntry::Grant(GrantJournalRecord {
                profile_name: p_active.profile_name.clone(),
                profile_sid: "S-1-15-2-42".to_owned(),
                root_path: PathBuf::from(r"C:\ws"),
                root_volume_guid: vol.to_owned(),
                root_file_id: 100,
                rights: FILE_WRITE_GRANT_MASK,
                state: GrantState::Applied,
            }),
            JournalEntry::Object(ObjectJournalRecord {
                profile_name: p_active.profile_name.clone(),
                volume_guid: vol.to_owned(),
                file_id: 101,
            }),
            JournalEntry::Object(ObjectJournalRecord {
                profile_name: p_active.profile_name.clone(),
                volume_guid: vol.to_owned(),
                file_id: 101,
            }),
        ];

        let mut buf = Vec::new();
        for e in &entries {
            buf.extend_from_slice(encode_journal_line(e).unwrap().as_bytes());
        }

        let replay = replay_journal_bytes(&buf).expect("replay");
        assert_eq!(replay.profiles.len(), 1);
        assert!(replay.profiles.contains_key(&p_active.profile_name));
        assert!(!replay.profiles.contains_key(&p_retired.profile_name));

        let active_grants = &replay.grants[&p_active.profile_name];
        assert_eq!(active_grants.len(), 1);
        assert_eq!(active_grants[0].state, GrantState::Applied);
        assert_eq!(replay.objects[&p_active.profile_name].len(), 1);

        let compacted_bytes = replay.encode_compacted().expect("encode_compacted");
        assert!(compacted_bytes.len() < buf.len());

        let re_replayed = replay_journal_bytes(&compacted_bytes).expect("re-replay compacted");
        assert_eq!(re_replayed.profiles, replay.profiles);
        assert_eq!(re_replayed.grants, replay.grants);
        assert_eq!(re_replayed.objects, replay.objects);
        assert_eq!(re_replayed.entry_count, 3); // 1 profile + 1 grant + 1 object
    }

    #[test]
    fn host_hash_scoping_and_sweep_classification_match_rfc0007_section5() {
        let p_host_a = sample_profile("host-alpha", "sess-1", false);
        let p_host_b_durable = sample_profile("host-beta", "sess-2", true);
        let p_host_a_durable_restored = sample_profile("host-alpha", "sess-3", true);
        let p_host_a_durable_job = ProfileJournalRecord {
            job_id: Some("job-1".to_owned()),
            ..sample_profile("host-alpha", "sess-3", true)
        };

        let mut replay = JournalReplay::default();
        for rec in [
            &p_host_a,
            &p_host_b_durable,
            &p_host_a_durable_restored,
            &p_host_a_durable_job,
        ] {
            replay.apply_entry(JournalEntry::Profile(rec.clone()));
        }

        let hash_alpha = p_host_a.profile_name.host_hash().to_owned();
        let hash_beta = p_host_b_durable.profile_name.host_hash().to_owned();
        assert_ne!(hash_alpha, hash_beta);
        assert_eq!(replay.active_profiles_for_host("host-alpha").len(), 3);
        assert_eq!(replay.active_profiles_for_host_hash(&hash_beta).len(), 1);

        let restored: BTreeSet<String> = ["sess-3".to_owned()].into_iter().collect();

        // Live owner -> kept regardless of host_id / durability (unless other durable host).
        assert_eq!(
            classify_profile_for_sweep(&p_host_a, "host-alpha", true, &restored, true),
            SweepAction::KeepLiveOwner
        );
        // Dead non-durable on ANOTHER host_id -> removed by this host!
        assert_eq!(
            classify_profile_for_sweep(&p_host_a, "host-beta", false, &restored, false),
            SweepAction::RemoveOrphan
        );
        // Dead durable on ANOTHER host_id -> left alone!
        assert_eq!(
            classify_profile_for_sweep(&p_host_b_durable, "host-alpha", true, &restored, false),
            SweepAction::KeepOtherDurableHost
        );
        // Dead durable session on SAME host_id in restored_session_ids -> restored!
        assert_eq!(
            classify_profile_for_sweep(
                &p_host_a_durable_restored,
                "host-alpha",
                true,
                &restored,
                false
            ),
            SweepAction::RestoreDurableSession
        );
        // Dead durable JOB profile on SAME host_id -> NEVER restored!
        assert_eq!(
            classify_profile_for_sweep(&p_host_a_durable_job, "host-alpha", true, &restored, false),
            SweepAction::RemoveOrphan
        );
        // Same host_id, non-durable host mode -> un-restored durable session removed.
        assert_eq!(
            classify_profile_for_sweep(
                &p_host_a_durable_restored,
                "host-alpha",
                false,
                &restored,
                false
            ),
            SweepAction::RemoveOrphan
        );
    }

    #[test]
    fn dir_owner_parsers_and_volume_lock_names() {
        assert_eq!(
            parse_tmp_dir_owner("1234-999999999-sess-abc"),
            Some((1234, 999_999_999))
        );
        assert_eq!(parse_tmp_dir_owner("1234-999-"), None);
        assert_eq!(parse_tmp_dir_owner("notapid-999-sess"), None);

        assert_eq!(
            parse_scratch_dir_owner("scratch-42-1335000000-deadbeef"),
            Some((42, 1_335_000_000))
        );
        assert_eq!(parse_scratch_dir_owner("other-42-10-rand"), None);

        assert_eq!(
            volume_lock_filename(r"\\?\Volume{AABBCCDD-1122-3344-5566-778899AABBCC}\"),
            "vol-aabbccdd-1122-3344-5566-778899aabbcc.lock"
        );
    }
    fn object_line(profile: &WindowsProfileId, vol: &str, file_id: u128) -> String {
        encode_journal_line(&JournalEntry::Object(ObjectJournalRecord {
            profile_name: profile.clone(),
            volume_guid: vol.to_owned(),
            file_id,
        }))
        .expect("encode object line")
    }

    #[test]
    fn replay_dedupes_objects_across_volume_spellings_in_linear_time() {
        let p = sample_profile("host-dedupe", "sess-d", false);
        let vol_upper = r"\\?\Volume{AAAAAAAA-1111-1111-1111-111111111111}\";
        let vol_lower = r"\\?\volume{aaaaaaaa-1111-1111-1111-111111111111}\";
        let mut bytes = Vec::new();
        for id in 0..20_000u128 {
            bytes.extend_from_slice(object_line(&p.profile_name, vol_upper, id).as_bytes());
        }
        // Every identity again, spelled with a different case: all duplicates.
        for id in 0..20_000u128 {
            bytes.extend_from_slice(object_line(&p.profile_name, vol_lower, id).as_bytes());
        }
        let replay = replay_journal_bytes(&bytes).expect("replay");
        let objs = replay.objects.get(&p.profile_name).expect("objects");
        assert_eq!(objs.len(), 20_000);
        assert!(
            std::sync::Arc::ptr_eq(&objs[0].volume_guid, &objs[19_999].volume_guid),
            "one volume string must be shared by every identity"
        );
    }

    #[test]
    fn tail_check_matches_replay_torn_tail_rules() {
        let p = sample_profile("host-tail", "sess-t", false);
        let good = object_line(
            &p.profile_name,
            r"\\?\Volume{AAAAAAAA-1111-1111-1111-111111111111}\",
            1,
        );
        let two = format!("{good}{good}");
        let two_b = two.as_bytes();

        assert_eq!(
            check_journal_tail(two_b, 0, two_b.len() as u64).unwrap(),
            TailCheck::Clean
        );
        assert_eq!(check_journal_tail(&[], 0, 0).unwrap(), TailCheck::Clean);

        // A partial third line without its newline is dropped.
        let mut torn = two.clone().into_bytes();
        torn.extend_from_slice(b"{\"kind\":\"obj");
        assert_eq!(
            check_journal_tail(&torn, 0, torn.len() as u64).unwrap(),
            TailCheck::TruncateTo(two_b.len() as u64)
        );

        // A last line with a bad CRC is dropped too.
        let mut bad_crc = two.clone().into_bytes();
        let n = bad_crc.len();
        bad_crc[n - 2] = if bad_crc[n - 2] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            check_journal_tail(&bad_crc, 0, bad_crc.len() as u64).unwrap(),
            TailCheck::TruncateTo(good.len() as u64)
        );

        // A window that starts inside a line cannot tell where the line starts.
        let tail = &two_b[two_b.len() - 10..];
        assert_eq!(
            check_journal_tail(tail, (two_b.len() - 10) as u64, two_b.len() as u64).unwrap(),
            TailCheck::NeedsFullReplay
        );

        // The result agrees with a full replay of the same bytes.
        let replay = replay_journal_bytes(&torn).unwrap();
        assert_eq!(replay.valid_prefix_len, two_b.len());
    }

    #[test]
    fn record_with_owner_updates_keeper_ownership_and_sweep_classification() {
        let mut job_rec = sample_profile("host-a", "sess-1", true);
        job_rec.job_id = Some("j_7".to_owned());
        let updated = job_rec.record_with_owner(9001, 777_888);
        assert_eq!(updated.owner_pid, 9001);
        assert_eq!(updated.owner_start_time, 777_888);

        let restored = BTreeSet::from(["sess-1".to_owned()]);
        assert_eq!(
            classify_profile_for_sweep(&updated, "host-a", true, &restored, true),
            SweepAction::KeepLiveOwner
        );
        assert_eq!(
            classify_profile_for_sweep(&updated, "host-a", true, &restored, false),
            SweepAction::RemoveOrphan
        );
    }
}
