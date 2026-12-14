//! Windows AppContainer path validation, pinning, handle-relative ACL tree
//! walks, and rollback/removal logic (RFC 0007 §§4, 5, 9).
//!
//! Pure-Rust grant access masks, 128-bit file identities, bidirectional
//! reserved-path overlap checks, batching helpers, and canonical DACL sizing
//! compile and are unit-tested on all host platforms. Win32 / NT FFI walks run
//! exclusively on Windows and never call `SetNamedSecurityInfoW` or
//! `TreeSetNamedSecurityInfoW`.

use std::path::{Path, PathBuf};

use crate::windows::GrantPartialCounts;
#[cfg(target_os = "windows")]
use crate::windows::profile::OwnedHandle;

/// Maximum number of objects modified under a single volume-lock batch and
/// flushed together to the profile's object journal (RFC 0007 §§4, 5).
pub const GRANT_BATCH_SIZE: usize = 1024;

/// Maximum DWORD-aligned size of a Win32 `ACL` (<= 64 KiB; `AclSize` is `u16`).
pub const WIN32_MAX_ACL_BYTES: usize = 65_532;

/// Access mask granted for `fs.read` (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`).
pub const FILE_READ_GRANT_MASK: u32 = 0x0012_0089 | 0x0012_00A0;

/// Access mask granted for `fs.write`
/// (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD`).
pub const FILE_WRITE_GRANT_MASK: u32 =
    FILE_READ_GRANT_MASK | 0x0012_0116 | 0x0001_0000 | 0x0000_0040;

const ACE_FLAG_INHERITED: u8 = 0x10;
const REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

/// Filesystem access level for a Windows AppContainer grant (RFC 0007 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantAccess {
    /// Read and execute access (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`).
    Read,
    /// Read, execute, write, delete, and delete-child access.
    Write,
}

impl GrantAccess {
    /// Win32 file access mask for this grant level (RFC 0007 §4).
    pub const fn access_mask(self) -> u32 {
        match self {
            Self::Read => FILE_READ_GRANT_MASK,
            Self::Write => FILE_WRITE_GRANT_MASK,
        }
    }
}

/// Requested filesystem grant root and access level passed to [`apply_grant_set`]
/// and [`WindowsProfileHandle::create_and_apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSpec {
    /// Resolved or client-supplied path to grant.
    pub path: PathBuf,
    /// Requested read or write access.
    pub access: GrantAccess,
}

impl GrantSpec {
    /// Construct a new [`GrantSpec`].
    pub fn new(path: impl Into<PathBuf>, access: GrantAccess) -> Self {
        Self {
            path: path.into(),
            access,
        }
    }
}

/// Stable NTFS/ReFS object identity: canonical volume GUID path plus 128-bit
/// file identifier (RFC 0007 §§4, 5).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FileIdentity {
    /// Canonical volume GUID path, e.g. `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`.
    ///
    /// Shared, so a million identities on one volume hold one string.
    #[serde(with = "serde_arc_str")]
    pub volume_guid: std::sync::Arc<str>,
    /// 128-bit file identifier (`FILE_ID_128` stored in little-endian `u128`).
    #[serde(with = "serde_u128_hex")]
    pub file_id: u128,
}

impl FileIdentity {
    /// Normalize `volume_guid` (lowercase GUID hex, trailing `\`) and construct
    /// a [`FileIdentity`].
    pub fn new(volume_guid: &str, file_id: u128) -> Self {
        Self {
            volume_guid: std::sync::Arc::from(canonical_volume_guid(volume_guid)),
            file_id,
        }
    }

    /// Construct an identity that shares an already canonical `volume_guid`.
    pub fn in_volume(volume_guid: &std::sync::Arc<str>, file_id: u128) -> Self {
        Self {
            volume_guid: std::sync::Arc::clone(volume_guid),
            file_id,
        }
    }

    /// Compare two identities case-insensitively on `volume_guid` (ignoring
    /// optional trailing backslash differences) and exactly on `file_id`.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.file_id == other.file_id
            && self
                .volume_guid
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(other.volume_guid.trim_end_matches(['\\', '/']))
    }
}

/// Normalize a `\\?\Volume{...}\` string with lowercase GUID hex and a
/// trailing backslash.
pub fn canonical_volume_guid(raw: &str) -> String {
    if let Some(prefix) = extract_volume_guid_prefix(raw) {
        return prefix;
    }
    let mut s = raw.replace('/', "\\");
    if !s.ends_with('\\') {
        s.push('\\');
    }
    s
}

/// Extract the canonical `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`
/// prefix from a path returned by `GetFinalPathNameByHandleW(..., VOLUME_NAME_GUID)`.
pub fn extract_volume_guid_prefix(final_guid_path: &str) -> Option<String> {
    const PREFIX: &str = r"\\?\volume{";
    if final_guid_path.len() < PREFIX.len() {
        return None;
    }
    let head = final_guid_path.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let rest = &final_guid_path[PREFIX.len()..];
    let close_offset = rest.find('}')?;
    let guid_body = &rest[..close_offset];
    if guid_body.is_empty()
        || !guid_body
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return None;
    }
    let mut out = String::with_capacity(PREFIX.len() + guid_body.len() + 2);
    out.push_str(r"\\?\Volume{");
    for b in guid_body.bytes() {
        out.push((b as char).to_ascii_lowercase());
    }
    out.push_str(r"}\");
    Some(out)
}

/// Bidirectional reserved-path identity overlap check (RFC 0007 §4).
///
/// Both `grant_chain` and every slice in `reserved_chains` are ordered from the
/// target directory at index `0` up through its ancestors to the volume root.
/// Returns `true` when:
/// - the granted path itself (`grant_chain[0]`) appears anywhere in a reserved
///   chain (e.g. granting `%LOCALAPPDATA%`, which is an ancestor of the journal),
///   or
/// - any reserved directory (`reserved_chain[0]`) appears anywhere in
///   `grant_chain` (e.g. granting `%SystemRoot%\System32`, inside `%SystemRoot%`).
///
/// Disjoint subtrees on the same volume (sharing only `C:\` or `C:\Users\me`)
/// return `false`.
pub fn is_reserved_identity_overlap(
    grant_chain: &[FileIdentity],
    reserved_chains: &[Vec<FileIdentity>],
) -> bool {
    let Some(grant_target) = grant_chain.first() else {
        return false;
    };
    for reserved_chain in reserved_chains {
        let Some(reserved_target) = reserved_chain.first() else {
            continue;
        };
        if grant_chain
            .iter()
            .any(|id| id.same_identity(reserved_target))
        {
            return true;
        }
        if reserved_chain
            .iter()
            .any(|id| id.same_identity(grant_target))
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `tag` is a Windows name-surrogate reparse tag (symlink,
/// junction / mount point), matching Win32 `IsReparseTagNameSurrogate` (RFC 0007 §4).
pub const fn is_reparse_tag_name_surrogate(tag: u32) -> bool {
    (tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0
}

/// Returns `true` if a mandatory label RID is Medium integrity (`0x2000`) or
/// higher (RFC 0007 §3: AppContainer tokens run at Low `0x1000`).
pub const fn is_medium_or_higher_mandatory_rid(rid: u32) -> bool {
    rid >= SECURITY_MANDATORY_MEDIUM_RID
}

/// Split `objects` into volume-lock / object-journal batches of up to
/// [`GRANT_BATCH_SIZE`] (`1024`) identities.
pub fn batch_identities(objects: &[FileIdentity]) -> impl Iterator<Item = &[FileIdentity]> {
    objects.chunks(GRANT_BATCH_SIZE)
}

/// Generic batching helper yielding slices of at most [`GRANT_BATCH_SIZE`] (`1024`).
pub fn batch_slices<T>(items: &[T]) -> impl Iterator<Item = &[T]> {
    items.chunks(GRANT_BATCH_SIZE)
}

/// Choose the canonical insertion index for a new `ACCESS_ALLOWED_ACE` given the
/// existing `(AceType, AceFlags)` pairs in a DACL (RFC 0007 §4).
///
/// Canonical Windows order is explicit deny, explicit allow, then inherited
/// entries. An explicit allow inserts immediately before the first inherited
/// ACE (or at the end if none); an inherited allow appends after existing
/// entries. Existing entries are never reordered.
pub fn dacl_insertion_index(existing_aces: &[(u8, u8)], inserting_inherited: bool) -> usize {
    if inserting_inherited {
        existing_aces.len()
    } else {
        existing_aces
            .iter()
            .position(|&(_, flags)| (flags & ACE_FLAG_INHERITED) != 0)
            .unwrap_or(existing_aces.len())
    }
}

/// Compute the byte size required for a rebuilt DACL and reject sizes over
/// [`WIN32_MAX_ACL_BYTES`] (`65_532`, the DWORD-aligned 64 KiB `ACL` ceiling).
pub fn compute_new_acl_size(
    existing_bytes_in_use: usize,
    replaced_ace_size: Option<usize>,
    new_ace_size: usize,
) -> Option<u16> {
    let base = match replaced_ace_size {
        Some(old) => existing_bytes_in_use.checked_sub(old)?,
        None => existing_bytes_in_use,
    };
    let total = base.checked_add(new_ace_size)?;
    // Round up to 4-byte DWORD alignment as required by Win32 ACLs.
    let aligned = total.checked_add(3)? & !3;
    if aligned > WIN32_MAX_ACL_BYTES {
        None
    } else {
        u16::try_from(aligned).ok()
    }
}

/// Configuration for reserved-path overlap checks during [`apply_grant_set`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedPathsConfig {
    /// AXP state root (`%LOCALAPPDATA%\axp\state`).
    pub state_root: PathBuf,
    /// AXP ACL journal directory (`%LOCALAPPDATA%\axp\acl-journal`).
    pub journal_dir: PathBuf,
    /// Directories holding configuration or token files read at runtime start.
    pub extra_dirs: Vec<PathBuf>,
    /// Skip reserved-path checks ONLY for internal startup probe scratch directories
    /// under `state_root` (RFC 0007 §4). Must be `false` for all client grants.
    pub skip_reserved_checks: bool,
}

/// Pinned grant root holding an open handle without `FILE_SHARE_DELETE` on
/// Windows until removal step 4 (RFC 0007 §§4, 5).
#[derive(Debug)]
pub struct PinnedGrantRoot {
    path: PathBuf,
    access: GrantAccess,
    identity: FileIdentity,
    #[cfg(target_os = "windows")]
    handle: OwnedHandle,
}

impl PinnedGrantRoot {
    /// Construct a [`PinnedGrantRoot`] without a Win32 handle for cross-OS tests.
    #[cfg(not(target_os = "windows"))]
    pub fn new(path: PathBuf, access: GrantAccess, identity: FileIdentity) -> Self {
        Self {
            path,
            access,
            identity,
        }
    }

    /// Construct a [`PinnedGrantRoot`] wrapping an already-opened pin handle.
    #[cfg(target_os = "windows")]
    pub fn from_handle(
        path: PathBuf,
        access: GrantAccess,
        identity: FileIdentity,
        handle: OwnedHandle,
    ) -> Self {
        Self {
            path,
            access,
            identity,
            handle,
        }
    }

    /// Resolved drive-letter path of the pinned grant root (`\\?\` stripped).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Granted access mode (`Read` or `Write`).
    pub fn access(&self) -> GrantAccess {
        self.access
    }

    /// Volume GUID path and 128-bit file identifier of the pinned root.
    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    /// Raw Win32 handle held without `FILE_SHARE_DELETE`.
    #[cfg(target_os = "windows")]
    pub fn raw_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.handle.as_raw()
    }
}

/// Result of applying a full grant set transactionally (RFC 0007 §4).
#[derive(Debug)]
pub struct AppliedGrantSet {
    /// Pin handles held for every granted root until removal step 4.
    pub pins: Vec<PinnedGrantRoot>,
    /// Every object identity whose DACL was modified, in application order.
    pub applied_objects: Vec<FileIdentity>,
    /// Partial-walk counters (`grant_acl_partial`) indexed 1:1 with `pins`.
    pub partial_counts: Vec<GrantPartialCounts>,
}

impl AppliedGrantSet {
    /// Construct an empty [`AppliedGrantSet`].
    pub fn empty() -> Self {
        Self {
            pins: Vec::new(),
            applied_objects: Vec::new(),
            partial_counts: Vec::new(),
        }
    }
}

pub(crate) mod serde_arc_str {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(val: &Arc<str>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(val)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Arc<str>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Arc::from(s))
    }
}

pub(crate) mod serde_u128_hex {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(val: &u128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{val:032x}"))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u128, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = u128;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 32-digit hex string or u128 integer")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(u128::from(v))
            }

            fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let s = v.strip_prefix("0x").unwrap_or(v);
                if s.is_empty() || s.len() > 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(E::custom(format!("invalid hex file_id `{v}`")));
                }
                u128::from_str_radix(s, 16).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::HashSet;
    use std::ffi::{OsString, c_void};
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;

    use tokio::sync::watch;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_ID_BOTH_DIR_INFORMATION, FILE_ID_INFORMATION, FILE_INTERNAL_INFORMATION, FILE_OPEN,
        FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_STAT_INFORMATION,
        FILE_SYNCHRONOUS_IO_NONALERT, FileIdBothDirectoryInformation, FileIdInformation,
        FileInternalInformation, FileStatInformation, NtCreateFile, NtQueryDirectoryFile,
        NtQueryInformationFile,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALLOTTED_SPACE_EXCEEDED, ERROR_FILE_NOT_FOUND,
        ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
        ERROR_PATH_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_REVISION_INFORMATION,
        ACL_SIZE_INFORMATION, AclRevisionInformation, AclSizeInformation, AddAce,
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetKernelObjectSecurity, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, GetSidIdentifierAuthority,
        GetSidSubAuthority, GetSidSubAuthorityCount, INHERITED_ACE, InitializeAcl,
        InitializeSecurityDescriptor, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR,
        SYSTEM_MANDATORY_LABEL_ACE, SetKernelObjectSecurity, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ExtendedFileIdType, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
        FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileAttributeTagInfo, FileBasicInfo,
        FileIdInfo, FileStandardInfo, GetDriveTypeW, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW,
        OpenFileById, QueryDosDeviceW, READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_DOS,
        VOLUME_NAME_GUID, WRITE_DAC,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86, FOLDERID_Windows,
    };

    use super::{
        AppliedGrantSet, FileIdentity, GRANT_BATCH_SIZE, GrantAccess, GrantSpec, PinnedGrantRoot,
        ReservedPathsConfig, canonical_volume_guid, compute_new_acl_size, dacl_insertion_index,
        extract_volume_guid_prefix, is_medium_or_higher_mandatory_rid,
        is_reparse_tag_name_surrogate, is_reserved_identity_overlap,
    };
    use crate::windows::journal::{
        AclJournal, GrantJournalRecord, GrantState, JournalEntry, ProfileJournalRecord,
        ProfileState, SWEEP_VOLUME_LOCK_TIMEOUT, VOLUME_LOCK_TIMEOUT, acquire_volume_lock,
        current_process_identity, ensure_protected_owner_system_dacl,
    };
    use crate::windows::process::strip_verbatim_drive_prefix;
    use crate::windows::profile::{
        OwnedHandle, OwnedSid, WindowsAppContainerProfile, delete_tree_safe, path_to_wide_nul,
        to_wide_nul,
    };
    use crate::windows::win_util::{known_folder_path, to_verbatim_path};
    use crate::windows::{
        GrantPartialCounts, WindowsGrantCause, WindowsProfileId, WindowsSandboxError,
        validate_grant_path_syntax,
    };

    const DRIVE_FIXED: u32 = 3;
    const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 17;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
    const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
    const STATUS_END_OF_FILE: i32 = 0xC000_0011u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
    const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
    const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
    const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043u32 as i32;
    const STATUS_DELETE_PENDING: i32 = 0xC000_0056u32 as i32;

    fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
        cancel.is_some_and(|rx| *rx.borrow())
    }

    fn cancelled_error() -> WindowsSandboxError {
        WindowsSandboxError::Apply {
            reason: "Windows ACL walk cancelled".to_string(),
        }
    }

    fn map_win32_open_error(err: &io::Error, path: &Path) -> WindowsSandboxError {
        let code = err.raw_os_error().unwrap_or(0) as u32;
        if code == ERROR_ACCESS_DENIED {
            WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclDenied,
                path: Some(path.to_path_buf()),
                message: Some(format!("access denied: {err}")),
            }
        } else if code == ERROR_FILE_NOT_FOUND
            || code == ERROR_PATH_NOT_FOUND
            || code == ERROR_INVALID_NAME
        {
            WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!("granted path unavailable: {err}")),
            }
        } else {
            WindowsSandboxError::Apply {
                reason: format!("failed to open `{}`: {err}", path.display()),
            }
        }
    }

    fn is_not_found_win32(code: u32) -> bool {
        code == ERROR_FILE_NOT_FOUND
            || code == ERROR_PATH_NOT_FOUND
            || code == ERROR_INVALID_PARAMETER
            || code == ERROR_NOT_FOUND
    }

    fn query_final_path(handle: HANDLE, flags: u32) -> Result<String, WindowsSandboxError> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `handle` is open and `buf` holds `buf.len()` `u16` elements.
            let len = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags)
            };
            if len == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "GetFinalPathNameByHandleW failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            if (len as usize) < buf.len() {
                let os = OsString::from_wide(&buf[..len as usize]);
                return Ok(os.to_string_lossy().into_owned());
            }
            buf.resize(len as usize + 1, 0);
        }
    }

    fn query_file_basic_info(
        handle: HANDLE,
        path: &Path,
    ) -> Result<FILE_BASIC_INFO, WindowsSandboxError> {
        let mut info = FILE_BASIC_INFO::default();
        // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` matches `FileBasicInfo`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast::<c_void>(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetFileInformationByHandleEx(FileBasicInfo) failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(info)
    }

    fn query_file_standard_info(
        handle: HANDLE,
        path: &Path,
    ) -> Result<FILE_STANDARD_INFO, WindowsSandboxError> {
        let mut info = FILE_STANDARD_INFO::default();
        // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` matches `FileStandardInfo`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetFileInformationByHandleEx(FileStandardInfo) failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(info)
    }

    fn query_file_tag_info(
        handle: HANDLE,
        path: &Path,
    ) -> Result<FILE_ATTRIBUTE_TAG_INFO, WindowsSandboxError> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` matches `FileAttributeTagInfo`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<c_void>(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetFileInformationByHandleEx(FileAttributeTagInfo) failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(info)
    }

    /// Object facts that one `FileStatInformation` query returns.
    #[derive(Debug, Clone, Copy)]
    struct ObjectStat {
        /// 64-bit file id, as `FileInternalInformation` reports it.
        file_id: i64,
        attributes: u32,
        reparse_tag: u32,
        links: u32,
        is_dir: bool,
    }

    impl ObjectStat {
        fn is_reparse(&self) -> bool {
            self.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        }
    }

    /// Read id, attributes, reparse tag and link count in one syscall.
    ///
    /// Falls back to three queries when the kernel lacks `FileStatInformation`.
    fn query_object_stat(handle: HANDLE, path: &Path) -> Result<ObjectStat, WindowsSandboxError> {
        let mut info = FILE_STAT_INFORMATION::default();
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` matches
        // `FileStatInformation`.
        let status = unsafe {
            NtQueryInformationFile(
                handle,
                &mut iosb,
                (&mut info as *mut FILE_STAT_INFORMATION).cast::<c_void>(),
                size_of::<FILE_STAT_INFORMATION>() as u32,
                FileStatInformation,
            )
        };
        if status >= 0 {
            return Ok(ObjectStat {
                file_id: info.FileId,
                attributes: info.FileAttributes,
                reparse_tag: info.ReparseTag,
                links: info.NumberOfLinks,
                is_dir: info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            });
        }
        let file_id = query_internal_file_id(handle, path)?;
        let tag = query_file_tag_info(handle, path)?;
        let std = query_file_standard_info(handle, path)?;
        Ok(ObjectStat {
            file_id,
            attributes: tag.FileAttributes,
            reparse_tag: tag.ReparseTag,
            links: std.NumberOfLinks,
            is_dir: std.Directory,
        })
    }

    fn query_file_id_128(handle: HANDLE, path: &Path) -> Result<u128, WindowsSandboxError> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` matches `FileIdInfo`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast::<c_void>(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok != 0 {
            return Ok(u128::from_le_bytes(info.FileId.Identifier));
        }

        // Fallback via NtQueryInformationFile(FileIdInformation).
        let mut nt_info = FILE_ID_INFORMATION::default();
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: `handle` is valid and `nt_info` matches `FileIdInformation`.
        let status = unsafe {
            NtQueryInformationFile(
                handle,
                &mut iosb,
                (&mut nt_info as *mut FILE_ID_INFORMATION).cast::<c_void>(),
                size_of::<FILE_ID_INFORMATION>() as u32,
                FileIdInformation,
            )
        };
        if status >= 0 {
            return Ok(u128::from_le_bytes(nt_info.FileId.Identifier));
        }
        Err(WindowsSandboxError::Apply {
            reason: format!(
                "failed to query 128-bit file id on `{}`: status=0x{:08x}",
                path.display(),
                status as u32
            ),
        })
    }

    fn query_internal_file_id(handle: HANDLE, path: &Path) -> Result<i64, WindowsSandboxError> {
        let mut info = FILE_INTERNAL_INFORMATION::default();
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: `handle` is open and `info` matches `FileInternalInformation`.
        let status = unsafe {
            NtQueryInformationFile(
                handle,
                &mut iosb,
                (&mut info as *mut FILE_INTERNAL_INFORMATION).cast::<c_void>(),
                size_of::<FILE_INTERNAL_INFORMATION>() as u32,
                FileInternalInformation,
            )
        };
        if status < 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "NtQueryInformationFile(FileInternalInformation) failed on `{}`: 0x{:08x}",
                    path.display(),
                    status as u32
                ),
            });
        }
        Ok(info.IndexNumber)
    }

    fn query_identity_for_handle(
        handle: HANDLE,
        path: &Path,
    ) -> Result<FileIdentity, WindowsSandboxError> {
        let guid_path = query_final_path(handle, VOLUME_NAME_GUID)?;
        let volume_guid = extract_volume_guid_prefix(&guid_path).ok_or_else(|| {
            WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!("object `{guid_path}` has no volume GUID")),
            }
        })?;
        let file_id = query_file_id_128(handle, path)?;
        Ok(FileIdentity::new(&volume_guid, file_id))
    }

    fn validate_drive_and_volume(
        drive_letter: char,
        path: &Path,
    ) -> Result<(), WindowsSandboxError> {
        let drive_root = format!("{drive_letter}:\\");
        let drive_root_w = to_wide_nul(&drive_root);
        // SAFETY: `drive_root_w` is NUL-terminated `X:\`.
        let drive_type = unsafe { GetDriveTypeW(drive_root_w.as_ptr()) };
        if drive_type != DRIVE_FIXED {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "drive `{drive_root}` is not a fixed local drive (type={drive_type})"
                )),
            });
        }

        // Detect `subst` drive letters: `QueryDosDeviceW("X:")` yields `\??\...`
        // for `subst` drives rather than `\Device\...`.
        let dev_name = format!("{drive_letter}:");
        let dev_name_w = to_wide_nul(&dev_name);
        let mut target_buf = vec![0u16; 512];
        // SAFETY: `dev_name_w` is NUL-terminated `X:` and `target_buf` is writable.
        let n = unsafe {
            QueryDosDeviceW(
                dev_name_w.as_ptr(),
                target_buf.as_mut_ptr(),
                target_buf.len() as u32,
            )
        };
        if n > 0 {
            let first_len = target_buf[..n as usize]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(n as usize);
            let target = String::from_utf16_lossy(&target_buf[..first_len]);
            if target.starts_with(r"\??\") {
                return Err(WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclUnsupported,
                    path: Some(path.to_path_buf()),
                    message: Some(format!(
                        "`subst` or virtual drive `{drive_root}` (`{target}`) is unsupported"
                    )),
                });
            }
        }

        // Ensure the drive letter actually names a mounted volume (not subst).
        let mut vol_name = vec![0u16; 128];
        // SAFETY: `drive_root_w` is NUL-terminated `X:\` and `vol_name` receives `\\?\Volume{...}\`.
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                drive_root_w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "GetVolumeNameForVolumeMountPointW(`{drive_root}`) failed: {}",
                    io::Error::last_os_error()
                )),
            });
        }

        // Verify persistent ACL support (rejects FAT, FAT32, exFAT).
        let mut fs_flags: u32 = 0;
        // SAFETY: `drive_root_w` is NUL-terminated `X:\`.
        let ok = unsafe {
            GetVolumeInformationW(
                drive_root_w.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut fs_flags,
                ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "GetVolumeInformationW(`{drive_root}`) failed: {}",
                    io::Error::last_os_error()
                )),
            });
        }
        if (fs_flags & FILE_PERSISTENT_ACLS) == 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "volume `{drive_root}` does not support persistent ACLs"
                )),
            });
        }
        Ok(())
    }

    fn verify_volume_guid_persistent_acls(
        volume_guid: &str,
        path: &Path,
    ) -> Result<(), WindowsSandboxError> {
        let vol_w = to_wide_nul(volume_guid);
        let mut fs_flags: u32 = 0;
        // SAFETY: `vol_w` is NUL-terminated `\\?\Volume{...}\`.
        let ok = unsafe {
            GetVolumeInformationW(
                vol_w.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut fs_flags,
                ptr::null_mut(),
                0,
            )
        };
        if ok == 0 || (fs_flags & FILE_PERSISTENT_ACLS) == 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!(
                    "volume `{volume_guid}` does not support persistent ACLs"
                )),
            });
        }
        Ok(())
    }

    fn open_component_reparse_safe(
        path: &Path,
        desired_access: u32,
        share_mode: u32,
    ) -> Result<OwnedHandle, WindowsSandboxError> {
        let verbatim = to_verbatim_path(path)?;
        let w = path_to_wide_nul(&verbatim);
        // SAFETY: `w` is NUL-terminated UTF-16 `\\?\` path; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following links.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                desired_access,
                share_mode,
                ptr::null(),
                windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(map_win32_open_error(&io::Error::last_os_error(), path));
        }
        OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!(
                "CreateFileW returned invalid handle for `{}`",
                path.display()
            ),
        })
    }

    /// Resolve every component of a grant path opening each with
    /// `FILE_FLAG_OPEN_REPARSE_POINT`, validate volume type & persistent ACLs,
    /// and return `(resolved_path, is_dir, chain_leaf_to_root)`.
    /// Open the leaf of a grant path for pinning: no `FILE_SHARE_DELETE`, with
    /// `WRITE_DAC`. A directory needs `FILE_LIST_DIRECTORY`. The first try asks
    /// for it, and a file that refuses it opens without it.
    ///
    /// Returns the handle and whether it holds `FILE_LIST_DIRECTORY`.
    fn open_pin_leaf(path: &Path) -> Result<(OwnedHandle, bool), WindowsSandboxError> {
        let base = FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        match open_component_reparse_safe(path, base | FILE_LIST_DIRECTORY, share) {
            Ok(h) => Ok((h, true)),
            Err(_) => Ok((open_component_reparse_safe(path, base, share)?, false)),
        }
    }

    /// Check every component of a grant path and open its leaf as the pin.
    ///
    /// Returns `(resolved path, is_dir, identity chain leaf to root, pin handle)`.
    /// The pin handle is `None` when the leaf refuses the pin access. The caller
    /// runs the reserved-path check first, then opens the pin and reports the refusal.
    fn validate_components_and_collect_chain(
        raw_path: &Path,
    ) -> Result<(PathBuf, bool, Vec<FileIdentity>, Option<OwnedHandle>), WindowsSandboxError> {
        let syntax_path = validate_grant_path_syntax(raw_path)?;
        let raw_str = syntax_path
            .to_str()
            .ok_or_else(|| WindowsSandboxError::InvalidPolicy {
                reason: "granted path is not UTF-8".to_string(),
            })?;
        let normalized = raw_str.replace('/', "\\");
        let drive_letter =
            normalized
                .chars()
                .next()
                .ok_or_else(|| WindowsSandboxError::InvalidPolicy {
                    reason: "empty granted path".to_string(),
                })?;
        validate_drive_and_volume(drive_letter, raw_path)?;

        let rest = &normalized[3..];
        let mut stack: Vec<String> = Vec::new();
        for seg in rest.split('\\') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                stack.pop();
            } else {
                stack.push(seg.to_owned());
            }
        }
        if stack.is_empty() {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(raw_path.to_path_buf()),
                message: Some("cannot grant a volume root".to_string()),
            });
        }

        // Check every prefix component from drive root `X:\` down to the target.
        let mut chain_root_to_leaf: Vec<FileIdentity> = Vec::with_capacity(stack.len() + 1);
        let mut prefix = PathBuf::from(format!("{drive_letter}:\\"));
        let root_h = open_component_reparse_safe(
            &prefix,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?;
        let root_basic = query_file_basic_info(root_h.as_raw(), &prefix)?;
        if (root_basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclReparsePoint,
                path: Some(prefix),
                message: Some("volume root is a reparse point".to_string()),
            });
        }
        chain_root_to_leaf.push(query_identity_for_handle(root_h.as_raw(), &prefix)?);
        drop(root_h);

        let mut last_final_dos = String::new();
        let mut target_is_dir = false;
        let mut pin: Option<(OwnedHandle, bool)> = None;
        for (idx, seg) in stack.iter().enumerate() {
            prefix.push(seg);
            let is_last = idx + 1 == stack.len();
            let attrs_only = |p: &Path| {
                open_component_reparse_safe(
                    p,
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                )
            };
            let (h, pin_rights) = if is_last {
                match open_pin_leaf(&prefix) {
                    Ok((h, has_list)) => (h, Some(has_list)),
                    Err(_) => (attrs_only(&prefix)?, None),
                }
            } else {
                (attrs_only(&prefix)?, None)
            };
            let basic = query_file_basic_info(h.as_raw(), &prefix)?;
            if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AclReparsePoint,
                    path: Some(prefix),
                    message: Some("granted path component is a reparse point".to_string()),
                });
            }
            chain_root_to_leaf.push(query_identity_for_handle(h.as_raw(), &prefix)?);
            if is_last {
                target_is_dir = (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                last_final_dos = query_final_path(h.as_raw(), VOLUME_NAME_DOS)?;
                pin = pin_rights.map(|has_list| (h, has_list));
            }
        }

        if last_final_dos.starts_with(r"\\?\UNC\") || last_final_dos.starts_with(r"\\?\Volume{") {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(raw_path.to_path_buf()),
                message: Some(format!("resolved path `{last_final_dos}` is unsupported")),
            });
        }
        let resolved_path = strip_verbatim_drive_prefix(Path::new(&last_final_dos));
        let resolved_str = resolved_path.to_string_lossy();
        if resolved_str.len() <= 3 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(raw_path.to_path_buf()),
                message: Some("resolved path is a volume root".to_string()),
            });
        }

        if let Some(target_id) = chain_root_to_leaf.last() {
            verify_volume_guid_persistent_acls(&target_id.volume_guid, raw_path)?;
        }

        // A directory pin needs the list right. Without it the pin opens later.
        let pin_handle = match pin {
            Some((h, true)) => Some(h),
            Some((h, false)) if !target_is_dir => Some(h),
            _ => None,
        };

        chain_root_to_leaf.reverse();
        Ok((resolved_path, target_is_dir, chain_root_to_leaf, pin_handle))
    }

    fn collect_chain_for_existing_dir(dir: &Path) -> Option<Vec<FileIdentity>> {
        let h = open_component_reparse_safe(
            dir,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .ok()?;
        let final_dos = query_final_path(h.as_raw(), VOLUME_NAME_DOS).ok()?;
        let stripped = strip_verbatim_drive_prefix(Path::new(&final_dos));
        let mut chain = Vec::new();
        for anc in stripped.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(ah) = open_component_reparse_safe(
                anc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ) && let Ok(id) = query_identity_for_handle(ah.as_raw(), anc)
            {
                chain.push(id);
            }
        }
        if chain.is_empty() { None } else { Some(chain) }
    }

    fn collect_reserved_chains(
        reserved: &ReservedPathsConfig,
        include_exe_dir: bool,
    ) -> Vec<Vec<FileIdentity>> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if !reserved.state_root.as_os_str().is_empty() {
            dirs.push(reserved.state_root.clone());
        }
        if !reserved.journal_dir.as_os_str().is_empty() {
            dirs.push(reserved.journal_dir.clone());
        }
        dirs.extend(reserved.extra_dirs.iter().cloned());

        if let Some(local_app_data) = known_folder_path(&FOLDERID_LocalAppData)
            .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        {
            dirs.push(local_app_data.join("Packages"));
        }
        if let Some(win_dir) = known_folder_path(&FOLDERID_Windows)
            .or_else(|| std::env::var_os("SystemRoot").map(PathBuf::from))
        {
            dirs.push(win_dir);
        }
        if let Some(pf) = known_folder_path(&FOLDERID_ProgramFiles)
            .or_else(|| std::env::var_os("ProgramFiles").map(PathBuf::from))
        {
            dirs.push(pf);
        }
        if let Some(pf86) = known_folder_path(&FOLDERID_ProgramFilesX86)
            .or_else(|| std::env::var_os("ProgramFiles(x86)").map(PathBuf::from))
        {
            dirs.push(pf86);
        }
        if let Some(pd) = known_folder_path(&FOLDERID_ProgramData)
            .or_else(|| std::env::var_os("ProgramData").map(PathBuf::from))
        {
            dirs.push(pd);
        }
        if include_exe_dir
            && let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            dirs.push(parent.to_path_buf());
        }

        dirs.into_iter()
            .filter_map(|d| collect_chain_for_existing_dir(&d))
            .collect()
    }

    fn paths_equal_case_insensitive(a: &Path, b: &Path) -> bool {
        let sa = a.to_string_lossy().replace('/', "\\");
        let sb = b.to_string_lossy().replace('/', "\\");
        sa.trim_end_matches('\\').to_lowercase() == sb.trim_end_matches('\\').to_lowercase()
    }

    /// Validate, check reserved-path overlap, and pin `spec.path` without
    /// `FILE_SHARE_DELETE`.
    fn validate_and_pin_grant(
        spec: &GrantSpec,
        reserved_ro: &[Vec<FileIdentity>],
        reserved_rw: &[Vec<FileIdentity>],
        skip_reserved: bool,
    ) -> Result<(PinnedGrantRoot, bool, u32), WindowsSandboxError> {
        let (resolved_path, is_dir, chain, pin_handle) =
            validate_components_and_collect_chain(&spec.path)?;

        if !skip_reserved {
            let chains = match spec.access {
                GrantAccess::Read => reserved_ro,
                GrantAccess::Write => reserved_rw,
            };
            if is_reserved_identity_overlap(&chain, chains) {
                return Err(WindowsSandboxError::PathReserved {
                    path: spec.path.clone(),
                });
            }
        }

        // Normally the leaf handle opened during validation is the pin. It holds
        // no `FILE_SHARE_DELETE`, and its reparse and final-path checks already
        // ran. A leaf that refused the pin access opens here, after the reserved
        // check, so a reserved path reports `path_reserved` and not an ACL error.
        let pin_handle = match pin_handle {
            Some(h) => h,
            None => {
                let desired_access = (if is_dir { FILE_LIST_DIRECTORY } else { 0 })
                    | FILE_READ_ATTRIBUTES
                    | READ_CONTROL
                    | WRITE_DAC
                    | SYNCHRONIZE;
                let h = open_component_reparse_safe(
                    &resolved_path,
                    desired_access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                )?;
                let basic = query_file_basic_info(h.as_raw(), &resolved_path)?;
                if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclReparsePoint,
                        path: Some(spec.path.clone()),
                        message: Some(
                            "granted root became a reparse point before pinning".to_string(),
                        ),
                    });
                }
                let pin_final = query_final_path(h.as_raw(), VOLUME_NAME_DOS)?;
                let pin_stripped = strip_verbatim_drive_prefix(Path::new(&pin_final));
                if !paths_equal_case_insensitive(&pin_stripped, &resolved_path) {
                    return Err(WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclReparsePoint,
                        path: Some(spec.path.clone()),
                        message: Some(format!(
                            "granted root resolved to `{}` after pinning (expected `{}`)",
                            pin_stripped.display(),
                            resolved_path.display()
                        )),
                    });
                }
                h
            }
        };
        let pin_std = query_file_standard_info(pin_handle.as_raw(), &resolved_path)?;
        let pin_identity = query_identity_for_handle(pin_handle.as_raw(), &resolved_path)?;
        Ok((
            PinnedGrantRoot::from_handle(resolved_path, spec.access, pin_identity, pin_handle),
            pin_std.Directory,
            pin_std.NumberOfLinks,
        ))
    }

    /// Check a security descriptor read with `LABEL_SECURITY_INFORMATION` for a
    /// non-inherited mandatory label at Medium or higher.
    fn sd_has_explicit_mandatory_label(sd_ptr: PSECURITY_DESCRIPTOR) -> bool {
        let mut sacl_present: i32 = 0;
        let mut sacl_defaulted: i32 = 0;
        let mut sacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` holds a valid security descriptor returned by `GetKernelObjectSecurity`.
        if unsafe {
            GetSecurityDescriptorSacl(sd_ptr, &mut sacl_present, &mut sacl, &mut sacl_defaulted)
        } == 0
            || sacl_present == 0
            || sacl.is_null()
        {
            return false;
        }
        let mut size_info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `sacl` is valid.
        if unsafe {
            GetAclInformation(
                sacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return false;
        }
        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(sacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                continue;
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER` inside `sacl`.
            let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            if header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE
                && (header.AceFlags & (INHERITED_ACE as u8)) == 0
                && (header.AceSize as usize) >= size_of::<SYSTEM_MANDATORY_LABEL_ACE>()
            {
                // SAFETY: `SYSTEM_MANDATORY_LABEL_ACE` has `SidStart` at its tail.
                let label_ace = unsafe { &*(ace_ptr.cast::<SYSTEM_MANDATORY_LABEL_ACE>()) };
                let psid = (&label_ace.SidStart as *const u32) as PSID;
                // SAFETY: `psid` points inside `ace_ptr`.
                let sub_count_ptr = unsafe { GetSidSubAuthorityCount(psid) };
                // SAFETY: `psid` is a valid mandatory label SID if subauthority count >= 1.
                if !sub_count_ptr.is_null() && unsafe { *sub_count_ptr } >= 1 {
                    // Check `S-1-16-<RID>` (`SECURITY_MANDATORY_LABEL_AUTHORITY` = [0,0,0,0,0,16]).
                    // SAFETY: `psid` is valid.
                    let auth = unsafe { &*GetSidIdentifierAuthority(psid) };
                    if auth.Value == [0, 0, 0, 0, 0, 16] {
                        // SAFETY: `sub_count >= 1`.
                        let rid = unsafe { *GetSidSubAuthority(psid, 0) };
                        if is_medium_or_higher_mandatory_rid(rid) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Read the DACL and the mandatory label of an object in one syscall.
    ///
    /// `buf` is reused across calls and grows when an object needs more room.
    fn read_object_sd(
        handle: HANDLE,
        path: &Path,
        buf: &mut Vec<u64>,
    ) -> Result<(), WindowsSandboxError> {
        const INITIAL_WORDS: usize = 512;
        if buf.len() < INITIAL_WORDS {
            buf.resize(INITIAL_WORDS, 0);
        }
        for _ in 0..2 {
            let mut needed: u32 = 0;
            // SAFETY: `buf` is 8-byte aligned and holds `buf.len() * 8` bytes.
            let ok = unsafe {
                GetKernelObjectSecurity(
                    handle,
                    DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                    buf.as_mut_ptr().cast::<c_void>(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error().map(|c| c as u32) {
                Some(ERROR_INSUFFICIENT_BUFFER) if needed > 0 => {
                    buf.resize((needed as usize).div_ceil(8), 0);
                }
                Some(ERROR_ACCESS_DENIED) => {
                    return Err(WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclDenied,
                        path: Some(path.to_path_buf()),
                        message: Some(format!("GetKernelObjectSecurity denied: {err}")),
                    });
                }
                _ => return Err(map_win32_open_error(&err, path)),
            }
        }
        Err(WindowsSandboxError::Apply {
            reason: format!(
                "GetKernelObjectSecurity kept growing on `{}`",
                path.display()
            ),
        })
    }

    fn add_sid_to_object_dacl(
        handle: HANDLE,
        path: &Path,
        profile_sid: &OwnedSid,
        access_mask: u32,
        is_root: bool,
        is_dir: bool,
        sd_buf: &mut [u64],
    ) -> Result<(), WindowsSandboxError> {
        // `sd_buf` holds the descriptor that `read_object_sd` just read.
        let sd_ptr: PSECURITY_DESCRIPTOR = sd_buf.as_mut_ptr().cast::<c_void>();

        let mut old_control: u16 = 0;
        let mut rev: u32 = 0;
        // SAFETY: `sd_ptr` is a valid security descriptor.
        if unsafe { GetSecurityDescriptorControl(sd_ptr, &mut old_control, &mut rev) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetSecurityDescriptorControl failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut old_dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is a valid security descriptor.
        if unsafe {
            GetSecurityDescriptorDacl(
                sd_ptr,
                &mut dacl_present,
                &mut old_dacl,
                &mut dacl_defaulted,
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetSecurityDescriptorDacl failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        if dacl_present == 0 || old_dacl.is_null() {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclNullDacl,
                path: Some(path.to_path_buf()),
                message: Some("object has a NULL DACL".to_string()),
            });
        }

        let mut size_info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `old_dacl` is a valid non-null ACL.
        if unsafe {
            GetAclInformation(
                old_dacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetAclInformation(Size) failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        let mut rev_info = ACL_REVISION_INFORMATION::default();
        // SAFETY: `old_dacl` is valid.
        let acl_rev = if unsafe {
            GetAclInformation(
                old_dacl,
                (&mut rev_info as *mut ACL_REVISION_INFORMATION).cast::<c_void>(),
                size_of::<ACL_REVISION_INFORMATION>() as u32,
                AclRevisionInformation,
            )
        } != 0
        {
            rev_info.AclRevision.max(ACL_REVISION)
        } else {
            ACL_REVISION
        };

        let inherited_flag = if !is_root && (old_control & SE_DACL_PROTECTED) == 0 {
            INHERITED_ACE as u8
        } else {
            0u8
        };
        let inherit_flags = if is_dir {
            (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8
        } else {
            0u8
        };
        let desired_flags = inherited_flag | inherit_flags;

        // SAFETY: `profile_sid` is a valid owned SID.
        let sid_len = unsafe { GetLengthSid(profile_sid.as_psid()) } as usize;
        let new_ace_size = offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len;

        let mut existing_meta: Vec<(u8, u8)> = Vec::with_capacity(size_info.AceCount as usize);
        let mut existing_ptrs: Vec<(*const c_void, u16)> =
            Vec::with_capacity(size_info.AceCount as usize);
        let mut merge_idx: Option<usize> = None;

        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(old_dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "GetAce({i}) failed on `{}`: {}",
                        path.display(),
                        io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER` within `old_dacl`.
            let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            existing_meta.push((header.AceType, header.AceFlags));
            existing_ptrs.push((ace_ptr.cast_const(), header.AceSize));

            if merge_idx.is_none()
                && header.AceType == ACCESS_ALLOWED_ACE_TYPE
                && (header.AceFlags & (INHERITED_ACE as u8)) == inherited_flag
                && (header.AceSize as usize) >= offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len
            {
                // SAFETY: `ace_ptr` is an `ACCESS_ALLOWED_ACE` with enough bytes for `sid_len`.
                let allowed = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                let ace_sid = (&allowed.SidStart as *const u32) as PSID;
                // SAFETY: both SIDs are valid.
                if unsafe { EqualSid(ace_sid, profile_sid.as_psid()) } != 0 {
                    merge_idx = Some(i as usize);
                }
            }
        }

        let new_acl_bytes = if let Some(idx) = merge_idx {
            let old_sz = existing_ptrs[idx].1 as usize;
            // Replacing existing ACE with updated mask uses the same byte count.
            compute_new_acl_size(size_info.AclBytesInUse as usize, Some(old_sz), old_sz)
        } else {
            compute_new_acl_size(size_info.AclBytesInUse as usize, None, new_ace_size)
        }
        .ok_or_else(|| WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclFull,
            path: Some(path.to_path_buf()),
            message: Some("DACL exceeds 64 KiB maximum ACL size".to_string()),
        })?;

        let mut new_acl_buf = vec![0u64; (new_acl_bytes as usize).div_ceil(8)];
        let new_acl_ptr = new_acl_buf.as_mut_ptr().cast::<ACL>();
        // SAFETY: `new_acl_buf` is 8-byte aligned with `new_acl_bytes` capacity.
        if unsafe { InitializeAcl(new_acl_ptr, u32::from(new_acl_bytes), acl_rev) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "InitializeAcl failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }

        let append_ace =
            |ace_bytes: *const c_void, ace_len: u32| -> Result<(), WindowsSandboxError> {
                // SAFETY: `new_acl_ptr` is initialized and `ace_bytes` points to a complete ACE.
                if unsafe { AddAce(new_acl_ptr, acl_rev, u32::MAX, ace_bytes, ace_len) } == 0 {
                    let err = io::Error::last_os_error();
                    let code = err.raw_os_error().unwrap_or(0) as u32;
                    if code == ERROR_ALLOTTED_SPACE_EXCEEDED || code == ERROR_INSUFFICIENT_BUFFER {
                        return Err(WindowsSandboxError::GrantUnenforced {
                            cause: WindowsGrantCause::AclFull,
                            path: Some(path.to_path_buf()),
                            message: Some(format!("AddAce overflowed ACL: {err}")),
                        });
                    }
                    return Err(WindowsSandboxError::Apply {
                        reason: format!("AddAce failed on `{}`: {err}", path.display()),
                    });
                }
                Ok(())
            };

        if let Some(m_idx) = merge_idx {
            for (idx, &(ptr_i, sz_i)) in existing_ptrs.iter().enumerate() {
                if idx == m_idx {
                    let mut cloned = vec![0u32; (sz_i as usize).div_ceil(4)];
                    // SAFETY: `ptr_i` is valid for `sz_i` bytes and `cloned` is 4-byte aligned.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            ptr_i.cast::<u8>(),
                            cloned.as_mut_ptr().cast::<u8>(),
                            sz_i as usize,
                        );
                        let ace = &mut *(cloned.as_mut_ptr().cast::<ACCESS_ALLOWED_ACE>());
                        ace.Header.AceFlags |= desired_flags;
                        ace.Mask |= access_mask;
                    }
                    append_ace(cloned.as_ptr().cast::<c_void>(), u32::from(sz_i))?;
                } else {
                    append_ace(ptr_i, u32::from(sz_i))?;
                }
            }
        } else {
            let mut new_ace_buf = vec![0u32; new_ace_size.div_ceil(4)];
            // SAFETY: `new_ace_buf` is 4-byte aligned and holds `ACCESS_ALLOWED_ACE` header + `sid_len`.
            unsafe {
                let ace = &mut *(new_ace_buf.as_mut_ptr().cast::<ACCESS_ALLOWED_ACE>());
                ace.Header = ACE_HEADER {
                    AceType: ACCESS_ALLOWED_ACE_TYPE,
                    AceFlags: desired_flags,
                    AceSize: new_ace_size as u16,
                };
                ace.Mask = access_mask;
                ptr::copy_nonoverlapping(
                    profile_sid.as_psid().cast::<u8>(),
                    (&mut ace.SidStart as *mut u32).cast::<u8>(),
                    sid_len,
                );
            }

            let insert_idx = dacl_insertion_index(&existing_meta, inherited_flag != 0);
            for &(ptr_i, sz_i) in &existing_ptrs[..insert_idx] {
                append_ace(ptr_i, u32::from(sz_i))?;
            }
            append_ace(new_ace_buf.as_ptr().cast::<c_void>(), new_ace_size as u32)?;
            for &(ptr_i, sz_i) in &existing_ptrs[insert_idx..] {
                append_ace(ptr_i, u32::from(sz_i))?;
            }
        }

        apply_rebuilt_dacl(handle, path, new_acl_ptr, old_control, dacl_defaulted)
    }

    thread_local! {
        /// Reused security-descriptor buffer for the removal walk.
        static SD_SCRATCH: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn remove_sid_from_object_dacl(
        handle: HANDLE,
        path: &Path,
        profile_sid: &OwnedSid,
    ) -> Result<(), WindowsSandboxError> {
        SD_SCRATCH.with(|cell| {
            let mut buf = cell.borrow_mut();
            remove_sid_with_buffer(handle, path, profile_sid, &mut buf)
        })
    }

    fn remove_sid_with_buffer(
        handle: HANDLE,
        path: &Path,
        profile_sid: &OwnedSid,
        sd_buf: &mut Vec<u64>,
    ) -> Result<(), WindowsSandboxError> {
        read_object_sd(handle, path, sd_buf)?;
        let sd_ptr: PSECURITY_DESCRIPTOR = sd_buf.as_mut_ptr().cast::<c_void>();

        let mut old_control: u16 = 0;
        let mut rev: u32 = 0;
        // SAFETY: `sd_ptr` is a valid security descriptor.
        if unsafe { GetSecurityDescriptorControl(sd_ptr, &mut old_control, &mut rev) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetSecurityDescriptorControl failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut old_dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is valid.
        if unsafe {
            GetSecurityDescriptorDacl(
                sd_ptr,
                &mut dacl_present,
                &mut old_dacl,
                &mut dacl_defaulted,
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetSecurityDescriptorDacl failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        if dacl_present == 0 || old_dacl.is_null() {
            return Ok(());
        }

        let mut size_info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `old_dacl` is valid.
        if unsafe {
            GetAclInformation(
                old_dacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "GetAclInformation failed on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        let mut rev_info = ACL_REVISION_INFORMATION::default();
        // SAFETY: `old_dacl` is valid.
        let acl_rev = if unsafe {
            GetAclInformation(
                old_dacl,
                (&mut rev_info as *mut ACL_REVISION_INFORMATION).cast::<c_void>(),
                size_of::<ACL_REVISION_INFORMATION>() as u32,
                AclRevisionInformation,
            )
        } != 0
        {
            rev_info.AclRevision.max(ACL_REVISION)
        } else {
            ACL_REVISION
        };

        // SAFETY: `profile_sid` is valid.
        let sid_len = unsafe { GetLengthSid(profile_sid.as_psid()) } as usize;
        let mut kept_aces: Vec<(*const c_void, u16)> =
            Vec::with_capacity(size_info.AceCount as usize);
        let mut removed_bytes: usize = 0;

        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(old_dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                continue;
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER`.
            let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            let matches_sid = header.AceType == ACCESS_ALLOWED_ACE_TYPE
                && (header.AceSize as usize) >= offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len
                && {
                    // SAFETY: `ace_ptr` holds an `ACCESS_ALLOWED_ACE` with enough bytes for `sid_len`.
                    let allowed = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                    let ace_sid = (&allowed.SidStart as *const u32) as PSID;
                    // SAFETY: both SIDs are valid.
                    unsafe { EqualSid(ace_sid, profile_sid.as_psid()) != 0 }
                };
            if matches_sid {
                removed_bytes = removed_bytes.saturating_add(header.AceSize as usize);
            } else {
                kept_aces.push((ace_ptr.cast_const(), header.AceSize));
            }
        }

        if removed_bytes == 0 {
            return Ok(());
        }

        let new_acl_bytes = (size_info.AclBytesInUse as usize)
            .saturating_sub(removed_bytes)
            .max(size_of::<ACL>());
        let aligned = ((new_acl_bytes + 3) & !3) as u32;
        let mut new_acl_buf = vec![0u64; (aligned as usize).div_ceil(8)];
        let new_acl_ptr = new_acl_buf.as_mut_ptr().cast::<ACL>();
        // SAFETY: `new_acl_buf` is 8-byte aligned with `aligned` bytes.
        if unsafe { InitializeAcl(new_acl_ptr, aligned, acl_rev) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "InitializeAcl failed during SID removal on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        for (ptr_i, sz_i) in kept_aces {
            // SAFETY: `new_acl_ptr` is initialized and `ptr_i` points to a valid ACE.
            if unsafe { AddAce(new_acl_ptr, acl_rev, u32::MAX, ptr_i, u32::from(sz_i)) } == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "AddAce failed during SID removal on `{}`: {}",
                        path.display(),
                        io::Error::last_os_error()
                    ),
                });
            }
        }

        apply_rebuilt_dacl(handle, path, new_acl_ptr, old_control, dacl_defaulted)
    }

    fn apply_rebuilt_dacl(
        handle: HANDLE,
        path: &Path,
        new_acl_ptr: *const ACL,
        old_control: u16,
        dacl_defaulted: i32,
    ) -> Result<(), WindowsSandboxError> {
        let mut new_sd = SECURITY_DESCRIPTOR::default();
        let new_sd_ptr: PSECURITY_DESCRIPTOR = (&mut new_sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: `new_sd` is valid stack storage for `SECURITY_DESCRIPTOR`.
        if unsafe { InitializeSecurityDescriptor(new_sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "InitializeSecurityDescriptor failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        // SAFETY: `new_sd_ptr` is initialized and `new_acl_ptr` outlives `SetKernelObjectSecurity`.
        if unsafe { SetSecurityDescriptorDacl(new_sd_ptr, 1, new_acl_ptr, dacl_defaulted) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "SetSecurityDescriptorDacl failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        let mask = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED;
        let bits = old_control & mask;
        // SAFETY: preserve original `SE_DACL_PROTECTED` and `SE_DACL_AUTO_INHERITED` flags.
        if unsafe { SetSecurityDescriptorControl(new_sd_ptr, mask, bits) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "SetSecurityDescriptorControl failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        // SAFETY: `handle` is open with `WRITE_DAC` and `new_sd_ptr` is complete.
        // Never use `SetNamedSecurityInfoW` or `TreeSetNamedSecurityInfoW`.
        if unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, new_sd_ptr) } == 0 {
            return Err(map_win32_open_error(&io::Error::last_os_error(), path));
        }
        Ok(())
    }

    struct DirEntryMeta {
        name_u16: Vec<u16>,
        file_id: i64,
        attrs: u32,
    }

    fn enumerate_dir_entries(
        dir_handle: HANDLE,
        dir_path: &Path,
    ) -> Result<Vec<DirEntryMeta>, WindowsSandboxError> {
        let mut out = Vec::new();
        let mut buf = vec![0u64; 8192]; // 64 KiB, 8-byte aligned
        let mut restart_scan = true;
        loop {
            let mut iosb = IO_STATUS_BLOCK::default();
            let byte_len = buf.len() * size_of::<u64>();
            // SAFETY: `dir_handle` is open with `FILE_LIST_DIRECTORY | SYNCHRONIZE` and `buf` is 8-byte aligned.
            let status = unsafe {
                NtQueryDirectoryFile(
                    dir_handle,
                    ptr::null_mut(),
                    None,
                    ptr::null_mut(),
                    &mut iosb,
                    buf.as_mut_ptr().cast::<c_void>(),
                    byte_len as u32,
                    FileIdBothDirectoryInformation,
                    false,
                    ptr::null(),
                    restart_scan,
                )
            };
            restart_scan = false;

            if status == STATUS_NO_MORE_FILES
                || status == STATUS_NO_SUCH_FILE
                || status == STATUS_END_OF_FILE
            {
                break;
            }
            if status == STATUS_BUFFER_OVERFLOW {
                buf.resize(buf.len() * 2, 0);
                restart_scan = true;
                out.clear();
                continue;
            }
            if status < 0 {
                if status == STATUS_ACCESS_DENIED {
                    return Err(WindowsSandboxError::GrantUnenforced {
                        cause: WindowsGrantCause::AclDenied,
                        path: Some(dir_path.to_path_buf()),
                        message: Some("directory enumeration denied".to_string()),
                    });
                }
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "NtQueryDirectoryFile failed on `{}`: status=0x{:08x}",
                        dir_path.display(),
                        status as u32
                    ),
                });
            }

            let filled = iosb.Information.min(byte_len);
            let base = buf.as_ptr().cast::<u8>();
            let mut offset = 0usize;
            while offset + offset_of!(FILE_ID_BOTH_DIR_INFORMATION, FileName) <= filled {
                // SAFETY: `offset` is bounded within `filled` and 8-byte aligned by `NtQueryDirectoryFile`.
                let info = unsafe { &*(base.add(offset).cast::<FILE_ID_BOTH_DIR_INFORMATION>()) };
                let name_u16_len = (info.FileNameLength as usize) / 2;
                let name_byte_end = offset
                    + offset_of!(FILE_ID_BOTH_DIR_INFORMATION, FileName)
                    + info.FileNameLength as usize;
                if name_byte_end > filled {
                    break;
                }
                // SAFETY: `FileName` holds `name_u16_len` `u16` code units within `buf`.
                let name_slice =
                    unsafe { std::slice::from_raw_parts(info.FileName.as_ptr(), name_u16_len) };
                let is_dot =
                    name_slice == [b'.' as u16] || name_slice == [b'.' as u16, b'.' as u16];
                if !is_dot && !name_slice.is_empty() {
                    out.push(DirEntryMeta {
                        name_u16: name_slice.to_vec(),
                        file_id: info.FileId,
                        attrs: info.FileAttributes,
                    });
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                offset += info.NextEntryOffset as usize;
            }
        }
        Ok(out)
    }

    fn nt_open_relative(
        parent_handle: HANDLE,
        name_u16: &[u16],
        desired_access: u32,
        share_access: u32,
        child_path: &Path,
    ) -> Result<OwnedHandle, i32> {
        let byte_len = u16::try_from(name_u16.len() * 2).map_err(|_| STATUS_INVALID_NAME)?;
        let unicode_name = UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: name_u16.as_ptr() as *mut u16,
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent_handle,
            ObjectName: &unicode_name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: ptr::null(),
            SecurityQualityOfService: ptr::null(),
        };
        let mut iosb = IO_STATUS_BLOCK::default();
        let mut raw_handle: HANDLE = ptr::null_mut();
        // SAFETY: `parent_handle`, `oa`, and `unicode_name` are valid for this synchronous call;
        // `FILE_OPEN_REPARSE_POINT` prevents following reparse points.
        let status = unsafe {
            NtCreateFile(
                &mut raw_handle,
                desired_access,
                &oa,
                &mut iosb,
                ptr::null(),
                0,
                share_access,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT
                    | FILE_OPEN_FOR_BACKUP_INTENT
                    | FILE_SYNCHRONOUS_IO_NONALERT,
                ptr::null(),
                0,
            )
        };
        if status < 0 {
            let _ = child_path;
            return Err(status);
        }
        OwnedHandle::new(raw_handle).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
    }

    const STATUS_INVALID_NAME: i32 = 0xC000_0033u32 as i32;

    enum WalkHandle<'a> {
        Pinned(&'a OwnedHandle),
        Owned(Arc<OwnedHandle>),
    }

    impl WalkHandle<'_> {
        fn as_raw(&self) -> HANDLE {
            match self {
                Self::Pinned(h) => h.as_raw(),
                Self::Owned(h) => h.as_raw(),
            }
        }
    }

    /// Most directory handles that the walk keeps open while they wait.
    const MAX_STACK_HANDLES: usize = 256;

    /// A directory that waits for its visit during the removal walk.
    enum RemoveStackDir {
        Open(Arc<OwnedHandle>, PathBuf),
        Lazy { file_id: u128, path: PathBuf },
    }

    /// A directory that waits for its visit during the grant walk.
    enum StackDir<'a> {
        /// Holds an open handle.
        Open(WalkHandle<'a>, PathBuf),
        /// Reopens by file id when visited.
        Lazy { file_id: u128, path: PathBuf },
    }

    struct PendingModify<'a> {
        handle: WalkHandle<'a>,
        identity: FileIdentity,
        path: PathBuf,
        is_root: bool,
        is_dir: bool,
        is_non_surrogate_reparse: bool,
    }

    #[allow(clippy::too_many_arguments)]
    fn flush_apply_batch(
        journal: &AclJournal,
        profile_name: &WindowsProfileId,
        profile_sid: &OwnedSid,
        volume_guid: &str,
        access_mask: u32,
        batch: &mut Vec<PendingModify<'_>>,
        applied_objects: &mut Vec<FileIdentity>,
        counts: &mut GrantPartialCounts,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<(), WindowsSandboxError> {
        if batch.is_empty() {
            return Ok(());
        }
        if is_cancelled(cancel) {
            return Err(cancelled_error());
        }

        let _vol_lock = acquire_volume_lock(
            journal.journal_dir(),
            volume_guid,
            Some(VOLUME_LOCK_TIMEOUT),
            cancel,
        )?;

        let ids: Vec<FileIdentity> = batch.iter().map(|p| p.identity.clone()).collect();
        journal.append_object_batch(profile_name, &ids)?;
        let mut sd_buf: Vec<u64> = Vec::new();

        for item in batch.iter() {
            if is_cancelled(cancel) {
                return Err(cancelled_error());
            }
            let outcome =
                read_object_sd(item.handle.as_raw(), &item.path, &mut sd_buf).and_then(|()| {
                    if sd_has_explicit_mandatory_label(sd_buf.as_mut_ptr().cast::<c_void>()) {
                        counts.labelled = counts.labelled.saturating_add(1);
                    }
                    add_sid_to_object_dacl(
                        item.handle.as_raw(),
                        &item.path,
                        profile_sid,
                        access_mask,
                        item.is_root,
                        item.is_dir,
                        &mut sd_buf,
                    )
                });
            match outcome {
                Ok(()) => {
                    applied_objects.push(item.identity.clone());
                }
                Err(err) if item.is_non_surrogate_reparse => {
                    let _ = err;
                    counts.skipped_reparse_points = counts.skipped_reparse_points.saturating_add(1);
                }
                Err(err) => return Err(err),
            }
        }
        batch.clear();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_and_apply_root(
        journal: &AclJournal,
        profile_name: &WindowsProfileId,
        profile_sid: &OwnedSid,
        pin: &PinnedGrantRoot,
        root_is_dir: bool,
        root_num_links: u32,
        max_grant_walk_objects: usize,
        touched_objects: &mut usize,
        applied_objects: &mut Vec<FileIdentity>,
        counts: &mut GrantPartialCounts,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<(), WindowsSandboxError> {
        let access_mask = pin.access().access_mask();
        let volume_guid = pin.identity().volume_guid.clone();
        let mut batch: Vec<PendingModify<'_>> = Vec::with_capacity(GRANT_BATCH_SIZE);

        *touched_objects = touched_objects.saturating_add(1);
        if *touched_objects > max_grant_walk_objects {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclTooManyObjects,
                path: Some(pin.path().to_path_buf()),
                message: Some(format!(
                    "grant set exceeded max_grant_walk_objects ({max_grant_walk_objects})"
                )),
            });
        }

        if !root_is_dir && root_num_links > 1 {
            counts.skipped_hard_links = counts.skipped_hard_links.saturating_add(1);
        } else {
            batch.push(PendingModify {
                handle: WalkHandle::Pinned(&pin.handle),
                identity: pin.identity().clone(),
                path: pin.path().to_path_buf(),
                is_root: true,
                is_dir: root_is_dir,
                is_non_surrogate_reparse: false,
            });
            // Apply the root entry before enumeration. A file that a live tree
            // creates under the root during the walk then inherits it.
            flush_apply_batch(
                journal,
                profile_name,
                profile_sid,
                &volume_guid,
                access_mask,
                &mut batch,
                applied_objects,
                counts,
                cancel,
            )?;
        }

        if root_is_dir {
            // Directories that wait for a visit hold an open handle only up to
            // `MAX_STACK_HANDLES`. Later ones keep their file id and reopen by id
            // when their turn comes, so a wide tree cannot exhaust handles.
            let mut dir_stack: Vec<StackDir<'_>> = vec![StackDir::Open(
                WalkHandle::Pinned(&pin.handle),
                pin.path().to_path_buf(),
            )];
            let mut open_in_stack: usize = 1;
            let mut volume_hint: Option<OwnedHandle> = None;

            while let Some(next) = dir_stack.pop() {
                if is_cancelled(cancel) {
                    return Err(cancelled_error());
                }
                let (dir_handle, dir_path) = match next {
                    StackDir::Open(handle, path) => {
                        open_in_stack = open_in_stack.saturating_sub(1);
                        (handle, path)
                    }
                    StackDir::Lazy { file_id, path } => {
                        if volume_hint.is_none() {
                            volume_hint = Some(open_volume_hint(&volume_guid)?);
                        }
                        let hint = volume_hint.as_ref().map_or(ptr::null_mut(), |h| h.as_raw());
                        let handle = match open_by_file_id(
                            hint,
                            file_id,
                            FILE_LIST_DIRECTORY
                                | FILE_READ_ATTRIBUTES
                                | READ_CONTROL
                                | WRITE_DAC
                                | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        )? {
                            Some(h) => h,
                            None => {
                                return Err(WindowsSandboxError::GrantUnenforced {
                                    cause: WindowsGrantCause::AclTreeChanged,
                                    path: Some(path),
                                    message: Some(
                                        "directory disappeared during directory walk".to_string(),
                                    ),
                                });
                            }
                        };
                        let stat = query_object_stat(handle.as_raw(), &path)?;
                        if !stat.is_dir
                            || (stat.is_reparse()
                                && is_reparse_tag_name_surrogate(stat.reparse_tag))
                        {
                            return Err(WindowsSandboxError::GrantUnenforced {
                                cause: WindowsGrantCause::AclTreeChanged,
                                path: Some(path),
                                message: Some(
                                    "directory changed kind during directory walk".to_string(),
                                ),
                            });
                        }
                        (WalkHandle::Owned(Arc::new(handle)), path)
                    }
                };
                let entries = enumerate_dir_entries(dir_handle.as_raw(), &dir_path)?;
                let mut child_dirs: Vec<(Arc<OwnedHandle>, PathBuf, u128)> = Vec::new();

                for entry in entries {
                    if is_cancelled(cancel) {
                        return Err(cancelled_error());
                    }
                    let child_name = OsString::from_wide(&entry.name_u16);
                    let child_path = dir_path.join(&child_name);
                    let enum_is_dir = (entry.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    let enum_is_reparse = (entry.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                    let (child_handle, is_non_surrogate_reparse, known_stat) = if enum_is_reparse {
                        let attr_h = match nt_open_relative(
                            dir_handle.as_raw(),
                            &entry.name_u16,
                            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            &child_path,
                        ) {
                            Ok(h) => h,
                            Err(STATUS_ACCESS_DENIED) => {
                                counts.skipped_reparse_points =
                                    counts.skipped_reparse_points.saturating_add(1);
                                continue;
                            }
                            Err(_) => {
                                return Err(WindowsSandboxError::GrantUnenforced {
                                    cause: WindowsGrantCause::AclTreeChanged,
                                    path: Some(child_path),
                                    message: Some(
                                        "reparse entry changed during directory walk".to_string(),
                                    ),
                                });
                            }
                        };
                        let attr_stat = query_object_stat(attr_h.as_raw(), &child_path)?;
                        if entry.file_id != -1 && attr_stat.file_id != entry.file_id {
                            return Err(WindowsSandboxError::GrantUnenforced {
                                cause: WindowsGrantCause::AclTreeChanged,
                                path: Some(child_path),
                                message: Some(
                                    "file ID changed between enumeration and relative open"
                                        .to_string(),
                                ),
                            });
                        }
                        if attr_stat.is_reparse()
                            && is_reparse_tag_name_surrogate(attr_stat.reparse_tag)
                        {
                            // Symlink / junction / mount point: never descend, no ACE.
                            continue;
                        }
                        drop(attr_h);

                        let rw_access = (if enum_is_dir { FILE_LIST_DIRECTORY } else { 0 })
                            | FILE_READ_ATTRIBUTES
                            | READ_CONTROL
                            | WRITE_DAC
                            | SYNCHRONIZE;
                        match nt_open_relative(
                            dir_handle.as_raw(),
                            &entry.name_u16,
                            rw_access,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            &child_path,
                        ) {
                            Ok(h) => (h, true, None),
                            Err(_) => {
                                counts.skipped_reparse_points =
                                    counts.skipped_reparse_points.saturating_add(1);
                                continue;
                            }
                        }
                    } else {
                        let rw_access = (if enum_is_dir { FILE_LIST_DIRECTORY } else { 0 })
                            | FILE_READ_ATTRIBUTES
                            | READ_CONTROL
                            | WRITE_DAC
                            | SYNCHRONIZE;
                        let h = match nt_open_relative(
                            dir_handle.as_raw(),
                            &entry.name_u16,
                            rw_access,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            &child_path,
                        ) {
                            Ok(h) => h,
                            Err(STATUS_ACCESS_DENIED) => {
                                if !enum_is_dir
                                    && let Ok(attr_h) = nt_open_relative(
                                        dir_handle.as_raw(),
                                        &entry.name_u16,
                                        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        &child_path,
                                    )
                                    && let Ok(std_info) =
                                        query_file_standard_info(attr_h.as_raw(), &child_path)
                                    && !std_info.Directory
                                    && std_info.NumberOfLinks > 1
                                {
                                    *touched_objects = touched_objects.saturating_add(1);
                                    if *touched_objects > max_grant_walk_objects {
                                        return Err(WindowsSandboxError::GrantUnenforced {
                                            cause: WindowsGrantCause::AclTooManyObjects,
                                            path: Some(child_path),
                                            message: Some(format!(
                                                "grant set exceeded max_grant_walk_objects ({max_grant_walk_objects})"
                                            )),
                                        });
                                    }
                                    counts.skipped_hard_links =
                                        counts.skipped_hard_links.saturating_add(1);
                                    continue;
                                }
                                return Err(WindowsSandboxError::GrantUnenforced {
                                    cause: WindowsGrantCause::AclDenied,
                                    path: Some(child_path),
                                    message: Some("access denied opening child object".to_string()),
                                });
                            }
                            Err(
                                STATUS_OBJECT_NAME_NOT_FOUND
                                | STATUS_OBJECT_PATH_NOT_FOUND
                                | STATUS_DELETE_PENDING
                                | STATUS_SHARING_VIOLATION,
                            ) => {
                                return Err(WindowsSandboxError::GrantUnenforced {
                                    cause: WindowsGrantCause::AclTreeChanged,
                                    path: Some(child_path),
                                    message: Some(
                                        "object disappeared or changed during directory walk"
                                            .to_string(),
                                    ),
                                });
                            }
                            Err(status) => {
                                return Err(WindowsSandboxError::Apply {
                                    reason: format!(
                                        "NtCreateFile failed on `{}`: status=0x{:08x}",
                                        child_path.display(),
                                        status as u32
                                    ),
                                });
                            }
                        };
                        let stat = query_object_stat(h.as_raw(), &child_path)?;
                        if entry.file_id != -1 && stat.file_id != entry.file_id {
                            return Err(WindowsSandboxError::GrantUnenforced {
                                cause: WindowsGrantCause::AclTreeChanged,
                                path: Some(child_path),
                                message: Some(
                                    "file ID changed between enumeration and relative open"
                                        .to_string(),
                                ),
                            });
                        }
                        if stat.is_reparse() {
                            if is_reparse_tag_name_surrogate(stat.reparse_tag) {
                                return Err(WindowsSandboxError::GrantUnenforced {
                                    cause: WindowsGrantCause::AclTreeChanged,
                                    path: Some(child_path),
                                    message: Some(
                                        "object converted into link reparse point during walk"
                                            .to_string(),
                                    ),
                                });
                            }
                            (h, true, Some(stat))
                        } else {
                            (h, false, Some(stat))
                        }
                    };

                    let std_info = match known_stat {
                        Some(stat) => stat,
                        None => query_object_stat(child_handle.as_raw(), &child_path)?,
                    };
                    if std_info.is_dir != enum_is_dir {
                        return Err(WindowsSandboxError::GrantUnenforced {
                            cause: WindowsGrantCause::AclTreeChanged,
                            path: Some(child_path),
                            message: Some(
                                "object kind changed between enumeration and relative open"
                                    .to_string(),
                            ),
                        });
                    }

                    *touched_objects = touched_objects.saturating_add(1);
                    if *touched_objects > max_grant_walk_objects {
                        return Err(WindowsSandboxError::GrantUnenforced {
                            cause: WindowsGrantCause::AclTooManyObjects,
                            path: Some(child_path),
                            message: Some(format!(
                                "grant set exceeded max_grant_walk_objects ({max_grant_walk_objects})"
                            )),
                        });
                    }

                    if !std_info.is_dir && std_info.links > 1 {
                        counts.skipped_hard_links = counts.skipped_hard_links.saturating_add(1);
                        continue;
                    }

                    let file_id_128 = query_file_id_128(child_handle.as_raw(), &child_path)?;
                    let identity = FileIdentity::in_volume(&volume_guid, file_id_128);
                    let arc_handle = Arc::new(child_handle);

                    if std_info.is_dir {
                        child_dirs.push((Arc::clone(&arc_handle), child_path.clone(), file_id_128));
                    }

                    batch.push(PendingModify {
                        handle: WalkHandle::Owned(arc_handle),
                        identity,
                        path: child_path,
                        is_root: false,
                        is_dir: std_info.is_dir,
                        is_non_surrogate_reparse,
                    });

                    if batch.len() >= GRANT_BATCH_SIZE {
                        flush_apply_batch(
                            journal,
                            profile_name,
                            profile_sid,
                            &volume_guid,
                            access_mask,
                            &mut batch,
                            applied_objects,
                            counts,
                            cancel,
                        )?;
                    }
                }

                for (handle, path, file_id) in child_dirs.into_iter().rev() {
                    if open_in_stack < MAX_STACK_HANDLES {
                        open_in_stack += 1;
                        dir_stack.push(StackDir::Open(WalkHandle::Owned(handle), path));
                    } else {
                        dir_stack.push(StackDir::Lazy { file_id, path });
                    }
                }
            }
        }

        flush_apply_batch(
            journal,
            profile_name,
            profile_sid,
            &volume_guid,
            access_mask,
            &mut batch,
            applied_objects,
            counts,
            cancel,
        )?;
        Ok(())
    }

    fn open_volume_hint(volume_guid: &str) -> Result<OwnedHandle, WindowsSandboxError> {
        let canon = canonical_volume_guid(volume_guid);
        let w = to_wide_nul(&canon);
        // SAFETY: `w` is NUL-terminated `\\?\Volume{...}\`.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "failed to open volume `{canon}`: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!("invalid handle opening volume `{canon}`"),
        })
    }

    fn open_by_file_id(
        vol_hint: HANDLE,
        file_id: u128,
        desired_access: u32,
        share_mode: u32,
    ) -> Result<Option<OwnedHandle>, WindowsSandboxError> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: FILE_ID_128 {
                    Identifier: file_id.to_le_bytes(),
                },
            },
        };
        // SAFETY: `vol_hint` is a valid volume handle and `desc` describes `ExtendedFileIdType`.
        let raw = unsafe {
            OpenFileById(
                vol_hint,
                &desc,
                desired_access,
                share_mode,
                ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if is_not_found_win32(code) {
                return Ok(None);
            }
            return Err(WindowsSandboxError::Apply {
                reason: format!("OpenFileById({file_id:032x}) failed: {err}"),
            });
        }
        Ok(OwnedHandle::new(raw))
    }

    /// Reopen and pin a previously recorded grant root strictly by `(volume_guid, file_id)`
    /// and verify its resolved path still matches `expected_path` (RFC 0007 §5 durable restore).
    pub fn reopen_and_pin_root(
        root_identity: &FileIdentity,
        expected_path: &Path,
        access: GrantAccess,
    ) -> Result<PinnedGrantRoot, WindowsSandboxError> {
        let vol_hint = open_volume_hint(&root_identity.volume_guid)?;
        let Some(handle) = open_by_file_id(
            vol_hint.as_raw(),
            root_identity.file_id,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )?
        else {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(expected_path.to_path_buf()),
                message: Some("restored grant root no longer exists".to_string()),
            });
        };

        let basic = query_file_basic_info(handle.as_raw(), expected_path)?;
        if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclReparsePoint,
                path: Some(expected_path.to_path_buf()),
                message: Some("restored grant root became a reparse point".to_string()),
            });
        }
        let actual_final = query_final_path(handle.as_raw(), VOLUME_NAME_DOS)?;
        let actual_stripped = strip_verbatim_drive_prefix(Path::new(&actual_final));
        if !paths_equal_case_insensitive(&actual_stripped, expected_path) {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclTreeChanged,
                path: Some(expected_path.to_path_buf()),
                message: Some(format!(
                    "restored grant root moved to `{}`",
                    actual_stripped.display()
                )),
            });
        }

        let actual_id = query_identity_for_handle(handle.as_raw(), expected_path)?;
        if !actual_id.same_identity(root_identity) {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclTreeChanged,
                path: Some(expected_path.to_path_buf()),
                message: Some("restored grant root identity mismatch".to_string()),
            });
        }

        Ok(PinnedGrantRoot::from_handle(
            actual_stripped,
            access,
            actual_id,
            handle,
        ))
    }

    /// Roll back every entry added by a failed or cancelled `apply_grant_set`
    /// in reverse order (RFC 0007 §4).
    ///
    /// A per-object or per-batch error does not stop the rollback. Every
    /// remaining object is still restored, and the function returns one error
    /// that lists every failure.
    pub fn rollback_grant_set(
        journal_dir: &Path,
        profile_sid: &OwnedSid,
        applied_objects: &[FileIdentity],
    ) -> Result<(), WindowsSandboxError> {
        if applied_objects.is_empty() {
            return Ok(());
        }
        let mut errors: Vec<String> = Vec::new();
        let mut idx = applied_objects.len();
        let mut vol_cache: std::collections::HashMap<String, OwnedHandle> =
            std::collections::HashMap::new();

        while idx > 0 {
            let first = &applied_objects[idx - 1];
            let vol = canonical_volume_guid(&first.volume_guid);
            let batch_end = idx;
            let mut batch_start = idx;
            while batch_start > 0 && (batch_end - batch_start) < GRANT_BATCH_SIZE {
                let candidate = &applied_objects[batch_start - 1];
                if *candidate.volume_guid != *first.volume_guid
                    && canonical_volume_guid(&candidate.volume_guid) != vol
                {
                    break;
                }
                batch_start -= 1;
            }
            idx = batch_start;

            let _vol_lock = match acquire_volume_lock(journal_dir, &vol, None, None) {
                Ok(lock) => lock,
                Err(err) => {
                    errors.push(format!("volume lock for `{vol}`: {err}"));
                    continue;
                }
            };
            if !vol_cache.contains_key(&vol) {
                match open_volume_hint(&vol) {
                    Ok(h) => {
                        vol_cache.insert(vol.clone(), h);
                    }
                    Err(err) => {
                        errors.push(format!("open volume `{vol}`: {err}"));
                        continue;
                    }
                }
            }
            let vol_hint = vol_cache[&vol].as_raw();

            for obj in applied_objects[batch_start..batch_end].iter().rev() {
                let placeholder = PathBuf::from(format!("{vol}{:032x}", obj.file_id));
                match open_by_file_id(
                    vol_hint,
                    obj.file_id,
                    FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ) {
                    Ok(Some(h)) => {
                        if let Err(err) =
                            remove_sid_from_object_dacl(h.as_raw(), &placeholder, profile_sid)
                        {
                            errors.push(format!("{}: {err}", placeholder.display()));
                        }
                    }
                    // An object that no longer exists counts as restored.
                    Ok(None) => {}
                    Err(err) => errors.push(format!("{}: {err}", placeholder.display())),
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(WindowsSandboxError::Apply {
                reason: format!(
                    "rollback left {} object(s) unrestored: {}",
                    errors.len(),
                    errors.join("; ")
                ),
            })
        }
    }

    /// Grant roots that passed the path checks and are pinned, before any
    /// journal write or ACL change.
    #[derive(Debug)]
    pub struct PreparedGrantSet {
        pins: Vec<(PinnedGrantRoot, bool, u32)>,
    }

    /// Check, resolve and pin every grant path (RFC 0007 §4).
    ///
    /// Nothing is created and no ACL changes. An invalid path therefore costs
    /// no profile, no journal record and no fsync.
    pub fn prepare_grant_set(
        grants: &[GrantSpec],
        reserved: &ReservedPathsConfig,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<PreparedGrantSet, WindowsSandboxError> {
        if is_cancelled(cancel) {
            return Err(cancelled_error());
        }
        let has_read = grants.iter().any(|g| g.access == GrantAccess::Read);
        let has_write = grants.iter().any(|g| g.access == GrantAccess::Write);
        let reserved_ro = if !reserved.skip_reserved_checks && has_read {
            collect_reserved_chains(reserved, false)
        } else {
            Vec::new()
        };
        let reserved_rw = if !reserved.skip_reserved_checks && has_write {
            collect_reserved_chains(reserved, true)
        } else {
            Vec::new()
        };

        let mut pins: Vec<(PinnedGrantRoot, bool, u32)> = Vec::with_capacity(grants.len());
        for spec in grants {
            if is_cancelled(cancel) {
                return Err(cancelled_error());
            }
            pins.push(validate_and_pin_grant(
                spec,
                &reserved_ro,
                &reserved_rw,
                reserved.skip_reserved_checks,
            )?);
        }
        Ok(PreparedGrantSet { pins })
    }

    /// Failure of [`apply_prepared_grants`]: the error and every object whose
    /// ACL the walk already changed. The pins are already released.
    #[derive(Debug)]
    pub struct GrantApplyFailure {
        /// First error of the walk.
        pub error: WindowsSandboxError,
        /// Objects that hold an entry for the profile and need a rollback.
        pub applied_objects: Vec<FileIdentity>,
    }

    /// Journal and apply every prepared grant. On error the caller must call
    /// [`rollback_grant_set`] with `applied_objects` and check its result.
    pub fn apply_prepared_grants(
        journal: &AclJournal,
        profile_name: &WindowsProfileId,
        profile_sid: &OwnedSid,
        prepared: PreparedGrantSet,
        max_grant_walk_objects: usize,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<AppliedGrantSet, GrantApplyFailure> {
        let pinned_meta = prepared.pins;
        if pinned_meta.is_empty() {
            return Ok(AppliedGrantSet::empty());
        }
        let sid_str = profile_sid
            .to_string_sid()
            .map_err(|error| GrantApplyFailure {
                error,
                applied_objects: Vec::new(),
            })?;
        let mut applied_objects: Vec<FileIdentity> = Vec::new();
        let mut partial_counts: Vec<GrantPartialCounts> = Vec::with_capacity(pinned_meta.len());
        let mut touched_objects: usize = 0;

        for (pin, is_dir, num_links) in &pinned_meta {
            let grant_record = |state| GrantJournalRecord {
                profile_name: profile_name.clone(),
                profile_sid: sid_str.clone(),
                root_path: pin.path().to_path_buf(),
                root_volume_guid: pin.identity().volume_guid.to_string(),
                root_file_id: pin.identity().file_id,
                rights: pin.access().access_mask(),
                state,
            };
            if let Err(error) =
                journal.append_entries(&[JournalEntry::Grant(grant_record(GrantState::Applying))])
            {
                return Err(GrantApplyFailure {
                    error,
                    applied_objects,
                });
            }

            let mut counts = GrantPartialCounts::default();
            let walk_res = walk_and_apply_root(
                journal,
                profile_name,
                profile_sid,
                pin,
                *is_dir,
                *num_links,
                max_grant_walk_objects,
                &mut touched_objects,
                &mut applied_objects,
                &mut counts,
                cancel,
            );
            if let Err(error) = walk_res {
                return Err(GrantApplyFailure {
                    error,
                    applied_objects,
                });
            }

            if let Err(error) =
                journal.append_entries(&[JournalEntry::Grant(grant_record(GrantState::Applied))])
            {
                return Err(GrantApplyFailure {
                    error,
                    applied_objects,
                });
            }
            partial_counts.push(counts);
        }

        let pins = pinned_meta.into_iter().map(|(pin, _, _)| pin).collect();
        Ok(AppliedGrantSet {
            pins,
            applied_objects,
            partial_counts,
        })
    }

    /// Validate, pin, journal, and transactionally apply every grant in `grants`
    /// for `profile_name` / `profile_sid` (RFC 0007 §§4, 5).
    ///
    /// Rolls back every applied entry and drops pins on any error or
    /// cancellation before returning the error. A rollback error is logged,
    /// and the journal keeps the records so the next sweep finishes the work.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_grant_set(
        journal: &AclJournal,
        profile_name: &WindowsProfileId,
        profile_sid: &OwnedSid,
        grants: &[GrantSpec],
        reserved: &ReservedPathsConfig,
        max_grant_walk_objects: usize,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Result<AppliedGrantSet, WindowsSandboxError> {
        if grants.is_empty() {
            return Ok(AppliedGrantSet::empty());
        }
        let prepared = prepare_grant_set(grants, reserved, cancel)?;
        match apply_prepared_grants(
            journal,
            profile_name,
            profile_sid,
            prepared,
            max_grant_walk_objects,
            cancel,
        ) {
            Ok(applied) => Ok(applied),
            Err(failure) => {
                if let Err(rollback_err) =
                    rollback_grant_set(journal.journal_dir(), profile_sid, &failure.applied_objects)
                {
                    crate::windows::log_line(&format!(
                        "rollback of profile `{profile_name}` is incomplete: {rollback_err}"
                    ));
                }
                Err(failure.error)
            }
        }
    }

    fn is_not_found_status(status: i32) -> bool {
        status == STATUS_OBJECT_NAME_NOT_FOUND
            || status == STATUS_OBJECT_PATH_NOT_FOUND
            || status == STATUS_NO_SUCH_FILE
            || status == STATUS_DELETE_PENDING
    }

    /// Removal steps 2 & 3 (RFC 0007 §5):
    /// - Reopen each granted root by `(volume_guid, file_id)` (never by path),
    ///   re-walk it handle-relatively, and remove `profile_sid` from every entry
    ///   in batches of up to 1024 under the volume lock.
    /// - Open every recorded object via `OpenFileById` and remove `profile_sid`
    ///   for objects not visited in step 2 (e.g. files moved out of the tree).
    ///
    /// Only an object that no longer exists counts as restored. Every other
    /// error is collected and the walk goes on. The function returns one error
    /// that lists them all, so the caller keeps the journal records.
    pub fn remove_profile_acls(
        journal_dir: &Path,
        profile_sid: &OwnedSid,
        roots: &[FileIdentity],
        recorded_objects: &[FileIdentity],
        sweep_timeout: bool,
    ) -> Result<(), WindowsSandboxError> {
        let vol_timeout = if sweep_timeout {
            Some(SWEEP_VOLUME_LOCK_TIMEOUT)
        } else {
            None
        };
        let mut vol_cache: std::collections::HashMap<String, OwnedHandle> =
            std::collections::HashMap::new();
        let mut seen: HashSet<FileIdentity> = HashSet::new();
        let mut errors: Vec<String> = Vec::new();
        let rw_share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let id_access = FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE;

        // A lock error aborts the batch and is reported by the caller of this helper.
        let flush_remove_batch = |vol: &str,
                                  batch: &mut Vec<(Arc<OwnedHandle>, PathBuf, FileIdentity)>,
                                  seen: &mut HashSet<FileIdentity>,
                                  errors: &mut Vec<String>| {
            if batch.is_empty() {
                return;
            }
            let _vol_lock = match acquire_volume_lock(journal_dir, vol, vol_timeout, None) {
                Ok(lock) => lock,
                Err(err) => {
                    errors.push(format!("volume lock for `{vol}`: {err}"));
                    batch.clear();
                    return;
                }
            };
            for (h, p, id) in batch.drain(..) {
                match remove_sid_from_object_dacl(h.as_raw(), &p, profile_sid) {
                    Ok(()) => {
                        seen.insert(id);
                    }
                    Err(err) => errors.push(format!("{}: {err}", p.display())),
                }
            }
        };

        // Step 2: Reopen each root by `(volume_guid, file_id)` and re-walk.
        for root in roots {
            let vol = canonical_volume_guid(&root.volume_guid);
            if !vol_cache.contains_key(&vol) {
                match open_volume_hint(&vol) {
                    Ok(h) => {
                        vol_cache.insert(vol.clone(), h);
                    }
                    Err(err) => {
                        errors.push(format!("open volume `{vol}`: {err}"));
                        continue;
                    }
                }
            }
            let vol_hint = vol_cache[&vol].as_raw();
            let root_handle = match open_by_file_id(
                vol_hint,
                root.file_id,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE,
                rw_share,
            ) {
                Ok(Some(h)) => h,
                // The root no longer exists, so it holds no entry.
                Ok(None) => continue,
                Err(err) => {
                    errors.push(format!("open root {:032x}: {err}", root.file_id));
                    continue;
                }
            };

            let root_placeholder = PathBuf::from(format!("{vol}{:032x}", root.file_id));
            let root_basic = match query_file_basic_info(root_handle.as_raw(), &root_placeholder) {
                Ok(b) => b,
                Err(err) => {
                    errors.push(format!("{}: {err}", root_placeholder.display()));
                    continue;
                }
            };
            if (root_basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            let is_dir = (root_basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let root_arc = Arc::new(root_handle);

            let mut batch: Vec<(Arc<OwnedHandle>, PathBuf, FileIdentity)> =
                Vec::with_capacity(GRANT_BATCH_SIZE);

            // The root handle already holds `WRITE_DAC`, so it serves the removal.
            batch.push((
                Arc::clone(&root_arc),
                root_placeholder.clone(),
                root.clone(),
            ));

            if is_dir {
                let mut dir_stack: Vec<RemoveStackDir> = vec![RemoveStackDir::Open(
                    Arc::clone(&root_arc),
                    root_placeholder,
                )];
                let mut open_in_stack: usize = 1;
                while let Some(next) = dir_stack.pop() {
                    let (dir_handle, dir_path) = match next {
                        RemoveStackDir::Open(handle, path) => {
                            open_in_stack = open_in_stack.saturating_sub(1);
                            (handle, path)
                        }
                        RemoveStackDir::Lazy { file_id, path } => {
                            match open_by_file_id(
                                vol_hint,
                                file_id,
                                FILE_LIST_DIRECTORY
                                    | FILE_READ_ATTRIBUTES
                                    | READ_CONTROL
                                    | WRITE_DAC
                                    | SYNCHRONIZE,
                                rw_share,
                            ) {
                                Ok(Some(h)) => match query_object_stat(h.as_raw(), &path) {
                                    Ok(stat)
                                        if stat.is_dir
                                            && !(stat.is_reparse()
                                                && is_reparse_tag_name_surrogate(
                                                    stat.reparse_tag,
                                                )) =>
                                    {
                                        (Arc::new(h), path)
                                    }
                                    Ok(_) => continue,
                                    Err(err) => {
                                        errors.push(format!("{}: {err}", path.display()));
                                        continue;
                                    }
                                },
                                Ok(None) => continue,
                                Err(err) => {
                                    errors.push(format!("{}: {err}", path.display()));
                                    continue;
                                }
                            }
                        }
                    };
                    let entries = match enumerate_dir_entries(dir_handle.as_raw(), &dir_path) {
                        Ok(entries) => entries,
                        Err(err) => {
                            errors.push(format!("{}: {err}", dir_path.display()));
                            continue;
                        }
                    };
                    let mut child_dirs = Vec::new();
                    for entry in entries {
                        let child_name = OsString::from_wide(&entry.name_u16);
                        let child_path = dir_path.join(&child_name);
                        let enum_is_dir = (entry.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let enum_is_reparse = (entry.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                        if enum_is_reparse {
                            match nt_open_relative(
                                dir_handle.as_raw(),
                                &entry.name_u16,
                                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                rw_share,
                                &child_path,
                            ) {
                                Ok(attr_h) => {
                                    match query_file_tag_info(attr_h.as_raw(), &child_path) {
                                        Ok(tag_info)
                                            if (tag_info.FileAttributes
                                                & FILE_ATTRIBUTE_REPARSE_POINT)
                                                != 0
                                                && is_reparse_tag_name_surrogate(
                                                    tag_info.ReparseTag,
                                                ) =>
                                        {
                                            continue;
                                        }
                                        Ok(_) => {}
                                        Err(err) => {
                                            errors.push(format!("{}: {err}", child_path.display()));
                                            continue;
                                        }
                                    }
                                }
                                Err(status) if is_not_found_status(status) => continue,
                                Err(status) => {
                                    errors.push(format!(
                                        "{}: NtCreateFile status=0x{:08x}",
                                        child_path.display(),
                                        status as u32
                                    ));
                                    continue;
                                }
                            }
                        }

                        let desired = (if enum_is_dir { FILE_LIST_DIRECTORY } else { 0 })
                            | FILE_READ_ATTRIBUTES
                            | READ_CONTROL
                            | WRITE_DAC
                            | SYNCHRONIZE;
                        let child_h = match nt_open_relative(
                            dir_handle.as_raw(),
                            &entry.name_u16,
                            desired,
                            rw_share,
                            &child_path,
                        ) {
                            Ok(h) => h,
                            Err(status) if is_not_found_status(status) => continue,
                            Err(status) => {
                                errors.push(format!(
                                    "{}: NtCreateFile status=0x{:08x}",
                                    child_path.display(),
                                    status as u32
                                ));
                                continue;
                            }
                        };
                        let stat = match query_object_stat(child_h.as_raw(), &child_path) {
                            Ok(t) => t,
                            Err(err) => {
                                errors.push(format!("{}: {err}", child_path.display()));
                                continue;
                            }
                        };
                        if stat.is_reparse() && is_reparse_tag_name_surrogate(stat.reparse_tag) {
                            continue;
                        }
                        let child_id_128 = match query_file_id_128(child_h.as_raw(), &child_path) {
                            Ok(id) => id,
                            Err(err) => {
                                errors.push(format!("{}: {err}", child_path.display()));
                                continue;
                            }
                        };
                        let child_identity = FileIdentity::new(&vol, child_id_128);

                        let arc_child = Arc::new(child_h);
                        if enum_is_dir {
                            child_dirs.push((
                                Arc::clone(&arc_child),
                                child_path.clone(),
                                child_id_128,
                            ));
                        }
                        batch.push((arc_child, child_path, child_identity));

                        if batch.len() >= GRANT_BATCH_SIZE {
                            flush_remove_batch(&vol, &mut batch, &mut seen, &mut errors);
                        }
                    }
                    for (handle, path, file_id) in child_dirs.into_iter().rev() {
                        if open_in_stack < MAX_STACK_HANDLES {
                            open_in_stack += 1;
                            dir_stack.push(RemoveStackDir::Open(handle, path));
                        } else {
                            dir_stack.push(RemoveStackDir::Lazy { file_id, path });
                        }
                    }
                }
            }
            flush_remove_batch(&vol, &mut batch, &mut seen, &mut errors);
        }

        // Step 3: Open every recorded object not seen in step 2 via `OpenFileById`.
        let remaining: Vec<&FileIdentity> = recorded_objects
            .iter()
            .filter(|id| !seen.contains(*id))
            .collect();
        let mut idx = 0usize;
        while idx < remaining.len() {
            let vol = canonical_volume_guid(&remaining[idx].volume_guid);
            let start = idx;
            while idx < remaining.len()
                && (idx - start) < GRANT_BATCH_SIZE
                && (*remaining[idx].volume_guid == *remaining[start].volume_guid
                    || canonical_volume_guid(&remaining[idx].volume_guid) == vol)
            {
                idx += 1;
            }

            let _vol_lock = match acquire_volume_lock(journal_dir, &vol, vol_timeout, None) {
                Ok(lock) => lock,
                Err(err) => {
                    errors.push(format!("volume lock for `{vol}`: {err}"));
                    continue;
                }
            };
            if !vol_cache.contains_key(&vol) {
                match open_volume_hint(&vol) {
                    Ok(h) => {
                        vol_cache.insert(vol.clone(), h);
                    }
                    Err(err) => {
                        errors.push(format!("open volume `{vol}`: {err}"));
                        continue;
                    }
                }
            }
            let vol_hint = vol_cache[&vol].as_raw();

            for obj in &remaining[start..idx] {
                if seen.contains(*obj) {
                    continue;
                }
                let placeholder = PathBuf::from(format!("{vol}{:032x}", obj.file_id));
                match open_by_file_id(vol_hint, obj.file_id, id_access, rw_share) {
                    Ok(Some(h)) => {
                        match remove_sid_from_object_dacl(h.as_raw(), &placeholder, profile_sid) {
                            Ok(()) => {
                                seen.insert((*obj).clone());
                            }
                            Err(err) => errors.push(format!("{}: {err}", placeholder.display())),
                        }
                    }
                    Ok(None) => {
                        seen.insert((*obj).clone());
                    }
                    Err(err) => errors.push(format!("{}: {err}", placeholder.display())),
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(WindowsSandboxError::Apply {
                reason: format!(
                    "removal left {} object(s) with an entry: {}",
                    errors.len(),
                    errors.join("; ")
                ),
            })
        }
    }

    /// Active Windows AppContainer profile coordinated with its ACL journal
    /// records and pin handles (RFC 0007 §§2, 4, 5).
    ///
    /// Dropping a handle that was never torn down runs the teardown once. That
    /// closes every early return, but it blocks the caller. A caller on an
    /// async thread calls [`Self::teardown`] on a blocking thread first.
    #[derive(Debug)]
    pub struct WindowsProfileHandle {
        profile: WindowsAppContainerProfile,
        pins: Vec<PinnedGrantRoot>,
        roots: Vec<FileIdentity>,
        partial_counts: Vec<GrantPartialCounts>,
        ephemeral_workspace: Option<PathBuf>,
        journal: Arc<AclJournal>,
        job_id: Option<String>,
        acls_removed: bool,
        attempted: bool,
        finished: bool,
        keep_on_drop: bool,
    }

    impl WindowsProfileHandle {
        /// Create an AppContainer profile, record it in the ACL journal, create
        /// an ephemeral workspace directory if requested, validate/pin/apply
        /// all `grants` transactionally, and return a coordinated handle.
        ///
        /// The path checks and pins run first, so an invalid path creates no
        /// profile and writes no journal record. On any later error the
        /// function rolls back every entry. It deletes the profile and retires
        /// its records only when every step succeeded. Otherwise the records
        /// stay for the sweep.
        #[allow(clippy::too_many_arguments)]
        pub fn create_and_apply(
            journal: Arc<AclJournal>,
            host_id: &str,
            session_id: &str,
            job_id: Option<&str>,
            durable: bool,
            ephemeral_workspace: Option<PathBuf>,
            grants: &[GrantSpec],
            reserved: &ReservedPathsConfig,
            max_grant_walk_objects: usize,
            cancel: Option<&watch::Receiver<bool>>,
        ) -> Result<Self, WindowsSandboxError> {
            // Only session profiles carry `ephemeral_workspace` (RFC 0007 §5).
            let ephemeral_ws = if job_id.is_none() {
                ephemeral_workspace
            } else {
                None
            };

            let profile_name = WindowsProfileId::generate(host_id)?;
            let (owner_pid, owner_start_time) = current_process_identity()?;
            let profile_rec = ProfileJournalRecord {
                profile_name: profile_name.clone(),
                host_id: host_id.to_owned(),
                session_id: session_id.to_owned(),
                job_id: job_id.map(str::to_owned),
                durable,
                owner_pid,
                owner_start_time,
                state: ProfileState::Creating,
                ephemeral_workspace: ephemeral_ws.clone(),
            };

            // The record names the ephemeral workspace, so it must exist
            // before the directory does (RFC 0007 §5).
            let mut recorded = false;
            let mut created_ephemeral = false;
            if let Some(ws_dir) = &ephemeral_ws
                && !ws_dir.exists()
            {
                journal.append_entries(&[JournalEntry::Profile(profile_rec.clone())])?;
                recorded = true;
                let made = std::fs::create_dir_all(ws_dir)
                    .map_err(|e| WindowsSandboxError::Apply {
                        reason: format!(
                            "failed to create ephemeral workspace `{}`: {e}",
                            ws_dir.display()
                        ),
                    })
                    .and_then(|()| ensure_protected_owner_system_dacl(ws_dir, true));
                if let Err(err) = made {
                    let dir_ok = delete_tree_safe(ws_dir).is_ok();
                    if dir_ok {
                        let _ = journal.retire_profile(&profile_name);
                    }
                    return Err(err);
                }
                created_ephemeral = true;
            }

            // Path checks and pins come before the profile exists.
            let prepared = match prepare_grant_set(grants, reserved, cancel) {
                Ok(p) => p,
                Err(err) => {
                    let dir_ok = if created_ephemeral && let Some(ws_dir) = &ephemeral_ws {
                        delete_tree_safe(ws_dir).is_ok()
                    } else {
                        true
                    };
                    if recorded && dir_ok {
                        let _ = journal.retire_profile(&profile_name);
                    }
                    return Err(err);
                }
            };

            // Record the profile BEFORE `CreateAppContainerProfile`.
            if !recorded {
                journal.append_entries(&[JournalEntry::Profile(profile_rec)])?;
            }

            let profile = match WindowsAppContainerProfile::create(profile_name.clone()) {
                Ok(p) => p,
                Err(err) => {
                    drop(prepared);
                    let dir_ok = if created_ephemeral && let Some(ws_dir) = &ephemeral_ws {
                        delete_tree_safe(ws_dir).is_ok()
                    } else {
                        true
                    };
                    if dir_ok {
                        let _ = journal.retire_profile(&profile_name);
                    }
                    return Err(err);
                }
            };

            let roots: Vec<FileIdentity> = prepared
                .pins
                .iter()
                .map(|(p, _, _)| p.identity().clone())
                .collect();
            let applied = match apply_prepared_grants(
                &journal,
                &profile_name,
                profile.sid(),
                prepared,
                max_grant_walk_objects,
                cancel,
            ) {
                Ok(applied) => applied,
                Err(failure) => {
                    // Pins are released. Restore every entry, then remove the
                    // directory and the profile. Retire the records last, and
                    // only when every step worked.
                    let rollback = rollback_grant_set(
                        journal.journal_dir(),
                        profile.sid(),
                        &failure.applied_objects,
                    );
                    let mut clean = rollback.is_ok();
                    if let Err(rollback_err) = rollback {
                        crate::windows::log_line(&format!(
                            "rollback of profile `{profile_name}` is incomplete: {rollback_err}"
                        ));
                    }
                    if clean
                        && created_ephemeral
                        && let Some(ws_dir) = &ephemeral_ws
                    {
                        clean = delete_tree_safe(ws_dir).is_ok();
                    }
                    if clean {
                        clean = profile.delete().is_ok();
                    }
                    if clean {
                        let _ = journal.retire_profile(&profile_name);
                    }
                    return Err(failure.error);
                }
            };

            Ok(Self {
                profile,
                pins: applied.pins,
                roots,
                partial_counts: applied.partial_counts,
                ephemeral_workspace: ephemeral_ws,
                journal,
                job_id: job_id.map(str::to_owned),
                acls_removed: false,
                attempted: false,
                finished: false,
                keep_on_drop: false,
            })
        }

        /// Take over a session profile that the startup sweep kept for a
        /// restored durable session (RFC 0007 §5). The sweep already rewrote
        /// the record's owner fields and pinned every grant root again.
        ///
        /// # Errors
        ///
        /// The sweep's error when a grant root failed its check, so the
        /// session's grants fail. Otherwise an error reopening the profile.
        pub fn restore(
            journal: Arc<AclJournal>,
            restored: crate::windows::journal::RestoredSessionProfile,
        ) -> Result<Self, WindowsSandboxError> {
            let pins = restored.grants_result?;
            let profile = WindowsAppContainerProfile::reopen(restored.profile_name, restored.sid)?;
            let roots = pins.iter().map(|p| p.identity().clone()).collect();
            let partial_counts = vec![GrantPartialCounts::default(); pins.len()];
            Ok(Self {
                profile,
                pins,
                roots,
                partial_counts,
                ephemeral_workspace: restored.ephemeral_workspace,
                journal,
                job_id: None,
                acls_removed: false,
                attempted: false,
                finished: false,
                keep_on_drop: false,
            })
        }

        /// Control whether [`Drop`] leaves the profile, ACL grants, ephemeral
        /// workspace, and journal record intact on disk (for durable sessions).
        pub fn set_keep_on_drop(&mut self, keep: bool) {
            self.keep_on_drop = keep;
        }

        /// Whether [`Drop`] will leave the profile intact on disk.
        #[must_use]
        pub fn keep_on_drop(&self) -> bool {
            self.keep_on_drop
        }

        /// Underlying AppContainer profile.
        pub fn profile(&self) -> &WindowsAppContainerProfile {
            &self.profile
        }

        /// Validated profile identifier (`axp.<12hex>.<32hex>`).
        pub fn profile_name(&self) -> &WindowsProfileId {
            self.profile.profile_name()
        }

        /// AppContainer SID.
        pub fn sid(&self) -> &OwnedSid {
            self.profile.sid()
        }

        /// `Temp` directory inside the AppContainer storage folder (`TEMP` / `TMP`).
        pub fn temp_dir(&self) -> &Path {
            self.profile.temp_dir()
        }

        /// Private desktop name for `STARTUPINFOW::lpDesktop`.
        pub fn desktop_name(&self) -> &str {
            self.profile.desktop_name()
        }

        /// Active root pin handles.
        pub fn pins(&self) -> &[PinnedGrantRoot] {
            &self.pins
        }

        /// Partial-grant audit counts aligned 1:1 with [`Self::pins`].
        pub fn partial_counts(&self) -> &[GrantPartialCounts] {
            &self.partial_counts
        }

        /// Ephemeral workspace owned by this session profile, if any.
        pub fn ephemeral_workspace(&self) -> Option<&Path> {
            self.ephemeral_workspace.as_deref()
        }

        /// Execute RFC 0007 §5 removal steps 2–5 after the tree's job has zero
        /// active processes (and after any child sessions pinning the same
        /// workspace have completed step 4).
        ///
        /// A failed step keeps its journal records and returns the error. A
        /// later call resumes at the failed step.
        pub fn teardown(&mut self) -> Result<(), WindowsSandboxError> {
            if self.finished {
                return Ok(());
            }
            self.attempted = true;

            // Steps 2 & 3: Reopen roots by ID + re-walk, then OpenFileById on moved objects.
            if !self.acls_removed {
                let recorded_objects = self
                    .journal
                    .read_profile_objects(self.profile.profile_name())?;
                remove_profile_acls(
                    self.journal.journal_dir(),
                    self.profile.sid(),
                    &self.roots,
                    &recorded_objects,
                    false,
                )?;
                self.acls_removed = true;
            }

            // Step 4: Release pin handles, then remove ephemeral workspace (session profiles only).
            self.pins.clear();
            if self.job_id.is_none()
                && let Some(ws) = self.ephemeral_workspace.clone()
            {
                delete_tree_safe(&ws)?;
                self.ephemeral_workspace = None;
            }

            // Step 5: Delete profile, storage folder, desktop, registry key, then retire journal record.
            self.profile.delete_in_place()?;
            self.journal.retire_profile(self.profile.profile_name())?;
            self.finished = true;
            Ok(())
        }
    }

    impl Drop for WindowsProfileHandle {
        fn drop(&mut self) {
            if self.finished || self.attempted || self.keep_on_drop {
                return;
            }
            if let Err(err) = self.teardown() {
                crate::windows::log_line(&format!(
                    "teardown of profile `{}` failed on drop, the sweep retries it: {err}",
                    self.profile.profile_name()
                ));
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    GrantApplyFailure, PreparedGrantSet, WindowsProfileHandle, apply_grant_set,
    apply_prepared_grants, prepare_grant_set, remove_profile_acls, reopen_and_pin_root,
    rollback_grant_set,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn id(vol: &str, file_id: u128) -> FileIdentity {
        FileIdentity::new(vol, file_id)
    }

    const VOL_C: &str = r"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
    const VOL_D: &str = r"\\?\Volume{22222222-2222-2222-2222-222222222222}\";

    #[test]
    fn grant_access_masks_match_rfc0007_section4() {
        assert_eq!(GrantAccess::Read.access_mask(), FILE_READ_GRANT_MASK);
        assert_eq!(GrantAccess::Write.access_mask(), FILE_WRITE_GRANT_MASK);
        assert_ne!(FILE_READ_GRANT_MASK, FILE_WRITE_GRANT_MASK);
        // Write includes Read + FILE_GENERIC_WRITE + DELETE (0x10000) + FILE_DELETE_CHILD (0x40).
        assert_eq!(
            FILE_WRITE_GRANT_MASK & FILE_READ_GRANT_MASK,
            FILE_READ_GRANT_MASK
        );
        assert_ne!(FILE_WRITE_GRANT_MASK & 0x0001_0000, 0);
        assert_ne!(FILE_WRITE_GRANT_MASK & 0x0000_0040, 0);
    }

    #[test]
    fn reserved_identity_overlap_checks_both_directions_without_false_positive_on_shared_root() {
        // C:\ (file_id=5) -> C:\Users (10) -> C:\Users\me (11)
        //   -> C:\Users\me\AppData (12) -> C:\Users\me\AppData\Local (13)
        //   -> C:\Users\me\AppData\Local\axp (14) -> ...\acl-journal (15)
        let reserved_journal = vec![
            id(VOL_C, 15),
            id(VOL_C, 14),
            id(VOL_C, 13),
            id(VOL_C, 12),
            id(VOL_C, 11),
            id(VOL_C, 10),
            id(VOL_C, 5),
        ];
        // C:\Windows (20) -> C:\ (5)
        let reserved_windows = vec![id(VOL_C, 20), id(VOL_C, 5)];
        let reserved = vec![reserved_journal, reserved_windows];

        // Sibling workspace C:\Users\me\ws (30) shares ancestors up to C:\Users\me (11) -> allowed.
        let disjoint_ws = vec![id(VOL_C, 30), id(VOL_C, 11), id(VOL_C, 10), id(VOL_C, 5)];
        assert!(!is_reserved_identity_overlap(&disjoint_ws, &reserved));

        // Different volume with same numeric file_id -> allowed.
        let other_vol = vec![id(VOL_D, 15), id(VOL_D, 5)];
        assert!(!is_reserved_identity_overlap(&other_vol, &reserved));

        // Case difference in volume GUID still detects overlap.
        let journal_upper = vec![
            FileIdentity {
                volume_guid: std::sync::Arc::from(
                    r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".to_uppercase(),
                ),
                file_id: 15,
            },
            id(VOL_C, 5),
        ];
        assert!(is_reserved_identity_overlap(&journal_upper, &reserved));

        // Direction 1: grant below reserved (%SystemRoot%\System32 -> %SystemRoot% -> C:\).
        let below_windows = vec![id(VOL_C, 21), id(VOL_C, 20), id(VOL_C, 5)];
        assert!(is_reserved_identity_overlap(&below_windows, &reserved));

        // Direction 2: grant above reserved (%LOCALAPPDATA% contains journal).
        let local_app_data = vec![
            id(VOL_C, 13),
            id(VOL_C, 12),
            id(VOL_C, 11),
            id(VOL_C, 10),
            id(VOL_C, 5),
        ];
        assert!(is_reserved_identity_overlap(&local_app_data, &reserved));

        // Empty grant or empty reserved chains never panic or false-positive.
        assert!(!is_reserved_identity_overlap(&[], &reserved));
        assert!(!is_reserved_identity_overlap(&disjoint_ws, &[Vec::new()]));
    }

    #[test]
    fn extract_volume_guid_prefix_normalizes_hex_and_rejects_non_guid_paths() {
        assert_eq!(
            extract_volume_guid_prefix(
                r"\\?\Volume{AABBCCDD-1122-3344-5566-778899AABBCC}\Users\me"
            )
            .as_deref(),
            Some(r"\\?\Volume{aabbccdd-1122-3344-5566-778899aabbcc}\")
        );
        assert_eq!(
            extract_volume_guid_prefix(r"\\?\volume{deadbeef-0000-0000-0000-000000000001}")
                .as_deref(),
            Some(r"\\?\Volume{deadbeef-0000-0000-0000-000000000001}\")
        );
        assert_eq!(extract_volume_guid_prefix(r"\\?\UNC\server\share"), None);
        assert_eq!(extract_volume_guid_prefix(r"\\?\C:\ws"), None);
        assert_eq!(
            extract_volume_guid_prefix(r"\\?\Volume{not-valid!}\x"),
            None
        );
    }

    #[test]
    fn reparse_tag_name_surrogate_distinguishes_links_from_cloud_placeholders() {
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
        const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
        const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;

        assert!(is_reparse_tag_name_surrogate(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(is_reparse_tag_name_surrogate(IO_REPARSE_TAG_SYMLINK));
        assert!(!is_reparse_tag_name_surrogate(IO_REPARSE_TAG_CLOUD));
        assert!(!is_reparse_tag_name_surrogate(IO_REPARSE_TAG_DEDUP));
        assert!(!is_reparse_tag_name_surrogate(IO_REPARSE_TAG_AF_UNIX));
    }

    #[test]
    fn batch_identities_chunks_at_1024() {
        let empty: Vec<FileIdentity> = Vec::new();
        assert_eq!(batch_identities(&empty).count(), 0);

        let exact: Vec<FileIdentity> = (0..1024).map(|i| id(VOL_C, i as u128)).collect();
        let chunks: Vec<_> = batch_identities(&exact).collect();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), 1024);

        let split: Vec<FileIdentity> = (0..2050).map(|i| id(VOL_C, i as u128)).collect();
        let chunks: Vec<_> = batch_identities(&split).collect();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 1024);
        assert_eq!(chunks[1].len(), 1024);
        assert_eq!(chunks[2].len(), 2);
    }

    #[test]
    fn dacl_insertion_index_preserves_canonical_order() {
        const ALLOW: u8 = 0;
        const DENY: u8 = 1;
        const INH: u8 = 0x10;

        // Empty DACL -> index 0.
        assert_eq!(dacl_insertion_index(&[], false), 0);
        assert_eq!(dacl_insertion_index(&[], true), 0);

        // Explicit deny + explicit allow + inherited deny + inherited allow.
        let aces = [(DENY, 0), (ALLOW, 0), (DENY, INH), (ALLOW, INH)];
        // Explicit allow goes right before first inherited ACE (index 2).
        assert_eq!(dacl_insertion_index(&aces, false), 2);
        // Inherited allow appends at end (index 4).
        assert_eq!(dacl_insertion_index(&aces, true), 4);

        // Explicit-only DACL -> explicit allow appends at end.
        let explicit_only = [(DENY, 0), (ALLOW, 0)];
        assert_eq!(dacl_insertion_index(&explicit_only, false), 2);
    }

    #[test]
    fn compute_new_acl_size_enforces_64kib_ceiling_and_alignment() {
        assert_eq!(compute_new_acl_size(8, None, 20), Some(28));
        assert_eq!(compute_new_acl_size(65_500, None, 32), Some(65_532));
        // 65_532 + 4 = 65_536 > 65_532 -> None (`acl_full`).
        assert_eq!(compute_new_acl_size(65_532, None, 4), None);
        // Replacing an ACE of identical size fits right at ceiling.
        assert_eq!(compute_new_acl_size(65_532, Some(20), 20), Some(65_532));
    }

    #[test]
    fn mandatory_rid_threshold_matches_low_vs_medium_plus() {
        assert!(!is_medium_or_higher_mandatory_rid(0x0000)); // Untrusted
        assert!(!is_medium_or_higher_mandatory_rid(0x1000)); // Low (AppContainer)
        assert!(is_medium_or_higher_mandatory_rid(0x2000)); // Medium
        assert!(is_medium_or_higher_mandatory_rid(0x3000)); // High
        assert!(is_medium_or_higher_mandatory_rid(0x4000)); // System
    }

    #[test]
    fn grant_spec_and_applied_grant_set_construct_cleanly() {
        let spec = GrantSpec::new(r"C:\ws\src", GrantAccess::Read);
        assert_eq!(spec.path, PathBuf::from(r"C:\ws\src"));
        assert_eq!(spec.access, GrantAccess::Read);

        let empty = AppliedGrantSet::empty();
        assert!(empty.pins.is_empty());
        assert!(empty.applied_objects.is_empty());
        assert!(empty.partial_counts.is_empty());

        let reserved = ReservedPathsConfig::default();
        assert!(!reserved.skip_reserved_checks);
        assert!(reserved.extra_dirs.is_empty());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn pinned_grant_root_cross_os_accessors_work() {
        let root_id = id(VOL_C, 999);
        let pin = PinnedGrantRoot::new(
            PathBuf::from(r"C:\ws\out"),
            GrantAccess::Write,
            root_id.clone(),
        );
        assert_eq!(pin.path(), Path::new(r"C:\ws\out"));
        assert_eq!(pin.access(), GrantAccess::Write);
        assert_eq!(pin.identity(), &root_id);
    }
}
