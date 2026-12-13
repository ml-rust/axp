//! Windows share validation, reparse-point-free open, NTFS pinning (`no FILE_SHARE_DELETE`),
//! `max_grant_walk_objects` pre-walk, and `vm_grants.json` recording/revocation
//! (RFC 0008 §§2, 5, 8, 9, 14).
//!
//! All `unsafe` Win32 security and filesystem FFI code is confined to this module.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use axp_core::environment::ShareSpec;
use axp_core::{Error, Result};
use axp_env_agent::protocol::HCS_PLAN9_PORT_BASE;
use axp_env_vm::shares::{
    VmSharePath, check_vm_share_overlaps, normalize_windows_share_path, validate_vm_share_count,
    verify_windows_final_path_casing,
};
use axp_env_vm::sys::{set_owner_only_file, sync_file_stable};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::GENERIC_WRITE;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    AllocateAndInitializeSid, CheckTokenMembership, DACL_SECURITY_INFORMATION, FreeSid, GetAce,
    GetAclInformation, GetKernelObjectSecurity, GetSecurityDescriptorDacl, GetTokenInformation,
    PSECURITY_DESCRIPTOR, PSID, SID_IDENTIFIER_AUTHORITY, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenElevationType, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo, FindClose, FindFirstFileW, FindNextFileW,
    GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL,
    VOLUME_NAME_DOS, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

use crate::hcs_ffi::HcsApi;

const DRIVE_FIXED: u32 = 3;
const TOKEN_ELEVATION_TYPE_LIMITED: i32 = 3;
const SECURITY_BUILTIN_DOMAIN_RID: u32 = 32;
const DOMAIN_ALIAS_RID_HYPER_V_ADMINS: u32 = 578;
const SECURITY_VM_AUTHORITY_SUBAUTH: u32 = 83; // S-1-5-83-*

/// Owned Win32 `HANDLE` closed automatically on drop.
#[derive(Debug)]
pub struct OwnedWinHandle(HANDLE);

// SAFETY: Win32 file/token handles wrapped here are owned exclusively and safe to
// send/sync across threads.
unsafe impl Send for OwnedWinHandle {}
unsafe impl Sync for OwnedWinHandle {}

impl OwnedWinHandle {
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an open Win32 handle owned exclusively here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Validated, pinned Windows share directory holding an open handle without `FILE_SHARE_DELETE`.
#[derive(Debug)]
pub struct PinnedHcsShare {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub writable: bool,
    pub plan9_port: u32,
    pub file_ref: u64,
    pub volume_serial: u32,
    /// Open directory handle held without `FILE_SHARE_DELETE` until environment ends.
    _pinned_handle: OwnedWinHandle,
}

/// Persisted `<env_state_dir>/vm_grants.json` record written before `HcsGrantVmAccess`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmGrantsRecord {
    pub vm_id: String,
    pub paths: Vec<PathBuf>,
}

/// Validate all shares (count <= 16, path form, component-by-component reparse check,
/// NTFS check, `GetFinalPathNameByHandleW` casing/8.3 check, case-insensitive overlap check,
/// `FILE_SHARE_DELETE`-free pinning, and `max_grant_walk_objects` pre-walk).
pub fn validate_and_pin_hcs_shares(
    shares: &[ShareSpec],
    max_grant_walk_objects: usize,
) -> Result<Vec<PinnedHcsShare>> {
    validate_vm_share_count(shares)?;
    if shares.is_empty() {
        return Ok(Vec::new());
    }

    let mut vm_paths = Vec::with_capacity(shares.len());
    let mut mapped_list = Vec::with_capacity(shares.len());
    for share in shares {
        let raw_str = share
            .host_path
            .to_str()
            .ok_or_else(|| Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "path_form".to_owned(),
            })?;
        let mapped = normalize_windows_share_path(raw_str)?;
        vm_paths.push(VmSharePath::from_windows_path(raw_str)?);
        mapped_list.push((share, raw_str, mapped));
    }

    // Reject overlapping grants whose shared prefix differs in case (RFC 0008 §8).
    check_vm_share_overlaps(&vm_paths, true, false)?;

    let mut pinned = Vec::with_capacity(shares.len());
    let mut total_objects: usize = 0;

    for (idx, (share, raw_str, mapped)) in mapped_list.into_iter().enumerate() {
        let drive_char = mapped.guest_components[0]
            .chars()
            .next()
            .unwrap_or('c')
            .to_ascii_uppercase();
        let drive_root = format!(r"\\?\{drive_char}:\");
        let drive_root_w = to_wide_nul(&drive_root);
        // SAFETY: `drive_root_w` is NUL-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(drive_root_w.as_ptr()) };
        if drive_type != DRIVE_FIXED {
            return Err(Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "filesystem_unsupported".to_owned(),
            });
        }

        // Open component-by-component with FILE_FLAG_OPEN_REPARSE_POINT (RFC 0008 §8).
        let mut prefix = format!(r"\\?\{drive_char}:");
        for seg in &mapped.guest_components[1..] {
            prefix.push('\\');
            prefix.push_str(seg);
            let h = open_reparse_safe(
                &prefix,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )
            .map_err(|_| Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "path_form".to_owned(),
            })?;
            let basic =
                query_basic_info(h.as_raw()).map_err(|_| Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: "path_form".to_owned(),
                })?;
            if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: "symlink".to_owned(),
                });
            }
        }

        // Pin the final share directory with NO FILE_SHARE_DELETE until environment ends.
        let pinned_handle = open_reparse_safe(
            &prefix,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
        .map_err(|_| Error::EnvironmentShareInvalid {
            path: share.host_path.clone(),
            cause: "path_form".to_owned(),
        })?;

        let basic = query_basic_info(pinned_handle.as_raw()).map_err(|_| {
            Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "path_form".to_owned(),
            }
        })?;
        if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "symlink".to_owned(),
            });
        }
        if (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "path_form".to_owned(),
            });
        }

        // Verify NTFS filesystem via GetVolumeInformationByHandleW.
        let fs_name =
            query_fs_name(pinned_handle.as_raw()).map_err(|_| Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "filesystem_unsupported".to_owned(),
            })?;
        if !fs_name.eq_ignore_ascii_case("NTFS") {
            return Err(Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "filesystem_unsupported".to_owned(),
            });
        }

        // Verify GetFinalPathNameByHandleW matches grant string case-insensitively (catches 8.3 short names).
        let final_path = query_final_dos_path(pinned_handle.as_raw()).map_err(|_| {
            Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "path_form".to_owned(),
            }
        })?;
        verify_windows_final_path_casing(raw_str, &final_path)?;

        // Obtain 64-bit NTFS file reference number.
        let (volume_serial, file_ref) = query_file_id_64(pinned_handle.as_raw()).map_err(|_| {
            Error::EnvironmentShareInvalid {
                path: share.host_path.clone(),
                cause: "filesystem_unsupported".to_owned(),
            }
        })?;

        // Pre-walk subtree counting objects against max_grant_walk_objects without crossing
        // junctions or volume mount points (RFC 0008 §§5, 14).
        let grant_label = if share.writable {
            format!("fs.write({raw_str})")
        } else {
            format!("fs.read({raw_str})")
        };
        total_objects = count_subtree_objects(
            Path::new(&prefix),
            total_objects,
            max_grant_walk_objects,
            &grant_label,
            &share.host_path,
        )?;

        pinned.push(PinnedHcsShare {
            host_path: share.host_path.clone(),
            guest_path: mapped.guest_path,
            writable: share.writable,
            plan9_port: HCS_PLAN9_PORT_BASE + idx as u32,
            file_ref,
            volume_serial,
            _pinned_handle: pinned_handle,
        });
    }

    Ok(pinned)
}

fn count_subtree_objects(
    root: &Path,
    mut total: usize,
    limit: usize,
    grant_label: &str,
    display_root: &Path,
) -> Result<usize> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        total = total.checked_add(1).unwrap_or(usize::MAX);
        if total > limit {
            return Err(Error::grant_unenforced_with_path(
                grant_label,
                "acl_too_many_objects",
                display_root.display().to_string(),
            ));
        }

        let search_pattern = dir.join("*");
        let pattern_w = path_to_wide_nul(&search_pattern);
        // SAFETY: `WIN32_FIND_DATAW` is POD.
        let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `pattern_w` is NUL-terminated UTF-16 and `find_data` is writable.
        let find_handle = unsafe { FindFirstFileW(pattern_w.as_ptr(), &raw mut find_data) };
        if find_handle == INVALID_HANDLE_VALUE {
            continue;
        }
        struct FindGuard(HANDLE);
        impl Drop for FindGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is an open find handle from `FindFirstFileW`.
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
        let _guard = FindGuard(find_handle);

        loop {
            let name_len = find_data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(find_data.cFileName.len());
            let name = OsString::from_wide(&find_data.cFileName[..name_len]);
            let is_dots = name == "." || name == "..";

            if !is_dots {
                let attrs = find_data.dwFileAttributes;
                let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                if is_dir && !is_reparse {
                    stack.push(dir.join(&name));
                } else {
                    // Count files and reparse points (junctions/mount points/symlinks)
                    // without recursing into reparse targets (RFC 0008 §14).
                    total = total.checked_add(1).unwrap_or(usize::MAX);
                    if total > limit {
                        return Err(Error::grant_unenforced_with_path(
                            grant_label,
                            "acl_too_many_objects",
                            display_root.display().to_string(),
                        ));
                    }
                }
            }

            // SAFETY: `find_handle` is open and `find_data` is writable.
            let ok = unsafe { FindNextFileW(find_handle, &raw mut find_data) };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                    return Err(Error::grant_unenforced_with_message(
                        grant_label,
                        "acl_tree_changed",
                        format!("FindNextFileW failed under `{}`: {err}", dir.display()),
                    ));
                }
                break;
            }
        }
    }
    Ok(total)
}

/// Write `<env_state_dir>/vm_grants.json` to stable storage BEFORE calling `HcsGrantVmAccess`.
pub fn record_vm_grants(env_state_dir: &Path, record: &VmGrantsRecord) -> Result<()> {
    let path = env_state_dir.join("vm_grants.json");
    let bytes = serde_json::to_vec_pretty(record).map_err(|e| Error::ExecutionFailed {
        reason: format!("environment_start_failed: failed to serialize vm_grants.json: {e}"),
    })?;

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "environment_start_failed: failed to open `{}`: {e}",
                path.display()
            ),
        })?;
    set_owner_only_file(&path).map_err(|e| Error::ExecutionFailed {
        reason: format!(
            "environment_start_failed: failed to secure `{}`: {e}",
            path.display()
        ),
    })?;
    file.write_all(&bytes).map_err(|e| Error::ExecutionFailed {
        reason: format!(
            "environment_start_failed: failed to write `{}`: {e}",
            path.display()
        ),
    })?;
    sync_file_stable(&file).map_err(|e| Error::ExecutionFailed {
        reason: format!(
            "environment_start_failed: failed to sync `{}`: {e}",
            path.display()
        ),
    })?;
    Ok(())
}

/// Apply `HcsGrantVmAccess` for every path in `record`.
pub fn apply_vm_grants(record: &VmGrantsRecord) -> Result<()> {
    let api = HcsApi::load()?;
    for path in &record.paths {
        api.grant_vm_access(&record.vm_id, path)?;
    }
    Ok(())
}

/// Revoke all paths recorded in `<env_state_dir>/vm_grants.json` (if present).
pub fn revoke_recorded_vm_grants(env_state_dir: &Path) -> Result<()> {
    let path = env_state_dir.join("vm_grants.json");
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::ExecutionFailed {
                reason: format!("failed to read `{}`: {e}", path.display()),
            });
        }
    };
    let record: VmGrantsRecord =
        serde_json::from_slice(&raw).map_err(|e| Error::ExecutionFailed {
            reason: format!("corrupt `{}`: {e}", path.display()),
        })?;

    let api = HcsApi::load()?;
    let mut first_err: Option<Error> = None;
    for target in &record.paths {
        if target.exists()
            && let Err(e) = api.revoke_vm_access(&record.vm_id, target)
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// Return the current process user SID in string form (`S-1-5-...`) for `HvSocket` bind DACL.
pub fn current_user_sid_string() -> Result<String> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!("OpenProcessToken failed: {}", io::Error::last_os_error()),
            cause: None,
        });
    }
    let token = OwnedWinHandle::from_raw(raw_token).ok_or_else(|| {
        Error::EnvironmentBackendUnavailable {
            reason: "OpenProcessToken returned invalid handle".to_owned(),
            cause: None,
        }
    })?;

    let buf = query_token_info(token.as_raw(), TokenUser)?;
    // SAFETY: `buf` contains a `TOKEN_USER` structure returned by `GetTokenInformation`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    sid_to_string(user.User.Sid)
}

/// Verify that the current process runs as an elevated Administrator or a member of
/// `Hyper-V Administrators`, and reject UAC-filtered administrator tokens (RFC 0008 §2).
pub fn check_hcs_privileges() -> Result<()> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!("OpenProcessToken failed: {}", io::Error::last_os_error()),
            cause: None,
        });
    }
    let token = OwnedWinHandle::from_raw(raw_token).ok_or_else(|| {
        Error::EnvironmentBackendUnavailable {
            reason: "OpenProcessToken returned invalid handle".to_owned(),
            cause: None,
        }
    })?;

    let elev_type_buf = query_token_info(token.as_raw(), TokenElevationType)?;
    if elev_type_buf.len() >= size_of::<i32>() {
        let elev_type = i32::from_ne_bytes(elev_type_buf[..4].try_into().unwrap_or([0; 4]));
        if elev_type == TOKEN_ELEVATION_TYPE_LIMITED {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: "AXP is running with a UAC-filtered administrator token; run elevated as Administrator or as a non-administrator member of Hyper-V Administrators".to_owned(),
                cause: None,
            });
        }
    }

    let elev_buf = query_token_info(token.as_raw(), TokenElevation)?;
    if elev_buf.len() >= size_of::<TOKEN_ELEVATION>() {
        // SAFETY: `elev_buf` holds `TOKEN_ELEVATION`.
        let elev = unsafe { &*(elev_buf.as_ptr().cast::<TOKEN_ELEVATION>()) };
        if elev.TokenIsElevated != 0 {
            return Ok(());
        }
    }

    if is_member_of_hyper_v_admins()? {
        return Ok(());
    }

    Err(Error::EnvironmentBackendUnavailable {
        reason: "hcs provider requires an elevated Administrator process or membership in `Hyper-V Administrators`".to_owned(),
        cause: None,
    })
}

/// Check if `path`'s DACL contains any `S-1-5-83-*` (Hyper-V VM worker) ACE (RFC 0008 §14).
pub fn has_hyperv_vm_ace(path: &Path) -> Result<bool> {
    let path_w = path_to_wide_nul(path);
    // SAFETY: `path_w` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` avoids link traversal.
    let raw = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    let handle = OwnedWinHandle::from_raw(raw).ok_or_else(|| Error::ExecutionFailed {
        reason: format!(
            "CreateFileW(READ_CONTROL, `{}`) failed: {}",
            path.display(),
            io::Error::last_os_error()
        ),
    })?;

    let mut needed: u32 = 0;
    // SAFETY: probing security descriptor byte size.
    unsafe {
        let _ = GetKernelObjectSecurity(
            handle.as_raw(),
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        return Ok(false);
    }
    let mut sd_buf = vec![0u8; needed as usize];
    // SAFETY: `sd_buf` is sized for `needed` bytes.
    if unsafe {
        GetKernelObjectSecurity(
            handle.as_raw(),
            DACL_SECURITY_INFORMATION,
            sd_buf.as_mut_ptr().cast::<c_void>() as PSECURITY_DESCRIPTOR,
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return Err(Error::ExecutionFailed {
            reason: format!(
                "GetKernelObjectSecurity failed on `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ),
        });
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd_buf` holds a valid security descriptor.
    if unsafe {
        GetSecurityDescriptorDacl(
            sd_buf.as_ptr().cast::<c_void>() as PSECURITY_DESCRIPTOR,
            &raw mut dacl_present,
            &raw mut dacl,
            &raw mut dacl_defaulted,
        )
    } == 0
    {
        return Ok(false);
    }
    if dacl_present == 0 || dacl.is_null() {
        return Ok(false);
    }

    // SAFETY: `ACL_SIZE_INFORMATION` is POD.
    let mut size_info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `dacl` points into `sd_buf`.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast::<c_void>(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Ok(false);
    }

    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < AceCount` in valid `dacl`.
        if unsafe { GetAce(dacl, idx, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: `ace_ptr` points to an `ACE_HEADER`.
        let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
        if header.AceType == 0 {
            // ACCESS_ALLOWED_ACE_TYPE
            // SAFETY: `ACCESS_ALLOWED_ACE` has `SidStart` at its tail.
            let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            let psid = (&raw const ace.SidStart) as PSID;
            if let Ok(sid_str) = sid_to_string(psid)
                && sid_str.starts_with("S-1-5-83-")
            {
                return Ok(true);
            }
        }
    }
    let _ = SECURITY_VM_AUTHORITY_SUBAUTH;
    Ok(false)
}

fn is_member_of_hyper_v_admins() -> Result<bool> {
    let nt_auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5],
    };
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: creating `S-1-5-32-578` (`Hyper-V Administrators`).
    if unsafe {
        AllocateAndInitializeSid(
            &raw const nt_auth,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_HYPER_V_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &raw mut sid,
        )
    } == 0
    {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!(
                "AllocateAndInitializeSid failed: {}",
                io::Error::last_os_error()
            ),
            cause: None,
        });
    }
    struct SidGuard(PSID);
    impl Drop for SidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `AllocateAndInitializeSid`.
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }
    let _guard = SidGuard(sid);

    let mut is_member: i32 = 0;
    // SAFETY: `null` token checks effective primary/impersonation membership of current thread/process.
    if unsafe { CheckTokenMembership(ptr::null_mut(), sid, &raw mut is_member) } == 0 {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!(
                "CheckTokenMembership failed: {}",
                io::Error::last_os_error()
            ),
            cause: None,
        });
    }
    Ok(is_member != 0)
}

fn query_token_info(token: HANDLE, class: i32) -> Result<Vec<u8>> {
    let mut needed: u32 = 0;
    // SAFETY: querying buffer size for `GetTokenInformation`.
    unsafe {
        let _ = GetTokenInformation(token, class, ptr::null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!("GetTokenInformation failed: {}", io::Error::last_os_error()),
            cause: None,
        });
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is sized for `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!("GetTokenInformation failed: {}", io::Error::last_os_error()),
            cause: None,
        });
    }
    Ok(buf)
}

fn sid_to_string(sid: PSID) -> Result<String> {
    let mut wide_ptr: PWSTR = ptr::null_mut();
    // SAFETY: `sid` is a valid Win32 SID and `wide_ptr` is freed via `LocalFree`.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return Err(Error::EnvironmentBackendUnavailable {
            reason: format!(
                "ConvertSidToStringSidW failed: {}",
                io::Error::last_os_error()
            ),
            cause: None,
        });
    }
    struct LocalGuard(PWSTR);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW`.
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }
    let _guard = LocalGuard(wide_ptr);
    // SAFETY: `wide_ptr` is NUL-terminated UTF-16.
    let len = unsafe {
        let mut n = 0usize;
        while *wide_ptr.add(n) != 0 {
            n += 1;
        }
        n
    };
    // SAFETY: `wide_ptr` is valid for `len` `u16` elements.
    let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
    Ok(OsString::from_wide(slice).to_string_lossy().into_owned())
}

fn open_reparse_safe(path: &str, access: u32, share_mode: u32) -> io::Result<OwnedWinHandle> {
    let wide = to_wide_nul(path);
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents link traversal.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share_mode,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    OwnedWinHandle::from_raw(raw).ok_or_else(io::Error::last_os_error)
}

fn query_basic_info(handle: HANDLE) -> io::Result<FILE_BASIC_INFO> {
    // SAFETY: `FILE_BASIC_INFO` is POD.
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&raw mut info).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn query_fs_name(handle: HANDLE) -> io::Result<String> {
    let mut fs_name = [0u16; 64];
    // SAFETY: `handle` is open and `fs_name` holds 64 UTF-16 code units.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let len = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    Ok(OsString::from_wide(&fs_name[..len])
        .to_string_lossy()
        .into_owned())
}

fn query_final_dos_path(handle: HANDLE) -> io::Result<String> {
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is open and `buf` holds `buf.len()` `u16` elements.
        let len = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if (len as usize) < buf.len() {
            return Ok(OsString::from_wide(&buf[..len as usize])
                .to_string_lossy()
                .into_owned());
        }
        buf.resize(len as usize + 1, 0);
    }
}

fn query_file_id_64(handle: HANDLE) -> io::Result<(u32, u64)> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is POD.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let file_ref = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    Ok((info.dwVolumeSerialNumber, file_ref))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn path_to_wide_nul(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Create an NTFS directory junction (`IO_REPARSE_TAG_MOUNT_POINT`) at `junction_path`
/// pointing to `target_dir` for §14 probe link-containment and grant-reach checks.
pub fn create_ntfs_junction(junction_path: &Path, target_dir: &Path) -> io::Result<()> {
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    std::fs::create_dir(junction_path)?;

    let print_str = target_dir
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 target_dir"))?;
    let clean_print = print_str.strip_prefix(r"\\?\").unwrap_or(print_str);
    let sub_str = format!(r"\??\{clean_print}");

    let sub_u16: Vec<u16> = OsStr::new(&sub_str).encode_wide().collect();
    let print_u16: Vec<u16> = OsStr::new(clean_print).encode_wide().collect();
    let sub_bytes_len = sub_u16.len() * 2;
    let print_bytes_len = print_u16.len() * 2;
    let reparse_data_len = 8 + sub_bytes_len + 2 + print_bytes_len + 2;

    let mut buf = Vec::with_capacity(8 + reparse_data_len);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&(reparse_data_len as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buf.extend_from_slice(&(sub_bytes_len as u16).to_le_bytes());
    buf.extend_from_slice(&((sub_bytes_len + 2) as u16).to_le_bytes()); // PrintNameOffset
    buf.extend_from_slice(&(print_bytes_len as u16).to_le_bytes());
    for ch in &sub_u16 {
        buf.extend_from_slice(&ch.to_le_bytes());
    }
    buf.extend_from_slice(&[0, 0]);
    for ch in &print_u16 {
        buf.extend_from_slice(&ch.to_le_bytes());
    }
    buf.extend_from_slice(&[0, 0]);

    let path_w = path_to_wide_nul(junction_path);
    // SAFETY: `path_w` is NUL-terminated UTF-16; opens the empty directory with reparse semantics.
    let raw = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    let handle = match OwnedWinHandle::from_raw(raw) {
        Some(h) => h,
        None => {
            let err = io::Error::last_os_error();
            let _ = std::fs::remove_dir(junction_path);
            return Err(err);
        }
    };

    let mut returned: u32 = 0;
    // SAFETY: `handle` is an open directory handle and `buf` holds a valid `REPARSE_DATA_BUFFER`.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw(),
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr().cast::<c_void>(),
            buf.len() as u32,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        drop(handle);
        let _ = std::fs::remove_dir(junction_path);
        return Err(err);
    }
    Ok(())
}
