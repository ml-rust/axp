//! Windows AppContainer profile lifecycle, private desktop, reparse-safe
//! deletion, and private helper executable management (RFC 0007 §§2, 3, 5, 7).

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::windows::WindowsSandboxError;

/// Prefix of every AXP AppContainer profile name (RFC 0007 §2).
pub const PROFILE_NAME_PREFIX: &str = "axp.";

/// Minimum age before an `axp-*.tmp` staging file is considered abandoned and
/// eligible for removal, avoiding races with concurrent `axp` startups between
/// closing the temp file and renaming it into place.
const STALE_HELPER_TMP_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// Remove stale content-addressed helper binaries (`axp-*.exe`) and abandoned
/// staging files (`axp-*.tmp` older than 5 minutes) from `bin_dir`, keeping
/// `keep_file_name` and ignoring unrelated files or files held open by another
/// running `axp` process.
pub fn sweep_stale_helper_exes(bin_dir: &Path, keep_file_name: &str) -> usize {
    sweep_stale_helper_exes_with_age(bin_dir, keep_file_name, STALE_HELPER_TMP_AGE)
}

fn sweep_stale_helper_exes_with_age(
    bin_dir: &Path,
    keep_file_name: &str,
    tmp_min_age: std::time::Duration,
) -> usize {
    let Ok(entries) = std::fs::read_dir(bin_dir) else {
        return 0;
    };
    let my_pid = std::process::id().to_string();
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name == keep_file_name || !name.starts_with("axp-") {
            continue;
        }
        if name.ends_with(".tmp") {
            // Filename shape: `axp-<hash>.<pid>.<nonce>.tmp`. Skip files owned
            // by our own live PID or modified more recently than `tmp_min_age`.
            let parts: Vec<&str> = name.split('.').collect();
            if parts.len() == 4 && parts[1] == my_pid {
                continue;
            }
            let age_ok = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|mtime| now.duration_since(mtime).ok())
                .is_some_and(|age| age >= tmp_min_age);
            if !age_ok {
                continue;
            }
        } else if !name.ends_with(".exe") {
            continue;
        }
        if std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Validated Windows AppContainer profile name of the form `axp.<12hex>.<32hex>`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct WindowsProfileId(String);

impl WindowsProfileId {
    /// Parse and validate an existing profile name (`axp.<12hex>.<32hex>`).
    pub fn parse(name: &str) -> Result<Self, WindowsSandboxError> {
        if !is_valid_profile_name(name) {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "invalid Windows AppContainer profile name `{name}`: expected axp.<12hex>.<32hex>"
                ),
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// Generate a fresh profile name for `host_id` using the OS CSPRNG.
    pub fn generate(host_id: &str) -> Result<Self, WindowsSandboxError> {
        let name = generate_profile_name(host_id)?;
        Ok(Self(name))
    }

    /// Full profile name string (`axp.<12hex>.<32hex>`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 12-hex-digit SHA-256 host hash segment.
    pub fn host_hash(&self) -> &str {
        &self.0[4..16]
    }

    /// The 32-hex-digit OS-random suffix segment.
    pub fn random_hex(&self) -> &str {
        &self.0[17..49]
    }
}

impl fmt::Display for WindowsProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for WindowsProfileId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WindowsProfileId {
    type Error = WindowsSandboxError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<WindowsProfileId> for String {
    fn from(id: WindowsProfileId) -> Self {
        id.0
    }
}

/// Compute the 12-hex-digit SHA-256 prefix over `host_id` (RFC 0007 §2).
pub fn compute_host_hash(host_id: &str) -> String {
    let digest = Sha256::digest(host_id.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Generate a unique Windows AppContainer profile name `axp.<12hex>.<32hex>`
/// using `getrandom` for the 128-bit random suffix (RFC 0007 §2).
pub fn generate_profile_name(host_id: &str) -> Result<String, WindowsSandboxError> {
    let mut rand_bytes = [0u8; 16];
    getrandom::getrandom(&mut rand_bytes).map_err(|err| WindowsSandboxError::Apply {
        reason: format!("OS entropy source failed while generating profile name: {err}"),
    })?;

    let host_hash = compute_host_hash(host_id);
    let mut out = String::with_capacity(49);
    out.push_str(PROFILE_NAME_PREFIX);
    out.push_str(&host_hash);
    out.push('.');
    for byte in rand_bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Validate that `name` matches `axp.<12hex>.<32hex>` (RFC 0007 §2, §5).
pub fn is_valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 49 {
        return false;
    }
    if &bytes[..4] != b"axp." {
        return false;
    }
    if !bytes[4..16].iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    if bytes[16] != b'.' {
        return false;
    }
    bytes[17..49].iter().all(u8::is_ascii_hexdigit)
}

/// Construct `<state_root>/bin/axp-<sha256>.exe` for the private helper copy
/// (RFC 0007 §7).
pub fn private_helper_exe_path(state_root: &Path, sha256_hex: &str) -> PathBuf {
    state_root.join("bin").join(format!("axp-{sha256_hex}.exe"))
}

/// Compute lowercase hex SHA-256 over all bytes read from `reader`.
pub fn hash_reader_sha256_hex<R: Read>(reader: &mut R) -> Result<String, WindowsSandboxError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| WindowsSandboxError::Apply {
                reason: format!("failed to read executable for SHA-256 verification: {e}"),
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Seek, SeekFrom};
    use std::mem::size_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND, HANDLE,
        HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW,
        SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
    };
    use windows_sys::Win32::Security::{
        ACL, AllocateAndInitializeSid, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        FreeSid, GetLengthSid, GetTokenInformation, InitializeSecurityDescriptor, IsValidSid,
        NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_APP_PACKAGE_AUTHORITY, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileBasicInfo, FindClose, FindFirstFileW,
        FindNextFileW, GetFileInformationByHandleEx, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL, RemoveDirectoryW,
        SetFileInformationByHandle, WIN32_FIND_DATAW, WRITE_DAC,
    };
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_CREATEMENU, DESKTOP_CREATEWINDOW, DESKTOP_DELETE, DESKTOP_ENUMERATE,
        DESKTOP_HOOKCONTROL, DESKTOP_JOURNALPLAYBACK, DESKTOP_JOURNALRECORD, DESKTOP_READ_CONTROL,
        DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, DESKTOP_WRITE_DAC, DESKTOP_WRITE_OWNER,
        DESKTOP_WRITEOBJECTS, HDESK,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::core::{PCWSTR, PWSTR};

    use super::{WindowsProfileId, hash_reader_sha256_hex, private_helper_exe_path};
    use crate::EnforcementTier;
    use crate::windows::process::strip_verbatim_drive_prefix;
    use crate::windows::win_util::{CoTaskMemGuard, to_verbatim_path};
    use crate::windows::{WindowsGrantCause, WindowsSandboxError};

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateDesktopW(
            lpszdesktop: PCWSTR,
            lpszdevice: PCWSTR,
            pdevmode: *const c_void,
            dwflags: u32,
            dwdesiredaccess: u32,
            lpsa: *const SECURITY_ATTRIBUTES,
        ) -> HDESK;
    }

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;
    const SECURITY_APP_PACKAGE_BASE_RID: u32 = 2;
    const SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE: u32 = 2;

    /// Every right a desktop has. `SYNCHRONIZE` is not one of them: asking for
    /// it creates a desktop but fails to open an existing one, which a keeper
    /// does with the desktop of a session profile.
    const DESKTOP_ALL_ACCESS: u32 = DESKTOP_READOBJECTS
        | DESKTOP_CREATEWINDOW
        | DESKTOP_CREATEMENU
        | DESKTOP_HOOKCONTROL
        | DESKTOP_JOURNALRECORD
        | DESKTOP_JOURNALPLAYBACK
        | DESKTOP_ENUMERATE
        | DESKTOP_WRITEOBJECTS
        | DESKTOP_SWITCHDESKTOP
        | DESKTOP_DELETE
        | DESKTOP_READ_CONTROL
        | DESKTOP_WRITE_DAC
        | DESKTOP_WRITE_OWNER;

    const DESKTOP_SANDBOX_ACCESS: u32 = DESKTOP_READOBJECTS
        | DESKTOP_CREATEWINDOW
        | DESKTOP_CREATEMENU
        | DESKTOP_ENUMERATE
        | DESKTOP_WRITEOBJECTS
        | DESKTOP_SWITCHDESKTOP
        | DESKTOP_READ_CONTROL;

    pub(crate) fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(crate) fn path_to_wide_nul(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// RAII wrapper for a Win32 kernel `HANDLE` closed via `CloseHandle`.
    #[derive(Debug)]
    pub struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel handles are process-wide identifiers safe to transfer
    // and share across threads as long as `CloseHandle` runs only once in `Drop`.
    unsafe impl Send for OwnedHandle {}
    // SAFETY: See `Send` impl; callers synchronize mutable handle state externally.
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        /// Wrap `raw` if it is neither null nor `INVALID_HANDLE_VALUE`.
        pub fn new(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }

        /// Return the underlying raw `HANDLE`.
        pub fn as_raw(&self) -> HANDLE {
            self.0
        }

        /// Release ownership without closing the handle.
        pub fn into_raw(self) -> HANDLE {
            let raw = self.0;
            std::mem::forget(self);
            raw
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid kernel handle not yet closed.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII wrapper for a Win32 `HDESK` closed via `CloseDesktop`.
    #[derive(Debug)]
    pub struct OwnedDesktop(HDESK);

    // SAFETY: `HDESK` is an opaque kernel user-object handle valid across threads.
    unsafe impl Send for OwnedDesktop {}
    // SAFETY: See `Send` impl.
    unsafe impl Sync for OwnedDesktop {}

    impl OwnedDesktop {
        fn new(raw: HDESK) -> Option<Self> {
            if raw.is_null() { None } else { Some(Self(raw)) }
        }
    }

    impl Drop for OwnedDesktop {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned desktop handle not yet closed.
                unsafe {
                    let _ = CloseDesktop(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API (`LocalAlloc` / `SetEntriesInAclW` / `ConvertSidToStringSidW`).
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct FreeSidGuard(PSID);

    impl Drop for FreeSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `AllocateAndInitializeSid` or `CreateAppContainerProfile`/`DeriveAppContainerSidFromAppContainerName`.
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }

    /// Owned, 4-byte-aligned copy of a Windows Security Identifier (`SID`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OwnedSid {
        words: Vec<u32>,
    }

    impl OwnedSid {
        /// Copy a raw Win32 `PSID` into an owned buffer.
        ///
        /// # Safety
        ///
        /// `psid` must be null or point to memory readable for the SID it
        /// holds. A null or malformed SID returns an error.
        pub unsafe fn from_raw_copy(psid: PSID) -> Result<Self, WindowsSandboxError> {
            // SAFETY: the caller upholds the contract above; `IsValidSid` checks the structure.
            let valid = unsafe { !psid.is_null() && IsValidSid(psid) != 0 };
            if !valid {
                return Err(WindowsSandboxError::Apply {
                    reason: "invalid Win32 SID".to_string(),
                });
            }
            // SAFETY: `IsValidSid` succeeded above.
            let len = unsafe { GetLengthSid(psid) } as usize;
            let word_len = len.div_ceil(4);
            let mut words = vec![0u32; word_len];
            // SAFETY: `words` is 4-byte aligned with at least `len` bytes.
            let ok = unsafe { CopySid(len as u32, words.as_mut_ptr().cast::<c_void>(), psid) };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("CopySid failed: {}", io::Error::last_os_error()),
                });
            }
            Ok(Self { words })
        }

        /// Raw `PSID` pointer into this owned buffer.
        pub fn as_psid(&self) -> PSID {
            self.words.as_ptr() as PSID
        }

        /// Format this SID in `S-1-...` string form.
        pub fn to_string_sid(&self) -> Result<String, WindowsSandboxError> {
            let mut raw_str: PWSTR = ptr::null_mut();
            // SAFETY: `self.as_psid()` is a valid SID; `ConvertSidToStringSidW` allocates `raw_str`.
            let ok = unsafe { ConvertSidToStringSidW(self.as_psid(), &mut raw_str) };
            if ok == 0 || raw_str.is_null() {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "ConvertSidToStringSidW failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            let _guard = LocalMemGuard(raw_str.cast::<c_void>());
            // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
            let len = unsafe {
                let mut n = 0usize;
                while *raw_str.add(n) != 0 {
                    n += 1;
                }
                n
            };
            // SAFETY: `raw_str` is valid for `len` `u16` code units.
            let slice = unsafe { std::slice::from_raw_parts(raw_str, len) };
            Ok(String::from_utf16_lossy(slice))
        }

        /// Derive the deterministic AppContainer SID from an AppContainer profile name.
        pub fn derive_from_profile_name(profile_name: &str) -> Result<Self, WindowsSandboxError> {
            let name_w = to_wide_nul(profile_name);
            let mut raw_sid: PSID = ptr::null_mut();
            // SAFETY: `name_w` is NUL-terminated UTF-16; `raw_sid` receives an allocated SID.
            let hr =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut raw_sid) };
            if hr < 0 {
                return Err(WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AppContainerFailed,
                    path: None,
                    message: Some(format!(
                        "DeriveAppContainerSidFromAppContainerName failed: 0x{:08x}",
                        hr as u32
                    )),
                });
            }
            let _guard = FreeSidGuard(raw_sid);
            // SAFETY: `raw_sid` came from a successful call above and lives until `_guard` drops.
            unsafe { Self::from_raw_copy(raw_sid) }
        }

        /// Return the SID of the user running the current AXP process.
        pub fn current_process_user() -> Result<Self, WindowsSandboxError> {
            let mut raw_token: HANDLE = ptr::null_mut();
            // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_token` receives an owned token handle.
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
            let token = OwnedHandle::new(raw_token).ok_or_else(|| {
                if ok == 0 {
                    WindowsSandboxError::Apply {
                        reason: format!("OpenProcessToken failed: {}", io::Error::last_os_error()),
                    }
                } else {
                    WindowsSandboxError::Apply {
                        reason: "OpenProcessToken returned null handle".to_string(),
                    }
                }
            })?;

            let mut needed: u32 = 0;
            // SAFETY: query required buffer length for `TokenUser`.
            unsafe {
                let _ =
                    GetTokenInformation(token.as_raw(), TokenUser, ptr::null_mut(), 0, &mut needed);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("GetTokenInformation(TokenUser) size query failed: {err}"),
                });
            }
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            // SAFETY: `buf` is 8-byte aligned with at least `needed` bytes.
            let ok = unsafe {
                GetTokenInformation(
                    token.as_raw(),
                    TokenUser,
                    buf.as_mut_ptr().cast::<c_void>(),
                    needed,
                    &mut needed,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "GetTokenInformation(TokenUser) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at `buf`.
            let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
            // SAFETY: `User.Sid` points into `buf`, which outlives this call.
            unsafe { Self::from_raw_copy(token_user.User.Sid) }
        }

        /// Well-known `NT AUTHORITY\SYSTEM` SID (`S-1-5-18`).
        pub fn local_system() -> Result<Self, WindowsSandboxError> {
            let mut words = vec![0u32; 17]; // >= SECURITY_MAX_SID_SIZE (68 bytes)
            let mut size = (words.len() * 4) as u32;
            // SAFETY: `words` is 4-byte aligned and sized for `SECURITY_MAX_SID_SIZE`.
            let ok = unsafe {
                CreateWellKnownSid(
                    WinLocalSystemSid,
                    ptr::null_mut(),
                    words.as_mut_ptr().cast::<c_void>(),
                    &mut size,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "CreateWellKnownSid(WinLocalSystemSid) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: `words` holds the SID written above and outlives this call.
            unsafe { Self::from_raw_copy(words.as_ptr() as PSID) }
        }

        /// Well-known `ALL RESTRICTED APPLICATION PACKAGES` SID (`S-1-15-2-2`).
        pub fn all_restricted_app_packages() -> Result<Self, WindowsSandboxError> {
            let mut raw_sid: PSID = ptr::null_mut();
            // SAFETY: constructs `S-1-15-2-2` using standard Windows AppPackage authority.
            let ok = unsafe {
                AllocateAndInitializeSid(
                    &SECURITY_APP_PACKAGE_AUTHORITY,
                    2,
                    SECURITY_APP_PACKAGE_BASE_RID,
                    SECURITY_BUILTIN_PACKAGE_ANY_RESTRICTED_PACKAGE,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    &mut raw_sid,
                )
            };
            if ok == 0 || raw_sid.is_null() {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "AllocateAndInitializeSid(S-1-15-2-2) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            let _guard = FreeSidGuard(raw_sid);
            // SAFETY: `raw_sid` came from a successful call above and lives until `_guard` drops.
            unsafe { Self::from_raw_copy(raw_sid) }
        }
    }

    fn build_explicit_access(
        sid: &OwnedSid,
        access: u32,
        inheritance: u32,
        trustee_type: i32,
    ) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: access,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: trustee_type,
                ptstrName: sid.as_psid() as PWSTR,
            },
        }
    }

    fn create_private_desktop(
        desktop_name: &str,
        app_container_sid: &OwnedSid,
    ) -> Result<OwnedDesktop, WindowsSandboxError> {
        let user_sid = OwnedSid::current_process_user()?;
        let entries = [
            build_explicit_access(
                &user_sid,
                DESKTOP_ALL_ACCESS,
                NO_INHERITANCE,
                TRUSTEE_IS_USER,
            ),
            build_explicit_access(
                app_container_sid,
                DESKTOP_SANDBOX_ACCESS,
                NO_INHERITANCE,
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ),
        ];

        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `entries` holds valid `SID` pointers that outlive `SetEntriesInAclW`.
        let err = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                ptr::null(),
                &mut dacl,
            )
        };
        if err != 0 || dacl.is_null() {
            return Err(WindowsSandboxError::Apply {
                reason: format!("SetEntriesInAclW for private desktop failed: win32={err}"),
            });
        }
        let _dacl_guard = LocalMemGuard(dacl.cast::<c_void>());

        let mut sd = SECURITY_DESCRIPTOR::default();
        let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
        // SAFETY: `sd` is valid stack storage for `SECURITY_DESCRIPTOR`.
        let ok = unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "InitializeSecurityDescriptor failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        // SAFETY: `sd_ptr` is initialized and `dacl` remains valid through `CreateDesktopW`.
        let ok =
            unsafe { windows_sys::Win32::Security::SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "SetSecurityDescriptorDacl failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        let name_w = to_wide_nul(desktop_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16 and `sa` points to valid `sd` + `dacl`.
        let raw_desk = unsafe {
            CreateDesktopW(
                name_w.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                DESKTOP_ALL_ACCESS,
                &sa,
            )
        };
        OwnedDesktop::new(raw_desk).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!(
                "CreateDesktopW(`{desktop_name}`) failed: {}",
                io::Error::last_os_error()
            ),
        })
    }

    fn query_app_container_folder(sid_str: &str) -> Result<PathBuf, WindowsSandboxError> {
        let sid_w = to_wide_nul(sid_str);
        let mut raw_path: PWSTR = ptr::null_mut();
        // SAFETY: `sid_w` is NUL-terminated UTF-16; `raw_path` is freed via `CoTaskMemFree`.
        let hr = unsafe { GetAppContainerFolderPath(sid_w.as_ptr(), &mut raw_path) };
        if hr < 0 || raw_path.is_null() {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AppContainerFailed,
                path: None,
                message: Some(format!(
                    "GetAppContainerFolderPath failed: 0x{:08x}",
                    hr as u32
                )),
            });
        }
        let _guard = CoTaskMemGuard(raw_path.cast::<c_void>());
        // SAFETY: `GetAppContainerFolderPath` returns a NUL-terminated UTF-16 string.
        let len = unsafe {
            let mut n = 0usize;
            while *raw_path.add(n) != 0 {
                n += 1;
            }
            n
        };
        // SAFETY: `raw_path` is valid for `len` `u16` code units.
        let slice = unsafe { std::slice::from_raw_parts(raw_path, len) };
        let os = std::ffi::OsString::from_wide(slice);
        Ok(strip_verbatim_drive_prefix(Path::new(&os)))
    }

    /// Created Windows AppContainer profile, storage folder, `Temp` directory,
    /// and private desktop (RFC 0007 §§2, 3, 5).
    #[derive(Debug)]
    pub struct WindowsAppContainerProfile {
        profile_name: WindowsProfileId,
        sid: OwnedSid,
        storage_dir: PathBuf,
        temp_dir: PathBuf,
        desktop_name: String,
        _desktop: Option<OwnedDesktop>,
    }

    impl WindowsAppContainerProfile {
        /// Create an AppContainer profile, its `Temp` storage folder, and a
        /// private desktop whose ACL admits only the AXP user and this profile SID.
        pub fn create(profile_name: WindowsProfileId) -> Result<Self, WindowsSandboxError> {
            let name_w = to_wide_nul(profile_name.as_str());
            let mut raw_sid: PSID = ptr::null_mut();
            // SAFETY: `name_w` is NUL-terminated UTF-16; no capabilities are granted (`null()`, `0`).
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_w.as_ptr(),
                    name_w.as_ptr(),
                    name_w.as_ptr(),
                    ptr::null(),
                    0,
                    &mut raw_sid,
                )
            };
            if hr < 0 || raw_sid.is_null() {
                return Err(WindowsSandboxError::GrantUnenforced {
                    cause: WindowsGrantCause::AppContainerFailed,
                    path: None,
                    message: Some(format!(
                        "CreateAppContainerProfile failed: 0x{:08x}",
                        hr as u32
                    )),
                });
            }
            let sid = {
                let _guard = FreeSidGuard(raw_sid);
                // SAFETY: `raw_sid` came from a successful call above and lives until `_guard` drops.
                unsafe { OwnedSid::from_raw_copy(raw_sid) }?
            };

            let sid_str = sid.to_string_sid()?;
            let storage_dir = match query_app_container_folder(&sid_str) {
                Ok(dir) => dir,
                Err(err) => {
                    let _ = delete_app_container_profile_raw(profile_name.as_str());
                    return Err(err);
                }
            };
            let temp_dir = storage_dir.join("Temp");
            if let Err(err) = std::fs::create_dir_all(&temp_dir) {
                let _ = delete_tree_safe(&storage_dir);
                let _ = delete_app_container_profile_raw(profile_name.as_str());
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "failed to create AppContainer Temp dir `{}`: {err}",
                        temp_dir.display()
                    ),
                });
            }

            let desktop_name = profile_name.as_str().to_owned();
            let desktop = match create_private_desktop(&desktop_name, &sid) {
                Ok(d) => d,
                Err(err) => {
                    let _ = delete_tree_safe(&storage_dir);
                    let _ = delete_app_container_profile_raw(profile_name.as_str());
                    return Err(err);
                }
            };

            Ok(Self {
                profile_name,
                sid,
                storage_dir,
                temp_dir,
                desktop_name,
                _desktop: Some(desktop),
            })
        }

        /// Reopen a profile that an earlier runtime created and kept for a
        /// restored durable session (RFC 0007 §5). The profile and its storage
        /// folder still exist. Its private desktop ended with the earlier
        /// process, so this creates it again.
        pub fn reopen(
            profile_name: WindowsProfileId,
            sid: OwnedSid,
        ) -> Result<Self, WindowsSandboxError> {
            let sid_str = sid.to_string_sid()?;
            let storage_dir = query_app_container_folder(&sid_str)?;
            let temp_dir = storage_dir.join("Temp");
            std::fs::create_dir_all(&temp_dir).map_err(|err| WindowsSandboxError::Apply {
                reason: format!(
                    "failed to create AppContainer Temp dir `{}`: {err}",
                    temp_dir.display()
                ),
            })?;
            let desktop_name = profile_name.as_str().to_owned();
            let desktop = create_private_desktop(&desktop_name, &sid)?;
            Ok(Self {
                profile_name,
                sid,
                storage_dir,
                temp_dir,
                desktop_name,
                _desktop: Some(desktop),
            })
        }

        /// Reopen an existing AppContainer profile by deriving its SID from
        /// `profile_name` and creating a private desktop in the current
        /// process (RFC 0009 §5).
        pub fn reopen_by_name(profile_name: WindowsProfileId) -> Result<Self, WindowsSandboxError> {
            let sid = OwnedSid::derive_from_profile_name(profile_name.as_str())?;
            Self::reopen(profile_name, sid)
        }

        /// Generate a profile name for `host_id` and create the AppContainer profile.
        pub fn create_for_host(host_id: &str) -> Result<Self, WindowsSandboxError> {
            let id = WindowsProfileId::generate(host_id)?;
            Self::create(id)
        }

        /// Profile identifier (`axp.<12hex>.<32hex>`).
        pub fn profile_name(&self) -> &WindowsProfileId {
            &self.profile_name
        }

        /// Owned AppContainer SID.
        pub fn sid(&self) -> &OwnedSid {
            &self.sid
        }

        /// AppContainer SID formatted as `S-1-15-2-...`.
        pub fn sid_string(&self) -> Result<String, WindowsSandboxError> {
            self.sid.to_string_sid()
        }

        /// AppContainer storage root returned by `GetAppContainerFolderPath`.
        pub fn storage_dir(&self) -> &Path {
            &self.storage_dir
        }

        /// `Temp` directory inside the AppContainer storage folder (`TEMP` / `TMP`).
        pub fn temp_dir(&self) -> &Path {
            &self.temp_dir
        }

        /// Private desktop name for `STARTUPINFOW::lpDesktop`.
        pub fn desktop_name(&self) -> &str {
            &self.desktop_name
        }

        /// Delete this profile, its storage folder (reparse-safe), its private
        /// desktop, and its registry key (RFC 0007 §§2, 5).
        pub fn delete(mut self) -> Result<(), WindowsSandboxError> {
            self.delete_in_place()
        }

        /// Delete the profile without consuming it, so a caller can retry after
        /// an error. Deleting a profile that is already gone succeeds.
        pub fn delete_in_place(&mut self) -> Result<(), WindowsSandboxError> {
            let name = self.profile_name.0.clone();
            let storage = self.storage_dir.clone();
            let sid_str = self.sid.to_string_sid().ok();
            drop(self._desktop.take());
            delete_profile_impl(&name, Some(&storage), sid_str.as_deref())
        }
    }

    fn delete_app_container_profile_raw(profile_name: &str) -> Result<(), WindowsSandboxError> {
        let name_w = to_wide_nul(profile_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16.
        let hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
        const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
        if hr < 0 && hr != HRESULT_FILE_NOT_FOUND {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "DeleteAppContainerProfile(`{profile_name}`) failed: 0x{:08x}",
                    hr as u32
                ),
            });
        }
        Ok(())
    }

    fn delete_profile_registry_key(sid_str: &str) {
        let subkey = format!(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage\{sid_str}"
        );
        let subkey_w = to_wide_nul(&subkey);
        // SAFETY: `HKEY_CURRENT_USER` is a predefined root key and `subkey_w` is NUL-terminated UTF-16.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, subkey_w.as_ptr());
        }
    }

    fn delete_profile_impl(
        profile_name: &str,
        storage_dir: Option<&Path>,
        sid_str: Option<&str>,
    ) -> Result<(), WindowsSandboxError> {
        let derived_sid = if storage_dir.is_none() || sid_str.is_none() {
            OwnedSid::derive_from_profile_name(profile_name).ok()
        } else {
            None
        };
        let owned_sid_str = match sid_str {
            Some(s) => Some(s.to_owned()),
            None => derived_sid.as_ref().and_then(|s| s.to_string_sid().ok()),
        };
        let owned_storage = match storage_dir {
            Some(p) => Some(p.to_path_buf()),
            None => owned_sid_str
                .as_deref()
                .and_then(|s| query_app_container_folder(s).ok()),
        };

        delete_app_container_profile_raw(profile_name)?;

        if let Some(dir) = owned_storage {
            delete_tree_safe(&dir)?;
        }
        if let Some(s) = owned_sid_str {
            delete_profile_registry_key(&s);
        }
        Ok(())
    }

    /// Delete an AppContainer profile by name (used by startup sweep, RFC 0007 §5).
    pub fn delete_profile_by_name(
        profile_name: &str,
        storage_dir: Option<&Path>,
    ) -> Result<(), WindowsSandboxError> {
        delete_profile_impl(profile_name, storage_dir, None)
    }

    fn clear_readonly_on_handle(
        handle: HANDLE,
        attrs: u32,
        path: &Path,
    ) -> Result<(), WindowsSandboxError> {
        if attrs & FILE_ATTRIBUTE_READONLY == 0 {
            return Ok(());
        }
        let mut info = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: (attrs & !FILE_ATTRIBUTE_READONLY).max(FILE_ATTRIBUTE_NORMAL),
        };
        // SAFETY: `handle` was opened with `FILE_WRITE_ATTRIBUTES`; `info` matches `FileBasicInfo`.
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast::<c_void>(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "failed to clear FILE_ATTRIBUTE_READONLY on `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(())
    }

    fn open_reparse_safe(
        verbatim: &Path,
        write_attrs: bool,
    ) -> Result<Option<OwnedHandle>, WindowsSandboxError> {
        let w = path_to_wide_nul(verbatim);
        let access = FILE_READ_ATTRIBUTES
            | if write_attrs {
                FILE_WRITE_ATTRIBUTES
            } else {
                0
            };
        // SAFETY: `w` is NUL-terminated UTF-16 `\\?\` path; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following links.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(None);
            }
            return Err(WindowsSandboxError::Apply {
                reason: format!("CreateFileW(`{}`) failed: {err}", verbatim.display()),
            });
        }
        Ok(OwnedHandle::new(raw))
    }

    fn query_basic_info(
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

    fn delete_verbatim_entry(verbatim: &Path, is_dir: bool) -> Result<(), WindowsSandboxError> {
        let w = path_to_wide_nul(verbatim);
        // SAFETY: `w` is a NUL-terminated UTF-16 `\\?\` path; `RemoveDirectoryW`/`DeleteFileW` never follow reparse points.
        let ok = unsafe {
            if is_dir {
                RemoveDirectoryW(w.as_ptr())
            } else {
                DeleteFileW(w.as_ptr())
            }
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(());
            }
            return Err(WindowsSandboxError::Apply {
                reason: format!("failed to remove `{}`: {err}", verbatim.display()),
            });
        }
        Ok(())
    }

    struct FindHandleGuard(HANDLE);

    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` was opened by `FindFirstFileW`.
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    /// List the child names of `dir` (a `\\?\` path), skipping `.` and `..`.
    fn list_dir_names(dir: &Path) -> Result<Vec<std::ffi::OsString>, WindowsSandboxError> {
        let pattern = dir.join("*");
        let pattern_w = path_to_wide_nul(&pattern);
        let mut find_data = WIN32_FIND_DATAW::default();
        // SAFETY: `pattern_w` is NUL-terminated UTF-16 `\\?\...\*`.
        let find_handle = unsafe { FindFirstFileW(pattern_w.as_ptr(), &mut find_data) };
        if find_handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(Vec::new());
            }
            return Err(WindowsSandboxError::Apply {
                reason: format!("FindFirstFileW(`{}`) failed: {err}", pattern.display()),
            });
        }
        let _find_guard = FindHandleGuard(find_handle);
        let mut names = Vec::new();
        loop {
            let name_len = find_data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(find_data.cFileName.len());
            let name = std::ffi::OsString::from_wide(&find_data.cFileName[..name_len]);
            if name != "." && name != ".." {
                names.push(name);
            }
            // SAFETY: `find_handle` is a valid search handle from `FindFirstFileW`.
            let has_next = unsafe { FindNextFileW(find_handle, &mut find_data) };
            if has_next == 0 {
                break;
            }
        }
        Ok(names)
    }

    /// Delete `verbatim` with an explicit work stack, so a tree nested tens of
    /// thousands of levels deep cannot overflow the thread stack (RFC 0007 §2).
    ///
    /// Every entry is opened with `FILE_FLAG_OPEN_REPARSE_POINT`. A reparse
    /// point is removed itself and never entered. `FILE_ATTRIBUTE_READONLY`
    /// is cleared before each delete. The function removes every entry it can
    /// and returns the first error after the pass ends.
    fn delete_tree_verbatim(verbatim: &Path) -> Result<(), WindowsSandboxError> {
        // `(path, children_done)`: a directory is pushed twice. The second
        // visit removes the now-empty directory.
        let mut stack: Vec<(PathBuf, bool)> = vec![(verbatim.to_path_buf(), false)];
        let mut first_error: Option<WindowsSandboxError> = None;
        while let Some((path, children_done)) = stack.pop() {
            if children_done {
                if let Err(err) = delete_verbatim_entry(&path, true) {
                    first_error.get_or_insert(err);
                }
                continue;
            }
            let step = (|| -> Result<Option<Vec<std::ffi::OsString>>, WindowsSandboxError> {
                let Some(handle) = open_reparse_safe(&path, true)? else {
                    return Ok(None);
                };
                let info = query_basic_info(handle.as_raw(), &path)?;
                clear_readonly_on_handle(handle.as_raw(), info.FileAttributes, &path)?;
                drop(handle);
                let is_dir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if is_reparse || !is_dir {
                    // Unlink a junction, symlink or regular file without recursing.
                    delete_verbatim_entry(&path, is_dir)?;
                    return Ok(None);
                }
                Ok(Some(list_dir_names(&path)?))
            })();
            match step {
                Ok(None) => {}
                Ok(Some(names)) => {
                    stack.push((path.clone(), true));
                    for name in names {
                        stack.push((path.join(name), false));
                    }
                }
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Recursively delete a tree-writable directory safely (RFC 0007 §2):
    /// uses `\\?\` paths, opens entries with `FILE_FLAG_OPEN_REPARSE_POINT`,
    /// unlinks reparse points without recursing into targets, and clears
    /// `FILE_ATTRIBUTE_READONLY` before deleting.
    pub fn delete_tree_safe(path: &Path) -> Result<(), WindowsSandboxError> {
        let verbatim = to_verbatim_path(path)?;
        delete_tree_verbatim(&verbatim)
    }

    /// Set a protected DACL admitting only the current AXP user (full),
    /// `SYSTEM` (full), and `ALL RESTRICTED APPLICATION PACKAGES` (`RX`).
    pub fn set_owner_system_restricted_rx_dacl(
        handle: &OwnedHandle,
        inherit_children: bool,
    ) -> Result<(), WindowsSandboxError> {
        set_protected_dacl(handle, inherit_children, true)
    }

    /// Set a protected DACL admitting only the current AXP user (full) and
    /// `SYSTEM` (full). The private helper copy and its directory use it
    /// (RFC 0007 §7: owner-only).
    pub fn set_owner_system_dacl(
        handle: &OwnedHandle,
        inherit_children: bool,
    ) -> Result<(), WindowsSandboxError> {
        set_protected_dacl(handle, inherit_children, false)
    }

    fn set_protected_dacl(
        handle: &OwnedHandle,
        inherit_children: bool,
        include_restricted_rx: bool,
    ) -> Result<(), WindowsSandboxError> {
        let handle = handle.as_raw();
        let user_sid = OwnedSid::current_process_user()?;
        let system_sid = OwnedSid::local_system()?;
        let restricted_sid = OwnedSid::all_restricted_app_packages()?;
        let inheritance = if inherit_children {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        };

        let mut entries = vec![
            build_explicit_access(
                &user_sid,
                FILE_ALL_ACCESS_MASK,
                inheritance,
                TRUSTEE_IS_USER,
            ),
            build_explicit_access(
                &system_sid,
                FILE_ALL_ACCESS_MASK,
                inheritance,
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ),
        ];
        if include_restricted_rx {
            entries.push(build_explicit_access(
                &restricted_sid,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                inheritance,
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ));
        }

        let mut new_acl: *mut ACL = ptr::null_mut();
        // SAFETY: `entries` holds valid `SID` pointers owned for this call.
        let err = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                ptr::null(),
                &mut new_acl,
            )
        };
        if err != 0 || new_acl.is_null() {
            return Err(WindowsSandboxError::Apply {
                reason: format!("SetEntriesInAclW failed: win32={err}"),
            });
        }
        let _acl_guard = LocalMemGuard(new_acl.cast::<c_void>());

        // SAFETY: `handle` is open with `WRITE_DAC` and `new_acl` is valid.
        let err = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new_acl,
                ptr::null(),
            )
        };
        if err != 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!("SetSecurityInfo failed: win32={err}"),
            });
        }
        Ok(())
    }

    fn apply_dacl_to_path(path: &Path, inherit_children: bool) -> Result<(), WindowsSandboxError> {
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is a NUL-terminated UTF-16 path; opens object to update DACL.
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
        let handle = OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!(
                "CreateFileW(WRITE_DAC) on `{}` failed: {}",
                path.display(),
                io::Error::last_os_error()
            ),
        })?;
        set_owner_system_dacl(&handle, inherit_children)
    }

    fn verify_file_matches_hash(
        file: &mut File,
        expected_hex: &str,
    ) -> Result<bool, WindowsSandboxError> {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| WindowsSandboxError::Apply {
                reason: format!("seek failed during helper exe hash verification: {e}"),
            })?;
        let actual = hash_reader_sha256_hex(file)?;
        Ok(actual.eq_ignore_ascii_case(expected_hex))
    }

    static HELPER_EXE_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    static PRIVATE_HELPER_CACHE: std::sync::Mutex<Option<(PathBuf, PathBuf)>> =
        std::sync::Mutex::new(None);

    /// Name the executable that the private helper copy is made from.
    ///
    /// Only a test harness whose own binary lacks the helper modes calls this.
    /// The first call wins and later calls return `false`. No environment
    /// variable selects the binary that runs outside the sandbox (RFC 0007 §7).
    #[doc(hidden)]
    pub fn set_helper_exe_for_tests(path: PathBuf) -> bool {
        HELPER_EXE_OVERRIDE.set(path).is_ok()
    }

    /// Return the private helper copy for `state_root`.
    ///
    /// The startup probe creates the copy. Later callers reuse that path and
    /// skip the hash of the source executable. Each launch still hashes the
    /// copy through [`verify_private_helper_exe`].
    pub fn private_helper_exe(state_root: &Path) -> Result<PathBuf, WindowsSandboxError> {
        {
            let guard = PRIVATE_HELPER_CACHE
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((root, exe)) = guard.as_ref()
                && root == state_root
                && exe.exists()
            {
                return Ok(exe.clone());
            }
        }
        ensure_private_helper_exe(state_root)
    }

    /// Copy the running executable to `<state_root>\bin\axp-<sha256>.exe` with a
    /// protected owner+SYSTEM DACL and atomic `MoveFileExW` replacement
    /// (RFC 0007 §7).
    pub fn ensure_private_helper_exe(state_root: &Path) -> Result<PathBuf, WindowsSandboxError> {
        let dest = ensure_private_helper_exe_uncached(state_root)?;
        let mut guard = PRIVATE_HELPER_CACHE
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some((state_root.to_path_buf(), dest.clone()));
        Ok(dest)
    }

    fn ensure_private_helper_exe_uncached(
        state_root: &Path,
    ) -> Result<PathBuf, WindowsSandboxError> {
        let current_exe = match HELPER_EXE_OVERRIDE.get() {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| WindowsSandboxError::Apply {
                reason: format!("std::env::current_exe failed: {e}"),
            })?,
        };
        let mut src_file = File::open(&current_exe).map_err(|e| WindowsSandboxError::Apply {
            reason: format!(
                "failed to open current_exe `{}`: {e}",
                current_exe.display()
            ),
        })?;
        let exe_hash = hash_reader_sha256_hex(&mut src_file)?;

        let bin_dir = state_root.join("bin");
        std::fs::create_dir_all(&bin_dir).map_err(|e| WindowsSandboxError::Apply {
            reason: format!("failed to create `{}`: {e}", bin_dir.display()),
        })?;
        apply_dacl_to_path(&bin_dir, false)?;

        let dest = private_helper_exe_path(state_root, &exe_hash);
        if dest.exists()
            && let Ok(mut existing) = File::open(&dest)
            && verify_file_matches_hash(&mut existing, &exe_hash).unwrap_or(false)
        {
            apply_dacl_to_path(&dest, false)?;
            if let Some(keep_name) = dest.file_name().and_then(|n| n.to_str()) {
                let _ = super::sweep_stale_helper_exes(&bin_dir, keep_name);
            }
            return Ok(dest);
        }

        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|e| WindowsSandboxError::Apply {
            reason: format!("entropy failed for helper temp filename: {e}"),
        })?;
        let tmp_name = format!(
            "axp-{}.{}.{:016x}.tmp",
            exe_hash,
            std::process::id(),
            u64::from_le_bytes(nonce)
        );
        let tmp_path = bin_dir.join(tmp_name);

        let write_result = (|| -> Result<(), WindowsSandboxError> {
            src_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| WindowsSandboxError::Apply {
                    reason: format!("seek on current_exe failed: {e}"),
                })?;
            let mut tmp_file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .read(true)
                .open(&tmp_path)
                .map_err(|e| WindowsSandboxError::Apply {
                    reason: format!("failed to create temp helper `{}`: {e}", tmp_path.display()),
                })?;
            io::copy(&mut src_file, &mut tmp_file).map_err(|e| WindowsSandboxError::Apply {
                reason: format!(
                    "failed to copy current_exe to `{}`: {e}",
                    tmp_path.display()
                ),
            })?;
            tmp_file
                .sync_all()
                .map_err(|e| WindowsSandboxError::Apply {
                    reason: format!("failed to flush temp helper `{}`: {e}", tmp_path.display()),
                })?;
            apply_dacl_to_path(&tmp_path, false)?;
            drop(tmp_file);

            let tmp_w = path_to_wide_nul(&tmp_path);
            let dest_w = path_to_wide_nul(&dest);
            // SAFETY: both paths are NUL-terminated UTF-16 strings in the same directory.
            let ok = unsafe {
                MoveFileExW(
                    tmp_w.as_ptr(),
                    dest_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // Another runtime of the same user can race to install the identical
                // content-addressed binary. It may hold the destination open, so
                // the move fails with a sharing or access error. On any move
                // error, hash the destination again and accept a clean copy.
                if let Ok(mut existing) = File::open(&dest)
                    && verify_file_matches_hash(&mut existing, &exe_hash).unwrap_or(false)
                {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Ok(());
                }
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "MoveFileExW(`{}` -> `{}`) failed: {err}",
                        tmp_path.display(),
                        dest.display()
                    ),
                });
            }
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        // Verify the final destination via an open handle.
        let _held = verify_private_helper_exe(&dest)?;
        if let Some(keep) = dest.file_name().and_then(|n| n.to_str()) {
            let _ = super::sweep_stale_helper_exes(&bin_dir, keep);
        }
        Ok(dest)
    }

    /// Open `path` without write/delete sharing and verify its SHA-256 matches
    /// the `<sha256>` embedded in `axp-<sha256>.exe` (RFC 0007 §7).
    pub fn verify_private_helper_exe(path: &Path) -> Result<File, WindowsSandboxError> {
        let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!("invalid private helper path `{}`", path.display()),
            }
        })?;
        let expected_hex = file_name
            .strip_prefix("axp-")
            .and_then(|s| s.strip_suffix(".exe"))
            .filter(|h| h.len() == 64 && h.as_bytes().iter().all(u8::is_ascii_hexdigit))
            .ok_or_else(|| WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!("private helper filename `{file_name}` missing valid sha256 tag"),
            })?;

        let path_w = path_to_wide_nul(path);
        // Hold FILE_SHARE_READ only so nobody can modify or replace it while launched.
        // SAFETY: `path_w` is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!(
                    "failed to open private helper `{}`: {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            });
        }
        // SAFETY: `raw` is a valid non-INVALID_HANDLE_VALUE Win32 file handle.
        let mut file = unsafe { File::from_raw_handle(raw as std::os::windows::io::RawHandle) };
        let matches = verify_file_matches_hash(&mut file, expected_hex).map_err(|e| {
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!("private helper hash check failed: {e}"),
            }
        })?;
        if !matches {
            return Err(WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!(
                    "private helper `{}` hash mismatch (binary altered after startup)",
                    path.display()
                ),
            });
        }
        std::io::Seek::seek(&mut file, io::SeekFrom::Start(0)).map_err(|e| {
            WindowsSandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                reason: format!("failed to rewind private helper `{}`: {e}", path.display()),
            }
        })?;
        Ok(file)
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    OwnedDesktop, OwnedHandle, OwnedSid, WindowsAppContainerProfile, delete_profile_by_name,
    delete_tree_safe, ensure_private_helper_exe, private_helper_exe, set_helper_exe_for_tests,
    set_owner_system_dacl, set_owner_system_restricted_rx_dacl, verify_private_helper_exe,
};
#[cfg(target_os = "windows")]
pub(crate) use win::{path_to_wide_nul, to_wide_nul};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_host_hash_is_12_lowercase_hex_digits_and_deterministic() {
        let h1 = compute_host_hash("host-alpha");
        let h2 = compute_host_hash("host-alpha");
        let h3 = compute_host_hash("host-beta");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 12);
        assert!(
            h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "not lowercase hex: {h1}"
        );
    }

    #[test]
    fn generate_profile_name_produces_valid_unique_ids() {
        let p1 = generate_profile_name("workstation-01").expect("generate p1");
        let p2 = generate_profile_name("workstation-01").expect("generate p2");
        assert!(is_valid_profile_name(&p1), "invalid profile name: {p1}");
        assert!(is_valid_profile_name(&p2), "invalid profile name: {p2}");
        assert_ne!(p1, p2);
        let expected_prefix = format!("axp.{}.", compute_host_hash("workstation-01"));
        assert!(p1.starts_with(&expected_prefix));
        assert!(p2.starts_with(&expected_prefix));
    }

    #[test]
    fn is_valid_profile_name_validates_exact_format() {
        let valid = "axp.0123456789ab.0123456789abcdef0123456789ABCDEF";
        assert!(is_valid_profile_name(valid));

        let invalid = [
            "",
            "axp.0123456789ab.0123456789abcdef0123456789abcde", // 31 hex
            "axp.0123456789ab.0123456789abcdef0123456789abcdef0", // 33 hex
            "axp.0123456789a.0123456789abcdef0123456789abcdef", // 11 hex
            "axp.0123456789abc.0123456789abcdef0123456789abcdef", // 13 hex
            "foo.0123456789ab.0123456789abcdef0123456789abcdef", // wrong prefix
            "axp_0123456789ab.0123456789abcdef0123456789abcdef", // wrong separator
            "axp.0123456789ab_0123456789abcdef0123456789abcdef", // wrong separator
            "axp.0123456789ag.0123456789abcdef0123456789abcdef", // non-hex 'g'
            "axp.0123456789ab.0123456789abcdef0123456789abcdeg", // non-hex 'g'
        ];
        for case in invalid {
            assert!(!is_valid_profile_name(case), "should be invalid: {case}");
        }
    }

    #[test]
    fn windows_profile_id_parse_accessors_and_serde_roundtrip() {
        let id = WindowsProfileId::generate("host-1").expect("generate");
        assert_eq!(id.host_hash(), compute_host_hash("host-1"));
        assert_eq!(id.random_hex().len(), 32);
        let parsed = WindowsProfileId::parse(id.as_str()).expect("parse");
        assert_eq!(parsed, id);

        let json = serde_json::to_string(&id).unwrap();
        let back: WindowsProfileId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);

        assert!(WindowsProfileId::parse("not-a-profile").is_err());
        assert!(serde_json::from_str::<WindowsProfileId>("\"bad\"").is_err());
    }

    #[test]
    fn private_helper_exe_path_formats_expected_subpath() {
        let p = private_helper_exe_path(Path::new("/state"), "deadbeef");
        assert_eq!(
            p,
            PathBuf::from("/state").join("bin").join("axp-deadbeef.exe")
        );
    }

    #[test]
    fn hash_reader_sha256_hex_matches_known_digest() {
        let mut cursor = std::io::Cursor::new(b"abc");
        let hex = hash_reader_sha256_hex(&mut cursor).unwrap();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sweep_stale_helper_exes_removes_old_helpers_and_preserves_fresh_tmp_and_current() {
        let dir = tempfile::tempdir().expect("tempdir");
        let current = dir.path().join("axp-current.exe");
        let stale_exe = dir.path().join("axp-stale.exe");
        let fresh_tmp = dir.path().join("axp-stale.999999.0001.tmp");
        let unrelated = dir.path().join("notes.txt");
        std::fs::write(&current, b"cur").unwrap();
        std::fs::write(&stale_exe, b"old").unwrap();
        std::fs::write(&fresh_tmp, b"tmp").unwrap();
        std::fs::write(&unrelated, b"keep").unwrap();

        // Default sweep preserves fresh `.tmp` files so concurrent startups cannot race.
        let removed = sweep_stale_helper_exes(dir.path(), "axp-current.exe");
        assert_eq!(removed, 1);
        assert!(current.exists());
        assert!(!stale_exe.exists());
        assert!(fresh_tmp.exists());
        assert!(unrelated.exists());

        // With zero age threshold, `.tmp` owned by another PID is swept cleanly.
        let removed_tmp = sweep_stale_helper_exes_with_age(
            dir.path(),
            "axp-current.exe",
            std::time::Duration::ZERO,
        );
        assert_eq!(removed_tmp, 1);
        assert!(!fresh_tmp.exists());
    }
}
