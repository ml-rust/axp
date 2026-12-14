//! Minimal OS primitives for `axp-env-vm` (RFC 0008 §§4–6).
//!
//! All `unsafe` code in `axp-env-vm` is strictly confined to this module.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::Duration;

/// Advisory lock mode for [`FileLock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Shared (read) advisory lock.
    Shared,
    /// Exclusive (write) advisory lock.
    Exclusive,
}

/// Cross-platform advisory file lock (`flock` on Unix, `LockFileEx` on Windows).
#[derive(Debug)]
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Open or create `path` (mode `0600` on Unix) and acquire a blocking advisory lock.
    pub fn lock_blocking(path: &Path, mode: LockMode) -> io::Result<Self> {
        let file = open_lock_file(path)?;
        Self::lock_file(file, mode)
    }

    /// Open or create `path` (mode `0600` on Unix) and attempt a non-blocking advisory lock.
    ///
    /// Returns [`io::ErrorKind::WouldBlock`] if the lock is held by another runtime.
    pub fn try_lock(path: &Path, mode: LockMode) -> io::Result<Self> {
        let file = open_lock_file(path)?;
        Self::try_lock_file(file, mode)
    }

    /// Acquire a blocking advisory lock on an already-open [`File`].
    pub fn lock_file(file: File, mode: LockMode) -> io::Result<Self> {
        acquire_file_lock(&file, mode, false)?;
        Ok(Self { file })
    }

    /// Attempt a non-blocking advisory lock on an already-open [`File`].
    pub fn try_lock_file(file: File, mode: LockMode) -> io::Result<Self> {
        acquire_file_lock(&file, mode, true)?;
        Ok(Self { file })
    }

    /// Borrow the underlying locked [`File`].
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Mutably borrow the underlying locked [`File`].
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        release_file_lock(&self.file);
    }
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(unix)]
fn acquire_file_lock(file: &File, mode: LockMode, nonblocking: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let mut op = match mode {
        LockMode::Shared => libc::LOCK_SH,
        LockMode::Exclusive => libc::LOCK_EX,
    };
    if nonblocking {
        op |= libc::LOCK_NB;
    }

    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted && !nonblocking {
            continue;
        }
        if nonblocking && err.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "advisory lock is held by another runtime",
            ));
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn release_file_lock(file: &File) {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        if rc == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
}

#[cfg(windows)]
fn acquire_file_lock(file: &File, mode: LockMode, nonblocking: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut flags = 0u32;
    if mode == LockMode::Exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    if nonblocking {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }

    // SAFETY: `OVERLAPPED` is a POD struct where all-zeroes is valid.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is a valid file handle owned by `file` and `overlapped` is valid.
    let ok = unsafe { LockFileEx(handle, flags, 0, 1, 0, &mut overlapped) };
    if ok != 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if nonblocking && err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "advisory lock is held by another runtime",
        ));
    }
    Err(err)
}

#[cfg(windows)]
fn release_file_lock(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    // SAFETY: `OVERLAPPED` is a POD struct where all-zeroes is valid.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is a valid file handle owned by `file` and `overlapped` is valid.
    unsafe {
        let _ = UnlockFileEx(handle, 0, 1, 0, &mut overlapped);
    }
}

/// Mark `path` read-only and immutable (`chflags(UF_IMMUTABLE)` on macOS,
/// read-only permission elsewhere).
pub fn set_read_only_immutable(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)?;
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `c_path` is a NUL-terminated filesystem path.
        if unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    #[cfg(target_os = "windows")]
    {
        win_dacl::set_protected_user_system_dacl(path, win_dacl::GENERIC_READ, false)?;
    }

    Ok(())
}

/// Clear any immutability/read-only flag on `path` (`fchflags(0)` on macOS) and remove it.
pub fn clear_immutable_and_remove(path: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW` avoids following symlinks.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is newly opened and owned exclusively here.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: `owned` is an open file descriptor; clearing user flags via `fchflags`.
            if unsafe { libc::fchflags(owned.as_raw_fd(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Err(err);
            }
            // Fallback for symlinks (where `O_NOFOLLOW` fails with `ELOOP`): remove directly.
        }
    }

    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    #[cfg(target_os = "windows")]
    {
        let _ = win_dacl::set_protected_user_system_dacl(path, win_dacl::GENERIC_ALL, false);
    }

    #[cfg(windows)]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            // Windows only: clears `FILE_ATTRIBUTE_READONLY` so the file can be removed. The
            // lint's world-writable concern applies to Unix mode bits.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }

    std::fs::remove_file(path)
}

/// Flush `file` to stable storage (`fcntl(F_FULLFSYNC)` on macOS, `sync_all()` elsewhere).
pub fn sync_file_stable(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        loop {
            // SAFETY: `file.as_raw_fd()` is an open descriptor owned by `file`.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

/// Restrict directory permissions to owner-only (`0700` on Unix; on Windows a protected DACL
/// for the current user and `SYSTEM`, which the Hyper-V compute service runs as).
pub fn set_owner_only_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "windows")]
    {
        win_dacl::set_protected_user_system_dacl(path, win_dacl::GENERIC_ALL, true)?;
    }
    #[cfg(all(not(unix), not(target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

/// Restrict file permissions to owner-only (`0600` on Unix; on Windows a protected DACL
/// for the current user and `SYSTEM`, which the Hyper-V compute service runs as).
pub fn set_owner_only_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(target_os = "windows")]
    {
        win_dacl::set_protected_user_system_dacl(path, win_dacl::GENERIC_ALL, false)?;
    }
    #[cfg(all(not(unix), not(target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
mod win_dacl {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_ALL as WIN_GENERIC_ALL,
        GENERIC_READ as WIN_GENERIC_READ, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, CONTAINER_INHERIT_ACE, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        GetTokenInformation, NO_INHERITANCE, OBJECT_INHERIT_ACE,
        PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub const GENERIC_ALL: u32 = WIN_GENERIC_ALL;
    pub const GENERIC_READ: u32 = WIN_GENERIC_READ;

    /// Replace the DACL of `path` with a protected one granting `access_mask` to the
    /// current user and to `SYSTEM` (`S-1-5-18`) only.
    ///
    /// `HcsCreateComputeSystem` opens the kernel, initramfs and VHD from the Hyper-V
    /// compute service, which runs as `SYSTEM`, before any `HcsGrantVmAccess` entry
    /// exists. A user-only DACL makes creation fail with `E_ACCESSDENIED` (RFC 0008 §14).
    pub fn set_protected_user_system_dacl(
        path: &Path,
        access_mask: u32,
        inherit_children: bool,
    ) -> io::Result<()> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is a valid out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let result = (|| -> io::Result<()> {
            let mut needed: u32 = 0;
            // SAFETY: querying required buffer size for `TokenUser`.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            if needed == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                    return Err(err);
                }
            }

            let mut buf = vec![0u8; needed as usize];
            // SAFETY: `buf` has `needed` bytes allocated for `TOKEN_USER`.
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `GetTokenInformation(TokenUser)` populated `TOKEN_USER` at `buf.as_ptr()`.
            let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };

            let inheritance = if inherit_children {
                CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
            } else {
                NO_INHERITANCE
            };

            // `SECURITY_MAX_SID_SIZE` is 68 bytes; `u32` words keep the SID 4-byte aligned.
            let mut system_sid = [0u32; 17];
            let mut system_sid_size = std::mem::size_of_val(&system_sid) as u32;
            // SAFETY: `system_sid` is writable, aligned and `system_sid_size` bytes long.
            if unsafe {
                CreateWellKnownSid(
                    WinLocalSystemSid,
                    std::ptr::null_mut(),
                    system_sid.as_mut_ptr().cast(),
                    &mut system_sid_size,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }

            let entry = |sid: *mut core::ffi::c_void, trustee_type| EXPLICIT_ACCESS_W {
                grfAccessPermissions: access_mask,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: 0,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: trustee_type,
                    ptstrName: sid.cast(),
                },
            };
            let entries = [
                entry(user_sid, TRUSTEE_IS_USER),
                entry(system_sid.as_mut_ptr().cast(), TRUSTEE_IS_WELL_KNOWN_GROUP),
            ];

            let mut new_dacl: *mut ACL = std::ptr::null_mut();
            // SAFETY: `entries` holds two valid `EXPLICIT_ACCESS_W` whose SIDs (`buf`, `system_sid`)
            // outlive this call.
            let rc = unsafe {
                SetEntriesInAclW(
                    entries.len() as u32,
                    entries.as_ptr(),
                    std::ptr::null(),
                    &mut new_dacl,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }

            let wide_path: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide_path` is NUL-terminated UTF-16 and `new_dacl` is a valid ACL allocated by `SetEntriesInAclW`.
            let set_rc = unsafe {
                SetNamedSecurityInfoW(
                    wide_path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    new_dacl,
                    std::ptr::null_mut(),
                )
            };
            // SAFETY: `new_dacl` was allocated by `SetEntriesInAclW` and must be freed with `LocalFree`.
            unsafe {
                LocalFree(new_dacl.cast());
            }

            if set_rc != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(set_rc as i32));
            }
            Ok(())
        })();

        // SAFETY: `token` was opened by `OpenProcessToken`.
        unsafe {
            CloseHandle(token);
        }
        result
    }
}

/// Monotonic clock that pauses while the host sleeps (`mach_absolute_time` on macOS,
/// `QueryUnbiasedInterruptTime` on Windows, `Instant` on Linux/other Unix).
#[derive(Debug, Clone, Copy)]
pub struct SleepAwareClock {
    #[cfg(target_os = "macos")]
    start_ticks: u64,
    #[cfg(target_os = "macos")]
    timebase_numer: u32,
    #[cfg(target_os = "macos")]
    timebase_denom: u32,
    #[cfg(windows)]
    start_100ns: u64,
    #[cfg(not(any(target_os = "macos", windows)))]
    start: std::time::Instant,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryUnbiasedInterruptTime(unbiased_time: *mut u64) -> i32;
}

impl SleepAwareClock {
    /// Capture the current sleep-aware monotonic timestamp.
    pub fn now() -> Self {
        #[cfg(target_os = "macos")]
        {
            let mut info = libc::mach_timebase_info_data_t { numer: 0, denom: 0 };
            // SAFETY: `info` is a valid writable `mach_timebase_info_data_t`.
            unsafe {
                libc::mach_timebase_info(&raw mut info);
            }
            // SAFETY: `mach_absolute_time()` takes no arguments and is always safe to call.
            let start_ticks = unsafe { libc::mach_absolute_time() };
            Self {
                start_ticks,
                timebase_numer: info.numer.max(1),
                timebase_denom: info.denom.max(1),
            }
        }
        #[cfg(windows)]
        {
            let mut start_100ns = 0u64;
            // SAFETY: `start_100ns` is a valid writable `u64`.
            unsafe {
                let _ = QueryUnbiasedInterruptTime(&raw mut start_100ns);
            }
            Self { start_100ns }
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Self {
                start: std::time::Instant::now(),
            }
        }
    }

    /// Return elapsed milliseconds since this clock was captured, excluding host sleep time.
    pub fn elapsed_millis(&self) -> u64 {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `mach_absolute_time()` takes no arguments and is always safe to call.
            let now_ticks = unsafe { libc::mach_absolute_time() };
            let delta = now_ticks.saturating_sub(self.start_ticks);
            let nanos = (u128::from(delta) * u128::from(self.timebase_numer))
                / u128::from(self.timebase_denom);
            (nanos / 1_000_000) as u64
        }
        #[cfg(windows)]
        {
            let mut now_100ns = 0u64;
            // SAFETY: `now_100ns` is a valid writable `u64`.
            unsafe {
                let _ = QueryUnbiasedInterruptTime(&raw mut now_100ns);
            }
            now_100ns.saturating_sub(self.start_100ns) / 10_000
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            self.start.elapsed().as_millis() as u64
        }
    }

    /// Return elapsed [`Duration`] since this clock was captured, excluding host sleep time.
    pub fn elapsed(&self) -> Duration {
        Duration::from_millis(self.elapsed_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn shared_and_exclusive_file_locks() {
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join("test.lock");

        let s1 = FileLock::try_lock(&lock_path, LockMode::Shared).unwrap();
        let s2 = FileLock::try_lock(&lock_path, LockMode::Shared).unwrap();
        let err = FileLock::try_lock(&lock_path, LockMode::Exclusive).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        drop(s1);
        drop(s2);

        let ex = FileLock::try_lock(&lock_path, LockMode::Exclusive).unwrap();
        let err_sh = FileLock::try_lock(&lock_path, LockMode::Shared).unwrap_err();
        assert_eq!(err_sh.kind(), io::ErrorKind::WouldBlock);
        drop(ex);

        let ex2 = FileLock::lock_blocking(&lock_path, LockMode::Exclusive).unwrap();
        drop(ex2);
    }

    #[test]
    fn immutable_read_only_and_clear_remove() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("img.bin");
        std::fs::write(&file_path, b"hello").unwrap();

        set_read_only_immutable(&file_path).unwrap();
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&file_path)
                .is_err()
        );

        clear_immutable_and_remove(&file_path).unwrap();
        assert!(!file_path.exists());
    }

    #[test]
    fn sync_file_stable_and_owner_only_perms() {
        let dir = tempdir().unwrap();
        set_owner_only_dir(dir.path()).unwrap();
        let path = dir.path().join("data.bin");
        let f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&path)
            .unwrap();
        set_owner_only_file(&path).unwrap();
        sync_file_stable(&f).unwrap();
    }

    #[test]
    fn sleep_aware_clock_advances_monotonically() {
        let clock = SleepAwareClock::now();
        std::thread::sleep(Duration::from_millis(15));
        assert!(clock.elapsed_millis() >= 10);
        assert!(clock.elapsed() >= Duration::from_millis(10));
    }
}
