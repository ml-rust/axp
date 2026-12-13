//! Win32 helpers shared by the Windows sandbox modules (RFC 0007).
//!
//! One copy of the known-folder lookup, COM memory guard, attribute-list
//! guard, pipe creation, handle-to-`File` conversion and verbatim-path
//! helpers lives here.

use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
};
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

use crate::windows::WindowsSandboxError;
use crate::windows::process::strip_verbatim_drive_prefix;
use crate::windows::profile::OwnedHandle;

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *const c_void);
}

/// Serializes the window in which a child end of a pipe is inheritable.
///
/// Hold this lock from [`set_inheritable`]`(true)` until the matching
/// `CreateProcessW` call returns and the handle is made private again.
pub(crate) static LAUNCH_LOCK: Mutex<()> = Mutex::new(());

/// Frees a pointer returned by a COM allocator with `CoTaskMemFree`.
pub(crate) struct CoTaskMemGuard(pub(crate) *mut c_void);

impl Drop for CoTaskMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a `CoTaskMemAlloc`-backed Win32 call
            // and this guard is its only owner.
            unsafe { CoTaskMemFree(self.0) };
        }
    }
}

/// Read a known folder path and strip a `\\?\X:\` prefix.
pub(crate) fn known_folder_path(folder_id: &windows_sys::core::GUID) -> Option<PathBuf> {
    let mut raw: windows_sys::core::PWSTR = ptr::null_mut();
    // SAFETY: `folder_id` is a valid KNOWNFOLDERID GUID; `raw` is freed by the guard.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return None;
    }
    let _guard = CoTaskMemGuard(raw.cast::<c_void>());
    // SAFETY: `SHGetKnownFolderPath` returns a NUL-terminated UTF-16 string.
    let len = unsafe {
        let mut n = 0usize;
        while *raw.add(n) != 0 {
            n += 1;
        }
        n
    };
    // SAFETY: `raw` is valid for `len` `u16` elements.
    let slice = unsafe { std::slice::from_raw_parts(raw, len) };
    Some(strip_verbatim_drive_prefix(Path::new(
        &OsString::from_wide(slice),
    )))
}

/// Owned `PROC_THREAD_ATTRIBUTE_LIST`.
pub(crate) struct AttrListGuard {
    storage: Vec<usize>,
    initialized: bool,
}

impl AttrListGuard {
    pub(crate) fn new(count: u32) -> Result<Self, WindowsSandboxError> {
        let mut byte_size: usize = 0;
        // SAFETY: a null list queries the required byte size for `count` attributes.
        unsafe {
            let _ = InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut byte_size);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || byte_size == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!("InitializeProcThreadAttributeList size query failed: {err}"),
            });
        }
        let words = byte_size.div_ceil(size_of::<usize>());
        let mut storage = vec![0usize; words];
        // SAFETY: `storage` is pointer-aligned and holds at least `byte_size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                storage.as_mut_ptr().cast::<c_void>(),
                count,
                0,
                &mut byte_size,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "InitializeProcThreadAttributeList failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(Self {
            storage,
            initialized: true,
        })
    }

    pub(crate) fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast::<c_void>()
    }
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `storage` was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.as_ptr());
            }
        }
    }
}

/// Move ownership of an open handle into a `std::fs::File`.
pub(crate) fn owned_handle_into_std_file(handle: OwnedHandle) -> File {
    // SAFETY: `into_raw` releases the only owner, so the `File` becomes the owner.
    unsafe { File::from_raw_handle(handle.into_raw() as RawHandle) }
}

/// Mark a handle inheritable or private.
pub(crate) fn set_inheritable(
    handle: &OwnedHandle,
    inheritable: bool,
) -> Result<(), WindowsSandboxError> {
    let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: `handle` is an open handle owned by the caller.
    if unsafe { SetHandleInformation(handle.as_raw(), HANDLE_FLAG_INHERIT, flags) } == 0 {
        return Err(WindowsSandboxError::Apply {
            reason: format!(
                "SetHandleInformation(inherit={inheritable}) failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

fn null_inherit_attrs() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 0,
    }
}

/// Create an anonymous pipe with both ends non-inheritable.
///
/// Returns `(read, write)`.
pub(crate) fn create_anonymous_pipe() -> Result<(OwnedHandle, OwnedHandle), WindowsSandboxError> {
    let mut read_raw: HANDLE = ptr::null_mut();
    let mut write_raw: HANDLE = ptr::null_mut();
    let sa = null_inherit_attrs();
    // SAFETY: `read_raw`, `write_raw` and `sa` are valid for the call.
    if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) } == 0 {
        return Err(WindowsSandboxError::Apply {
            reason: format!("CreatePipe failed: {}", io::Error::last_os_error()),
        });
    }
    let read_h = OwnedHandle::new(read_raw);
    let write_h = OwnedHandle::new(write_raw);
    match (read_h, write_h) {
        (Some(r), Some(w)) => Ok((r, w)),
        _ => Err(WindowsSandboxError::Apply {
            reason: "CreatePipe returned an invalid handle".to_string(),
        }),
    }
}

/// Which side of an [`AsyncPipe`] the parent process uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParentAccess {
    /// The parent reads and the child writes.
    Read,
    /// The parent writes and the child reads.
    Write,
}

/// A pipe whose parent end is overlapped and registered with tokio, and whose
/// child end is a plain synchronous handle.
///
/// Both ends start non-inheritable. Call [`set_inheritable`] on `child`
/// immediately before `CreateProcessW`.
pub(crate) struct AsyncPipe {
    pub(crate) parent: NamedPipeServer,
    pub(crate) child: OwnedHandle,
}

static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Create an [`AsyncPipe`]. Must run inside a tokio runtime context.
pub(crate) fn create_async_pipe(parent: ParentAccess) -> Result<AsyncPipe, WindowsSandboxError> {
    let mut rand = [0u8; 8];
    getrandom::getrandom(&mut rand).map_err(|e| WindowsSandboxError::Apply {
        reason: format!("getrandom for pipe name failed: {e}"),
    })?;
    let name = format!(
        r"\\.\pipe\axp-{}-{}-{:016x}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed),
        u64::from_le_bytes(rand)
    );
    let name_w: Vec<u16> = std::ffi::OsStr::new(&name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let (open_mode, client_access) = match parent {
        ParentAccess::Read => (PIPE_ACCESS_INBOUND, GENERIC_WRITE),
        ParentAccess::Write => (PIPE_ACCESS_OUTBOUND, GENERIC_READ),
    };
    let sa = null_inherit_attrs();
    // SAFETY: `name_w` is NUL-terminated and `sa` is valid for the call.
    let server_raw = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            open_mode | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    let server = OwnedHandle::new(server_raw).ok_or_else(|| WindowsSandboxError::Apply {
        reason: format!("CreateNamedPipeW failed: {}", io::Error::last_os_error()),
    })?;
    // SAFETY: `name_w` is NUL-terminated; the pipe has one instance, so only this
    // open can connect.
    let client_raw = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            client_access,
            0,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if client_raw == INVALID_HANDLE_VALUE || client_raw.is_null() {
        return Err(WindowsSandboxError::Apply {
            reason: format!(
                "opening the child end of `{name}` failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let child = OwnedHandle::new(client_raw).ok_or_else(|| WindowsSandboxError::Apply {
        reason: "child pipe end is invalid".to_string(),
    })?;
    let server_raw = server.into_raw();
    // SAFETY: `server_raw` is an overlapped named-pipe server handle that nothing
    // else owns. tokio takes ownership on success.
    let parent = match unsafe { NamedPipeServer::from_raw_handle(server_raw as RawHandle) } {
        Ok(p) => p,
        Err(e) => {
            // SAFETY: tokio did not take ownership, so close the handle here.
            unsafe {
                let _ = CloseHandle(server_raw);
            }
            return Err(WindowsSandboxError::Apply {
                reason: format!("registering pipe with the tokio runtime failed: {e}"),
            });
        }
    };
    Ok(AsyncPipe { parent, child })
}

/// Convert a path to the `\\?\` form. A bare drive becomes `\\?\C:\`.
pub(crate) fn to_verbatim_path(path: &Path) -> Result<PathBuf, WindowsSandboxError> {
    let raw = path
        .to_str()
        .ok_or_else(|| WindowsSandboxError::InvalidPolicy {
            reason: format!("path is not valid UTF-8: {}", path.display()),
        })?;
    let normalized = raw.replace('/', "\\");
    let base = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
    let trimmed = base.trim_end_matches('\\');
    // A bare drive (`C:`) under `\\?\` opens the raw volume device instead of the
    // root directory, so add the trailing separator.
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        Ok(PathBuf::from(format!(r"\\?\{trimmed}\")))
    } else {
        Ok(PathBuf::from(format!(r"\\?\{trimmed}")))
    }
}

/// Return `(volume_serial_number, file_id)` for `path` without following a
/// final reparse point.
pub fn file_object_id(path: &Path) -> io::Result<(u32, u64)> {
    let verbatim = to_verbatim_path(path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let wide: Vec<u16> = verbatim
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 `\\?\` path; `CreateFileW` with
    // `desired_access = 0` queries file metadata without requiring read/write
    // data access, and `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`
    // opens directories and reparse points without following links.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = OwnedHandle::new(raw)
        .ok_or_else(|| io::Error::other("CreateFileW returned invalid handle"))?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open file/directory handle and `info` is valid for write.
    let ok = unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let file_id = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    Ok((info.dwVolumeSerialNumber, file_id))
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::GetHandleInformation;

    use super::*;

    fn is_inheritable(handle: HANDLE) -> bool {
        let mut flags: u32 = 0;
        // SAFETY: `handle` is an open handle and `flags` is valid for the call.
        let ok = unsafe { GetHandleInformation(handle, &mut flags) };
        assert_ne!(ok, 0, "GetHandleInformation failed");
        flags & HANDLE_FLAG_INHERIT != 0
    }

    #[tokio::test]
    async fn async_pipe_ends_start_private() {
        for access in [ParentAccess::Read, ParentAccess::Write] {
            let pipe = create_async_pipe(access).expect("create pipe");
            assert!(!is_inheritable(pipe.parent.as_raw_handle() as HANDLE));
            assert!(!is_inheritable(pipe.child.as_raw()));
            set_inheritable(&pipe.child, true).expect("mark inheritable");
            assert!(is_inheritable(pipe.child.as_raw()));
            set_inheritable(&pipe.child, false).expect("mark private");
            assert!(!is_inheritable(pipe.child.as_raw()));
        }
    }

    #[test]
    fn anonymous_pipe_ends_start_private() {
        let (read, write) = create_anonymous_pipe().expect("create pipe");
        assert!(!is_inheritable(read.as_raw()));
        assert!(!is_inheritable(write.as_raw()));
    }

    #[test]
    fn verbatim_path_adds_prefix_and_fixes_bare_drive() {
        let v = |s: &str| to_verbatim_path(Path::new(s)).expect("verbatim");
        assert_eq!(v(r"C:\work\dir\"), PathBuf::from(r"\\?\C:\work\dir"));
        assert_eq!(v("C:/work"), PathBuf::from(r"\\?\C:\work"));
        assert_eq!(v("C:"), PathBuf::from(r"\\?\C:\"));
        assert_eq!(v(r"\\?\C:\work"), PathBuf::from(r"\\?\C:\work"));
    }
}
