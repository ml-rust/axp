//! Dynamic `computecore.dll` FFI loader and safe Rust wrapper around Windows
//! Host Compute Service (HCS) operations (RFC 0008 §§2, 5, 9, 14).
//!
//! All `unsafe` HCS FFI code is confined to this module.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;
use std::ptr;
use std::sync::{Arc, LazyLock, Mutex};

use axp_core::{Error, Result};
use serde::Deserialize;
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_BUSY, ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, HLOCAL, HMODULE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING};
use windows_sys::core::{PCWSTR, PWSTR};

use crate::config::{format_guid, parse_guid};

pub type HcsOperation = *mut c_void;
pub type HcsSystem = *mut c_void;
pub type HResult = i32;

const S_OK: HResult = 0;
const E_PENDING_HR: HResult = 0x8000_000Au32 as i32;
const HRESULT_ERROR_IO_PENDING: HResult = 0x8007_03E5u32 as i32;
const DEFAULT_HCS_OP_TIMEOUT_MS: u32 = 30_000;

const HCS_EVENT_SYSTEM_EXITED: i32 = 0x0000_0001;
const HCS_EVENT_SYSTEM_CRASH_INITIATED: i32 = 0x0000_0002;
const HCS_EVENT_SERVICE_DISCONNECT: i32 = 0x0200_0000;

#[repr(C)]
pub struct HcsEvent {
    pub event_type: i32,
    pub event_data: PCWSTR,
    pub operation: HcsOperation,
}

type HcsEventCallback = unsafe extern "system" fn(event: *const HcsEvent, context: *mut c_void);

type FnHcsCreateOperation =
    unsafe extern "system" fn(context: *const c_void, callback: *const c_void) -> HcsOperation;
type FnHcsCloseOperation = unsafe extern "system" fn(operation: HcsOperation);
type FnHcsWaitForOperationResult = unsafe extern "system" fn(
    operation: HcsOperation,
    timeout_ms: u32,
    result_document: *mut PWSTR,
) -> HResult;
type FnHcsCreateComputeSystem = unsafe extern "system" fn(
    id: PCWSTR,
    configuration: PCWSTR,
    operation: HcsOperation,
    security_descriptor: *const c_void,
    compute_system: *mut HcsSystem,
) -> HResult;
type FnHcsOpenComputeSystem = unsafe extern "system" fn(
    id: PCWSTR,
    requested_access: u32,
    compute_system: *mut HcsSystem,
) -> HResult;
type FnHcsCloseComputeSystem = unsafe extern "system" fn(compute_system: HcsSystem);
type FnHcsStartComputeSystem = unsafe extern "system" fn(
    compute_system: HcsSystem,
    operation: HcsOperation,
    options: PCWSTR,
) -> HResult;
type FnHcsTerminateComputeSystem = unsafe extern "system" fn(
    compute_system: HcsSystem,
    operation: HcsOperation,
    options: PCWSTR,
) -> HResult;
type FnHcsGetComputeSystemProperties = unsafe extern "system" fn(
    compute_system: HcsSystem,
    operation: HcsOperation,
    property_query: PCWSTR,
) -> HResult;
type FnHcsEnumerateComputeSystems =
    unsafe extern "system" fn(query: PCWSTR, operation: HcsOperation) -> HResult;
type FnHcsSetComputeSystemCallback = unsafe extern "system" fn(
    compute_system: HcsSystem,
    callback_options: u32,
    context: *const c_void,
    callback: Option<HcsEventCallback>,
) -> HResult;
type FnHcsGrantVmAccess = unsafe extern "system" fn(vm_id: PCWSTR, file_path: PCWSTR) -> HResult;
type FnHcsRevokeVmAccess = unsafe extern "system" fn(vm_id: PCWSTR, file_path: PCWSTR) -> HResult;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(lp_lib_file_name: PCWSTR) -> HMODULE;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *const c_void;
}

/// Dynamically resolved `computecore.dll` entry points.
pub struct HcsApi {
    _module: HMODULE,
    create_operation: FnHcsCreateOperation,
    close_operation: FnHcsCloseOperation,
    wait_for_operation_result: FnHcsWaitForOperationResult,
    create_compute_system: FnHcsCreateComputeSystem,
    open_compute_system: FnHcsOpenComputeSystem,
    close_compute_system: FnHcsCloseComputeSystem,
    start_compute_system: FnHcsStartComputeSystem,
    terminate_compute_system: FnHcsTerminateComputeSystem,
    get_compute_system_properties: FnHcsGetComputeSystemProperties,
    enumerate_compute_systems: FnHcsEnumerateComputeSystems,
    set_compute_system_callback: FnHcsSetComputeSystemCallback,
    grant_vm_access: FnHcsGrantVmAccess,
    revoke_vm_access: FnHcsRevokeVmAccess,
}

// SAFETY: `computecore.dll` stays loaded for process lifetime in `OnceLock` and all
// resolved function pointers are thread-safe Win32 HCS API entry points.
unsafe impl Send for HcsApi {}
unsafe impl Sync for HcsApi {}

static HCS_API: LazyLock<std::result::Result<HcsApi, String>> =
    LazyLock::new(HcsApi::load_uncached);

impl HcsApi {
    /// Load `computecore.dll` once and resolve all required HCS exports.
    pub fn load() -> Result<&'static Self> {
        match &*HCS_API {
            Ok(api) => Ok(api),
            Err(reason) => Err(Error::EnvironmentBackendUnavailable {
                reason: reason.clone(),
                cause: None,
            }),
        }
    }

    fn load_uncached() -> std::result::Result<Self, String> {
        let dll_w = to_wide_nul("computecore.dll");
        // SAFETY: `dll_w` is NUL-terminated UTF-16; `LoadLibraryW` loads `computecore.dll`.
        let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if module.is_null() {
            let err = io::Error::last_os_error();
            return Err(format!(
                "failed to load computecore.dll ({err}): enable Windows Virtual Machine Platform on Windows 11 22H2+ or Windows Server 2022"
            ));
        }

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let cname = concat!($name, "\0");
                // SAFETY: `module` is a loaded HMODULE and `cname` is NUL-terminated ASCII.
                let ptr = unsafe { GetProcAddress(module, cname.as_ptr()) };
                if ptr.is_null() {
                    return Err(format!(
                        "computecore.dll missing required export `{}`",
                        $name
                    ));
                }
                // SAFETY: `ptr` matches the exact `computecore.h` signature `$ty`.
                unsafe { std::mem::transmute::<*const c_void, $ty>(ptr) }
            }};
        }

        Ok(Self {
            _module: module,
            create_operation: load_sym!("HcsCreateOperation", FnHcsCreateOperation),
            close_operation: load_sym!("HcsCloseOperation", FnHcsCloseOperation),
            wait_for_operation_result: load_sym!(
                "HcsWaitForOperationResult",
                FnHcsWaitForOperationResult
            ),
            create_compute_system: load_sym!("HcsCreateComputeSystem", FnHcsCreateComputeSystem),
            open_compute_system: load_sym!("HcsOpenComputeSystem", FnHcsOpenComputeSystem),
            close_compute_system: load_sym!("HcsCloseComputeSystem", FnHcsCloseComputeSystem),
            start_compute_system: load_sym!("HcsStartComputeSystem", FnHcsStartComputeSystem),
            terminate_compute_system: load_sym!(
                "HcsTerminateComputeSystem",
                FnHcsTerminateComputeSystem
            ),
            get_compute_system_properties: load_sym!(
                "HcsGetComputeSystemProperties",
                FnHcsGetComputeSystemProperties
            ),
            enumerate_compute_systems: load_sym!(
                "HcsEnumerateComputeSystems",
                FnHcsEnumerateComputeSystems
            ),
            set_compute_system_callback: load_sym!(
                "HcsSetComputeSystemCallback",
                FnHcsSetComputeSystemCallback
            ),
            grant_vm_access: load_sym!("HcsGrantVmAccess", FnHcsGrantVmAccess),
            revoke_vm_access: load_sym!("HcsRevokeVmAccess", FnHcsRevokeVmAccess),
        })
    }

    fn run_operation<F>(&self, timeout_ms: u32, op_name: &str, f: F) -> Result<Option<String>>
    where
        F: FnOnce(HcsOperation) -> HResult,
    {
        // SAFETY: creating an HCS operation handle with no callback.
        let op = unsafe { (self.create_operation)(ptr::null(), ptr::null()) };
        if op.is_null() {
            return Err(Error::ExecutionFailed {
                reason: format!("HcsCreateOperation failed for `{op_name}`"),
            });
        }
        struct OpGuard<'a> {
            api: &'a HcsApi,
            op: HcsOperation,
        }
        impl Drop for OpGuard<'_> {
            fn drop(&mut self) {
                // SAFETY: `self.op` is a valid non-null HCS operation handle owned here.
                unsafe { (self.api.close_operation)(self.op) };
            }
        }
        let _guard = OpGuard { api: self, op };

        let init_hr = f(op);
        if init_hr < 0 && init_hr != E_PENDING_HR && init_hr != HRESULT_ERROR_IO_PENDING {
            return Err(Error::ExecutionFailed {
                reason: format!("{op_name} failed immediately: HRESULT 0x{init_hr:08x}"),
            });
        }

        let mut raw_doc: PWSTR = ptr::null_mut();
        // SAFETY: `op` is valid and `raw_doc` receives an optional `LocalAlloc`-allocated UTF-16 string.
        let wait_hr = unsafe { (self.wait_for_operation_result)(op, timeout_ms, &raw mut raw_doc) };
        let doc = take_local_pwstr(raw_doc);

        if wait_hr != S_OK && wait_hr < 0 {
            return Err(Error::ExecutionFailed {
                reason: match doc {
                    Some(d) if !d.trim().is_empty() => {
                        format!("{op_name} failed (HRESULT 0x{wait_hr:08x}): {d}")
                    }
                    _ => format!("{op_name} failed (HRESULT 0x{wait_hr:08x})"),
                },
            });
        }

        Ok(doc)
    }

    /// Grant VM worker access (`HcsGrantVmAccess`) for `vm_id` to `file_path`.
    pub fn grant_vm_access(&self, vm_id: &str, file_path: &Path) -> Result<()> {
        let id_w = to_wide_nul(vm_id);
        let path_w = path_to_wide_nul(file_path);
        // SAFETY: `id_w` and `path_w` are NUL-terminated UTF-16 strings.
        let hr = unsafe { (self.grant_vm_access)(id_w.as_ptr(), path_w.as_ptr()) };
        if hr < 0 {
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "HcsGrantVmAccess(`{vm_id}`, `{}`) failed: HRESULT 0x{hr:08x}",
                    file_path.display()
                ),
            });
        }
        Ok(())
    }

    /// Revoke VM worker access (`HcsRevokeVmAccess`) for `vm_id` from `file_path`.
    pub fn revoke_vm_access(&self, vm_id: &str, file_path: &Path) -> Result<()> {
        let id_w = to_wide_nul(vm_id);
        let path_w = path_to_wide_nul(file_path);
        // SAFETY: `id_w` and `path_w` are NUL-terminated UTF-16 strings.
        let hr = unsafe { (self.revoke_vm_access)(id_w.as_ptr(), path_w.as_ptr()) };
        if hr < 0 {
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "HcsRevokeVmAccess(`{vm_id}`, `{}`) failed: HRESULT 0x{hr:08x}",
                    file_path.display()
                ),
            });
        }
        Ok(())
    }

    /// Enumerate HCS compute systems matching `query_json` (`None` lists all).
    pub fn enumerate(&self, query_json: Option<&str>) -> Result<Vec<HcsSystemSummary>> {
        let query_w = query_json.map(to_wide_nul);
        let doc = self.run_operation(
            DEFAULT_HCS_OP_TIMEOUT_MS,
            "HcsEnumerateComputeSystems",
            |op| {
                let q_ptr = query_w.as_ref().map_or(ptr::null(), |w| w.as_ptr());
                // SAFETY: `q_ptr` is either null or NUL-terminated UTF-16; `op` is valid.
                unsafe { (self.enumerate_compute_systems)(q_ptr, op) }
            },
        )?;

        let Some(raw) = doc else {
            return Ok(Vec::new());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }
        serde_json::from_str::<Vec<HcsSystemSummary>>(trimmed).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to parse HcsEnumerateComputeSystems JSON: {e}"),
        })
    }
}

/// Summary entry returned by `HcsEnumerateComputeSystems`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsSystemSummary {
    pub id: String,
    #[serde(default)]
    pub system_type: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub runtime_id: Option<String>,
}

struct ExitCallbackState {
    on_exit: Arc<dyn Fn(String) + Send + Sync>,
}

unsafe extern "system" fn hcs_event_trampoline(event: *const HcsEvent, context: *mut c_void) {
    if event.is_null() || context.is_null() {
        return;
    }
    // SAFETY: `event` is provided by HCS during callback and `context` points to
    // an `ExitCallbackState` owned via `Arc::into_raw` until unregistered in `Drop`.
    let (ev_type, ev_data_ptr) = unsafe { ((*event).event_type, (*event).event_data) };
    let msg = match ev_type {
        HCS_EVENT_SYSTEM_EXITED => Some("HCS compute system exited"),
        HCS_EVENT_SYSTEM_CRASH_INITIATED => Some("HCS compute system crash initiated"),
        HCS_EVENT_SERVICE_DISCONNECT => Some("HCS service disconnected"),
        _ => None,
    };
    if let Some(prefix) = msg {
        let detail = read_pwstr_opt(ev_data_ptr).unwrap_or_default();
        let full = if detail.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}: {detail}")
        };
        // SAFETY: `context` remains alive until `HcsSetComputeSystemCallback(..., None)`
        // and `HcsCloseComputeSystem` finish in `Drop`.
        let state = unsafe { &*(context as *const ExitCallbackState) };
        (state.on_exit)(full);
    }
}

/// Safe RAII handle to an open HCS compute system.
pub struct HcsComputeSystem {
    api: &'static HcsApi,
    id: String,
    handle: HcsSystem,
    callback_ctx: Mutex<Option<*const ExitCallbackState>>,
}

// SAFETY: `HcsSystem` handles are thread-safe HCS kernel/service handles and
// `callback_ctx` is synchronized via `Mutex`.
unsafe impl Send for HcsComputeSystem {}
unsafe impl Sync for HcsComputeSystem {}

impl HcsComputeSystem {
    /// Create a new HCS compute system (`HcsCreateComputeSystem`).
    pub fn create(id: &str, config_json: &str) -> Result<Self> {
        let api = HcsApi::load()?;
        let id_w = to_wide_nul(id);
        let cfg_w = to_wide_nul(config_json);
        let mut handle: HcsSystem = ptr::null_mut();

        api.run_operation(DEFAULT_HCS_OP_TIMEOUT_MS, "HcsCreateComputeSystem", |op| {
            // SAFETY: `id_w` and `cfg_w` are NUL-terminated UTF-16; `op` and `&mut handle` are valid.
            unsafe {
                (api.create_compute_system)(
                    id_w.as_ptr(),
                    cfg_w.as_ptr(),
                    op,
                    ptr::null(),
                    &raw mut handle,
                )
            }
        })
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("environment_start_failed: {e}"),
        })?;

        if handle.is_null() {
            return Err(Error::ExecutionFailed {
                reason: "environment_start_failed: HcsCreateComputeSystem returned null handle"
                    .to_owned(),
            });
        }

        Ok(Self {
            api,
            id: id.to_owned(),
            handle,
            callback_ctx: Mutex::new(None),
        })
    }

    /// Open an existing HCS compute system (`HcsOpenComputeSystem`).
    pub fn open(id: &str) -> Result<Self> {
        let api = HcsApi::load()?;
        let id_w = to_wide_nul(id);
        let mut handle: HcsSystem = ptr::null_mut();
        // SAFETY: `id_w` is NUL-terminated UTF-16 and `&mut handle` is writable.
        let hr = unsafe { (api.open_compute_system)(id_w.as_ptr(), GENERIC_ALL, &raw mut handle) };
        if hr < 0 || handle.is_null() {
            return Err(Error::ExecutionFailed {
                reason: format!("HcsOpenComputeSystem(`{id}`) failed: HRESULT 0x{hr:08x}"),
            });
        }
        Ok(Self {
            api,
            id: id.to_owned(),
            handle,
            callback_ctx: Mutex::new(None),
        })
    }

    /// Return the compute system identifier passed at creation.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Query `HcsGetComputeSystemProperties` and extract the VM's `RuntimeId` GUID bytes.
    pub fn runtime_id(&self) -> Result<[u8; 16]> {
        let query_w = to_wide_nul("{}");
        let doc = self
            .api
            .run_operation(
                DEFAULT_HCS_OP_TIMEOUT_MS,
                "HcsGetComputeSystemProperties",
                |op| {
                    // SAFETY: `self.handle`, `op`, and `query_w` are valid.
                    unsafe {
                        (self.api.get_compute_system_properties)(
                            self.handle,
                            op,
                            query_w.as_ptr(),
                        )
                    }
                },
            )
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("environment_start_failed: {e}"),
            })?
            .ok_or_else(|| Error::ExecutionFailed {
                reason: "environment_start_failed: HcsGetComputeSystemProperties returned empty document".to_owned(),
            })?;

        let parsed: serde_json::Value =
            serde_json::from_str(&doc).map_err(|e| Error::ExecutionFailed {
                reason: format!("environment_start_failed: invalid HCS properties JSON: {e}"),
            })?;

        let rid_str = parsed
            .get("RuntimeId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::ExecutionFailed {
                reason: "environment_start_failed: HCS properties missing RuntimeId".to_owned(),
            })?;

        parse_guid(rid_str).ok_or_else(|| Error::ExecutionFailed {
            reason: format!("environment_start_failed: invalid HCS RuntimeId GUID `{rid_str}`"),
        })
    }

    /// Return the canonical string form of `runtime_id` (lowercase hyphenated GUID).
    pub fn runtime_id_string(&self) -> Result<String> {
        Ok(format_guid(&self.runtime_id()?))
    }

    /// Register a callback invoked immediately if the compute system exits or disconnects.
    pub fn set_exit_callback(&self, on_exit: Arc<dyn Fn(String) + Send + Sync>) -> Result<()> {
        let new_state = Arc::new(ExitCallbackState { on_exit });
        let raw_ptr = Arc::into_raw(new_state);

        // SAFETY: `self.handle` is valid and `raw_ptr` remains valid until unregistered in `Drop`.
        let hr = unsafe {
            (self.api.set_compute_system_callback)(
                self.handle,
                0,
                raw_ptr.cast::<c_void>(),
                Some(hcs_event_trampoline),
            )
        };
        if hr < 0 {
            // SAFETY: callback registration failed, so reclaim `raw_ptr`.
            unsafe {
                drop(Arc::from_raw(raw_ptr));
            }
            return Err(Error::ExecutionFailed {
                reason: format!("HcsSetComputeSystemCallback failed: HRESULT 0x{hr:08x}"),
            });
        }

        let prev = self
            .callback_ctx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(raw_ptr);
        if let Some(old_ptr) = prev {
            // SAFETY: `old_ptr` was replaced after `HcsSetComputeSystemCallback` succeeded.
            unsafe {
                drop(Arc::from_raw(old_ptr));
            }
        }
        Ok(())
    }

    /// Start the compute system (`HcsStartComputeSystem`).
    pub fn start(&self) -> Result<()> {
        self.api
            .run_operation(DEFAULT_HCS_OP_TIMEOUT_MS, "HcsStartComputeSystem", |op| {
                // SAFETY: `self.handle` and `op` are valid.
                unsafe { (self.api.start_compute_system)(self.handle, op, ptr::null()) }
            })
            .map(|_| ())
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("environment_start_failed: {e}"),
            })
    }

    /// Terminate the compute system (`HcsTerminateComputeSystem`).
    pub fn terminate(&self) -> Result<()> {
        self.api
            .run_operation(
                DEFAULT_HCS_OP_TIMEOUT_MS,
                "HcsTerminateComputeSystem",
                |op| {
                    // SAFETY: `self.handle` and `op` are valid.
                    unsafe { (self.api.terminate_compute_system)(self.handle, op, ptr::null()) }
                },
            )
            .map(|_| ())
    }
}

impl Drop for HcsComputeSystem {
    fn drop(&mut self) {
        let ctx_opt = self
            .callback_ctx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if ctx_opt.is_some() {
            // SAFETY: unregister callback before closing the handle.
            unsafe {
                let _ = (self.api.set_compute_system_callback)(self.handle, 0, ptr::null(), None);
            }
        }
        // SAFETY: `self.handle` is a valid HCS_SYSTEM handle owned exclusively here.
        // Because `ShouldTerminateOnLastHandleClosed: true`, closing terminates the VM.
        unsafe {
            (self.api.close_compute_system)(self.handle);
        }
        if let Some(ptr) = ctx_opt {
            // SAFETY: `HcsCloseComputeSystem` has returned and callbacks are unregistered.
            unsafe {
                drop(Arc::from_raw(ptr));
            }
        }
    }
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

fn read_pwstr_opt(ptr: PCWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a NUL-terminated UTF-16 string supplied by HCS.
    let len = unsafe {
        let mut n = 0usize;
        while *ptr.add(n) != 0 {
            n += 1;
        }
        n
    };
    // SAFETY: `ptr` is valid for `len` `u16` values.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
}

fn take_local_pwstr(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = read_pwstr_opt(ptr as PCWSTR);
    // SAFETY: `ptr` was allocated by `HcsWaitForOperationResult` via `LocalAlloc`.
    unsafe {
        let _ = LocalFree(ptr as HLOCAL);
    }
    let _ = ERROR_SUCCESS;
    s
}

/// Open the single-instance COM1 named pipe created by `HcsCreateComputeSystem`
/// immediately before granting or starting the compute system (RFC 0008 §5).
///
/// Fails with `environment_start_failed` if another client holds the pipe (`ERROR_PIPE_BUSY`).
pub fn open_com1_pipe_reader(pipe_name: &str) -> Result<NamedPipeClient> {
    let pipe_w = to_wide_nul(pipe_name);
    // SAFETY: `pipe_w` is NUL-terminated UTF-16; `FILE_FLAG_OVERLAPPED` matches tokio's
    // `NamedPipeClient` I/O model, and `share_mode = 0` opens exclusively as the sole client.
    let raw = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            GENERIC_READ,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = io::Error::last_os_error();
        let detail = if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
            format!("console pipe `{pipe_name}` already held by another client (ERROR_PIPE_BUSY)")
        } else {
            format!("failed to open console pipe `{pipe_name}`: {err}")
        };
        return Err(Error::ExecutionFailed {
            reason: format!("environment_start_failed: {detail}"),
        });
    }

    // SAFETY: `raw` is a newly opened overlapped pipe client handle owned exclusively here.
    unsafe { NamedPipeClient::from_raw_handle(raw as RawHandle) }.map_err(|e| {
        // SAFETY: `NamedPipeClient::from_raw_handle` failed to take ownership; close `raw`.
        unsafe {
            let _ = CloseHandle(raw);
        }
        Error::ExecutionFailed {
            reason: format!(
                "environment_start_failed: failed to register console pipe `{pipe_name}` with tokio: {e}"
            ),
        }
    })
}
