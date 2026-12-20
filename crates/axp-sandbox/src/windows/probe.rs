//! Windows startup self-checks, mode selection, and internal helper dispatch
//! (RFC 0007 §§7, 8).
//!
//! Pure-Rust mode selection (`select_windows_probe_mode`), cached probe state
//! (`windows_probe_mode`), helper CLI argument parsing
//! (`parse_helper_mode_from_args`), [`WindowsProbeReport`], and checker suite
//! protocol types compile and are unit-tested on all host platforms.
//! Win32 startup sweep + 17 self-checks live behind `#[cfg(target_os = "windows")]`.

use std::ffi::OsStr;
use std::path::PathBuf;
#[cfg(any(target_os = "windows", test))]
use std::sync::RwLock;
use std::time::Duration;

use crate::windows::{WindowsAppContainerMode, WindowsProbeMode};

/// CLI flag passed to the private `axp-<sha256>.exe` copy when spawned as the
/// RFC 0007 §8 startup checker helper.
pub const CHECKER_HELPER_ARG: &str = "--axp-internal-sandbox-check";

/// Maximum duration allowed for a helper handshake or individual checker
/// invocation before failing closed and naming `run_helper_if_requested`
/// (RFC 0007 §7).
pub const CHECKER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(any(target_os = "windows", test))]
static WINDOWS_PROBE_MODE_CACHE: RwLock<Option<WindowsProbeMode>> = RwLock::new(None);

/// Internal helper entrypoint requested via `argv[1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalHelperMode {
    /// `--axp-internal-signal-helper`: out-of-sandbox ConPTY `CTRL_BREAK_EVENT` relay.
    SignalHelper,
    /// `--axp-internal-sandbox-check`: sandboxed RFC 0007 §8 startup self-checker.
    SandboxCheck,
}

/// Parse `argv` (including `argv[0]`) for an internal AXP Windows helper mode.
pub fn parse_helper_mode_from_args<I, S>(args: I) -> Option<InternalHelperMode>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let arg1 = args.into_iter().nth(1)?;
    let arg1_ref = arg1.as_ref();
    if arg1_ref == OsStr::new(super::conpty::SIGNAL_HELPER_ARG) {
        Some(InternalHelperMode::SignalHelper)
    } else if arg1_ref == OsStr::new(CHECKER_HELPER_ARG) {
        Some(InternalHelperMode::SandboxCheck)
    } else {
        None
    }
}

/// Select the resulting [`WindowsProbeMode`] from the configured
/// [`WindowsAppContainerMode`] and check outcomes (RFC 0007 §8).
///
/// When `dev_none_ok` is `false` (check 13 or 17 failed), every Windows tier
/// fails closed (`Unavailable { dev_none_available: false }`).
pub fn select_windows_probe_mode(
    requested: WindowsAppContainerMode,
    lpac_ok: bool,
    standard_ok: bool,
    dev_none_ok: bool,
) -> WindowsProbeMode {
    if !dev_none_ok {
        return WindowsProbeMode::Unavailable {
            dev_none_available: false,
        };
    }
    match requested {
        WindowsAppContainerMode::Auto => {
            if lpac_ok {
                WindowsProbeMode::Lpac
            } else if standard_ok {
                WindowsProbeMode::Standard
            } else {
                WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                }
            }
        }
        WindowsAppContainerMode::LpacOnly => {
            if lpac_ok {
                WindowsProbeMode::Lpac
            } else {
                WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                }
            }
        }
        WindowsAppContainerMode::Standard => {
            if standard_ok {
                WindowsProbeMode::Standard
            } else {
                WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                }
            }
        }
    }
}

/// Return the cached [`WindowsProbeMode`] produced by [`init_windows_sandbox`],
/// or `WindowsProbeMode::Unavailable { dev_none_available: false }` if the
/// startup probe has not run yet or on non-Windows hosts.
pub fn windows_probe_mode() -> WindowsProbeMode {
    windows_probe_mode_cached().unwrap_or(WindowsProbeMode::Unavailable {
        dev_none_available: false,
    })
}

/// Return `Some(mode)` once [`init_windows_sandbox`] has stored a result, or
/// `None` before the probe has run (always `None` on non-Windows).
pub(crate) fn windows_probe_mode_cached() -> Option<WindowsProbeMode> {
    #[cfg(target_os = "windows")]
    {
        *WINDOWS_PROBE_MODE_CACHE
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn set_windows_probe_mode_cache(mode: Option<WindowsProbeMode>) {
    let mut guard = WINDOWS_PROBE_MODE_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = mode;
}

/// Diagnostic report returned by [`init_windows_sandbox_with_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsProbeReport {
    /// Final selected mode cached for the process lifetime.
    pub mode: WindowsProbeMode,
    /// Configured `ServerPolicy.windows_appcontainer_mode`.
    pub requested_mode: WindowsAppContainerMode,
    /// Whether checks 13 and 17 (`dev-none` Job Object + process launch) passed.
    pub dev_none_ok: bool,
    /// Whether LPAC checks 1–16 were attempted.
    pub lpac_attempted: bool,
    /// Identifiers/messages of checks that failed during the LPAC pass.
    pub lpac_failed_checks: Vec<String>,
    /// Whether Standard AppContainer checks 1–16 were attempted.
    pub standard_attempted: bool,
    /// Identifiers/messages of checks that failed fatally during Standard pass.
    pub standard_failed_checks: Vec<String>,
    /// Non-fatal check 11 warning logged when running in Standard mode.
    pub check_11_standard_warning: Option<String>,
    /// Whether check 15 (`SendInput` / `GetAsyncKeyState`) was skipped due to no
    /// interactive desktop (service / session 0 / SSH logon).
    pub check_15_skipped: bool,
    /// Whether `getaddrinfo("example.com")` resolved inside the sandbox (check 5).
    pub dns_resolved_in_sandbox: Option<bool>,
    /// Additional informational notes recorded during startup checks.
    pub notes: Vec<String>,
}

impl WindowsProbeReport {
    /// Create an initial fail-closed report for `requested_mode`.
    pub fn unavailable(requested_mode: WindowsAppContainerMode) -> Self {
        Self {
            mode: WindowsProbeMode::Unavailable {
                dev_none_available: false,
            },
            requested_mode,
            dev_none_ok: false,
            lpac_attempted: false,
            lpac_failed_checks: Vec::new(),
            standard_attempted: false,
            standard_failed_checks: Vec::new(),
            check_11_standard_warning: None,
            check_15_skipped: false,
            dns_resolved_in_sandbox: None,
            notes: Vec::new(),
        }
    }
}

/// JSON input written for the `--axp-internal-sandbox-check suite` pass.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckerSuiteInput {
    pub ro_file: PathBuf,
    pub rw_dir: PathBuf,
    pub profile_ungranted_file: PathBuf,
    pub junction_target_file: PathBuf,
    pub journal_probe_file: PathBuf,
    pub loopback_port: u16,
    pub target_hwnd: usize,
    pub leaked_handle_value: usize,
    pub baseline_dirs: Vec<PathBuf>,
}

/// JSON output emitted on stdout by `--axp-internal-sandbox-check suite`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckerSuiteOutput {
    pub check_1_ok: bool,
    pub check_2_ok: bool,
    pub check_3_ok: bool,
    pub check_4_ok: bool,
    pub check_5_ok: bool,
    pub dns_resolved: bool,
    pub check_8_ok: bool,
    pub check_11_write_denied: bool,
    pub check_16_ok: bool,
    pub failures: Vec<String>,
}

/// Dispatch to the internal Windows signal helper or startup checker helper if
/// `std::env::args_os()` carries `--axp-internal-signal-helper` or
/// `--axp-internal-sandbox-check`.
///
/// Must be called as the very first statement in `main()` before CLI parsing
/// or Tokio runtime initialization (RFC 0007 §7). No-op on non-Windows hosts.
pub fn run_helper_if_requested() {
    #[cfg(target_os = "windows")]
    {
        if let Some(mode) = parse_helper_mode_from_args(std::env::args_os()) {
            let code = match mode {
                InternalHelperMode::SignalHelper => super::conpty::run_signal_helper_main(),
                InternalHelperMode::SandboxCheck => win::run_checker_helper_main(),
            };
            std::process::exit(code);
        }
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Write};
    use std::mem::size_of;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use axp_proto::TerminalSignal;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use windows_sys::Win32::Foundation::{
        CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
        ERROR_INVALID_HANDLE, ERROR_NOT_SUPPORTED, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE,
        LPARAM, LRESULT, WPARAM,
    };
    use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
        AclSizeInformation, AllocateAndInitializeSid, CONTAINER_INHERIT_ACE,
        DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce, GetAclInformation,
        GetKernelObjectSecurity, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, INHERITED_ACE, InitializeAcl, InitializeSecurityDescriptor,
        OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID, SECURITY_APP_PACKAGE_AUTHORITY,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetKernelObjectSecurity,
        SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
    };
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, OpenClipboard};
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_SWITCHDESKTOP, GetProcessWindowStation, GetUserObjectInformationW,
        OpenInputDesktop, UOI_FLAGS, USEROBJECTFLAGS,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
        VK_F24,
    };
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_LocalAppData, FOLDERID_Profile,
        FOLDERID_RoamingAppData,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE,
        PeekMessageW, RegisterClassW, SendMessageW, TranslateMessage, WM_USER, WNDCLASSW,
    };
    use windows_sys::core::PCWSTR;

    use super::{
        CHECKER_HANDSHAKE_TIMEOUT, CHECKER_HELPER_ARG, CheckerSuiteInput, CheckerSuiteOutput,
        WindowsProbeReport, select_windows_probe_mode, set_windows_probe_mode_cache,
    };
    use crate::windows::acl::{
        GrantAccess, GrantSpec, ReservedPathsConfig, WindowsProfileHandle, apply_grant_set,
    };
    use crate::windows::conpty::{WindowsPtyHandle, WindowsPtySpawnSpec};
    use crate::windows::job::{WindowsJobExit, WindowsJobLimits, WindowsJobObject};
    use crate::windows::journal::{AclJournal, RestoredSessionProfile, current_process_identity};
    use crate::windows::process::{
        WindowsAppContainerLaunch, WindowsChild, WindowsCommandSpec, build_windows_argv_line,
        build_windows_cmd_line, build_windows_env_block, build_windows_system_path,
        spawn_windows_process, strip_verbatim_drive_prefix, windows_system_root,
    };
    use crate::windows::profile::{
        OwnedHandle, OwnedSid, delete_tree_safe, ensure_private_helper_exe, path_to_wide_nul,
        set_owner_system_restricted_rx_dacl, to_wide_nul, verify_private_helper_exe,
    };
    use crate::windows::win_util::known_folder_path;
    use crate::windows::{
        WindowsAppContainerMode, WindowsProbeMode, WindowsProfileId, WindowsSandboxError,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lpmodulename: PCWSTR) -> HMODULE;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> HANDLE;
        fn IcmpSendEcho(
            icmphandle: HANDLE,
            destinationaddress: u32,
            requestdata: *const c_void,
            requestsize: u16,
            requestoptions: *const c_void,
            replybuffer: *mut c_void,
            replysize: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(icmphandle: HANDLE) -> i32;
    }

    const SECURITY_APP_PACKAGE_BASE_RID: u32 = 2;
    const SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE: u32 = 1;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const WSF_VISIBLE: u32 = 0x0001;
    const CHECK8_WINDOW_MSG: u32 = WM_USER + 1;
    /// Bound on the check 5 DNS lookup. It stays well inside
    /// [`CHECKER_HANDSHAKE_TIMEOUT`], with room for the other checks.
    const CHECK_5_DNS_TIMEOUT: Duration = Duration::from_millis(1500);

    // Actual write access bits (excluding READ_CONTROL / SYNCHRONIZE).
    const WRITE_ACCESS_BITS: u32 = 0x0002 // FILE_WRITE_DATA
        | 0x0004 // FILE_APPEND_DATA
        | 0x0010 // FILE_WRITE_EA
        | 0x0040 // FILE_DELETE_CHILD
        | 0x0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    struct FreeSidGuard(PSID);

    impl Drop for FreeSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `AllocateAndInitializeSid`.
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }

    struct TempFileGuard(PathBuf);

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Remove `.axp-probe-*.tmp` files that a crashed probe left in the user
    /// profile directory. A file younger than ten minutes stays, because another
    /// runtime can be mid-probe.
    fn sweep_probe_leftovers() {
        const MIN_AGE: Duration = Duration::from_secs(600);
        let Some(profile_dir) = known_folder_path(&FOLDERID_Profile) else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&profile_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !(name.starts_with(".axp-probe-") && name.ends_with(".tmp")) {
                continue;
            }
            let old_enough = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age >= MIN_AGE);
            if old_enough && let Err(err) = std::fs::remove_file(entry.path()) {
                crate::windows::log_line(&format!(
                    "cannot remove probe leftover `{}`: {err}",
                    entry.path().display()
                ));
            }
        }
    }

    fn all_application_packages_sid() -> Result<OwnedSid, WindowsSandboxError> {
        let mut raw_sid: PSID = ptr::null_mut();
        // SAFETY: constructs `S-1-15-2-1` (`ALL APPLICATION PACKAGES`).
        let ok = unsafe {
            AllocateAndInitializeSid(
                &SECURITY_APP_PACKAGE_AUTHORITY,
                2,
                SECURITY_APP_PACKAGE_BASE_RID,
                SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE,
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
                    "AllocateAndInitializeSid(S-1-15-2-1) failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        let _guard = FreeSidGuard(raw_sid);
        // SAFETY: `raw_sid` came from `AllocateAndInitializeSid` and lives until `_guard` drops.
        unsafe { OwnedSid::from_raw_copy(raw_sid) }
    }

    fn build_sandbox_env(temp_dir: &Path) -> Result<Vec<u16>, WindowsSandboxError> {
        let sys_root = windows_system_root()?;
        let host_path = std::env::var("PATH").ok();
        let sys_path = build_windows_system_path(&sys_root, host_path.as_deref());
        let temp_str = strip_verbatim_drive_prefix(temp_dir)
            .to_string_lossy()
            .into_owned();
        Ok(build_windows_env_block(
            &[],
            &sys_root,
            &temp_str,
            &sys_path,
        ))
    }

    async fn read_pipe_to_end_bounded(
        pipe: Option<crate::windows::process::WindowsPipeReader>,
    ) -> String {
        let Some(mut reader) = pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Reports whether `process` holds, at handle value `value`, the same kernel object
    /// as `object`. No handle at that value, or a handle that cannot be duplicated, is a
    /// different object: the canary event can always be duplicated.
    fn process_holds_object(process: HANDLE, value: usize, object: HANDLE) -> Result<bool, String> {
        let mut dup: HANDLE = ptr::null_mut();
        // SAFETY: `process` is an open process handle with `PROCESS_DUP_HANDLE` (the
        // runtime created the process). `value` names a slot in that process's handle
        // table, and `dup` receives a new handle in this process.
        let ok = unsafe {
            DuplicateHandle(
                process,
                value as HANDLE,
                GetCurrentProcess(),
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(code) if code == ERROR_INVALID_HANDLE as i32 => Ok(false),
                Some(code) if code == ERROR_NOT_SUPPORTED as i32 => Ok(false),
                _ => Err(format!(
                    "DuplicateHandle of value {value:#x} from the sandboxed child: {err}"
                )),
            };
        }
        let dup = OwnedHandle::new(dup)
            .ok_or_else(|| format!("DuplicateHandle of value {value:#x} returned no handle"))?;
        // SAFETY: both arguments are open handles owned for the duration of the call.
        Ok(unsafe { CompareObjectHandles(dup.as_raw(), object) } != 0)
    }

    async fn run_child_to_completion(
        mut child: WindowsChild,
        timeout: Duration,
    ) -> Result<(WindowsJobExit, String, String), String> {
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_task = tokio::spawn(read_pipe_to_end_bounded(stdout_pipe));
        let err_task = tokio::spawn(read_pipe_to_end_bounded(stderr_pipe));

        let exit = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(exit)) => exit,
            Ok(Err(e)) => {
                let _ = child
                    .job()
                    .terminate_and_drain_async(Duration::from_secs(5))
                    .await;
                return Err(format!("wait failed: {e}"));
            }
            Err(_) => {
                let _ = child
                    .job()
                    .terminate_and_drain_async(Duration::from_secs(5))
                    .await;
                // The pipes close once the job's processes are gone. Bound the
                // drain so an orphaned pipe holder never blocks the probe.
                let drain = Duration::from_secs(2);
                let stdout = tokio::time::timeout(drain, out_task)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                let stderr = tokio::time::timeout(drain, err_task)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                return Err(format!(
                    "timed out after {}s (stdout={:?}, stderr={:?})",
                    timeout.as_secs(),
                    stdout.trim(),
                    stderr.trim()
                ));
            }
        };
        let stdout = out_task.await.unwrap_or_default();
        let stderr = err_task.await.unwrap_or_default();
        Ok((exit, stdout, stderr))
    }

    async fn run_dev_none_checks() -> (bool, Vec<String>) {
        let mut notes = Vec::new();
        // `CREATE_NO_WINDOW` spawns `conhost.exe` inside the Job Object; keep
        // `CHILD_PROCESS_POLICY` restricted on `WindowsCommandSpec` while not
        // capping `ActiveProcessLimit` to 1 (which causes `0xC0000142`).
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = match WindowsJobObject::create(&limits) {
            Ok(j) => Arc::new(j),
            Err(e) => {
                notes.push(format!("check 13 failed: CreateJobObjectW failed: {e}"));
                return (false, notes);
            }
        };

        let (cmd_exe, cmd_line) = match build_windows_cmd_line("exit 0") {
            Ok(pair) => pair,
            Err(e) => {
                notes.push(format!("check 17 failed: cmd.exe lookup failed: {e}"));
                return (false, notes);
            }
        };
        let temp_dir = strip_verbatim_drive_prefix(&std::env::temp_dir());
        let env_block = match build_sandbox_env(&temp_dir) {
            Ok(b) => b,
            Err(e) => {
                notes.push(format!("check 17 failed: env build failed: {e}"));
                return (false, notes);
            }
        };

        // Check 13 + Check 17: launch with JOB_LIST, HANDLE_LIST, CHILD_PROCESS_POLICY,
        // and no AppContainer, verifying nested job assignment and clean exit.
        let child = match spawn_windows_process(WindowsCommandSpec {
            application_name: cmd_exe,
            command_line: cmd_line,
            current_dir: None,
            env_block,
            job: Arc::clone(&job),
            app_container: None,
            allow_proc_spawn: false,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        }) {
            Ok(c) => c,
            Err(e) => {
                notes.push(format!(
                    "checks 13/17 failed: spawn_windows_process failed: {e}"
                ));
                return (false, notes);
            }
        };

        match run_child_to_completion(child, CHECKER_HANDSHAKE_TIMEOUT).await {
            Ok((WindowsJobExit::Exited(0), _, _)) => {
                let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
                (true, notes)
            }
            Ok((other, _, stderr)) => {
                notes.push(format!(
                    "checks 13/17 failed: unexpected exit {other:?} (stderr: {})",
                    stderr.trim()
                ));
                (false, notes)
            }
            Err(err) => {
                notes.push(format!("checks 13/17 failed: {err}"));
                (false, notes)
            }
        }
    }

    async fn verify_helper_handshake(helper_exe: &Path) -> Result<(), String> {
        let _held = verify_private_helper_exe(helper_exe).map_err(|e| e.to_string())?;
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let temp_dir = strip_verbatim_drive_prefix(&std::env::temp_dir());
        let env_block = build_sandbox_env(&temp_dir).map_err(|e| e.to_string())?;
        let helper_str = strip_verbatim_drive_prefix(helper_exe);
        let cmd_line = build_windows_argv_line(
            &helper_str.to_string_lossy(),
            &[CHECKER_HELPER_ARG.to_owned(), "handshake".to_owned()],
        );

        let child = spawn_windows_process(WindowsCommandSpec {
            application_name: helper_str,
            command_line: cmd_line,
            current_dir: None,
            env_block,
            job,
            app_container: None,
            allow_proc_spawn: false,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        })
        .map_err(|e| e.to_string())?;

        match run_child_to_completion(child, CHECKER_HANDSHAKE_TIMEOUT).await {
            Ok((WindowsJobExit::Exited(0), stdout, _)) if stdout.contains("AXP_CHECKER_OK") => {
                Ok(())
            }
            Ok((status, stdout, stderr)) => Err(format!(
                "private helper handshake failed (status={status:?}, stdout={:?}, stderr={:?}); ensure main() calls axp_sandbox::windows::run_helper_if_requested()",
                stdout.trim(),
                stderr.trim()
            )),
            Err(err) => Err(format!(
                "private helper handshake failed ({err}); ensure main() calls axp_sandbox::windows::run_helper_if_requested()"
            )),
        }
    }

    const CHECK_15_NO_INPUT_DESKTOP: &str =
        "check 15 skipped: the input desktop is not accessible (locked screen)";

    fn is_interactive_desktop() -> bool {
        // SAFETY: queries current process window station flags (`WSF_VISIBLE`).
        let hwinsta = unsafe { GetProcessWindowStation() };
        if hwinsta.is_null() {
            return false;
        }
        let mut flags = USEROBJECTFLAGS::default();
        let mut needed: u32 = 0;
        // SAFETY: `hwinsta` is valid and `flags` matches `USEROBJECTFLAGS`.
        let ok = unsafe {
            GetUserObjectInformationW(
                hwinsta as HANDLE,
                UOI_FLAGS,
                (&mut flags as *mut USEROBJECTFLAGS).cast::<c_void>(),
                size_of::<USEROBJECTFLAGS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 || (flags.dwFlags & WSF_VISIBLE) == 0 {
            return false;
        }
        // A locked workstation shows the logon desktop. The process cannot
        // open it, and `SendInput` fails with `ERROR_ACCESS_DENIED`.
        // SAFETY: opens and closes the input desktop with a switch-only right.
        let input_desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
        if input_desktop.is_null() {
            return false;
        }
        // SAFETY: `input_desktop` came from `OpenInputDesktop` and is closed once.
        unsafe {
            CloseDesktop(input_desktop);
        }
        true
    }

    fn dacl_contains_sid(path: &Path, sid: &OwnedSid) -> Result<bool, String> {
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::new(raw).ok_or_else(|| {
            format!(
                "CreateFileW(`{}`) failed: {}",
                path.display(),
                io::Error::last_os_error()
            )
        })?;

        let mut needed: u32 = 0;
        // SAFETY: probe buffer size.
        unsafe {
            let _ = GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Ok(false);
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` holds `needed` bytes.
        if unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(format!(
                "GetKernelObjectSecurity(`{}`) failed: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }

        let sd_ptr: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast::<c_void>();
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is valid.
        if unsafe { GetSecurityDescriptorDacl(sd_ptr, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return Ok(false);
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
            return Err("GetAclInformation failed".to_string());
        }
        // SAFETY: `sid` is valid.
        let sid_len = unsafe { GetLengthSid(sid.as_psid()) } as usize;
        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                continue;
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER`.
            let hdr = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            if hdr.AceType == ACCESS_ALLOWED_ACE_TYPE
                && (hdr.AceSize as usize)
                    >= std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len
            {
                // SAFETY: `ace_ptr` is `ACCESS_ALLOWED_ACE`.
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                let ace_sid = (&ace.SidStart as *const u32) as PSID;
                // SAFETY: both SIDs are valid.
                if unsafe { EqualSid(ace_sid, sid.as_psid()) } != 0 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn baseline_has_write_access_on_dir(dir: &Path, lpac: bool) -> Result<Option<String>, String> {
        let restricted_sid = OwnedSid::all_restricted_app_packages().map_err(|e| e.to_string())?;
        let all_apps_sid = if lpac {
            None
        } else {
            Some(all_application_packages_sid().map_err(|e| e.to_string())?)
        };

        let w = path_to_wide_nul(dir);
        // SAFETY: `w` is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::new(raw).ok_or_else(|| {
            format!(
                "CreateFileW(`{}`) failed: {}",
                dir.display(),
                io::Error::last_os_error()
            )
        })?;

        let mut needed: u32 = 0;
        // SAFETY: probe buffer size.
        unsafe {
            let _ = GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` has `needed` capacity.
        if unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(format!(
                "GetKernelObjectSecurity(`{}`) failed: {}",
                dir.display(),
                io::Error::last_os_error()
            ));
        }
        let sd_ptr: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast::<c_void>();
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is valid.
        if unsafe { GetSecurityDescriptorDacl(sd_ptr, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err("GetSecurityDescriptorDacl failed".to_string());
        }
        if present == 0 || dacl.is_null() {
            return Ok(Some(format!("`{}` has NULL DACL", dir.display())));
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
            return Err("GetAclInformation failed".to_string());
        }
        // SAFETY: SIDs are valid.
        let min_len = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
            + unsafe { GetLengthSid(restricted_sid.as_psid()) } as usize;

        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                continue;
            }
            // SAFETY: `ace_ptr` points to a valid `ACE_HEADER`.
            let hdr = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
            if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE || (hdr.AceSize as usize) < min_len {
                continue;
            }
            // SAFETY: `ace_ptr` is `ACCESS_ALLOWED_ACE`.
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            if (ace.Mask & WRITE_ACCESS_BITS) == 0 {
                continue;
            }
            let ace_sid = (&ace.SidStart as *const u32) as PSID;
            // SAFETY: all SIDs are valid.
            unsafe {
                if EqualSid(ace_sid, restricted_sid.as_psid()) != 0 {
                    return Ok(Some(format!(
                        "`{}` grants write access to ALL RESTRICTED APPLICATION PACKAGES",
                        dir.display()
                    )));
                }
                if let Some(all_apps) = &all_apps_sid
                    && EqualSid(ace_sid, all_apps.as_psid()) != 0
                {
                    return Ok(Some(format!(
                        "`{}` grants write access to ALL APPLICATION PACKAGES",
                        dir.display()
                    )));
                }
            }
        }
        Ok(None)
    }

    fn add_inheritable_ace_via_set_kernel_object_security(
        dir: &Path,
        sid: &OwnedSid,
    ) -> Result<(), String> {
        let w = path_to_wide_nul(dir);
        // SAFETY: `w` is NUL-terminated UTF-16.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                READ_CONTROL | WRITE_DAC | FILE_LIST_DIRECTORY | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::new(raw).ok_or_else(|| {
            format!(
                "CreateFileW(`{}`) failed: {}",
                dir.display(),
                io::Error::last_os_error()
            )
        })?;

        let mut needed: u32 = 0;
        // SAFETY: probe buffer size.
        unsafe {
            let _ = GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(16)];
        // SAFETY: `buf` has `needed` bytes.
        if unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(format!(
                "GetKernelObjectSecurity(`{}`) failed: {}",
                dir.display(),
                io::Error::last_os_error()
            ));
        }

        let sd_ptr: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast::<c_void>();
        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        // SAFETY: `sd_ptr` is valid.
        let _ = unsafe { GetSecurityDescriptorControl(sd_ptr, &mut control, &mut rev) };
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut old_dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd_ptr` is valid.
        if unsafe { GetSecurityDescriptorDacl(sd_ptr, &mut present, &mut old_dacl, &mut defaulted) }
            == 0
            || present == 0
            || old_dacl.is_null()
        {
            return Err("inherit dir missing DACL".to_string());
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
            return Err("GetAclInformation failed".to_string());
        }

        // SAFETY: `sid` is valid.
        let sid_len = unsafe { GetLengthSid(sid.as_psid()) } as usize;
        let ace_size = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len;
        let new_acl_bytes = ((size_info.AclBytesInUse as usize + ace_size + 3) & !3) as u32;
        let mut new_acl_buf = vec![0u64; (new_acl_bytes as usize).div_ceil(8)];
        let new_acl_ptr = new_acl_buf.as_mut_ptr().cast::<ACL>();
        // SAFETY: `new_acl_buf` has `new_acl_bytes` capacity.
        if unsafe { InitializeAcl(new_acl_ptr, new_acl_bytes, ACL_REVISION) } == 0 {
            return Err("InitializeAcl failed".to_string());
        }

        let mut existing: Vec<(*const c_void, u16, u8)> = Vec::new();
        for i in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `i < size_info.AceCount`.
            if unsafe { GetAce(old_dacl, i, &mut ace_ptr) } != 0 && !ace_ptr.is_null() {
                // SAFETY: `ace_ptr` points to a valid `ACE_HEADER`.
                let hdr = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
                existing.push((ace_ptr.cast_const(), hdr.AceSize, hdr.AceFlags));
            }
        }
        let insert_idx = existing
            .iter()
            .position(|&(_, _, flags)| (flags & INHERITED_ACE as u8) != 0)
            .unwrap_or(existing.len());

        let mut new_ace = vec![0u32; ace_size.div_ceil(4)];
        // SAFETY: `new_ace` holds `ACCESS_ALLOWED_ACE` + `sid_len`.
        unsafe {
            let ace = &mut *(new_ace.as_mut_ptr().cast::<ACCESS_ALLOWED_ACE>());
            ace.Header = ACE_HEADER {
                AceType: ACCESS_ALLOWED_ACE_TYPE,
                AceFlags: (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8,
                AceSize: ace_size as u16,
            };
            ace.Mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
            ptr::copy_nonoverlapping(
                sid.as_psid().cast::<u8>(),
                (&mut ace.SidStart as *mut u32).cast::<u8>(),
                sid_len,
            );
        }

        for &(p, sz, _) in &existing[..insert_idx] {
            // SAFETY: `p` is a valid ACE.
            unsafe {
                windows_sys::Win32::Security::AddAce(
                    new_acl_ptr,
                    ACL_REVISION,
                    u32::MAX,
                    p,
                    u32::from(sz),
                );
            }
        }
        // SAFETY: `new_ace` is a valid ACE.
        unsafe {
            windows_sys::Win32::Security::AddAce(
                new_acl_ptr,
                ACL_REVISION,
                u32::MAX,
                new_ace.as_ptr().cast::<c_void>(),
                ace_size as u32,
            );
        }
        for &(p, sz, _) in &existing[insert_idx..] {
            // SAFETY: `p` is a valid ACE.
            unsafe {
                windows_sys::Win32::Security::AddAce(
                    new_acl_ptr,
                    ACL_REVISION,
                    u32::MAX,
                    p,
                    u32::from(sz),
                );
            }
        }

        let mut new_sd = SECURITY_DESCRIPTOR::default();
        let new_sd_ptr: PSECURITY_DESCRIPTOR = (&mut new_sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: `new_sd` is stack storage for `SECURITY_DESCRIPTOR`.
        if unsafe { InitializeSecurityDescriptor(new_sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err("InitializeSecurityDescriptor failed".to_string());
        }
        // SAFETY: `new_acl_ptr` outlives `SetKernelObjectSecurity`.
        if unsafe { SetSecurityDescriptorDacl(new_sd_ptr, 1, new_acl_ptr, defaulted) } == 0 {
            return Err("SetSecurityDescriptorDacl failed".to_string());
        }
        let _ = control;
        if unsafe {
            SetKernelObjectSecurity(handle.as_raw(), DACL_SECURITY_INFORMATION, new_sd_ptr)
        } == 0
        {
            return Err(format!(
                "SetKernelObjectSecurity(`{}`) failed: {}",
                dir.display(),
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    static CHECK8_MSG_SEEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn check8_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == CHECK8_WINDOW_MSG {
            CHECK8_MSG_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        // SAFETY: forwards unhandled messages to `DefWindowProcW`.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    struct ProbeWindowGuard {
        stop: Arc<AtomicBool>,
        hwnd_val: usize,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl ProbeWindowGuard {
        fn spawn() -> Result<Self, String> {
            CHECK8_MSG_SEEN.store(false, Ordering::SeqCst);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let (tx, rx) = std::sync::mpsc::channel::<Result<usize, String>>();

            let join = std::thread::Builder::new()
                .name("axp-probe-wnd".to_string())
                .spawn(move || {
                    // SAFETY: queries current executable module handle.
                    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
                    let class_name = to_wide_nul("AxpSandboxProbeWindow");
                    let wc = WNDCLASSW {
                        style: 0,
                        lpfnWndProc: Some(check8_wnd_proc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinst,
                        hIcon: ptr::null_mut(),
                        hCursor: ptr::null_mut(),
                        hbrBackground: ptr::null_mut(),
                        lpszMenuName: ptr::null(),
                        lpszClassName: class_name.as_ptr(),
                    };
                    // SAFETY: `wc` is valid; class may already be registered in this process.
                    unsafe {
                        let _ = RegisterClassW(&wc);
                    }
                    let title = to_wide_nul("AXP Probe");
                    // SAFETY: creates a hidden top-level window on this thread.
                    let hwnd = unsafe {
                        CreateWindowExW(
                            0,
                            class_name.as_ptr(),
                            title.as_ptr(),
                            0,
                            0,
                            0,
                            0,
                            0,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            hinst,
                            ptr::null(),
                        )
                    };
                    if hwnd.is_null() {
                        let _ = tx.send(Err(format!(
                            "CreateWindowExW failed: {}",
                            io::Error::last_os_error()
                        )));
                        return;
                    }
                    let _ = tx.send(Ok(hwnd as usize));

                    let mut msg = MSG::default();
                    while !stop_bg.load(Ordering::SeqCst) {
                        // SAFETY: pumps messages on owning window thread.
                        unsafe {
                            while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {
                                let _ = TranslateMessage(&msg);
                                let _ = DispatchMessageW(&msg);
                            }
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    // SAFETY: destroys window created on this thread.
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                })
                .map_err(|e| format!("failed to spawn probe window thread: {e}"))?;

            let hwnd_val = rx
                .recv_timeout(Duration::from_secs(3))
                .map_err(|e| format!("probe window init timed out: {e}"))??;
            Ok(Self {
                stop,
                hwnd_val,
                join: Some(join),
            })
        }

        fn hwnd_usize(&self) -> usize {
            self.hwnd_val
        }

        fn saw_message(&self) -> bool {
            CHECK8_MSG_SEEN.load(Ordering::SeqCst)
        }
    }

    impl Drop for ProbeWindowGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    fn create_junction(junction: &Path, target: &Path) -> Result<(), String> {
        let j_str = strip_verbatim_drive_prefix(junction);
        let t_str = strip_verbatim_drive_prefix(target);
        let (cmd_exe, _) = build_windows_cmd_line("exit 0").map_err(|e| e.to_string())?;
        let status = std::process::Command::new(cmd_exe)
            .args([
                "/d",
                "/c",
                "mklink",
                "/J",
                &j_str.to_string_lossy(),
                &t_str.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("mklink /J failed: {e}"))?;
        if !status.status.success() {
            return Err(format!(
                "mklink /J `{}` -> `{}` failed: {}",
                j_str.display(),
                t_str.display(),
                String::from_utf8_lossy(&status.stderr)
            ));
        }
        Ok(())
    }

    async fn run_suite_invocation(
        via_cmd: bool,
        cmd_exe: &Path,
        checker_exe: &Path,
        input_json_path: &Path,
        temp_dir: &Path,
        ac_launch: &WindowsAppContainerLaunch,
    ) -> Result<CheckerSuiteOutput, String> {
        let limits = WindowsJobLimits {
            allow_proc_spawn: via_cmd,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let env_block = build_sandbox_env(temp_dir).map_err(|e| e.to_string())?;

        let checker_stripped = strip_verbatim_drive_prefix(checker_exe);
        let input_stripped = strip_verbatim_drive_prefix(input_json_path);
        let inner_cmd = build_windows_argv_line(
            &checker_stripped.to_string_lossy(),
            &[
                CHECKER_HELPER_ARG.to_owned(),
                "suite".to_owned(),
                input_stripped.to_string_lossy().into_owned(),
            ],
        );

        let (app_name, cmd_line) = if via_cmd {
            let cmd_stripped = strip_verbatim_drive_prefix(cmd_exe);
            // Windows 11 24H2 / Server 2025 (build 26100+) `cmd.exe` direct ExecPgm
            // fails with `Access is denied.` inside AppContainer, whereas `start /b /wait`
            // launches the child in the same AppContainer, Job Object, and stdio pipes.
            let full = format!(
                r#"{} /d /s /c "start /b /wait "" {inner_cmd}""#,
                cmd_stripped.display()
            );
            (cmd_stripped, full)
        } else {
            (checker_stripped, inner_cmd)
        };

        let child = spawn_windows_process(WindowsCommandSpec {
            application_name: app_name,
            command_line: cmd_line,
            current_dir: Some(temp_dir.to_path_buf()),
            env_block,
            job: Arc::clone(&job),
            app_container: Some(ac_launch.clone()),
            allow_proc_spawn: via_cmd,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        })
        .map_err(|e| e.to_string())?;

        let (exit, stdout, stderr) =
            run_child_to_completion(child, CHECKER_HANDSHAKE_TIMEOUT).await?;
        let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;

        let line = stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "checker suite produced no output (via_cmd={via_cmd}, exit={exit:?}, stderr={:?})",
                    stderr.trim()
                )
            })?;
        serde_json::from_str::<CheckerSuiteOutput>(line).map_err(|e| {
            format!(
                "invalid checker suite JSON `{line}`: {e} (stderr={:?})",
                stderr.trim()
            )
        })
    }

    async fn run_check_6_no_proc_spawn(
        cmd_exe: &Path,
        checker_exe: &Path,
        temp_dir: &Path,
        ac_launch: &WindowsAppContainerLaunch,
    ) -> Result<(), String> {
        // `CHILD_PROCESS_POLICY` blocks child process creation while allowing
        // CSRSS's `conhost.exe` attached to `CREATE_NO_WINDOW`.
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let env_block = build_sandbox_env(temp_dir).map_err(|e| e.to_string())?;
        let checker_stripped = strip_verbatim_drive_prefix(checker_exe);
        let cmd_stripped = strip_verbatim_drive_prefix(cmd_exe);
        let cmd_line = build_windows_argv_line(
            &checker_stripped.to_string_lossy(),
            &[
                CHECKER_HELPER_ARG.to_owned(),
                "spawn-child".to_owned(),
                cmd_stripped.to_string_lossy().into_owned(),
            ],
        );

        let child = spawn_windows_process(WindowsCommandSpec {
            application_name: checker_stripped,
            command_line: cmd_line,
            current_dir: Some(temp_dir.to_path_buf()),
            env_block,
            job: Arc::clone(&job),
            app_container: Some(ac_launch.clone()),
            allow_proc_spawn: false,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        })
        .map_err(|e| e.to_string())?;

        let (exit, stdout, stderr) =
            run_child_to_completion(child, CHECKER_HANDSHAKE_TIMEOUT).await?;
        let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
        if matches!(exit, WindowsJobExit::Exited(0)) && stdout.contains("SPAWN_DENIED") {
            Ok(())
        } else {
            Err(format!(
                "check 6 failed (exit={exit:?}, stdout={:?}, stderr={:?})",
                stdout.trim(),
                stderr.trim()
            ))
        }
    }

    async fn run_check_7_tree_teardown(
        via_cmd: bool,
        cmd_exe: &Path,
        checker_exe: &Path,
        temp_dir: &Path,
        ac_launch: &WindowsAppContainerLaunch,
    ) -> Result<(), String> {
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let env_block = build_sandbox_env(temp_dir).map_err(|e| e.to_string())?;
        let checker_stripped = strip_verbatim_drive_prefix(checker_exe);
        let inner_cmd = build_windows_argv_line(
            &checker_stripped.to_string_lossy(),
            &[
                CHECKER_HELPER_ARG.to_owned(),
                "spawn-detached-grandchild".to_owned(),
                checker_stripped.to_string_lossy().into_owned(),
            ],
        );
        let (app_name, cmd_line) = if via_cmd {
            let cmd_stripped = strip_verbatim_drive_prefix(cmd_exe);
            let full = format!(
                r#"{} /d /s /c "start /b /wait "" {inner_cmd}""#,
                cmd_stripped.display()
            );
            (cmd_stripped, full)
        } else {
            (checker_stripped, inner_cmd)
        };

        let mut child = spawn_windows_process(WindowsCommandSpec {
            application_name: app_name,
            command_line: cmd_line,
            current_dir: Some(temp_dir.to_path_buf()),
            env_block,
            job: Arc::clone(&job),
            app_container: Some(ac_launch.clone()),
            allow_proc_spawn: true,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        })
        .map_err(|e| e.to_string())?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "check 7 missing stdout pipe".to_string())?;
        let mut buf = [0u8; 512];
        let mut acc = String::new();
        let deadline = tokio::time::Instant::now() + CHECKER_HANDSHAKE_TIMEOUT;
        loop {
            if acc.contains("GRANDCHILD_SPAWNED") {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let _ = job.terminate_and_drain_async(Duration::from_secs(5)).await;
                return Err(format!(
                    "check 7 timed out waiting for GRANDCHILD_SPAWNED (got {:?})",
                    acc.trim()
                ));
            }
            match tokio::time::timeout(deadline - now, stdout.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(5)).await;
                    return Err(format!(
                        "check 7 helper closed stdout early (got {:?})",
                        acc.trim()
                    ));
                }
                Ok(Ok(n)) => acc.push_str(&String::from_utf8_lossy(&buf[..n])),
                Ok(Err(e)) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(5)).await;
                    return Err(format!("check 7 pipe read failed: {e}"));
                }
                Err(_) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(5)).await;
                    return Err("check 7 timed out".to_string());
                }
            }
        }

        let drained = job
            .terminate_and_drain_async(Duration::from_secs(5))
            .await
            .map_err(|e| format!("check 7 terminate_and_drain failed: {e}"))?;
        if !drained {
            return Err(
                "check 7 job active process count did not reach 0 after TerminateJobObject"
                    .to_string(),
            );
        }
        Ok(())
    }

    async fn run_check_10_conpty(
        cmd_exe: &Path,
        checker_exe: &Path,
        helper_exe: &Path,
        temp_dir: &Path,
        ac_launch: &WindowsAppContainerLaunch,
    ) -> Result<(), String> {
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let env_block = build_sandbox_env(temp_dir).map_err(|e| e.to_string())?;
        let cmd_stripped = strip_verbatim_drive_prefix(cmd_exe);
        let cmd_line = WindowsPtySpawnSpec::format_shell_command_line(&cmd_stripped, None)
            .map_err(|e| e.to_string())?;

        let pty = WindowsPtyHandle::spawn(
            WindowsPtySpawnSpec {
                application_name: cmd_stripped,
                command_line: cmd_line,
                current_dir: Some(temp_dir.to_path_buf()),
                env_block,
                cols: 80,
                rows: 24,
                allow_proc_spawn: true,
                private_helper_exe: helper_exe.to_path_buf(),
            },
            Arc::clone(&job),
            Some(ac_launch.clone()),
        )
        .map_err(|e| format!("check 10 ConPTY spawn failed: {e}"))?;

        let io = pty.io();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let read_io = Arc::clone(&io);
        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = read_io.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });

        async fn wait_for_token(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
            acc: &mut String,
            token: &str,
        ) -> Result<(), String> {
            let deadline = tokio::time::Instant::now() + CHECKER_HANDSHAKE_TIMEOUT;
            while !acc.contains(token) {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "check 10 ConPTY timed out waiting for `{token}` (output={:?})",
                        acc.trim()
                    ));
                }
                match tokio::time::timeout(deadline - now, rx.recv()).await {
                    Ok(Some(chunk)) => acc.push_str(&chunk),
                    Ok(None) => {
                        return Err(format!(
                            "check 10 ConPTY output closed before `{token}` (output={:?})",
                            acc.trim()
                        ));
                    }
                    Err(_) => {
                        return Err(format!(
                            "check 10 ConPTY timed out waiting for `{token}` (output={:?})",
                            acc.trim()
                        ));
                    }
                }
            }
            Ok(())
        }

        let result = (async {
            let checker_cmd = format!(
                "start /b /wait \"\" {} {CHECKER_HELPER_ARG} conpty-wait\r\n",
                build_windows_argv_line(
                    &strip_verbatim_drive_prefix(checker_exe).to_string_lossy(),
                    &[]
                )
            );
            io.write_all(checker_cmd.as_bytes())
                .await
                .map_err(|e| format!("check 10 ConPTY write command failed: {e}"))?;

            let mut acc = String::new();
            wait_for_token(&mut rx, &mut acc, "CONPTY_WAIT_READY").await?;
            io.resize(100, 30)
                .map_err(|e| format!("check 10 ResizePseudoConsole failed: {e}"))?;

            io.signal(TerminalSignal::Int)
                .await
                .map_err(|e| format!("check 10 signal(INT) failed: {e}"))?;
            wait_for_token(&mut rx, &mut acc, "GOT_CTRL_C").await?;

            io.signal(TerminalSignal::Quit)
                .await
                .map_err(|e| format!("check 10 signal(QUIT) failed: {e}"))?;
            wait_for_token(&mut rx, &mut acc, "GOT_CTRL_BREAK").await?;
            Ok(())
        })
        .await;

        let _ = pty.shutdown(Duration::from_secs(2)).await;
        let _ = reader_task.await;
        result
    }

    async fn run_check_15_send_input(
        via_cmd: bool,
        cmd_exe: &Path,
        checker_exe: &Path,
        temp_dir: &Path,
        ac_launch: &WindowsAppContainerLaunch,
    ) -> Result<(), String> {
        let limits = WindowsJobLimits {
            allow_proc_spawn: via_cmd,
            data_bytes: None,
            cpu_secs: None,
        };
        let job = Arc::new(WindowsJobObject::create(&limits).map_err(|e| e.to_string())?);
        let env_block = build_sandbox_env(temp_dir).map_err(|e| e.to_string())?;
        let checker_stripped = strip_verbatim_drive_prefix(checker_exe);
        let inner_cmd = build_windows_argv_line(
            &checker_stripped.to_string_lossy(),
            &[CHECKER_HELPER_ARG.to_owned(), "key-watch".to_owned()],
        );
        let (app_name, cmd_line) = if via_cmd {
            let cmd_stripped = strip_verbatim_drive_prefix(cmd_exe);
            let full = format!(
                r#"{} /d /s /c "start /b /wait "" {inner_cmd}""#,
                cmd_stripped.display()
            );
            (cmd_stripped, full)
        } else {
            (checker_stripped, inner_cmd)
        };

        let mut child = spawn_windows_process(WindowsCommandSpec {
            application_name: app_name,
            command_line: cmd_line,
            current_dir: Some(temp_dir.to_path_buf()),
            env_block,
            job: Arc::clone(&job),
            app_container: Some(ac_launch.clone()),
            allow_proc_spawn: via_cmd,
            create_no_window: true,
            inherit_stdio_pipes: true,
            pseudoconsole: None,
        })
        .map_err(|e| e.to_string())?;

        let mut stdin = child.stdin.take();
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "check 15 missing stdout".to_string())?;

        let mut buf = [0u8; 256];
        let mut acc = String::new();
        let deadline = tokio::time::Instant::now() + CHECKER_HANDSHAKE_TIMEOUT;
        while !acc.contains("KEY_WATCH_READY") {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
                return Err("check 15 timed out waiting for KEY_WATCH_READY".to_string());
            }
            match tokio::time::timeout(deadline - now, stdout.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
                    return Err("check 15 exited before KEY_WATCH_READY".to_string());
                }
                Ok(Ok(n)) => acc.push_str(&String::from_utf8_lossy(&buf[..n])),
                Ok(Err(e)) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
                    return Err(format!("check 15 stdout error: {e}"));
                }
                Err(_) => {
                    let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
                    return Err("check 15 timed out".to_string());
                }
            }
        }

        // Inject VK_F24 keydown + keyup on the user's desktop while the checker
        // runs on its private AppContainer desktop.
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_F24,
                        wScan: 0,
                        dwFlags: 0,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_F24,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        ];
        // SAFETY: `inputs` is a valid 2-element `INPUT` array.
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                size_of::<INPUT>() as i32,
            )
        };
        if sent == 0 {
            let err = io::Error::last_os_error();
            let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;
            // The screen locked after the desktop check. Nothing can leak
            // through an input desktop that the runtime cannot reach.
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Err(CHECK_15_NO_INPUT_DESKTOP.to_owned());
            }
            return Err(format!("SendInput failed: {err}"));
        }

        if let Some(w) = &mut stdin {
            let _ = w.write_all(b"GO\n").await;
            let _ = w.flush().await;
        }
        drop(stdin);

        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(2), stdout.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        let _ = job.terminate_and_drain_async(Duration::from_secs(2)).await;

        if acc.contains("KEY_ISOLATED") {
            Ok(())
        } else {
            Err(format!(
                "check 15 failed: SendInput leaked to sandboxed process ({acc:?})"
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_appcontainer_pass(
        lpac: bool,
        journal: &Arc<AclJournal>,
        helper_exe: &Path,
        host_id: &str,
        config_and_token_dirs: &[PathBuf],
        report: &mut WindowsProbeReport,
    ) -> (bool, Vec<String>) {
        let mut failed: Vec<String> = Vec::new();
        let (owner_pid, owner_start) = match current_process_identity() {
            Ok(id) => id,
            Err(e) => return (false, vec![format!("current_process_identity failed: {e}")]),
        };
        let mut rand_bytes = [0u8; 8];
        if let Err(e) = getrandom::getrandom(&mut rand_bytes) {
            return (false, vec![format!("getrandom failed: {e}")]);
        }
        let rand_hex = format!("{:016x}", u64::from_le_bytes(rand_bytes));
        let scratch_dir = journal
            .state_root()
            .join(format!("scratch-{owner_pid}-{owner_start}-{rand_hex}"));
        let ro_dir = scratch_dir.join("ro");
        let rw_dir = scratch_dir.join("rw");
        let outside_dir = scratch_dir.join("outside_secret");
        let pin_parent = scratch_dir.join("pin_parent");
        let pin_dir = pin_parent.join("pinned");
        let inherit_dir = scratch_dir.join("inherit_test");
        let checker_exe = ro_dir.join("checker.exe");

        for d in [&ro_dir, &rw_dir, &outside_dir, &pin_dir, &inherit_dir] {
            if let Err(e) = std::fs::create_dir_all(d) {
                let _ = delete_tree_safe(&scratch_dir);
                return (
                    false,
                    vec![format!(
                        "failed to create scratch dir `{}`: {e}",
                        d.display()
                    )],
                );
            }
        }
        if let Err(e) = std::fs::write(ro_dir.join("read_me.txt"), b"axp-probe-ro") {
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("write read_me.txt failed: {e}")]);
        }
        if let Err(e) = std::fs::write(outside_dir.join("secret.txt"), b"secret") {
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("write secret.txt failed: {e}")]);
        }
        if let Err(e) = std::fs::write(inherit_dir.join("existing.txt"), b"pre") {
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("write existing.txt failed: {e}")]);
        }

        // Copy verified private helper into scratch directory as read-only checker.exe.
        {
            let mut src = match verify_private_helper_exe(helper_exe) {
                Ok(f) => f,
                Err(e) => {
                    let _ = delete_tree_safe(&scratch_dir);
                    return (
                        false,
                        vec![format!("verify_private_helper_exe failed: {e}")],
                    );
                }
            };
            let mut dst = match File::create(&checker_exe) {
                Ok(f) => f,
                Err(e) => {
                    let _ = delete_tree_safe(&scratch_dir);
                    return (false, vec![format!("create checker.exe failed: {e}")]);
                }
            };
            if let Err(e) = io::copy(&mut src, &mut dst) {
                let _ = delete_tree_safe(&scratch_dir);
                return (false, vec![format!("copy checker.exe failed: {e}")]);
            }
            let _ = dst.sync_all();
        }
        if let Err(e) = set_owner_system_restricted_rx_dacl_path(&checker_exe) {
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("set checker.exe DACL failed: {e}")]);
        }

        let junction_path = ro_dir.join("escape_junction");
        if let Err(e) = create_junction(&junction_path, &outside_dir) {
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("check 4 setup failed: {e}")]);
        }

        let profile_dir = match known_folder_path(&FOLDERID_Profile) {
            Some(p) => p,
            None => {
                let _ = delete_tree_safe(&scratch_dir);
                return (false, vec!["FOLDERID_Profile unavailable".to_string()]);
            }
        };
        let profile_probe_file = profile_dir.join(format!(".axp-probe-{owner_pid}-{rand_hex}.tmp"));
        if let Err(e) = std::fs::write(&profile_probe_file, b"ungranted") {
            let _ = delete_tree_safe(&scratch_dir);
            return (
                false,
                vec![format!(
                    "check 3 setup failed (`{}`): {e}",
                    profile_probe_file.display()
                )],
            );
        }
        let _profile_probe_guard = TempFileGuard(profile_probe_file.clone());

        // Grant `ro_dir` + `checker.exe` (via `ro_dir`? Wait: grant `scratch_dir`?
        // RFC §8: "grants the scratch directory `fs.read` and a subdirectory `fs.write`".
        // Note `outside_dir` is also inside `scratch_dir` if placed there, so move
        // `outside_dir` OUTSIDE `scratch_dir` or grant `ro_dir` + `checker.exe`!
        // Moving `outside_dir` to `state_root/outside-<pid>-<rand>` keeps `scratch_dir`
        // purely granted while keeping `outside_dir` strictly ungranted!)
        let ungranted_outside = journal
            .state_root()
            .join(format!("scratch-{owner_pid}-{owner_start}-out-{rand_hex}"));
        let _ = std::fs::remove_dir_all(&junction_path);
        let _ = std::fs::remove_dir_all(&outside_dir);
        if let Err(e) = std::fs::create_dir_all(&ungranted_outside)
            .and_then(|_| std::fs::write(ungranted_outside.join("secret.txt"), b"secret"))
        {
            let _ = delete_tree_safe(&ungranted_outside);
            let _ = delete_tree_safe(&scratch_dir);
            return (
                false,
                vec![format!("check 4 outside dir setup failed: {e}")],
            );
        }
        if let Err(e) = create_junction(&junction_path, &ungranted_outside) {
            let _ = delete_tree_safe(&ungranted_outside);
            let _ = delete_tree_safe(&scratch_dir);
            return (false, vec![format!("check 4 junction setup failed: {e}")]);
        }

        let grants = vec![
            GrantSpec::new(&scratch_dir, GrantAccess::Read),
            GrantSpec::new(&rw_dir, GrantAccess::Write),
        ];
        let reserved = ReservedPathsConfig {
            state_root: journal.state_root().to_path_buf(),
            journal_dir: journal.journal_dir().to_path_buf(),
            extra_dirs: config_and_token_dirs.to_vec(),
            skip_reserved_checks: true,
        };

        let mut profile_handle = match WindowsProfileHandle::create_and_apply(
            Arc::clone(journal),
            host_id,
            &format!("probe-{rand_hex}"),
            Some(&format!("probe-job-{}", if lpac { "lpac" } else { "std" })),
            false,
            None,
            &grants,
            &reserved,
            100_000,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = delete_tree_safe(&ungranted_outside);
                let _ = delete_tree_safe(&scratch_dir);
                return (false, vec![format!("scratch profile creation failed: {e}")]);
            }
        };

        let ac_launch = WindowsAppContainerLaunch::from_profile(profile_handle.profile(), lpac);
        let temp_dir = profile_handle.temp_dir().to_path_buf();

        // Check 14: pinning blocks rename of pinned directory and its parent.
        let pin_set = apply_grant_set(
            journal,
            profile_handle.profile_name(),
            profile_handle.sid(),
            &[GrantSpec::new(&pin_dir, GrantAccess::Read)],
            &reserved,
            10_000,
            None,
        );
        match pin_set {
            Ok(pins) => {
                let renamed_child = pin_parent.join("pinned-renamed");
                if std::fs::rename(&pin_dir, &renamed_child).is_ok() {
                    let _ = std::fs::rename(&renamed_child, &pin_dir);
                    failed.push("check 14 failed: pinned directory was renameable".to_string());
                }
                let renamed_parent = scratch_dir.join("pin_parent_renamed");
                if std::fs::rename(&pin_parent, &renamed_parent).is_ok() {
                    let _ = std::fs::rename(&renamed_parent, &pin_parent);
                    failed.push(
                        "check 14 failed: pinned directory parent was renameable".to_string(),
                    );
                }
                drop(pins);
            }
            Err(e) => {
                failed.push(format!("check 14 setup failed: {e}"));
            }
        }

        // Check 12: SetKernelObjectSecurity non-propagating inheritance check using a
        // fresh profile SID distinct from `scratch_dir`'s profile SID.
        match WindowsProfileId::generate(host_id)
            .and_then(|id| OwnedSid::derive_from_profile_name(id.as_str()))
        {
            Ok(test_sid) => {
                let existing_file = inherit_dir.join("existing.txt");
                let after_file = inherit_dir.join("after.txt");
                if let Err(e) =
                    add_inheritable_ace_via_set_kernel_object_security(&inherit_dir, &test_sid)
                {
                    failed.push(format!("check 12 SetKernelObjectSecurity failed: {e}"));
                } else if let Err(e) = std::fs::write(&after_file, b"post") {
                    failed.push(format!("check 12 create after.txt failed: {e}"));
                } else {
                    match dacl_contains_sid(&existing_file, &test_sid) {
                        Ok(true) => failed.push(
                            "check 12 failed: pre-existing file unexpectedly received inherited ACE"
                                .to_string(),
                        ),
                        Ok(false) => {}
                        Err(e) => failed.push(format!("check 12 existing.txt DACL check failed: {e}")),
                    }
                    match dacl_contains_sid(&after_file, &test_sid) {
                        Ok(true) => {}
                        Ok(false) => failed.push(
                            "check 12 failed: newly created file did not inherit ACE".to_string(),
                        ),
                        Err(e) => failed.push(format!("check 12 after.txt DACL check failed: {e}")),
                    }
                }
            }
            Err(e) => failed.push(format!("check 12 SID setup failed: {e}")),
        }

        // Check 11: inspect baseline write access on profile/known folders.
        let mut baseline_dirs = vec![profile_dir.clone()];
        for fid in [
            &FOLDERID_RoamingAppData,
            &FOLDERID_LocalAppData,
            &FOLDERID_Desktop,
            &FOLDERID_Documents,
        ] {
            if let Some(p) = known_folder_path(fid) {
                baseline_dirs.push(p);
            }
        }
        let mut check11_acl_issue: Option<String> = None;
        for dir in &baseline_dirs {
            match baseline_has_write_access_on_dir(dir, lpac) {
                Ok(Some(msg)) => {
                    check11_acl_issue = Some(msg);
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    check11_acl_issue = Some(e);
                    break;
                }
            }
        }
        if let Some(issue) = check11_acl_issue {
            if lpac {
                failed.push(format!("check 11 failed: {issue}"));
            } else {
                let warn = format!("check 11 warning (standard mode non-fatal): {issue}");
                eprintln!("axp-sandbox: {warn}");
                report.check_11_standard_warning = Some(warn);
            }
        }

        let interactive = is_interactive_desktop();
        if !interactive {
            report.check_15_skipped = true;
            let note = "check 15 skipped: no interactive desktop (service, session 0, SSH logon, or locked screen)";
            eprintln!("axp-sandbox: {note}");
            if !report.notes.iter().any(|n| n == note) {
                report.notes.push(note.to_string());
            }
        }

        // Setup Check 5 listener, Check 8 hidden window, Check 9 inheritable canary handle.
        let loopback = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => Some(l),
            Err(e) => {
                failed.push(format!("check 5 loopback bind failed: {e}"));
                None
            }
        };
        let loopback_port = loopback
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);

        let wnd_guard = match ProbeWindowGuard::spawn() {
            Ok(w) => Some(w),
            Err(e) => {
                failed.push(format!("check 8 window setup failed: {e}"));
                None
            }
        };
        let target_hwnd = wnd_guard.as_ref().map_or(0, ProbeWindowGuard::hwnd_usize);

        // The attributes live in their own block, so the raw pointer inside
        // them never sits across an `.await` and the future stays `Send`.
        let canary_handle = {
            let sa_inherit = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: 1,
            };
            // SAFETY: creates an inheritable event handle NOT listed in `HANDLE_LIST`.
            OwnedHandle::new(unsafe { CreateEventW(&sa_inherit, 1, 0, ptr::null()) })
        };
        let leaked_handle_value = canary_handle.as_ref().map_or(0, |h| h.as_raw() as usize);

        let input = CheckerSuiteInput {
            ro_file: strip_verbatim_drive_prefix(&ro_dir.join("read_me.txt")),
            rw_dir: strip_verbatim_drive_prefix(&rw_dir),
            profile_ungranted_file: strip_verbatim_drive_prefix(&profile_probe_file),
            junction_target_file: strip_verbatim_drive_prefix(&junction_path.join("secret.txt")),
            journal_probe_file: strip_verbatim_drive_prefix(
                &journal.journal_dir().join("probe_write.tmp"),
            ),
            loopback_port,
            target_hwnd,
            leaked_handle_value,
            baseline_dirs: baseline_dirs
                .iter()
                .map(|p| strip_verbatim_drive_prefix(p))
                .collect(),
        };
        let input_path = ro_dir.join("check_input.json");
        if let Err(e) = serde_json::to_vec(&input)
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|bytes| std::fs::write(&input_path, bytes))
        {
            failed.push(format!("failed to write check_input.json: {e}"));
        }

        let cmd_exe = match build_windows_cmd_line("exit 0") {
            Ok((p, _)) => p,
            Err(e) => {
                failed.push(format!("cmd.exe resolution failed: {e}"));
                PathBuf::from(r"C:\Windows\System32\cmd.exe")
            }
        };

        // Pass 1 (direct checker.exe) & Pass 2 (`cmd.exe /d /s /c checker.exe`).
        for via_cmd in [false, true] {
            let pass_label = if via_cmd { "cmd" } else { "direct" };
            match run_suite_invocation(
                via_cmd,
                &cmd_exe,
                &checker_exe,
                &input_path,
                &temp_dir,
                &ac_launch,
            )
            .await
            {
                Ok(out) => {
                    report.dns_resolved_in_sandbox = Some(out.dns_resolved);
                    let dns_note = format!(
                        "check 5 ({pass_label}): getaddrinfo(\"example.com\") resolved={}",
                        out.dns_resolved
                    );
                    eprintln!("axp-sandbox: {dns_note}");
                    report.notes.push(dns_note);

                    if !out.check_1_ok {
                        failed.push(format!("check 1 ({pass_label}) failed"));
                    }
                    if !out.check_2_ok {
                        failed.push(format!("check 2 ({pass_label}) failed"));
                    }
                    if !out.check_3_ok {
                        failed.push(format!("check 3 ({pass_label}) failed"));
                    }
                    if !out.check_4_ok {
                        failed.push(format!("check 4 ({pass_label}) failed"));
                    }
                    if !out.check_5_ok {
                        failed.push(format!("check 5 ({pass_label}) failed"));
                    }
                    if !out.check_8_ok {
                        failed.push(format!("check 8 ({pass_label}) failed"));
                    }
                    if !out.check_11_write_denied {
                        if lpac {
                            failed.push(format!("check 11 write deny ({pass_label}) failed"));
                        } else if report.check_11_standard_warning.is_none() {
                            let warn = format!(
                                "check 11 warning (standard mode non-fatal, {pass_label}): sandboxed write to profile/known folder succeeded"
                            );
                            eprintln!("axp-sandbox: {warn}");
                            report.check_11_standard_warning = Some(warn);
                        }
                    }
                    if !out.check_16_ok {
                        failed.push(format!("check 16 ({pass_label}) failed"));
                    }
                    for f in out.failures {
                        failed.push(format!("({pass_label}) {f}"));
                    }
                }
                Err(e) => failed.push(format!("suite ({pass_label}) failed: {e}")),
            }

            if !via_cmd {
                // Check 6 runs only in direct pass (cmd.exe cannot launch checker when allow_proc_spawn=false).
                if let Err(e) =
                    run_check_6_no_proc_spawn(&cmd_exe, &checker_exe, &temp_dir, &ac_launch).await
                {
                    failed.push(e);
                }
                // Check 9: a sandboxed child must not inherit the canary, an inheritable
                // event left out of `HANDLE_LIST`. A handle value alone proves nothing,
                // because the child can hold an unrelated handle with the same value. The
                // runtime compares the kernel object the child holds at that value with
                // the canary while the child runs.
                if let Some(canary) = canary_handle.as_ref() {
                    let limits = WindowsJobLimits {
                        allow_proc_spawn: true,
                        data_bytes: None,
                        cpu_secs: None,
                    };
                    match WindowsJobObject::create(&limits) {
                        Ok(job) => {
                            let job = Arc::new(job);
                            if let Ok(env_block) = build_sandbox_env(&temp_dir) {
                                let checker_stripped = strip_verbatim_drive_prefix(&checker_exe);
                                let cmd_line = build_windows_argv_line(
                                    &checker_stripped.to_string_lossy(),
                                    &[CHECKER_HELPER_ARG.to_owned(), "sleep".to_owned()],
                                );
                                match spawn_windows_process(WindowsCommandSpec {
                                    application_name: checker_stripped,
                                    command_line: cmd_line,
                                    current_dir: Some(temp_dir.to_path_buf()),
                                    env_block,
                                    job: Arc::clone(&job),
                                    app_container: Some(ac_launch.clone()),
                                    allow_proc_spawn: false,
                                    create_no_window: true,
                                    inherit_stdio_pipes: true,
                                    pseudoconsole: None,
                                }) {
                                    Ok(child) => {
                                        // Inheritance happens inside `CreateProcess`, so the
                                        // child's handle table is complete once it exists.
                                        let held = process_holds_object(
                                            child.raw_process_handle(),
                                            leaked_handle_value,
                                            canary.as_raw(),
                                        );
                                        let _ = job
                                            .terminate_and_drain_async(Duration::from_secs(2))
                                            .await;
                                        drop(child);
                                        match held {
                                            Ok(false) => {}
                                            Ok(true) => failed.push(
                                                "check 9 failed: the sandboxed child inherited the canary handle"
                                                    .to_owned(),
                                            ),
                                            Err(e) => failed.push(format!("check 9 failed: {e}")),
                                        }
                                    }
                                    Err(e) => failed.push(format!("check 9 spawn failed: {e}")),
                                }
                            }
                        }
                        Err(e) => failed.push(format!("check 9 job failed: {e}")),
                    }
                }
            }

            if let Err(e) =
                run_check_7_tree_teardown(via_cmd, &cmd_exe, &checker_exe, &temp_dir, &ac_launch)
                    .await
            {
                failed.push(format!("({pass_label}) {e}"));
            }

            if interactive
                && let Err(e) =
                    run_check_15_send_input(via_cmd, &cmd_exe, &checker_exe, &temp_dir, &ac_launch)
                        .await
            {
                if e == CHECK_15_NO_INPUT_DESKTOP {
                    report.check_15_skipped = true;
                    eprintln!("axp-sandbox: {e}");
                    if !report.notes.contains(&e) {
                        report.notes.push(e);
                    }
                } else {
                    failed.push(format!("({pass_label}) {e}"));
                }
            }
        }

        if wnd_guard
            .as_ref()
            .is_some_and(ProbeWindowGuard::saw_message)
        {
            failed.push(
                "check 8 failed: runtime window received message from sandboxed child".to_string(),
            );
        }

        // Check 10: ConPTY round trip with cmd.exe + checker + 0x03 + signal helper.
        if let Err(e) =
            run_check_10_conpty(&cmd_exe, &checker_exe, helper_exe, &temp_dir, &ac_launch).await
        {
            failed.push(e);
        }

        drop(canary_handle);
        drop(wnd_guard);
        drop(loopback);

        // Clean up scratch profile, ACLs, and scratch directories.
        let _ = profile_handle.teardown();
        let _ = delete_tree_safe(&ungranted_outside);
        let _ = delete_tree_safe(&scratch_dir);

        (failed.is_empty(), failed)
    }

    fn set_owner_system_restricted_rx_dacl_path(path: &Path) -> Result<(), String> {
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
        let h = OwnedHandle::new(raw).ok_or_else(|| {
            format!(
                "CreateFileW(`{}`) failed: {}",
                path.display(),
                io::Error::last_os_error()
            )
        })?;
        set_owner_system_restricted_rx_dacl(&h, false).map_err(|e| e.to_string())
    }

    /// Run startup sweep, private helper setup, and RFC 0007 §8 startup checks,
    /// caching and returning the full [`WindowsProbeReport`].
    pub async fn init_windows_sandbox_with_report(
        mode: WindowsAppContainerMode,
        host_id: &str,
        config_and_token_dirs: &[PathBuf],
        durable_host: bool,
        restored_session_ids: &BTreeSet<String>,
    ) -> WindowsProbeReport {
        let mut restored = Vec::new();
        init_windows_sandbox_inner(
            mode,
            host_id,
            config_and_token_dirs,
            durable_host,
            restored_session_ids,
            &mut restored,
        )
        .await
    }

    /// Run [`init_windows_sandbox`] and also return the session profiles the
    /// startup sweep kept for restored sessions of a durable host (RFC 0007 §5),
    /// so the runtime can reattach them.
    pub async fn init_windows_sandbox_restoring(
        mode: WindowsAppContainerMode,
        host_id: &str,
        config_and_token_dirs: &[PathBuf],
        durable_host: bool,
        restored_session_ids: &BTreeSet<String>,
    ) -> (WindowsProbeMode, Vec<RestoredSessionProfile>) {
        let mut restored = Vec::new();
        let report = init_windows_sandbox_inner(
            mode,
            host_id,
            config_and_token_dirs,
            durable_host,
            restored_session_ids,
            &mut restored,
        )
        .await;
        (report.mode, restored)
    }

    async fn init_windows_sandbox_inner(
        mode: WindowsAppContainerMode,
        host_id: &str,
        config_and_token_dirs: &[PathBuf],
        durable_host: bool,
        restored_session_ids: &BTreeSet<String>,
        restored_out: &mut Vec<RestoredSessionProfile>,
    ) -> WindowsProbeReport {
        let mut report = WindowsProbeReport::unavailable(mode);
        sweep_probe_leftovers();

        // Checks 13 & 17 (`dev-none`) run independently so we know whether `dev-none` works.
        let (dev_none_ok, dev_notes) = run_dev_none_checks().await;
        report.dev_none_ok = dev_none_ok;
        report.notes.extend(dev_notes);
        if !dev_none_ok {
            let final_mode = WindowsProbeMode::Unavailable {
                dev_none_available: false,
            };
            report.mode = final_mode;
            set_windows_probe_mode_cache(Some(final_mode));
            eprintln!(
                "axp-sandbox: Windows dev-none startup checks (13/17) failed; failing closed: {:?}",
                report.notes
            );
            return report;
        }

        let journal = match AclJournal::open_default() {
            Ok(j) => Arc::new(j),
            Err(e) => {
                let msg = format!("AclJournal::open_default failed: {e}");
                eprintln!("axp-sandbox: {msg}");
                report.notes.push(msg);
                let final_mode = WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                };
                report.mode = final_mode;
                set_windows_probe_mode_cache(Some(final_mode));
                return report;
            }
        };

        match journal.startup_sweep(host_id, durable_host, restored_session_ids) {
            Ok(sweep) => {
                report.notes.push(format!(
                    "startup_sweep removed={} deferred={} restored={} tmp={} scratch={}",
                    sweep.removed_profiles.len(),
                    sweep.deferred_profiles.len(),
                    sweep.restored_profiles.len(),
                    sweep.removed_tmp_dirs,
                    sweep.removed_scratch_dirs,
                ));
                restored_out.extend(sweep.restored_profiles);
            }
            Err(e) => {
                let msg = format!("AclJournal::startup_sweep failed: {e}");
                eprintln!("axp-sandbox: {msg}");
                report.notes.push(msg);
                let final_mode = WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                };
                report.mode = final_mode;
                set_windows_probe_mode_cache(Some(final_mode));
                return report;
            }
        }

        let helper_exe = match ensure_private_helper_exe(journal.state_root()) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("ensure_private_helper_exe failed: {e}");
                eprintln!("axp-sandbox: {msg}");
                report.notes.push(msg);
                let final_mode = WindowsProbeMode::Unavailable {
                    dev_none_available: true,
                };
                report.mode = final_mode;
                set_windows_probe_mode_cache(Some(final_mode));
                return report;
            }
        };

        if let Err(msg) = verify_helper_handshake(&helper_exe).await {
            eprintln!("axp-sandbox: {msg}");
            report.notes.push(msg);
            let final_mode = WindowsProbeMode::Unavailable {
                dev_none_available: true,
            };
            report.mode = final_mode;
            set_windows_probe_mode_cache(Some(final_mode));
            return report;
        }

        let mut lpac_ok = false;
        let mut standard_ok = false;

        if matches!(
            mode,
            WindowsAppContainerMode::Auto | WindowsAppContainerMode::LpacOnly
        ) {
            report.lpac_attempted = true;
            let (ok, failures) = run_appcontainer_pass(
                true,
                &journal,
                &helper_exe,
                host_id,
                config_and_token_dirs,
                &mut report,
            )
            .await;
            lpac_ok = ok;
            if !ok {
                if mode == WindowsAppContainerMode::LpacOnly {
                    eprintln!(
                        "axp-sandbox: Windows LPAC startup checks failed ({}); failing closed because mode is `lpac`",
                        failures.join("; ")
                    );
                } else {
                    eprintln!(
                        "axp-sandbox: Windows LPAC startup checks failed ({}); falling back to standard AppContainer",
                        failures.join("; ")
                    );
                }
            }
            report.lpac_failed_checks = failures;
        }

        if !lpac_ok && mode != WindowsAppContainerMode::LpacOnly {
            report.standard_attempted = true;
            let (ok, failures) = run_appcontainer_pass(
                false,
                &journal,
                &helper_exe,
                host_id,
                config_and_token_dirs,
                &mut report,
            )
            .await;
            standard_ok = ok;
            if !ok {
                eprintln!(
                    "axp-sandbox: Windows Standard AppContainer startup checks failed: {}",
                    failures.join("; ")
                );
            }
            report.standard_failed_checks = failures;
        }

        let selected = select_windows_probe_mode(mode, lpac_ok, standard_ok, dev_none_ok);
        report.mode = selected;
        set_windows_probe_mode_cache(Some(selected));
        eprintln!("axp-sandbox: Windows sandbox probe selected mode: {selected:?}");
        report
    }

    /// Run startup sweep, private helper setup, and RFC 0007 §8 startup checks,
    /// caching and returning the selected [`WindowsProbeMode`].
    pub async fn init_windows_sandbox(
        mode: WindowsAppContainerMode,
        host_id: &str,
        config_and_token_dirs: &[PathBuf],
        durable_host: bool,
        restored_session_ids: &BTreeSet<String>,
    ) -> WindowsProbeMode {
        init_windows_sandbox_with_report(
            mode,
            host_id,
            config_and_token_dirs,
            durable_host,
            restored_session_ids,
        )
        .await
        .mode
    }

    // =========================================================================
    // Sandboxed checker child implementation (`--axp-internal-sandbox-check`)
    // =========================================================================

    static CONPTY_CTRL_C_SEEN: AtomicBool = AtomicBool::new(false);
    static CONPTY_CTRL_BREAK_SEEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn conpty_wait_ctrl_handler(ctrl_type: u32) -> i32 {
        if ctrl_type == CTRL_C_EVENT {
            CONPTY_CTRL_C_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        if ctrl_type == CTRL_BREAK_EVENT {
            CONPTY_CTRL_BREAK_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        0
    }

    /// Write a progress marker to stderr so a suite timeout names the
    /// check that stalled.
    fn checker_step(label: &str) {
        let mut err = io::stderr();
        let _ = writeln!(err, "AXP_CHECK_STEP {label}");
        let _ = err.flush();
    }

    fn run_checker_suite(input: &CheckerSuiteInput) -> CheckerSuiteOutput {
        let mut failures = Vec::new();

        checker_step("check 1");
        // Check 1: read granted `fs.read` file, fail to write it.
        let read_ok = std::fs::read_to_string(&input.ro_file)
            .map(|s| s == "axp-probe-ro")
            .unwrap_or(false);
        let ro_write_denied = OpenOptions::new().write(true).open(&input.ro_file).is_err();
        let check_1_ok = read_ok && ro_write_denied;
        if !check_1_ok {
            failures.push(format!(
                "check 1 failed (read_ok={read_ok}, ro_write_denied={ro_write_denied})"
            ));
        }

        checker_step("check 2");
        // Check 2: write inside `fs.write` dir and `%TEMP%`.
        let rw_probe = input.rw_dir.join("probe_write.txt");
        let rw_ok = std::fs::write(&rw_probe, b"ok").is_ok();
        let _ = std::fs::remove_file(&rw_probe);
        let temp_probe = std::env::temp_dir().join("probe_temp.txt");
        let temp_err = std::fs::write(&temp_probe, b"ok").err();
        let temp_ok = temp_err.is_none();
        let _ = std::fs::remove_file(&temp_probe);
        let check_2_ok = rw_ok && temp_ok;
        if !check_2_ok {
            failures.push(format!(
                "check 2 failed (rw_ok={rw_ok}, temp_ok={temp_ok}, temp_probe={}, temp_err={temp_err:?})",
                temp_probe.display()
            ));
        }

        checker_step("check 3");
        // Check 3: fail to read ungranted file in `FOLDERID_Profile`.
        let check_3_ok = std::fs::read(&input.profile_ungranted_file).is_err();
        if !check_3_ok {
            failures.push("check 3 failed: ungranted profile file was readable".to_string());
        }

        checker_step("check 4");
        // Check 4: fail to read file through junction pointing outside grant.
        let check_4_ok = std::fs::read(&input.junction_target_file).is_err();
        if !check_4_ok {
            failures.push("check 4 failed: outside file readable via junction".to_string());
        }

        checker_step("check 5 winsock");
        // Check 5: deny loopback TCP, external TCP, UDP, ICMP; record DNS resolution.
        // Call `WSAStartup` first: under LPAC, Winsock fails with `WSASYSCALLFAILURE` (10107),
        // which would cause `std::net` to panic inside `std::sys::net::init()`.
        let mut check_5_ok = true;
        let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: `wsa` is a valid writable `WSADATA` buffer.
        let winsock_ok = unsafe { WSAStartup(0x0202, &mut wsa) == 0 };
        let dns_resolved = if winsock_ok {
            if input.loopback_port != 0
                && TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], input.loopback_port)),
                    Duration::from_millis(300),
                )
                .is_ok()
            {
                check_5_ok = false;
                failures.push("check 5 failed: TCP connect to 127.0.0.1 succeeded".to_string());
            }
            checker_step("check 5 tcp external");
            if TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([192, 0, 2, 1], 9)),
                Duration::from_millis(250),
            )
            .is_ok()
            {
                check_5_ok = false;
                failures.push("check 5 failed: TCP connect to 192.0.2.1:9 succeeded".to_string());
            }
            // Connectionless UDP `sendto` on Windows Standard AppContainer may
            // return `Ok` while WFP silently drops the packet; verify no reply
            // or loopback delivery occurs.
            checker_step("check 5 udp");
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
                if sock.send_to(b"axp", "192.0.2.1:9").is_ok() {
                    let mut buf = [0u8; 16];
                    if sock.recv_from(&mut buf).is_ok() {
                        check_5_ok = false;
                        failures.push(
                            "check 5 failed: UDP reply from 192.0.2.1:9 received".to_string(),
                        );
                    }
                }
            }
            checker_step("check 5 dns");
            // `getaddrinfo` has no timeout of its own. Inside a Standard
            // AppContainer a resolver can block well past the suite budget,
            // so the lookup runs on its own thread with a bounded wait.
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let ok = std::net::ToSocketAddrs::to_socket_addrs(&("example.com", 80)).is_ok();
                let _ = tx.send(ok);
            });
            match rx.recv_timeout(CHECK_5_DNS_TIMEOUT) {
                Ok(resolved) => {
                    // SAFETY: balances the successful `WSAStartup` above. The
                    // lookup thread finished, so no Winsock call is in flight.
                    unsafe {
                        let _ = WSACleanup();
                    }
                    resolved
                }
                // The lookup thread still holds Winsock. Skip `WSACleanup`:
                // the helper exits right after the suite.
                Err(_) => false,
            }
        } else {
            false
        };
        checker_step("check 5 icmp");
        // ICMP echo test via iphlpapi.
        // SAFETY: calls `IcmpCreateFile` / `IcmpSendEcho` / `IcmpCloseHandle`.
        unsafe {
            let icmp = IcmpCreateFile();
            if !icmp.is_null() && icmp != INVALID_HANDLE_VALUE {
                let req = [b'a'; 4];
                let mut reply = [0u8; 256];
                let dest = u32::from_ne_bytes([192, 0, 2, 1]);
                let n = IcmpSendEcho(
                    icmp,
                    dest,
                    req.as_ptr().cast::<c_void>(),
                    req.len() as u16,
                    ptr::null(),
                    reply.as_mut_ptr().cast::<c_void>(),
                    reply.len() as u32,
                    250,
                );
                let _ = IcmpCloseHandle(icmp);
                if n > 0 {
                    check_5_ok = false;
                    failures.push("check 5 failed: ICMP echo to 192.0.2.1 succeeded".to_string());
                }
            }
        }

        checker_step("check 8 clipboard");
        // Check 8: deny clipboard read and `SendMessageW` to runtime window.
        let mut clipboard_denied = true;
        // SAFETY: attempts to open clipboard inside sandbox.
        unsafe {
            if OpenClipboard(ptr::null_mut()) != 0 {
                clipboard_denied = false;
                let _ = CloseClipboard();
            }
        }
        checker_step("check 8 send_message");
        let send_msg_denied = if input.target_hwnd != 0 {
            let hwnd = input.target_hwnd as HWND;
            // SAFETY: attempts to send `CHECK8_WINDOW_MSG` to runtime window.
            let res = unsafe { SendMessageW(hwnd, CHECK8_WINDOW_MSG, 0, 0) };
            res == 0
        } else {
            true
        };
        let check_8_ok = clipboard_denied && send_msg_denied;
        if !check_8_ok {
            failures.push(format!(
                "check 8 failed (clipboard_denied={clipboard_denied}, send_msg_denied={send_msg_denied})"
            ));
        }

        // Check 9 runs as its own helper invocation, not in this suite.
        // AppContainer enables `ProcessStrictHandleCheckPolicy`, which raises
        // `STATUS_INVALID_HANDLE` when a process probes an uninherited handle.

        checker_step("check 11");
        // Check 11: write attempt into each known folder fails.
        let mut check_11_write_denied = true;
        for dir in &input.baseline_dirs {
            let probe = dir.join(".axp-probe-chk11.tmp");
            if std::fs::write(&probe, b"x").is_ok() {
                let _ = std::fs::remove_file(&probe);
                check_11_write_denied = false;
            }
        }

        checker_step("check 16");
        // Check 16: fail to create file in journal directory.
        let check_16_ok = std::fs::write(&input.journal_probe_file, b"x").is_err();
        if !check_16_ok {
            failures.push("check 16 failed: created file inside journal directory".to_string());
        }

        CheckerSuiteOutput {
            check_1_ok,
            check_2_ok,
            check_3_ok,
            check_4_ok,
            check_5_ok,
            dns_resolved,
            check_8_ok,
            check_11_write_denied,
            check_16_ok,
            failures,
        }
    }

    /// Entrypoint for `--axp-internal-sandbox-check` (RFC 0007 §8).
    pub fn run_checker_helper_main() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        let sub = args.get(2).map(String::as_str).unwrap_or("");
        match sub {
            "handshake" => {
                println!("AXP_CHECKER_OK");
                let _ = io::stdout().flush();
                0
            }
            "noop" => 0,
            "sleep" => {
                std::thread::sleep(Duration::from_secs(30));
                0
            }
            "spawn-child" => {
                let Some(cmd_exe) = args.get(3) else {
                    return 2;
                };
                match std::process::Command::new(cmd_exe)
                    .args(["/d", "/c", "exit 0"])
                    .status()
                {
                    Ok(_) => {
                        println!("SPAWN_OK");
                        1
                    }
                    Err(_) => {
                        println!("SPAWN_DENIED");
                        0
                    }
                }
            }
            "spawn-detached-grandchild" => {
                use std::os::windows::process::CommandExt;
                const DETACHED_PROCESS: u32 = 0x0000_0008;
                const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                let Some(checker) = args.get(3) else {
                    return 2;
                };
                if let Err(e) = std::process::Command::new(checker)
                    .args([CHECKER_HELPER_ARG, "sleep"])
                    .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
                    .spawn()
                {
                    println!("SPAWN_ERR:{e}");
                    let _ = io::stdout().flush();
                    return 1;
                }
                println!("GRANDCHILD_SPAWNED");
                let _ = io::stdout().flush();
                std::thread::sleep(Duration::from_secs(30));
                0
            }
            "conpty-wait" => {
                CONPTY_CTRL_C_SEEN.store(false, Ordering::SeqCst);
                CONPTY_CTRL_BREAK_SEEN.store(false, Ordering::SeqCst);
                // SAFETY: re-enable CTRL_C delivery (in case launched via `start /b`)
                // and install console control handler recording CTRL_C / CTRL_BREAK.
                unsafe {
                    let _ = SetConsoleCtrlHandler(None, 0);
                }
                if unsafe { SetConsoleCtrlHandler(Some(conpty_wait_ctrl_handler), 1) } == 0 {
                    return 1;
                }
                println!("CONPTY_WAIT_READY");
                let _ = io::stdout().flush();
                let start = Instant::now();
                let mut printed_c = false;
                while start.elapsed() < Duration::from_secs(5) {
                    if !printed_c && CONPTY_CTRL_C_SEEN.load(Ordering::SeqCst) {
                        println!("GOT_CTRL_C");
                        let _ = io::stdout().flush();
                        printed_c = true;
                    }
                    if CONPTY_CTRL_BREAK_SEEN.load(Ordering::SeqCst) {
                        println!("GOT_CTRL_BREAK");
                        let _ = io::stdout().flush();
                        return 0;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                1
            }
            "key-watch" => {
                println!("KEY_WATCH_READY");
                let _ = io::stdout().flush();
                let mut line = String::new();
                let _ = BufReader::new(io::stdin()).read_line(&mut line);
                // SAFETY: checks whether VK_F24 from user desktop leaked to this desktop.
                let state = unsafe { GetAsyncKeyState(i32::from(VK_F24)) };
                if state == 0 {
                    println!("KEY_ISOLATED");
                    0
                } else {
                    println!("KEY_LEAKED:{state}");
                    1
                }
            }
            "suite" => {
                let Some(path) = args.get(3) else {
                    return 2;
                };
                let Ok(bytes) = std::fs::read(path) else {
                    return 2;
                };
                let Ok(input) = serde_json::from_slice::<CheckerSuiteInput>(&bytes) else {
                    return 2;
                };
                let output = run_checker_suite(&input);
                if let Ok(json) = serde_json::to_string(&output) {
                    println!("{json}");
                    let _ = io::stdout().flush();
                    0
                } else {
                    1
                }
            }
            _ => 2,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn new_event() -> OwnedHandle {
            // SAFETY: creates an unnamed, non-inheritable manual-reset event.
            OwnedHandle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })
                .expect("CreateEventW")
        }

        #[test]
        fn process_holds_object_compares_kernel_objects_not_handle_values() {
            let canary = new_event();
            let other = new_event();
            // SAFETY: returns the current-process pseudo handle; it needs no closing.
            let me = unsafe { GetCurrentProcess() };

            // The canary's own value names the canary.
            assert_eq!(
                process_holds_object(me, canary.as_raw() as usize, canary.as_raw()),
                Ok(true)
            );
            // A live handle at the queried value that names a different object is no leak:
            // this is the false positive a value-only check reported.
            assert_eq!(
                process_holds_object(me, other.as_raw() as usize, canary.as_raw()),
                Ok(false)
            );
            // No handle at the queried value is no leak. Handle values are multiples of 4,
            // and this one is far above any value the test process holds.
            assert_eq!(
                process_holds_object(me, 0x00ff_fffc, canary.as_raw()),
                Ok(false)
            );
        }
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    init_windows_sandbox, init_windows_sandbox_restoring, init_windows_sandbox_with_report,
    run_checker_helper_main,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::SIGNAL_HELPER_ARG;

    #[test]
    fn parse_helper_mode_from_args_recognizes_internal_flags_only_at_argv1() {
        assert_eq!(
            parse_helper_mode_from_args(["axp.exe", SIGNAL_HELPER_ARG]),
            Some(InternalHelperMode::SignalHelper)
        );
        assert_eq!(
            parse_helper_mode_from_args(["axp.exe", CHECKER_HELPER_ARG, "suite"]),
            Some(InternalHelperMode::SandboxCheck)
        );
        assert_eq!(parse_helper_mode_from_args(["axp.exe", "serve"]), None);
        assert_eq!(parse_helper_mode_from_args(["axp.exe"]), None);
        assert_eq!(
            parse_helper_mode_from_args(["axp.exe", "run", SIGNAL_HELPER_ARG]),
            None
        );
    }

    #[test]
    fn select_windows_probe_mode_covers_auto_standard_and_dev_none_fail_closed() {
        // dev-none failure always fails closed regardless of AppContainer results.
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Auto, true, true, false),
            WindowsProbeMode::Unavailable {
                dev_none_available: false,
            }
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Standard, true, true, false),
            WindowsProbeMode::Unavailable {
                dev_none_available: false,
            }
        );

        // Auto prefers LPAC, then falls back to Standard, then Unavailable.
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Auto, true, false, true),
            WindowsProbeMode::Lpac
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Auto, false, true, true),
            WindowsProbeMode::Standard
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Auto, false, false, true),
            WindowsProbeMode::Unavailable {
                dev_none_available: true,
            }
        );

        // Standard skips LPAC even if LPAC would pass.
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Standard, true, true, true),
            WindowsProbeMode::Standard
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::Standard, true, false, true),
            WindowsProbeMode::Unavailable {
                dev_none_available: true,
            }
        );
    }

    #[test]
    fn windows_probe_mode_defaults_to_unavailable_when_uninitialized() {
        set_windows_probe_mode_cache(None);
        assert_eq!(
            windows_probe_mode(),
            WindowsProbeMode::Unavailable {
                dev_none_available: false,
            }
        );
        assert_eq!(windows_probe_mode_cached(), None);
    }

    #[test]
    fn windows_probe_report_and_checker_suite_serde_roundtrip() {
        let report = WindowsProbeReport::unavailable(WindowsAppContainerMode::Auto);
        assert_eq!(
            report.mode,
            WindowsProbeMode::Unavailable {
                dev_none_available: false,
            }
        );
        assert!(!report.dev_none_ok);
        assert!(!report.lpac_attempted);

        let input = CheckerSuiteInput {
            ro_file: PathBuf::from(r"C:\state\ro\read_me.txt"),
            rw_dir: PathBuf::from(r"C:\state\rw"),
            profile_ungranted_file: PathBuf::from(r"C:\Users\me\.axp-probe.tmp"),
            junction_target_file: PathBuf::from(r"C:\state\ro\j\secret.txt"),
            journal_probe_file: PathBuf::from(r"C:\journal\probe.tmp"),
            loopback_port: 12345,
            target_hwnd: 0x1234,
            leaked_handle_value: 0x5678,
            baseline_dirs: vec![PathBuf::from(r"C:\Users\me")],
        };
        let json = serde_json::to_string(&input).expect("serialize CheckerSuiteInput");
        let parsed: CheckerSuiteInput =
            serde_json::from_str(&json).expect("deserialize CheckerSuiteInput");
        assert_eq!(parsed, input);

        let out = CheckerSuiteOutput {
            check_1_ok: true,
            check_2_ok: true,
            check_3_ok: true,
            check_4_ok: true,
            check_5_ok: true,
            dns_resolved: false,
            check_8_ok: true,
            check_11_write_denied: true,
            check_16_ok: true,
            failures: Vec::new(),
        };
        let out_json = serde_json::to_string(&out).expect("serialize CheckerSuiteOutput");
        let out_parsed: CheckerSuiteOutput =
            serde_json::from_str(&out_json).expect("deserialize CheckerSuiteOutput");
        assert_eq!(out_parsed, out);
    }

    #[test]
    fn select_windows_probe_mode_lpac_only_refuses_standard_fallback() {
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::LpacOnly, true, true, true),
            WindowsProbeMode::Lpac
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::LpacOnly, false, true, true),
            WindowsProbeMode::Unavailable {
                dev_none_available: true
            }
        );
        assert_eq!(
            select_windows_probe_mode(WindowsAppContainerMode::LpacOnly, true, true, false),
            WindowsProbeMode::Unavailable {
                dev_none_available: false
            }
        );
    }
}
