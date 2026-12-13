//! Windows ConPTY pseudoterminal backend and signal helper (RFC 0007 §7).
//!
//! Pure-Rust signal classification, signal-helper command protocol parsing, and
//! [`WindowsPtySpawnSpec`] validation compile and are unit-tested on all host
//! platforms. Win32 ConPTY FFI (`CreatePseudoConsole`, `ResizePseudoConsole`,
//! `ClosePseudoConsole`, `SetConsoleCtrlHandler`, `GenerateConsoleCtrlEvent`)
//! lives behind `#[cfg(target_os = "windows")]`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use axp_proto::TerminalSignal;

use crate::windows::WindowsSandboxError;
use crate::windows::process::build_windows_argv_line;

/// CLI flag passed to the private `axp-<sha256>.exe` copy when spawned as an
/// out-of-sandbox ConPTY signal helper (RFC 0007 §7).
pub const SIGNAL_HELPER_ARG: &str = "--axp-internal-signal-helper";

/// Wire command written to the signal helper's stdin pipe to raise
/// `CTRL_BREAK_EVENT` in the attached pseudoconsole.
pub const SIGNAL_HELPER_QUIT_CMD: &[u8] = b"QUIT\n";

/// Default grace period before `TerminateJobObject` after `ClosePseudoConsole`.
pub const DEFAULT_CONPTY_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Platform-neutral action corresponding to an RFC 0003 [`TerminalSignal`] on
/// Windows ConPTY (RFC 0007 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsTerminalSignalAction {
    /// Write `0x03` (`ETX` / Ctrl-C) to the pseudoconsole input pipe.
    WriteCtrlC,
    /// Instruct the attached out-of-sandbox signal helper to call
    /// `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0)`.
    SendCtrlBreakViaHelper,
    /// Call `ClosePseudoConsole` (raising `CTRL_CLOSE_EVENT`), wait for the
    /// grace period, then call `TerminateJobObject`.
    CloseThenTerminate,
    /// Call `TerminateJobObject` immediately.
    TerminateNow,
}

/// Map an RFC 0003 [`TerminalSignal`] to its Windows ConPTY action (RFC 0007 §7).
pub fn classify_terminal_signal(signal: TerminalSignal) -> WindowsTerminalSignalAction {
    match signal {
        TerminalSignal::Int => WindowsTerminalSignalAction::WriteCtrlC,
        TerminalSignal::Quit => WindowsTerminalSignalAction::SendCtrlBreakViaHelper,
        TerminalSignal::Hup | TerminalSignal::Term => {
            WindowsTerminalSignalAction::CloseThenTerminate
        }
        TerminalSignal::Kill => WindowsTerminalSignalAction::TerminateNow,
    }
}

/// Parsed command received by the out-of-sandbox ConPTY signal helper over its
/// inherited stdin pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalHelperCommand {
    /// Raise `CTRL_BREAK_EVENT` on the attached pseudoconsole.
    Quit,
}

/// Parse one line from the signal helper's stdin pipe.
pub fn parse_signal_helper_line(line: &str) -> Option<SignalHelperCommand> {
    match line.trim() {
        "QUIT" => Some(SignalHelperCommand::Quit),
        _ => None,
    }
}

/// Cross-OS specification for spawning a sandboxed shell inside a Windows
/// ConPTY pseudoconsole together with its out-of-sandbox signal helper
/// (RFC 0007 §§3, 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsPtySpawnSpec {
    /// Resolved executable path passed as `lpApplicationName`.
    pub application_name: PathBuf,
    /// Full Win32 command line passed as `lpCommandLine`.
    pub command_line: String,
    /// Optional working directory (`\\?\` prefix stripped).
    pub current_dir: Option<PathBuf>,
    /// Double-NUL-terminated sorted UTF-16 environment block.
    pub env_block: Vec<u16>,
    /// Initial pseudoconsole width in character columns (> 0).
    pub cols: u16,
    /// Initial pseudoconsole height in character rows (> 0).
    pub rows: u16,
    /// Whether descendants may spawn further child processes.
    pub allow_proc_spawn: bool,
    /// Path to the verified `<state_root>\bin\axp-<sha256>.exe` private copy
    /// used to run the out-of-sandbox signal helper.
    pub private_helper_exe: PathBuf,
}

impl WindowsPtySpawnSpec {
    /// Format the shell command line for a Windows ConPTY terminal:
    /// `cmd.exe /d` when `argv` is `None`, or `build_windows_argv_line` when
    /// explicit `argv` is supplied (RFC 0007 §7).
    pub fn format_shell_command_line(
        resolved_program: &Path,
        argv: Option<&[String]>,
    ) -> Result<String, WindowsSandboxError> {
        match argv {
            None => {
                let exe = resolved_program.to_string_lossy();
                Ok(build_windows_argv_line(&exe, &["/d".to_owned()]))
            }
            Some([]) => Err(WindowsSandboxError::InvalidPolicy {
                reason: "terminal argv must not be empty".to_string(),
            }),
            Some([program, args @ ..]) => Ok(build_windows_argv_line(program, args)),
        }
    }

    /// Validate pseudoconsole dimensions and executable paths before launch.
    pub fn validate(&self) -> Result<(), WindowsSandboxError> {
        if self.cols == 0 || self.rows == 0 {
            return Err(WindowsSandboxError::InvalidPolicy {
                reason: "terminal cols and rows must be greater than 0".to_string(),
            });
        }
        if self.application_name.as_os_str().is_empty() {
            return Err(WindowsSandboxError::InvalidPolicy {
                reason: "terminal application_name must not be empty".to_string(),
            });
        }
        if self.command_line.contains('\0') {
            return Err(WindowsSandboxError::InvalidPolicy {
                reason: "terminal command_line must not contain NUL bytes".to_string(),
            });
        }
        if self.private_helper_exe.as_os_str().is_empty() {
            return Err(WindowsSandboxError::InvalidPolicy {
                reason: "private_helper_exe must not be empty".to_string(),
            });
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem::size_of;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axp_proto::TerminalSignal;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Console::{
        COORD, CTRL_BREAK_EVENT, CTRL_C_EVENT, ClosePseudoConsole, CreatePseudoConsole,
        GenerateConsoleCtrlEvent, GetStdHandle, HPCON, ResizePseudoConsole, STD_INPUT_HANDLE,
        SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    };

    use super::{
        SIGNAL_HELPER_ARG, SIGNAL_HELPER_QUIT_CMD, SignalHelperCommand, WindowsPtySpawnSpec,
        WindowsTerminalSignalAction, classify_terminal_signal, parse_signal_helper_line,
    };
    use crate::windows::WindowsSandboxError;
    use crate::windows::job::{WindowsJobExit, WindowsJobObject};
    use crate::windows::process::{
        WindowsAppContainerLaunch, WindowsChild, WindowsCommandSpec, build_windows_argv_line,
        spawn_windows_process, strip_verbatim_drive_prefix,
    };
    use crate::windows::profile::{
        OwnedHandle, path_to_wide_nul, to_wide_nul, verify_private_helper_exe,
    };

    const JOB_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Debug, Clone, Copy)]
    struct SendHpcon(HPCON);

    // SAFETY: ConPTY `HPCON` is a kernel pseudoconsole handle valid across threads;
    // `ClosePseudoConsole` and `ResizePseudoConsole` access are serialized via mutex.
    unsafe impl Send for SendHpcon {}
    // SAFETY: See `Send` impl.
    unsafe impl Sync for SendHpcon {}

    struct AttrListGuard {
        storage: Vec<usize>,
        initialized: bool,
    }

    impl AttrListGuard {
        fn new(count: u32) -> Result<Self, WindowsSandboxError> {
            let mut byte_size: usize = 0;
            // SAFETY: query required byte size for `count` attributes.
            unsafe {
                let _ =
                    InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut byte_size);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || byte_size == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("InitializeProcThreadAttributeList size query failed: {err}"),
                });
            }
            let words = byte_size.div_ceil(size_of::<usize>());
            let mut storage = vec![0usize; words];
            // SAFETY: `storage` is pointer-aligned with at least `byte_size` bytes.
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

        fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.storage.as_mut_ptr().cast::<c_void>()
        }
    }

    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            if self.initialized {
                // SAFETY: `self.storage` was initialized by `InitializeProcThreadAttributeList`.
                unsafe {
                    DeleteProcThreadAttributeList(self.as_ptr());
                }
            }
        }
    }

    fn create_pipe_pair(
        inheritable: bool,
        child_is_read: bool,
    ) -> Result<(OwnedHandle, OwnedHandle), WindowsSandboxError> {
        let mut read_raw: HANDLE = ptr::null_mut();
        let mut write_raw: HANDLE = ptr::null_mut();
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: i32::from(inheritable),
        };
        // SAFETY: `read_raw`, `write_raw`, and `sa` are valid stack pointers.
        if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) } == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!("CreatePipe failed: {}", io::Error::last_os_error()),
            });
        }
        let read_h = OwnedHandle::new(read_raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: "CreatePipe returned invalid read handle".to_string(),
        })?;
        let write_h = OwnedHandle::new(write_raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: "CreatePipe returned invalid write handle".to_string(),
        })?;

        if inheritable {
            let parent_raw = if child_is_read {
                write_h.as_raw()
            } else {
                read_h.as_raw()
            };
            // SAFETY: clear `HANDLE_FLAG_INHERIT` on the parent end so the child never inherits it.
            if unsafe { SetHandleInformation(parent_raw, HANDLE_FLAG_INHERIT, 0) } == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetHandleInformation(clear inherit) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
        }
        Ok((read_h, write_h))
    }

    fn owned_handle_into_std_file(handle: OwnedHandle) -> File {
        let raw = handle.as_raw();
        std::mem::forget(handle);
        // SAFETY: exclusive ownership of the open Win32 handle transfers to `File`.
        unsafe { File::from_raw_handle(raw as RawHandle) }
    }

    fn clamp_coord(cols: u16, rows: u16) -> COORD {
        COORD {
            X: cols.min(i16::MAX as u16) as i16,
            Y: rows.min(i16::MAX as u16) as i16,
        }
    }

    fn spawn_signal_helper(
        private_helper_exe: &std::path::Path,
        hpcon: HPCON,
        env_block: &[u16],
    ) -> Result<(File, OwnedHandle), WindowsSandboxError> {
        // Hold FILE_SHARE_READ-only verified handle across `CreateProcessW` so the
        // private helper copy cannot be swapped between hash verification and launch.
        let _verified_file = verify_private_helper_exe(private_helper_exe)?;

        let (helper_stdin_r, helper_stdin_w) = create_pipe_pair(true, true)?;

        let mut attr_list = AttrListGuard::new(2)?;
        // SAFETY: `hpcon` is an open pseudoconsole handle valid across `CreateProcessW`.
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpcon as *const c_void,
                size_of::<HPCON>(),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "UpdateProcThreadAttribute(PSEUDOCONSOLE) for signal helper failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }

        let mut inherited = [helper_stdin_r.as_raw()];
        // SAFETY: `inherited` remains alive across `CreateProcessW`.
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherited.as_mut_ptr().cast::<c_void>(),
                size_of::<[HANDLE; 1]>(),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "UpdateProcThreadAttribute(HANDLE_LIST) for signal helper failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = helper_stdin_r.as_raw();
        si.StartupInfo.hStdOutput = ptr::null_mut();
        si.StartupInfo.hStdError = ptr::null_mut();
        si.lpAttributeList = attr_list.as_ptr();

        let helper_stripped = strip_verbatim_drive_prefix(private_helper_exe);
        let app_name_w = path_to_wide_nul(&helper_stripped);
        let cmd_line = build_windows_argv_line(
            &helper_stripped.to_string_lossy(),
            &[SIGNAL_HELPER_ARG.to_owned()],
        );
        let mut cmd_line_w = to_wide_nul(&cmd_line);

        let mut env_buf: Vec<u16> = if env_block.is_empty() {
            vec![0, 0]
        } else {
            env_block.to_vec()
        };
        if env_buf.len() == 1 {
            env_buf.push(0);
        }

        let mut pi = PROCESS_INFORMATION::default();
        // Outside AppContainer and outside the tree's Job Object (RFC 0007 §7).
        // Do NOT pass `CREATE_NO_WINDOW`: it detaches the helper from `hpcon` into
        // a separate hidden console, preventing `GenerateConsoleCtrlEvent` from
        // reaching processes attached to the ConPTY.
        let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
        // SAFETY: all wide buffers, `si.lpAttributeList`, `inherited`, and `env_buf` stay valid
        // across `CreateProcessW`.
        let ok = unsafe {
            CreateProcessW(
                app_name_w.as_ptr(),
                cmd_line_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1, // bInheritHandles = TRUE (restricted to `HANDLE_LIST`)
                flags,
                env_buf.as_ptr().cast::<c_void>(),
                ptr::null(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "CreateProcessW(`{}`) for signal helper failed: {}",
                    helper_stripped.display(),
                    io::Error::last_os_error()
                ),
            });
        }

        if !pi.hThread.is_null() && pi.hThread != INVALID_HANDLE_VALUE {
            // SAFETY: close primary thread handle immediately.
            unsafe {
                let _ = CloseHandle(pi.hThread);
            }
        }
        let process_handle =
            OwnedHandle::new(pi.hProcess).ok_or_else(|| WindowsSandboxError::Apply {
                reason: "CreateProcessW returned invalid signal helper process handle".to_string(),
            })?;

        // Drop child read handle in parent immediately so closing `helper_stdin_w` sends EOF.
        drop(helper_stdin_r);

        Ok((owned_handle_into_std_file(helper_stdin_w), process_handle))
    }

    /// Concurrent I/O, resize, close, and signal handle for a Windows ConPTY
    /// terminal (RFC 0007 §7).
    #[derive(Debug)]
    pub struct WindowsPtyIo {
        hpcon: Mutex<Option<SendHpcon>>,
        closed: AtomicBool,
        input: Arc<File>,
        write_gate: tokio::sync::Mutex<()>,
        output: Arc<File>,
        output_gate: Arc<tokio::sync::Mutex<()>>,
        job: Arc<WindowsJobObject>,
        helper_stdin: Mutex<Option<File>>,
        helper_process: Mutex<Option<OwnedHandle>>,
    }

    impl WindowsPtyIo {
        /// Read available bytes from the ConPTY output pipe.
        ///
        /// Returns `Ok(0)` once the pseudoconsole has closed and drained.
        pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let _guard = self.output_gate.lock().await;
            let output = Arc::clone(&self.output);
            let max = buf.len().min(64 * 1024);
            let (tmp, res) = tokio::task::spawn_blocking(move || {
                let mut tmp = vec![0u8; max];
                let res = (&*output).read(&mut tmp);
                (tmp, res)
            })
            .await
            .map_err(|e| io::Error::other(format!("ConPTY read task failed: {e}")))?;

            match res {
                Ok(n) => {
                    buf[..n].copy_from_slice(&tmp[..n]);
                    Ok(n)
                }
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(0),
                Err(e) => Err(e),
            }
        }

        /// Write up to `buf.len()` bytes to the ConPTY input pipe.
        pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let _guard = self.write_gate.lock().await;
            let input = Arc::clone(&self.input);
            let chunk = buf[..buf.len().min(64 * 1024)].to_vec();
            tokio::task::spawn_blocking(move || (&*input).write(&chunk))
                .await
                .map_err(|e| io::Error::other(format!("ConPTY write task failed: {e}")))?
        }

        /// Write all of `buf` to the ConPTY input pipe.
        pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
            while !buf.is_empty() {
                let n = self.write(buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer to ConPTY",
                    ));
                }
                buf = &buf[n..];
            }
            Ok(())
        }

        /// Resize the pseudoconsole (`ResizePseudoConsole`).
        pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
            if cols == 0 || rows == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "terminal cols and rows must be greater than 0",
                ));
            }
            let guard = self
                .hpcon
                .lock()
                .map_err(|_| io::Error::other("ConPTY handle lock poisoned"))?;
            let Some(hpcon) = *guard else {
                return Ok(());
            };
            let coord = clamp_coord(cols, rows);
            // SAFETY: `hpcon.0` is an open pseudoconsole handle guarded by `self.hpcon`.
            let hr = unsafe { ResizePseudoConsole(hpcon.0, coord) };
            if hr < 0 {
                Err(io::Error::other(format!(
                    "ResizePseudoConsole failed: 0x{:08x}",
                    hr as u32
                )))
            } else {
                Ok(())
            }
        }

        /// Close the pseudoconsole (`ClosePseudoConsole`) on a blocking thread
        /// while ensuring the output pipe keeps draining until `ClosePseudoConsole`
        /// returns so it never deadlocks (RFC 0007 §7).
        pub async fn close_pseudoconsole(&self) -> io::Result<()> {
            // Stop the out-of-sandbox signal helper before calling
            // `ClosePseudoConsole`: the helper is attached to `hpcon` and
            // blocks on stdin, so `ClosePseudoConsole` would otherwise wait on
            // it to exit.
            self.stop_signal_helper().await;

            let hpcon_opt = {
                let mut guard = self
                    .hpcon
                    .lock()
                    .map_err(|_| io::Error::other("ConPTY handle lock poisoned"))?;
                guard.take()
            };
            self.closed.store(true, Ordering::SeqCst);
            let Some(hpcon) = hpcon_opt else {
                return Ok(());
            };

            let mut close_handle = tokio::task::spawn_blocking(move || {
                // SAFETY: `hpcon.0` was taken exclusively from `self.hpcon` and has not been closed.
                unsafe {
                    ClosePseudoConsole(hpcon.0);
                }
            });

            loop {
                tokio::select! {
                    res = &mut close_handle => {
                        return res.map_err(|e| io::Error::other(format!("ClosePseudoConsole task failed: {e}")));
                    }
                    _ = async {
                        if let Ok(_gate) = self.output_gate.try_lock() {
                            let output = Arc::clone(&self.output);
                            let _ = tokio::task::spawn_blocking(move || {
                                let mut sink = [0u8; 8192];
                                (&*output).read(&mut sink)
                            }).await;
                        } else {
                            // External `io.read()` is actively draining the output pipe.
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    } => {}
                }
            }
        }

        /// Send `signal` to the ConPTY terminal per RFC 0007 §7:
        /// - `INT`: writes `0x03` to the pseudoconsole input pipe.
        /// - `QUIT`: requests the attached signal helper to raise `CTRL_BREAK_EVENT`.
        /// - `HUP` / `TERM`: calls `ClosePseudoConsole` (raising `CTRL_CLOSE_EVENT`).
        /// - `KILL`: calls `TerminateJobObject`.
        pub async fn signal(&self, signal: TerminalSignal) -> io::Result<()> {
            match classify_terminal_signal(signal) {
                WindowsTerminalSignalAction::WriteCtrlC => self.write_all(&[0x03]).await,
                WindowsTerminalSignalAction::SendCtrlBreakViaHelper => {
                    let helper_file = {
                        let guard = self
                            .helper_stdin
                            .lock()
                            .map_err(|_| io::Error::other("signal helper lock poisoned"))?;
                        match &*guard {
                            Some(f) => f.try_clone()?,
                            None => return Ok(()),
                        }
                    };
                    tokio::task::spawn_blocking(move || -> io::Result<()> {
                        let mut f = helper_file;
                        f.write_all(SIGNAL_HELPER_QUIT_CMD)?;
                        f.flush()
                    })
                    .await
                    .map_err(|e| io::Error::other(format!("signal helper write failed: {e}")))?
                }
                WindowsTerminalSignalAction::CloseThenTerminate => self.close_pseudoconsole().await,
                WindowsTerminalSignalAction::TerminateNow => self
                    .job
                    .terminate(1)
                    .map_err(|e| io::Error::other(e.to_string())),
            }
        }

        /// Send `signal` and, for `HUP` / `TERM`, wait up to `grace` before
        /// escalating to `TerminateJobObject` (RFC 0007 §7).
        pub async fn signal_with_grace(
            &self,
            signal: TerminalSignal,
            grace: Duration,
        ) -> io::Result<()> {
            match classify_terminal_signal(signal) {
                WindowsTerminalSignalAction::CloseThenTerminate => {
                    self.close_pseudoconsole().await?;
                    let deadline = tokio::time::Instant::now() + grace;
                    let mut backoff = Duration::from_millis(5);
                    loop {
                        match self.job.active_process_count() {
                            Ok(0) => break,
                            Ok(_) if tokio::time::Instant::now() >= deadline => {
                                let _ = self.job.terminate_and_drain_async(JOB_DRAIN_TIMEOUT).await;
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_millis(50));
                    }
                    Ok(())
                }
                _ => self.signal(signal).await,
            }
        }

        /// Close the signal helper's stdin pipe and wait briefly / terminate so
        /// the out-of-sandbox helper exits after the job's active process count
        /// reaches zero (RFC 0007 §7).
        pub async fn stop_signal_helper(&self) {
            if let Ok(mut guard) = self.helper_stdin.lock() {
                drop(guard.take());
            }
            let helper_opt = self
                .helper_process
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(helper) = helper_opt {
                let _ = tokio::task::spawn_blocking(move || {
                    // SAFETY: `helper` is an owned process handle for the signal helper.
                    unsafe {
                        let res = WaitForSingleObject(helper.as_raw(), 500);
                        if res != WAIT_OBJECT_0 {
                            let _ = TerminateProcess(helper.as_raw(), 0);
                            let _ = WaitForSingleObject(helper.as_raw(), 500);
                        }
                    }
                })
                .await;
            }
        }

        /// Job Object owning every sandboxed process inside this terminal tree.
        pub fn job(&self) -> &Arc<WindowsJobObject> {
            &self.job
        }
    }

    impl Drop for WindowsPtyIo {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.helper_stdin.lock() {
                drop(guard.take());
            }
            if let Ok(mut guard) = self.helper_process.lock()
                && let Some(helper) = guard.take()
            {
                // SAFETY: ensure helper does not linger if `WindowsPtyIo` drops without `shutdown`.
                unsafe {
                    if WaitForSingleObject(helper.as_raw(), 50) != WAIT_OBJECT_0 {
                        let _ = TerminateProcess(helper.as_raw(), 0);
                    }
                }
            }
            if let Ok(mut guard) = self.hpcon.lock()
                && let Some(hpcon) = guard.take()
            {
                let output = Arc::clone(&self.output);
                let _ = std::thread::Builder::new()
                    .name("axp-conpty-drop-close".to_string())
                    .spawn(move || {
                        let drain_output = Arc::clone(&output);
                        let drainer = std::thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = (&*drain_output).read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                            }
                        });
                        // SAFETY: `hpcon.0` was taken exclusively from `self.hpcon`.
                        unsafe {
                            ClosePseudoConsole(hpcon.0);
                        }
                        let _ = drainer.join();
                    });
            }
        }
    }

    /// Handle to a sandboxed Windows ConPTY terminal tree and its attached
    /// out-of-sandbox signal helper (RFC 0007 §7).
    #[derive(Debug)]
    pub struct WindowsPtyHandle {
        io: Arc<WindowsPtyIo>,
        child: WindowsChild,
    }

    impl WindowsPtyHandle {
        /// Create a ConPTY pseudoconsole, start the hash-verified out-of-sandbox
        /// signal helper, and spawn the shell inside `job` and optional
        /// `app_container` with `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`,
        /// `bInheritHandles = false`, and no `HANDLE_LIST` (RFC 0007 §§3, 7).
        pub fn spawn(
            spec: WindowsPtySpawnSpec,
            job: Arc<WindowsJobObject>,
            app_container: Option<WindowsAppContainerLaunch>,
        ) -> Result<Self, WindowsSandboxError> {
            spec.validate()?;

            let (conpty_in_r, conpty_in_w) = create_pipe_pair(false, true)?;
            let (conpty_out_r, conpty_out_w) = create_pipe_pair(false, false)?;

            let mut hpcon: HPCON = 0 as HPCON;
            let coord = clamp_coord(spec.cols, spec.rows);
            // SAFETY: `conpty_in_r` and `conpty_out_w` are valid anonymous pipe handles.
            let hr = unsafe {
                CreatePseudoConsole(
                    coord,
                    conpty_in_r.as_raw(),
                    conpty_out_w.as_raw(),
                    0,
                    &mut hpcon,
                )
            };
            // Drop ConPTY's pipe ends immediately in parent so closing the pseudoconsole
            // delivers EOF to `conpty_out_r` (RFC 0007 §7).
            drop(conpty_in_r);
            drop(conpty_out_w);

            if hr < 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("CreatePseudoConsole failed: 0x{:08x}", hr as u32),
                });
            }

            let (helper_stdin_w, helper_process) =
                match spawn_signal_helper(&spec.private_helper_exe, hpcon, &spec.env_block) {
                    Ok(pair) => pair,
                    Err(err) => {
                        // SAFETY: shell was not started; close freshly created `hpcon`.
                        unsafe {
                            ClosePseudoConsole(hpcon);
                        }
                        return Err(err);
                    }
                };

            let cmd_spec = WindowsCommandSpec {
                application_name: spec.application_name,
                command_line: spec.command_line,
                current_dir: spec.current_dir,
                env_block: spec.env_block,
                job: Arc::clone(&job),
                app_container,
                allow_proc_spawn: spec.allow_proc_spawn,
                create_no_window: false,
                inherit_stdio_pipes: false,
                pseudoconsole: Some(hpcon),
            };

            let child = match spawn_windows_process(cmd_spec) {
                Ok(child) => child,
                Err(err) => {
                    drop(helper_stdin_w);
                    // SAFETY: clean up signal helper and `hpcon` after shell spawn failure.
                    unsafe {
                        if WaitForSingleObject(helper_process.as_raw(), 200) != WAIT_OBJECT_0 {
                            let _ = TerminateProcess(helper_process.as_raw(), 0);
                        }
                        ClosePseudoConsole(hpcon);
                    }
                    return Err(err);
                }
            };

            let io = Arc::new(WindowsPtyIo {
                hpcon: Mutex::new(Some(SendHpcon(hpcon))),
                closed: AtomicBool::new(false),
                input: Arc::new(owned_handle_into_std_file(conpty_in_w)),
                write_gate: tokio::sync::Mutex::new(()),
                output: Arc::new(owned_handle_into_std_file(conpty_out_r)),
                output_gate: Arc::new(tokio::sync::Mutex::new(())),
                job,
                helper_stdin: Mutex::new(Some(helper_stdin_w)),
                helper_process: Mutex::new(Some(helper_process)),
            });

            Ok(Self { io, child })
        }

        /// Return a shared handle for concurrent I/O, resize, and signaling.
        pub fn io(&self) -> Arc<WindowsPtyIo> {
            Arc::clone(&self.io)
        }

        /// Read available bytes from the ConPTY output pipe.
        pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.io.read(buf).await
        }

        /// Write up to `buf.len()` bytes to the ConPTY input pipe.
        pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
            self.io.write(buf).await
        }

        /// Write all of `buf` to the ConPTY input pipe.
        pub async fn write_all(&self, buf: &[u8]) -> io::Result<()> {
            self.io.write_all(buf).await
        }

        /// Resize the pseudoconsole.
        pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
            self.io.resize(cols, rows)
        }

        /// Send a [`TerminalSignal`] per RFC 0007 §7.
        pub async fn signal(&self, signal: TerminalSignal) -> io::Result<()> {
            self.io.signal(signal).await
        }

        /// Wait for the shell process to exit.
        pub async fn wait(&self) -> Result<WindowsJobExit, WindowsSandboxError> {
            self.child.wait().await
        }

        /// Primary shell PID.
        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        /// Gracefully close the pseudoconsole while draining output, wait up to
        /// `grace`, escalate to `TerminateJobObject` and drain the job up to
        /// 30s, then stop the out-of-sandbox signal helper (RFC 0007 §7).
        pub async fn shutdown(
            &self,
            grace: Duration,
        ) -> Result<WindowsJobExit, WindowsSandboxError> {
            let _ = self.io.close_pseudoconsole().await;

            let exit = match tokio::time::timeout(grace, self.child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                    let drained = self
                        .io
                        .job()
                        .terminate_and_drain_async(JOB_DRAIN_TIMEOUT)
                        .await?;
                    if !drained {
                        eprintln!(
                            "axp-sandbox: ConPTY job object still has active processes after {}s TerminateJobObject drain",
                            JOB_DRAIN_TIMEOUT.as_secs()
                        );
                    }
                    self.child.try_wait()?.unwrap_or(WindowsJobExit::Exited(1))
                }
            };

            // Ensure no background descendant survives shell exit (RFC 0007 §§3, 7).
            if self.io.job().active_process_count().unwrap_or(0) > 0 {
                let drained = self
                    .io
                    .job()
                    .terminate_and_drain_async(JOB_DRAIN_TIMEOUT)
                    .await?;
                if !drained {
                    eprintln!(
                        "axp-sandbox: ConPTY job object still has active processes after shell exit drain"
                    );
                }
            }

            if self.io.job().active_process_count().unwrap_or(0) == 0 {
                self.io.stop_signal_helper().await;
            }
            Ok(exit)
        }
    }

    unsafe extern "system" fn signal_helper_ctrl_handler(ctrl_type: u32) -> i32 {
        if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
            1
        } else {
            0
        }
    }

    /// Entrypoint for `--axp-internal-signal-helper` (RFC 0007 §7).
    ///
    /// Installs a `SetConsoleCtrlHandler` ignoring `CTRL_C_EVENT` and
    /// `CTRL_BREAK_EVENT`, reads `"QUIT\n"` commands from the inherited stdin
    /// pipe, calls `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0)`, and exits
    /// when the stdin pipe closes.
    pub fn run_signal_helper_main() -> i32 {
        // SAFETY: `signal_helper_ctrl_handler` is a valid `PHANDLER_ROUTINE` ignoring
        // `CTRL_C_EVENT` and `CTRL_BREAK_EVENT`.
        if unsafe { SetConsoleCtrlHandler(Some(signal_helper_ctrl_handler), 1) } == 0 {
            return 1;
        }

        // SAFETY: `STD_INPUT_HANDLE` retrieves the inherited anonymous pipe handle.
        let stdin_handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if stdin_handle.is_null() || stdin_handle == INVALID_HANDLE_VALUE {
            return 1;
        }

        let mut line_buf = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        loop {
            let mut read_bytes: u32 = 0;
            // SAFETY: `stdin_handle` is valid and `byte` is 1 writable byte.
            let ok = unsafe {
                ReadFile(
                    stdin_handle,
                    byte.as_mut_ptr(),
                    1,
                    &mut read_bytes,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || read_bytes == 0 {
                break;
            }
            if byte[0] == b'\n' {
                if let Ok(line) = std::str::from_utf8(&line_buf)
                    && let Some(SignalHelperCommand::Quit) = parse_signal_helper_line(line)
                {
                    // SAFETY: raises `CTRL_BREAK_EVENT` in the attached ConPTY console.
                    unsafe {
                        let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
                    }
                }
                line_buf.clear();
            } else if line_buf.len() < 1024 {
                line_buf.push(byte[0]);
            }
        }
        0
    }
}

#[cfg(target_os = "windows")]
pub use win::{WindowsPtyHandle, WindowsPtyIo, run_signal_helper_main};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_helper_arg_and_quit_wire_constant_match_rfc0007() {
        assert_eq!(SIGNAL_HELPER_ARG, "--axp-internal-signal-helper");
        assert_eq!(SIGNAL_HELPER_QUIT_CMD, b"QUIT\n");
    }

    #[test]
    fn classify_terminal_signal_matches_rfc0007_section7_table() {
        assert_eq!(
            classify_terminal_signal(TerminalSignal::Int),
            WindowsTerminalSignalAction::WriteCtrlC
        );
        assert_eq!(
            classify_terminal_signal(TerminalSignal::Quit),
            WindowsTerminalSignalAction::SendCtrlBreakViaHelper
        );
        assert_eq!(
            classify_terminal_signal(TerminalSignal::Hup),
            WindowsTerminalSignalAction::CloseThenTerminate
        );
        assert_eq!(
            classify_terminal_signal(TerminalSignal::Term),
            WindowsTerminalSignalAction::CloseThenTerminate
        );
        assert_eq!(
            classify_terminal_signal(TerminalSignal::Kill),
            WindowsTerminalSignalAction::TerminateNow
        );
    }

    #[test]
    fn parse_signal_helper_line_handles_valid_and_invalid_commands() {
        assert_eq!(
            parse_signal_helper_line("QUIT"),
            Some(SignalHelperCommand::Quit)
        );
        assert_eq!(
            parse_signal_helper_line("QUIT\r\n"),
            Some(SignalHelperCommand::Quit)
        );
        assert_eq!(
            parse_signal_helper_line("  QUIT "),
            Some(SignalHelperCommand::Quit)
        );
        assert_eq!(parse_signal_helper_line(""), None);
        assert_eq!(parse_signal_helper_line("INT"), None);
        assert_eq!(parse_signal_helper_line("quit"), None);
    }

    #[test]
    fn windows_pty_spawn_spec_formats_default_and_explicit_argv_and_validates() {
        let default_cmd = WindowsPtySpawnSpec::format_shell_command_line(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            None,
        )
        .expect("default shell command line");
        assert_eq!(default_cmd, r"C:\Windows\System32\cmd.exe /d");

        let custom_cmd = WindowsPtySpawnSpec::format_shell_command_line(
            Path::new(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            Some(&[
                r"C:\Program Files\PowerShell\7\pwsh.exe".to_owned(),
                "-NoLogo".to_owned(),
                "a b".to_owned(),
            ]),
        )
        .expect("custom shell command line");
        assert_eq!(
            custom_cmd,
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo "a b""#
        );

        let empty_argv = WindowsPtySpawnSpec::format_shell_command_line(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            Some(&[]),
        );
        assert!(matches!(
            empty_argv,
            Err(WindowsSandboxError::InvalidPolicy { .. })
        ));

        let valid_spec = WindowsPtySpawnSpec {
            application_name: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            command_line: default_cmd,
            current_dir: Some(PathBuf::from(r"C:\ws")),
            env_block: vec![0, 0],
            cols: 80,
            rows: 24,
            allow_proc_spawn: true,
            private_helper_exe: PathBuf::from(
                r"C:\Users\me\AppData\Local\axp\state\bin\axp-00.exe",
            ),
        };
        assert!(valid_spec.validate().is_ok());

        let mut zero_cols = valid_spec.clone();
        zero_cols.cols = 0;
        assert!(matches!(
            zero_cols.validate(),
            Err(WindowsSandboxError::InvalidPolicy { .. })
        ));

        let mut zero_rows = valid_spec.clone();
        zero_rows.rows = 0;
        assert!(matches!(
            zero_rows.validate(),
            Err(WindowsSandboxError::InvalidPolicy { .. })
        ));

        let mut empty_helper = valid_spec;
        empty_helper.private_helper_exe = PathBuf::new();
        assert!(matches!(
            empty_helper.validate(),
            Err(WindowsSandboxError::InvalidPolicy { .. })
        ));
    }
}
