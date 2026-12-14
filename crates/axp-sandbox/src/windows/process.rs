//! Windows command-line validation, quoting, program resolution, environment
//! block construction, and `CreateProcessW` launch wrapper (RFC 0007 §§3, 7).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::windows::WindowsSandboxError;

/// Maximum UTF-16 code unit length accepted by `cmd.exe` (RFC 0007 §7).
pub const WINDOWS_CMD_MAX_UTF16: usize = 8191;

/// Serializable AppContainer identity passed to a Windows keeper so it can
/// spawn processes inside the session's existing AppContainer profile
/// (RFC 0009 §5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WindowsAppContainerSpec {
    /// Validated AppContainer profile name (`axp.<12hex>.<32hex>`).
    pub profile_name: crate::windows::WindowsProfileId,
    /// Whether to opt out of `ALL APPLICATION PACKAGES` (LPAC mode).
    pub lpac: bool,
}

/// Protected environment variable names (uppercase ASCII) whose client values
/// are always ignored and replaced by the runtime (RFC 0007 §3).
const PROTECTED_ENV_KEYS: &[&str] = &[
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "PATH",
    "TEMP",
    "TMP",
];

/// Strip the Win32 `\\?\` verbatim prefix from `\\?\X:\...` drive paths only.
///
/// Leaves `\\?\UNC\...`, `\\?\Volume{...}\...`, and all non-verbatim paths
/// unchanged (RFC 0007 §3).
pub fn strip_verbatim_drive_prefix(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Format `<cmd_exe_path> /d /s /c "<command>"` and validate single-line and
/// 8191 UTF-16 code unit bounds (RFC 0007 §7).
pub fn format_cmd_command_line(
    cmd_exe_path: &Path,
    command: &str,
) -> Result<String, WindowsSandboxError> {
    if command.contains(['\r', '\n', '\0']) {
        return Err(WindowsSandboxError::CommandMultiline);
    }

    let exe_str = cmd_exe_path.to_string_lossy();
    let line = if exe_str.contains([' ', '\t']) {
        format!(r#""{exe_str}" /d /s /c "{command}""#)
    } else {
        format!(r#"{exe_str} /d /s /c "{command}""#)
    };

    let utf16_len = line.encode_utf16().count();
    if utf16_len > WINDOWS_CMD_MAX_UTF16 {
        return Err(WindowsSandboxError::CommandTooLong {
            len: utf16_len,
            max: WINDOWS_CMD_MAX_UTF16,
        });
    }

    Ok(line)
}

/// Validate a Windows `command` string against RFC 0007 §7 rules using the
/// standard `C:\Windows\System32\cmd.exe` prefix.
pub fn validate_cmd_command_line(command: &str) -> Result<(), WindowsSandboxError> {
    let _ = format_cmd_command_line(Path::new(r"C:\Windows\System32\cmd.exe"), command)?;
    Ok(())
}

/// Quote a single argument according to Win32 `CommandLineToArgvW` rules
/// (RFC 0007 §3).
pub fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        return arg.to_owned();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Join `program` and `args` into a single Windows command line quoted for
/// `CommandLineToArgvW` (RFC 0007 §3).
pub fn build_windows_argv_line(program: &str, args: &[String]) -> String {
    let mut out = quote_windows_arg(program);
    for arg in args {
        out.push(' ');
        out.push_str(&quote_windows_arg(arg));
    }
    out
}

/// Returns `true` when the final path component has a `.bat` or `.cmd`
/// extension (case-insensitive, RFC 0007 §3).
pub fn is_batch_extension(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    let file_name = raw.rsplit(['\\', '/']).next().unwrap_or(raw);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd")
}

/// Returns `true` if `raw` contains an NTFS Alternate Data Stream colon
/// (`:`) outside a leading `X:` drive prefix (RFC 0007 §3).
pub fn has_ntfs_ads(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let tail = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &raw[2..]
    } else {
        raw
    };
    tail.contains(':')
}

fn is_abs_drive_entry(entry: &str) -> bool {
    let bytes = entry.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Build the sandboxed `PATH` string: `%SystemRoot%\System32`,
/// `%SystemRoot%`, `%SystemRoot%\System32\Wbem`, followed by the absolute
/// entries of `host_path` (RFC 0007 §3).
pub fn build_windows_system_path(system_root: &str, host_path: Option<&str>) -> String {
    let root = system_root.trim_end_matches(['\\', '/']);
    let mut entries = vec![
        format!(r"{root}\System32"),
        root.to_owned(),
        format!(r"{root}\System32\Wbem"),
    ];
    if let Some(raw_host) = host_path {
        for part in raw_host.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() || !is_abs_drive_entry(trimmed) {
                continue;
            }
            if !entries.iter().any(|e| e.eq_ignore_ascii_case(trimmed)) {
                entries.push(trimmed.to_owned());
            }
        }
    }
    entries.join(";")
}

/// Build a sorted, case-insensitive UTF-16 double-NUL-terminated environment
/// block for `CreateProcessW` with `CREATE_UNICODE_ENVIRONMENT` (RFC 0007 §3).
///
/// Always sets `SYSTEMROOT`, `windir`, `COMSPEC`, `PATHEXT`, `PATH`, `TEMP`,
/// and `TMP`, ignoring any client overrides of those keys regardless of case.
pub fn build_windows_env_block(
    env: &[(String, String)],
    system_root: &str,
    temp_dir: &str,
    system_path: &str,
) -> Vec<u16> {
    let root_trimmed = system_root.trim_end_matches(['\\', '/']);
    let comspec = format!(r"{root_trimmed}\System32\cmd.exe");

    let mut map: BTreeMap<Vec<u16>, (String, String)> = BTreeMap::new();

    for (key, value) in env {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            continue;
        }
        if PROTECTED_ENV_KEYS
            .iter()
            .any(|protected| key.eq_ignore_ascii_case(protected))
        {
            continue;
        }
        let sort_key: Vec<u16> = key.to_uppercase().encode_utf16().collect();
        map.insert(sort_key, (key.clone(), value.clone()));
    }

    let fixed = [
        ("COMSPEC", comspec.as_str()),
        ("PATH", system_path),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
        ("SYSTEMROOT", root_trimmed),
        ("TEMP", temp_dir),
        ("TMP", temp_dir),
        ("windir", root_trimmed),
    ];
    for (key, value) in fixed {
        if value.contains('\0') {
            continue;
        }
        let sort_key: Vec<u16> = key.to_uppercase().encode_utf16().collect();
        map.insert(sort_key, (key.to_owned(), value.to_owned()));
    }

    // `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
    // (`BasepAppContainerEnvironmentExtension`) requires `LOCALAPPDATA` and
    // `USERPROFILE` to be present in `lpEnvironment` (otherwise it fails with
    // `ERROR_ENVVAR_NOT_FOUND` / os error 203); Windows rewrites them for the
    // AppContainer token.
    // Windows' `BasepAppContainerEnvironmentExtension` appends
    // `\Packages\<profile>\AC\Temp` to `LOCALAPPDATA` when launching an
    // AppContainer process, so `LOCALAPPDATA` must be the host's
    // `%LOCALAPPDATA%` (Windows rewrites it before the child starts so the
    // child only sees its own AppContainer storage path).
    let local_app_data = std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| temp_dir.to_owned());
    let user_profile = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| local_app_data.clone());
    for (key, default_val) in [
        ("LOCALAPPDATA", local_app_data.as_str()),
        ("USERPROFILE", user_profile.as_str()),
    ] {
        let sort_key: Vec<u16> = key.encode_utf16().collect();
        map.entry(sort_key)
            .or_insert_with(|| (key.to_owned(), default_val.to_owned()));
    }

    let mut block = Vec::with_capacity(map.len() * 32 + 2);
    for (_, (key, value)) in map {
        block.extend(key.encode_utf16());
        block.push(b'=' as u16);
        block.extend(value.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Add the RFC 0007 §3 default variables to `env` and return the result.
///
/// - `USERPROFILE` and `HOME` are the workspace root when `workspace_root` is set.
/// - `OS`, `PROCESSOR_ARCHITECTURE` and `NUMBER_OF_PROCESSORS` come from
///   `host_values`.
/// - `TERM` is `term` (`dumb` for non-terminal trees).
///
/// A variable that `env` already holds, compared without case, is kept. The
/// protected keys are still ignored later by [`build_windows_env_block`].
pub fn with_windows_tree_defaults(
    mut env: Vec<(String, String)>,
    workspace_root: Option<&str>,
    host_values: &[(String, String)],
    term: &str,
) -> Vec<(String, String)> {
    let mut defaults: Vec<(String, String)> = Vec::new();
    if let Some(root) = workspace_root {
        defaults.push(("USERPROFILE".to_owned(), root.to_owned()));
        defaults.push(("HOME".to_owned(), root.to_owned()));
    }
    for (key, value) in host_values {
        defaults.push((key.clone(), value.clone()));
    }
    defaults.push(("TERM".to_owned(), term.to_owned()));
    for (key, value) in defaults {
        if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case(&key)) {
            env.push((key, value));
        }
    }
    env
}

/// Read `OS`, `PROCESSOR_ARCHITECTURE` and `NUMBER_OF_PROCESSORS` from the
/// runtime's own environment, skipping any that is unset.
pub fn host_windows_env_values() -> Vec<(String, String)> {
    ["OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"]
        .iter()
        .filter_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| ((*key).to_owned(), v))
        })
        .collect()
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::{OsString, c_void};
    use std::io;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::ptr;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::NamedPipeServer;
    use tokio::sync::oneshot;
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
        GetFinalPathNameByHandleW, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::Console::HPCON;
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetWindowsDirectoryW,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
        EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION,
        RegisterWaitForSingleObject, STARTF_USESTDHANDLES, STARTUPINFOEXW, UnregisterWaitEx,
        UpdateProcThreadAttribute, WT_EXECUTEINWAITTHREAD, WT_EXECUTEONLYONCE, WaitForSingleObject,
    };
    use windows_sys::core::PWSTR;

    use super::{
        format_cmd_command_line, has_ntfs_ads, is_abs_drive_entry, is_batch_extension,
        strip_verbatim_drive_prefix,
    };
    use crate::windows::WindowsSandboxError;
    use crate::windows::job::{WindowsJobExit, WindowsJobObject};
    use crate::windows::profile::{
        OwnedHandle, OwnedSid, WindowsAppContainerProfile, path_to_wide_nul, to_wide_nul,
    };
    use crate::windows::win_util::{
        AttrListGuard, LAUNCH_LOCK, ParentAccess, create_async_pipe, set_inheritable,
    };

    const PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 1;
    const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 1;

    /// Query the Windows directory (`%SystemRoot%`) via `GetWindowsDirectoryW`.
    pub fn windows_system_root() -> Result<String, WindowsSandboxError> {
        let mut buf = vec![0u16; 260];
        loop {
            // SAFETY: `buf` is writable for `buf.len()` `u16` elements.
            let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "GetWindowsDirectoryW failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            if (len as usize) < buf.len() {
                let s = OsString::from_wide(&buf[..len as usize]);
                return Ok(s.to_string_lossy().into_owned());
            }
            buf.resize(len as usize + 1, 0);
        }
    }

    /// Query the Windows System32 directory via `GetSystemDirectoryW`.
    pub fn windows_system_directory() -> Result<PathBuf, WindowsSandboxError> {
        let mut buf = vec![0u16; 260];
        loop {
            // SAFETY: `buf` is writable for `buf.len()` `u16` elements.
            let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("GetSystemDirectoryW failed: {}", io::Error::last_os_error()),
                });
            }
            if (len as usize) < buf.len() {
                let s = OsString::from_wide(&buf[..len as usize]);
                return Ok(PathBuf::from(s));
            }
            buf.resize(len as usize + 1, 0);
        }
    }

    /// Build the `(cmd_exe_path, command_line)` pair for a Windows `command`
    /// job via `GetSystemDirectoryW` and `/d /s /c "<command>"` (RFC 0007 §7).
    pub fn build_windows_cmd_line(command: &str) -> Result<(PathBuf, String), WindowsSandboxError> {
        let sys_dir = windows_system_directory()?;
        let cmd_exe = strip_verbatim_drive_prefix(&sys_dir.join("cmd.exe"));
        let line = format_cmd_command_line(&cmd_exe, command)?;
        Ok((cmd_exe, line))
    }

    fn file_exists_non_dir(path: &Path) -> bool {
        let w = path_to_wide_nul(path);
        // SAFETY: `w` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
    }

    fn verify_resolved_program(
        program: &str,
        candidate: &Path,
    ) -> Result<PathBuf, WindowsSandboxError> {
        let cand_w = path_to_wide_nul(candidate);
        // SAFETY: `cand_w` is NUL-terminated UTF-16; opens existing file to query final path.
        let raw = unsafe {
            CreateFileW(
                cand_w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedHandle::new(raw) else {
            return Err(WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            });
        };

        let mut buf = vec![0u16; 512];
        let final_raw = loop {
            // SAFETY: `handle` is open and `buf` has `buf.len()` `u16` elements.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    handle.as_raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if len == 0 {
                return Err(WindowsSandboxError::ProgramNotFound {
                    program: program.to_owned(),
                });
            }
            if (len as usize) < buf.len() {
                break OsString::from_wide(&buf[..len as usize]);
            }
            buf.resize(len as usize + 1, 0);
        };

        let final_path = strip_verbatim_drive_prefix(Path::new(&final_raw));
        if is_batch_extension(&final_path) {
            return Err(WindowsSandboxError::BatchProgram {
                program: program.to_owned(),
            });
        }

        // Refuse programs whose final filename differs after case folding
        // (catches trailing dots, trailing spaces, and ADS aliases).
        let cand_name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            })?;
        let final_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            })?;
        if cand_name.to_lowercase() != final_name.to_lowercase() {
            return Err(WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            });
        }

        Ok(strip_verbatim_drive_prefix(candidate))
    }

    /// Resolve a terminal `argv[0]` or `capability` program path against
    /// `path_env` without searching `cwd` or the runtime's directory
    /// (RFC 0007 §3).
    pub fn resolve_windows_program(
        program: &str,
        _cwd: &Path,
        path_env: &str,
    ) -> Result<PathBuf, WindowsSandboxError> {
        if program.is_empty()
            || program.contains('\0')
            || has_ntfs_ads(program)
            || program.starts_with('/')
            || program.starts_with('\\')
        {
            return Err(WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            });
        }

        let bytes = program.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() < 3 || (bytes[2] != b'\\' && bytes[2] != b'/') {
                return Err(WindowsSandboxError::ProgramNotFound {
                    program: program.to_owned(),
                });
            }
            let p = Path::new(program);
            if is_batch_extension(p) {
                return Err(WindowsSandboxError::BatchProgram {
                    program: program.to_owned(),
                });
            }
            if !file_exists_non_dir(p) {
                return Err(WindowsSandboxError::ProgramNotFound {
                    program: program.to_owned(),
                });
            }
            return verify_resolved_program(program, p);
        }

        if program.contains(['/', '\\']) {
            return Err(WindowsSandboxError::ProgramNotFound {
                program: program.to_owned(),
            });
        }

        if is_batch_extension(Path::new(program)) {
            return Err(WindowsSandboxError::BatchProgram {
                program: program.to_owned(),
            });
        }

        // Bare name: search only absolute drive entries in `path_env`.
        let has_exec_ext = program.rsplit_once('.').is_some_and(|(_, ext)| {
            ext.eq_ignore_ascii_case("com") || ext.eq_ignore_ascii_case("exe")
        });

        for dir in path_env.split(';') {
            let trimmed = dir.trim();
            if trimmed.is_empty() || !is_abs_drive_entry(trimmed) {
                continue;
            }
            let base = Path::new(trimmed);

            if has_exec_ext {
                let cand = base.join(program);
                if file_exists_non_dir(&cand) {
                    return verify_resolved_program(program, &cand);
                }
            } else {
                // Check exact name if it already contains a dot (e.g. `run.cmd.`),
                // then `.com` / `.exe`, and also flag `.bat` / `.cmd` if hit.
                if program.contains('.') {
                    let exact = base.join(program);
                    if file_exists_non_dir(&exact) {
                        return verify_resolved_program(program, &exact);
                    }
                }
                for ext in ["com", "exe"] {
                    let cand = base.join(format!("{program}.{ext}"));
                    if file_exists_non_dir(&cand) {
                        return verify_resolved_program(program, &cand);
                    }
                }
                for ext in ["bat", "cmd"] {
                    let cand = base.join(format!("{program}.{ext}"));
                    if file_exists_non_dir(&cand) {
                        return Err(WindowsSandboxError::BatchProgram {
                            program: program.to_owned(),
                        });
                    }
                }
            }
        }

        Err(WindowsSandboxError::ProgramNotFound {
            program: program.to_owned(),
        })
    }

    /// AppContainer identity and desktop settings attached to a
    /// [`WindowsCommandSpec`].
    #[derive(Debug, Clone)]
    pub struct WindowsAppContainerLaunch {
        /// AppContainer profile SID.
        pub sid: OwnedSid,
        /// Private desktop name created for this profile.
        pub desktop_name: String,
        /// Whether to opt out of `ALL APPLICATION PACKAGES` (LPAC mode).
        pub lpac: bool,
    }

    impl WindowsAppContainerLaunch {
        /// Build launch parameters from an active [`WindowsAppContainerProfile`].
        pub fn from_profile(profile: &WindowsAppContainerProfile, lpac: bool) -> Self {
            Self {
                sid: profile.sid().clone(),
                desktop_name: profile.desktop_name().to_owned(),
                lpac,
            }
        }

        /// Reopen the AppContainer profile named in `spec` and return both the
        /// launch parameters and the opened [`WindowsAppContainerProfile`]
        /// holding the keeper's private desktop handle (RFC 0009 §5).
        pub fn from_spec(
            spec: &super::WindowsAppContainerSpec,
        ) -> Result<(Self, WindowsAppContainerProfile), WindowsSandboxError> {
            let profile = WindowsAppContainerProfile::reopen_by_name(spec.profile_name.clone())?;
            let launch = Self::from_profile(&profile, spec.lpac);
            Ok((launch, profile))
        }
    }

    /// Complete specification for [`spawn_windows_process`].
    #[derive(Debug)]
    pub struct WindowsCommandSpec {
        /// Resolved executable path passed as `lpApplicationName`.
        pub application_name: PathBuf,
        /// Full Win32 command line passed as `lpCommandLine`.
        pub command_line: String,
        /// Optional working directory (`\\?\` prefix stripped).
        pub current_dir: Option<PathBuf>,
        /// Double-NUL-terminated sorted UTF-16 environment block.
        pub env_block: Vec<u16>,
        /// Job Object enforcing resource limits, UI restrictions, and tree kill.
        pub job: Arc<WindowsJobObject>,
        /// Optional AppContainer confinement (`None` for `dev-none`).
        pub app_container: Option<WindowsAppContainerLaunch>,
        /// Whether descendants may spawn further child processes.
        pub allow_proc_spawn: bool,
        /// Whether to pass `CREATE_NO_WINDOW` (true for non-terminal jobs).
        pub create_no_window: bool,
        /// Whether to create and inherit stdio anonymous pipes via `HANDLE_LIST`.
        pub inherit_stdio_pipes: bool,
        /// Optional ConPTY pseudoconsole handle (`PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`).
        pub pseudoconsole: Option<HPCON>,
    }

    /// Async reader over the overlapped parent end of a stdio pipe.
    ///
    /// Reads are cancel-safe: tokio owns the in-flight read, so dropping a read
    /// future never loses bytes.
    pub struct WindowsPipeReader {
        inner: NamedPipeServer,
    }

    impl std::fmt::Debug for WindowsPipeReader {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WindowsPipeReader")
                .field("raw_handle", &self.inner.as_raw_handle())
                .finish()
        }
    }

    impl WindowsPipeReader {
        fn new(inner: NamedPipeServer) -> Self {
            Self { inner }
        }
    }

    impl AsRawHandle for WindowsPipeReader {
        fn as_raw_handle(&self) -> RawHandle {
            self.inner.as_raw_handle()
        }
    }

    impl AsyncRead for WindowsPipeReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => Poll::Ready(Ok(())),
                other => other,
            }
        }
    }

    /// Async writer over the overlapped parent end of a stdio pipe.
    ///
    /// `poll_shutdown` closes the pipe, so the child sees end of input.
    pub struct WindowsPipeWriter {
        inner: Option<NamedPipeServer>,
    }

    impl std::fmt::Debug for WindowsPipeWriter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WindowsPipeWriter")
                .field("raw_handle", &self.as_raw_handle())
                .finish()
        }
    }

    impl WindowsPipeWriter {
        fn new(inner: NamedPipeServer) -> Self {
            Self { inner: Some(inner) }
        }
    }

    impl AsRawHandle for WindowsPipeWriter {
        fn as_raw_handle(&self) -> RawHandle {
            self.inner
                .as_ref()
                .map_or(ptr::null_mut(), |p| p.as_raw_handle())
        }
    }

    fn pipe_closed() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "stdin pipe is closed")
    }

    impl AsyncWrite for WindowsPipeWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.inner.as_mut() {
                Some(pipe) => Pin::new(pipe).poll_write(cx, buf),
                None => Poll::Ready(Err(pipe_closed())),
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.inner.as_mut() {
                Some(pipe) => Pin::new(pipe).poll_flush(cx),
                None => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.inner = None;
            Poll::Ready(Ok(()))
        }
    }

    struct WaitRegistrationGuard {
        wait_object: HANDLE,
        tx_arc_ptr: *const Mutex<Option<oneshot::Sender<()>>>,
    }

    // SAFETY: `wait_object` is unregistered via `UnregisterWaitEx` in `Drop`.
    unsafe impl Send for WaitRegistrationGuard {}

    impl Drop for WaitRegistrationGuard {
        fn drop(&mut self) {
            if !self.wait_object.is_null() {
                // SAFETY: `INVALID_HANDLE_VALUE` blocks until any running callback finishes.
                unsafe {
                    let _ = UnregisterWaitEx(self.wait_object, INVALID_HANDLE_VALUE);
                }
            }
            if !self.tx_arc_ptr.is_null() {
                // SAFETY: balances `Arc::into_raw` created when registering the wait.
                unsafe {
                    drop(Arc::from_raw(self.tx_arc_ptr));
                }
            }
        }
    }

    unsafe extern "system" fn process_exit_wait_cb(param: *mut c_void, _timer_fired: bool) {
        // SAFETY: `param` is a valid `Arc<Mutex<Option<oneshot::Sender<()>>>>` kept alive
        // until `UnregisterWaitEx(..., INVALID_HANDLE_VALUE)` completes in `Drop`.
        let cell = unsafe { &*(param.cast::<Mutex<Option<oneshot::Sender<()>>>>()) };
        if let Ok(mut guard) = cell.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }

    /// Spawned Windows process inside a [`WindowsJobObject`] (and optional
    /// AppContainer) with async stdio pipes.
    #[derive(Debug)]
    pub struct WindowsChild {
        pid: u32,
        process_handle: OwnedHandle,
        job: Arc<WindowsJobObject>,
        /// Async stdin writer (present when `inherit_stdio_pipes` was true).
        pub stdin: Option<WindowsPipeWriter>,
        /// Async stdout reader (present when `inherit_stdio_pipes` was true).
        pub stdout: Option<WindowsPipeReader>,
        /// Async stderr reader (present when `inherit_stdio_pipes` was true).
        pub stderr: Option<WindowsPipeReader>,
    }

    impl WindowsChild {
        /// Windows process identifier (`dwProcessId`).
        pub fn id(&self) -> u32 {
            self.pid
        }

        /// Job Object owning this process tree.
        pub fn job(&self) -> &Arc<WindowsJobObject> {
            &self.job
        }

        /// Raw Win32 `HANDLE` for the primary process.
        pub fn raw_process_handle(&self) -> HANDLE {
            self.process_handle.as_raw()
        }

        /// Non-blocking exit poll.
        pub fn try_wait(&self) -> Result<Option<WindowsJobExit>, WindowsSandboxError> {
            // SAFETY: `process_handle` is a valid open process handle.
            let wait_res = unsafe { WaitForSingleObject(self.process_handle.as_raw(), 0) };
            match wait_res {
                WAIT_OBJECT_0 => {
                    if self.job.cpu_limit_hit() {
                        return Ok(Some(WindowsJobExit::CpuTimeLimit));
                    }
                    let mut code: u32 = 0;
                    // SAFETY: `process_handle` is signaled and valid for `GetExitCodeProcess`.
                    let ok = unsafe { GetExitCodeProcess(self.process_handle.as_raw(), &mut code) };
                    if ok == 0 {
                        return Err(WindowsSandboxError::Apply {
                            reason: format!(
                                "GetExitCodeProcess failed: {}",
                                io::Error::last_os_error()
                            ),
                        });
                    }
                    if self.job.cpu_limit_hit() {
                        Ok(Some(WindowsJobExit::CpuTimeLimit))
                    } else {
                        Ok(Some(WindowsJobExit::Exited(code as i32)))
                    }
                }
                WAIT_TIMEOUT => Ok(None),
                other => Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "WaitForSingleObject returned {other}: {}",
                        io::Error::last_os_error()
                    ),
                }),
            }
        }

        /// Cancel-safe async wait for the primary process to exit.
        pub async fn wait(&self) -> Result<WindowsJobExit, WindowsSandboxError> {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }

            let (rx, _guard) = {
                let (tx, rx) = oneshot::channel();
                let cell = Arc::new(Mutex::new(Some(tx)));
                let raw_ptr = Arc::into_raw(cell);
                let mut wait_object: HANDLE = ptr::null_mut();

                // SAFETY: `process_handle` outlives `WaitRegistrationGuard`, which unregisters with
                // `INVALID_HANDLE_VALUE` before releasing `raw_ptr`.
                let ok = unsafe {
                    RegisterWaitForSingleObject(
                        &mut wait_object,
                        self.process_handle.as_raw(),
                        Some(process_exit_wait_cb),
                        raw_ptr.cast::<c_void>(),
                        INFINITE,
                        WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE,
                    )
                };
                if ok == 0 {
                    // SAFETY: registration failed, so no callback can run; reclaim `raw_ptr`.
                    unsafe {
                        drop(Arc::from_raw(raw_ptr));
                    }
                    return Err(WindowsSandboxError::Apply {
                        reason: format!(
                            "RegisterWaitForSingleObject failed: {}",
                            io::Error::last_os_error()
                        ),
                    });
                }

                (
                    rx,
                    WaitRegistrationGuard {
                        wait_object,
                        tx_arc_ptr: raw_ptr,
                    },
                )
            };

            let _ = rx.await;
            self.try_wait()?.ok_or_else(|| WindowsSandboxError::Apply {
                reason: "process wait signaled before process exited".to_string(),
            })
        }
    }

    /// Check that an `.exe` file starts with a PE header for x86, x64 or ARM64.
    ///
    /// `CreateProcessW` can block for good on a file with the `.exe` name that
    /// is not an executable, when the child attaches to a pseudoconsole. The
    /// check turns that case into an error before the launch.
    fn check_executable_image(path: &Path) -> Result<(), WindowsSandboxError> {
        use std::io::{Read, Seek, SeekFrom};

        let is_exe = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
        if !is_exe {
            return Ok(());
        }
        let invalid = |why: &str| WindowsSandboxError::Apply {
            reason: format!(
                "`{}` is not a valid Windows executable ({why})",
                path.display()
            ),
        };
        let mut file = std::fs::File::open(path).map_err(|e| WindowsSandboxError::Apply {
            reason: format!("cannot read `{}`: {e}", path.display()),
        })?;
        let mut dos = [0u8; 64];
        file.read_exact(&mut dos)
            .map_err(|_| invalid("file is too short"))?;
        if &dos[..2] != b"MZ" {
            return Err(invalid("missing the MZ header"));
        }
        let pe_offset = u64::from(u32::from_le_bytes([
            dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
        ]));
        file.seek(SeekFrom::Start(pe_offset))
            .map_err(|_| invalid("bad PE offset"))?;
        let mut pe = [0u8; 6];
        file.read_exact(&mut pe)
            .map_err(|_| invalid("missing the PE header"))?;
        if &pe[..4] != b"PE\0\0" {
            return Err(invalid("missing the PE signature"));
        }
        match u16::from_le_bytes([pe[4], pe[5]]) {
            0x014c | 0x8664 | 0xaa64 => Ok(()),
            _ => Err(invalid("unsupported machine type")),
        }
    }

    /// Spawn a Windows process inside `spec.job` (and optional AppContainer)
    /// using `CreateProcessW` and `STARTUPINFOEXW` (RFC 0007 §§3, 7).
    pub fn spawn_windows_process(
        spec: WindowsCommandSpec,
    ) -> Result<WindowsChild, WindowsSandboxError> {
        let mut attr_count: u32 = 1; // PROC_THREAD_ATTRIBUTE_JOB_LIST
        if spec.inherit_stdio_pipes && spec.pseudoconsole.is_none() {
            attr_count += 1; // PROC_THREAD_ATTRIBUTE_HANDLE_LIST
        }
        if let Some(ac) = &spec.app_container {
            attr_count += 1; // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
            if ac.lpac {
                attr_count += 1; // PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY
            }
        }
        if !spec.allow_proc_spawn {
            attr_count += 1; // PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY
        }
        if spec.pseudoconsole.is_some() {
            attr_count += 1; // PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
        }

        let mut attr_list = AttrListGuard::new(attr_count)?;

        // 1. Job Object list (process enters job before first instruction runs).
        let mut job_handle = spec.job.raw_handle();
        // SAFETY: `job_handle` remains valid until `WindowsChild` drops.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                (&mut job_handle as *mut HANDLE).cast::<c_void>(),
                size_of::<HANDLE>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "UpdateProcThreadAttribute(JOB_LIST) failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }

        // 2. Stdio pipes + HANDLE_LIST (omitted for ConPTY terminals). Every end
        // starts non-inheritable; the child ends become inheritable just before
        // `CreateProcessW`.
        let (pipes, mut child_handles) = if spec.inherit_stdio_pipes && spec.pseudoconsole.is_none()
        {
            let stdin = create_async_pipe(ParentAccess::Write)?;
            let stdout = create_async_pipe(ParentAccess::Read)?;
            let stderr = create_async_pipe(ParentAccess::Read)?;
            let handles = [
                stdin.child.as_raw(),
                stdout.child.as_raw(),
                stderr.child.as_raw(),
            ];
            (Some((stdin, stdout, stderr)), handles)
        } else {
            (None, [ptr::null_mut(); 3])
        };

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list.as_ptr();

        let b_inherit_handles = if pipes.is_some() {
            // SAFETY: `child_handles` holds the 3 child stdio handles kept alive across `CreateProcessW`.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    child_handles.as_mut_ptr().cast::<c_void>(),
                    size_of::<[HANDLE; 3]>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = child_handles[0];
            si.StartupInfo.hStdOutput = child_handles[1];
            si.StartupInfo.hStdError = child_handles[2];
            1
        } else {
            0
        };

        // 3. ConPTY pseudoconsole attribute (for terminal trees).
        if let Some(hpcon) = spec.pseudoconsole {
            // SAFETY: Win32 documents passing `HPCON` value directly as `lpValue`.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpcon as *const c_void,
                    size_of::<HPCON>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            // Force Windows to attach stdin/stdout/stderr to the ConPTY rather than
            // inheriting the parent's redirected pipes (e.g. under test runners).
            si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = ptr::null_mut();
            si.StartupInfo.hStdOutput = ptr::null_mut();
            si.StartupInfo.hStdError = ptr::null_mut();
        }

        // 4. AppContainer SECURITY_CAPABILITIES + optional LPAC policy + private desktop.
        let mut sec_caps = SECURITY_CAPABILITIES::default();
        let mut all_app_packages_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
        // Holds the desktop name until `CreateProcessW` returns.
        let mut desktop_w: Option<Vec<u16>> = None;
        if let Some(ac) = &spec.app_container {
            sec_caps.AppContainerSid = ac.sid.as_psid();
            sec_caps.Capabilities = ptr::null_mut();
            sec_caps.CapabilityCount = 0;
            // SAFETY: `sec_caps` and `ac.sid` remain pinned on stack/owned until after `CreateProcessW`.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    (&mut sec_caps as *mut SECURITY_CAPABILITIES).cast::<c_void>(),
                    size_of::<SECURITY_CAPABILITIES>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }

            if ac.lpac {
                // SAFETY: `all_app_packages_policy` lives until after `CreateProcessW`.
                let ok = unsafe {
                    UpdateProcThreadAttribute(
                        attr_list.as_ptr(),
                        0,
                        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize,
                        (&mut all_app_packages_policy as *mut u32).cast::<c_void>(),
                        size_of::<u32>(),
                        ptr::null_mut(),
                        ptr::null(),
                    )
                };
                if ok == 0 {
                    return Err(WindowsSandboxError::Apply {
                        reason: format!(
                            "UpdateProcThreadAttribute(ALL_APPLICATION_PACKAGES_POLICY) failed: {}",
                            io::Error::last_os_error()
                        ),
                    });
                }
            }

            let desktop = desktop_w.insert(to_wide_nul(&ac.desktop_name));
            si.StartupInfo.lpDesktop = desktop.as_mut_ptr() as PWSTR;
        }

        // 5. Child process restriction when `allow_proc_spawn` is false.
        let mut child_proc_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        if !spec.allow_proc_spawn {
            // SAFETY: `child_proc_policy` lives until after `CreateProcessW`.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_ptr(),
                    0,
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                    (&mut child_proc_policy as *mut u32).cast::<c_void>(),
                    size_of::<u32>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "UpdateProcThreadAttribute(CHILD_PROCESS_POLICY) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
        }

        let app_name_stripped = strip_verbatim_drive_prefix(&spec.application_name);
        check_executable_image(&app_name_stripped)?;
        let app_name_w = path_to_wide_nul(&app_name_stripped);
        let mut cmd_line_w = to_wide_nul(&spec.command_line);
        let cwd_w = spec
            .current_dir
            .as_deref()
            .map(|p| path_to_wide_nul(&strip_verbatim_drive_prefix(p)));

        let mut env_block = spec.env_block;
        if env_block.is_empty() {
            env_block.push(0);
            env_block.push(0);
        } else if env_block.len() == 1 {
            env_block.push(0);
        }

        let mut flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
        if spec.create_no_window {
            if spec.allow_proc_spawn {
                flags |= CREATE_NO_WINDOW;
            } else {
                // `CREATE_NO_WINDOW` starts `conhost.exe` as a child of the new
                // process. Under `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` or an
                // `ActiveProcessLimit` of 1, that start fails and the process
                // never runs (checked on Windows 11 23H2: the dev-none startup
                // checks time out with no output). `DETACHED_PROCESS` skips the
                // console host and keeps the redirected stdio pipes.
                flags |= DETACHED_PROCESS;
            }
        }

        let mut pi = PROCESS_INFORMATION::default();
        // The child ends are inheritable only while this lock is held. The parent
        // drops them right after the launch, so no other launch can inherit them.
        let launch_guard = LAUNCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((stdin, stdout, stderr)) = &pipes {
            set_inheritable(&stdin.child, true)?;
            set_inheritable(&stdout.child, true)?;
            set_inheritable(&stderr.child, true)?;
        }
        // SAFETY: all wide buffers, `si.lpAttributeList`, `sec_caps`, and `env_block` stay alive for `CreateProcessW`.
        let ok = unsafe {
            CreateProcessW(
                app_name_w.as_ptr(),
                cmd_line_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                b_inherit_handles,
                flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                &si.StartupInfo,
                &mut pi,
            )
        };
        drop(launch_guard);

        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "CreateProcessW(`{}`) failed: {}",
                    app_name_stripped.display(),
                    io::Error::last_os_error()
                ),
            });
        }

        if !pi.hThread.is_null() && pi.hThread != INVALID_HANDLE_VALUE {
            // SAFETY: close primary thread handle immediately; caller tracks process handle.
            unsafe {
                let _ = CloseHandle(pi.hThread);
            }
        }
        let process_handle =
            OwnedHandle::new(pi.hProcess).ok_or_else(|| WindowsSandboxError::Apply {
                reason: "CreateProcessW returned invalid process handle".to_string(),
            })?;

        let (stdin, stdout, stderr) = if let Some((stdin, stdout, stderr)) = pipes {
            // Drop child pipe ends in parent immediately so EOF propagates on exit.
            drop(stdin.child);
            drop(stdout.child);
            drop(stderr.child);
            (
                Some(WindowsPipeWriter::new(stdin.parent)),
                Some(WindowsPipeReader::new(stdout.parent)),
                Some(WindowsPipeReader::new(stderr.parent)),
            )
        } else {
            (None, None, None)
        };

        Ok(WindowsChild {
            pid: pi.dwProcessId,
            process_handle,
            job: spec.job,
            stdin,
            stdout,
            stderr,
        })
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    WindowsAppContainerLaunch, WindowsChild, WindowsCommandSpec, WindowsPipeReader,
    WindowsPipeWriter, build_windows_cmd_line, resolve_windows_program, spawn_windows_process,
    windows_system_directory, windows_system_root,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust implementation of Win32 `CommandLineToArgvW` tokenization rules
    /// used to verify [`quote_windows_arg`] and [`build_windows_argv_line`] round-trips.
    fn parse_windows_argv_line(cmd_line: &str) -> Vec<String> {
        let chars: Vec<char> = cmd_line.chars().collect();
        let mut args = Vec::new();
        let mut i = 0usize;

        while i < chars.len() {
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }

            let mut arg = String::new();
            let mut in_quotes = false;
            while i < chars.len() {
                if !in_quotes && (chars[i] == ' ' || chars[i] == '\t') {
                    break;
                }
                if chars[i] == '\\' {
                    let mut bs = 0usize;
                    while i < chars.len() && chars[i] == '\\' {
                        bs += 1;
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == '"' {
                        for _ in 0..(bs / 2) {
                            arg.push('\\');
                        }
                        if bs % 2 == 1 {
                            arg.push('"');
                            i += 1;
                        }
                    } else {
                        for _ in 0..bs {
                            arg.push('\\');
                        }
                    }
                } else if chars[i] == '"' {
                    if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                        arg.push('"');
                        i += 2;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    arg.push(chars[i]);
                    i += 1;
                }
            }
            args.push(arg);
        }
        args
    }

    fn decode_env_block(block: &[u16]) -> Vec<(String, String)> {
        assert!(block.len() >= 2);
        assert_eq!(block[block.len() - 1], 0);
        assert_eq!(block[block.len() - 2], 0);
        let body = &block[..block.len() - 1];
        body.split(|&u| u == 0)
            .filter(|s| !s.is_empty())
            .map(|entry| {
                let s = String::from_utf16(entry).expect("valid utf16");
                let (k, v) = s.split_once('=').expect("KEY=VAL");
                (k.to_owned(), v.to_owned())
            })
            .collect()
    }

    #[test]
    fn strip_verbatim_drive_prefix_handles_drive_unc_and_volume_paths() {
        assert_eq!(
            strip_verbatim_drive_prefix(Path::new(r"\\?\C:\ws\project")),
            PathBuf::from(r"C:\ws\project")
        );
        assert_eq!(
            strip_verbatim_drive_prefix(Path::new(r"\\?\D:/ws/project")),
            PathBuf::from("D:/ws/project")
        );
        assert_eq!(
            strip_verbatim_drive_prefix(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\?\UNC\server\share\dir")
        );
        assert_eq!(
            strip_verbatim_drive_prefix(Path::new(
                r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\ws"
            )),
            PathBuf::from(r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\ws")
        );
        assert_eq!(
            strip_verbatim_drive_prefix(Path::new(r"C:\plain\path")),
            PathBuf::from(r"C:\plain\path")
        );
    }

    #[test]
    fn validate_cmd_command_line_rejects_multiline_and_over_8191_utf16() {
        assert!(validate_cmd_command_line("echo a&echo b").is_ok());
        assert!(validate_cmd_command_line(r#"echo "a b""#).is_ok());

        for bad in ["a\nb", "a\rb", "a\r\nb", "a\0b"] {
            assert!(
                matches!(
                    validate_cmd_command_line(bad),
                    Err(WindowsSandboxError::CommandMultiline)
                ),
                "expected CommandMultiline for {bad:?}"
            );
        }

        // Fixed prefix `C:\Windows\System32\cmd.exe /d /s /c ""` is 39 UTF-16 code units.
        let exact_fit = "x".repeat(WINDOWS_CMD_MAX_UTF16 - 39);
        assert!(validate_cmd_command_line(&exact_fit).is_ok());

        let one_too_long = "x".repeat(WINDOWS_CMD_MAX_UTF16 - 39 + 1);
        assert!(matches!(
            validate_cmd_command_line(&one_too_long),
            Err(WindowsSandboxError::CommandTooLong {
                len: 8192,
                max: 8191
            })
        ));

        // Surrogate pair counts as 2 UTF-16 code units.
        let mut with_surrogate = "x".repeat(WINDOWS_CMD_MAX_UTF16 - 41);
        with_surrogate.push('😀');
        assert!(validate_cmd_command_line(&with_surrogate).is_ok());
        with_surrogate.push('a');
        assert!(matches!(
            validate_cmd_command_line(&with_surrogate),
            Err(WindowsSandboxError::CommandTooLong { .. })
        ));
    }

    #[test]
    fn quote_and_build_windows_argv_line_roundtrips_through_win32_rules() {
        let program = r"C:\Program Files\Tool\my tool.exe";
        let args = vec![
            "".to_string(),
            "simple".to_string(),
            "hello world".to_string(),
            "tab\there".to_string(),
            r#"quote"inside"#.to_string(),
            r#"slash\"quote"#.to_string(),
            r"trailing\slash\".to_string(),
            r"C:\plain\dir\".to_string(),
            r#"a\\b\"c d\\"#.to_string(),
        ];

        let line = build_windows_argv_line(program, &args);
        let parsed = parse_windows_argv_line(&line);
        let mut expected = vec![program.to_string()];
        expected.extend(args);
        assert_eq!(parsed, expected);
    }

    #[test]
    fn is_batch_extension_matches_case_insensitively() {
        assert!(is_batch_extension(Path::new(r"C:\tools\run.bat")));
        assert!(is_batch_extension(Path::new(r"C:\tools\RUN.CMD")));
        assert!(is_batch_extension(Path::new("script.BaT")));
        assert!(!is_batch_extension(Path::new(r"C:\tools\run.exe")));
        assert!(!is_batch_extension(Path::new(r"C:\tools\run.com")));
        assert!(!is_batch_extension(Path::new(r"C:\dir.cmd\tool.exe")));
        assert!(!is_batch_extension(Path::new("tool")));
    }

    #[test]
    fn has_ntfs_ads_detects_colon_after_drive_prefix() {
        assert!(!has_ntfs_ads(r"C:\tools\run.exe"));
        assert!(!has_ntfs_ads("run.exe"));
        assert!(!has_ntfs_ads("C:"));
        assert!(has_ntfs_ads(r"C:\tools\run.exe:stream"));
        assert!(has_ntfs_ads("run.exe:ads"));
        assert!(has_ntfs_ads(r"D:/dir/file:Zone.Identifier"));
    }

    #[test]
    fn build_windows_system_path_prepends_windows_dirs_and_filters_relative_entries() {
        let p = build_windows_system_path(
            r"C:\Windows\",
            Some(r".;relative\bin;C:\Tools\bin;C:\Windows\System32;D:/Apps;"),
        );
        assert_eq!(
            p,
            r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;C:\Tools\bin;D:/Apps"
        );
    }

    #[test]
    fn tree_defaults_keep_client_values_and_add_missing_ones() {
        let env = with_windows_tree_defaults(
            vec![("home".to_owned(), "X:\\mine".to_owned())],
            Some("C:\\ws"),
            &[("OS".to_owned(), "Windows_NT".to_owned())],
            "dumb",
        );
        let get = |k: &str| {
            env.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("HOME"), Some("X:\\mine"));
        assert_eq!(get("USERPROFILE"), Some("C:\\ws"));
        assert_eq!(get("OS"), Some("Windows_NT"));
        assert_eq!(get("TERM"), Some("dumb"));
        assert_eq!(
            env.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("home"))
                .count(),
            1
        );
    }

    #[test]
    fn build_windows_env_block_sorts_case_insensitively_and_ignores_protected_overrides() {
        let env = vec![
            ("Path".to_string(), r"C:\Evil".to_string()),
            ("comspec".to_string(), r"C:\Evil\cmd.exe".to_string()),
            ("SystemRoot".to_string(), r"C:\EvilWin".to_string()),
            ("WINDIR".to_string(), r"C:\EvilWin".to_string()),
            ("PATHEXT".to_string(), ".JS;.VBS".to_string()),
            ("temp".to_string(), r"C:\EvilTemp".to_string()),
            ("Tmp".to_string(), r"C:\EvilTmp".to_string()),
            ("zeta".to_string(), "1".to_string()),
            ("ALPHA".to_string(), "2".to_string()),
            ("alpha".to_string(), "3".to_string()),
            ("BAD=KEY".to_string(), "ignored".to_string()),
            ("BAD_VAL".to_string(), "has\0nul".to_string()),
            ("USERPROFILE".to_string(), r"C:\ws".to_string()),
        ];

        let block = build_windows_env_block(
            &env,
            r"C:\Windows",
            r"C:\Users\axp\AppData\Local\Packages\axp\AC\Temp",
            r"C:\Windows\System32;C:\Windows",
        );

        let decoded = decode_env_block(&block);
        let keys_upper: Vec<String> = decoded.iter().map(|(k, _)| k.to_uppercase()).collect();
        let mut sorted = keys_upper.clone();
        sorted.sort();
        assert_eq!(keys_upper, sorted, "environment block must be sorted");

        let find = |name: &str| {
            decoded
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("SYSTEMROOT"), Some(r"C:\Windows"));
        assert_eq!(find("windir"), Some(r"C:\Windows"));
        assert_eq!(find("COMSPEC"), Some(r"C:\Windows\System32\cmd.exe"));
        assert_eq!(find("PATHEXT"), Some(".COM;.EXE;.BAT;.CMD"));
        assert_eq!(find("PATH"), Some(r"C:\Windows\System32;C:\Windows"));
        assert_eq!(
            find("TEMP"),
            Some(r"C:\Users\axp\AppData\Local\Packages\axp\AC\Temp")
        );
        assert_eq!(
            find("TMP"),
            Some(r"C:\Users\axp\AppData\Local\Packages\axp\AC\Temp")
        );
        assert_eq!(find("ALPHA"), Some("3"));
        assert_eq!(find("USERPROFILE"), Some(r"C:\ws"));
        assert_eq!(find("zeta"), Some("1"));
        assert_eq!(find("BAD=KEY"), None);
        assert_eq!(find("BAD_VAL"), None);
    }

    #[test]
    fn windows_app_container_spec_json_round_trips() {
        let spec = WindowsAppContainerSpec {
            profile_name: crate::windows::WindowsProfileId::generate("host-win")
                .expect("profile id"),
            lpac: true,
        };
        let json = serde_json::to_string(&spec).expect("serialize WindowsAppContainerSpec");
        let decoded: WindowsAppContainerSpec =
            serde_json::from_str(&json).expect("deserialize WindowsAppContainerSpec");
        assert_eq!(decoded, spec);
    }
}
