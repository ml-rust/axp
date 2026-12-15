//! Terminal channel kind (`axp.terminal` `0.1`) backed by `axp_sandbox::PtyHandle` on Unix.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(unix, windows))]
use axp_proto::EnforcementTier;
use axp_proto::{ChannelCloseReason, TerminalOpenParams, TerminalSignal};
#[cfg(windows)]
use axp_proto::{ChannelId, SessionId};
#[cfg(unix)]
use axp_sandbox::{PtyExitStatus, PtyHandle, PtyIo, SandboxError};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

#[cfg(any(unix, windows))]
use crate::{
    CapabilitySet,
    egress::{EgressPolicy, EgressRuntimeState},
};
use crate::{
    Error, Result, Workspace,
    egress::EnvironmentTreeGuard,
    environment::{
        BoundEnvironmentInfo, EnvironmentProcess, ProcessSignal, TerminalSize,
        resolve_environment_cwd,
    },
};
#[cfg(unix)]
use crate::{
    RuntimeCapability,
    capability::NetConnectTarget,
    egress::{EgressProxyHandle, FdBudgetGuard, generate_proxy_password, proxy_env_vars},
};

use super::{
    BackpressureAction, Channel, ChannelLimitsPolicy, ChannelSource, SourceFuture, TerminalControl,
};

/// Default terminal width in columns (RFC 0003 §7).
pub const DEFAULT_TERMINAL_COLS: u16 = 80;

/// Default terminal height in rows (RFC 0003 §7).
pub const DEFAULT_TERMINAL_ROWS: u16 = 24;

/// Default `TERM` environment variable value (RFC 0003 §7).
pub const DEFAULT_TERM: &str = "xterm-256color";

/// POSIX signal numbers (identical across Linux and macOS/BSD).
#[cfg(unix)]
const POSIX_SIGHUP: std::ffi::c_int = 1;
#[cfg(unix)]
const POSIX_SIGINT: std::ffi::c_int = 2;
#[cfg(unix)]
const POSIX_SIGQUIT: std::ffi::c_int = 3;
#[cfg(unix)]
const POSIX_SIGKILL: std::ffi::c_int = 9;
#[cfg(unix)]
const POSIX_SIGTERM: std::ffi::c_int = 15;

/// Validated open parameters for a `"terminal"` channel.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct ValidatedTerminalParams {
    pub(crate) argv: Vec<String>,
    pub(crate) cwd: PathBuf,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) cols: u16,
    pub(crate) rows: u16,
    pub(crate) term: String,
}

/// `argv` with its program looked up on the tree's `PATH`, and never in `cwd`
/// or the runtime's directory (RFC 0007 §3).
#[cfg(windows)]
pub(crate) fn resolve_windows_argv(argv: &[String], cwd: &std::path::Path) -> Result<Vec<String>> {
    let grant = |e| crate::job::map_windows_sandbox_error("channel.open(terminal)", e);
    let system_root = axp_sandbox::windows::process::windows_system_root().map_err(grant)?;
    let path = axp_sandbox::windows::process::build_windows_system_path(
        &system_root,
        std::env::var("PATH").ok().as_deref(),
    );
    let mut argv = argv.to_vec();
    if let Some(program) = argv.first_mut() {
        *program = axp_sandbox::windows::process::resolve_windows_program(program, cwd, &path)
            .map_err(grant)?
            .to_string_lossy()
            .into_owned();
    }
    Ok(argv)
}

/// Resolve a terminal `cwd` parameter (`$workspace`, `$workspace/<relpath>`, or
/// relative path) against `workspace`, preserving opacity rules.
pub(crate) fn resolve_terminal_cwd(
    requested: Option<&str>,
    workspace: &Workspace,
    opaque_workspace: bool,
) -> Result<PathBuf> {
    match requested {
        None | Some("$workspace") => {
            crate::job::resolve_cwd_with_opacity(None, workspace, opaque_workspace)
        }
        Some(raw) => {
            if let Some(rel) = raw.strip_prefix("$workspace/") {
                if rel.is_empty() {
                    crate::job::resolve_cwd_with_opacity(None, workspace, opaque_workspace)
                } else {
                    crate::job::resolve_cwd_with_opacity(Some(rel), workspace, opaque_workspace)
                }
            } else if raw.starts_with("$workspace") {
                Err(Error::WorkspaceViolation {
                    path: PathBuf::from(raw),
                })
            } else {
                crate::job::resolve_cwd_with_opacity(Some(raw), workspace, opaque_workspace)
            }
        }
    }
}

/// Returns `true` for proxy environment variable names dropped when egress proxying is active.
#[cfg(unix)]
fn is_proxy_env_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("HTTP_PROXY")
        || key.eq_ignore_ascii_case("HTTPS_PROXY")
        || key.eq_ignore_ascii_case("ALL_PROXY")
        || key.eq_ignore_ascii_case("NO_PROXY")
}

#[cfg(unix)]
pub(crate) fn build_keeper_env_pairs(
    workspace: &Workspace,
    validated: &ValidatedTerminalParams,
    use_egress: bool,
) -> Vec<(String, String)> {
    let mut tmp_cmd = tokio::process::Command::new(&validated.argv[0]);
    crate::job::sanitize_env(&mut tmp_cmd, Some(workspace));
    tmp_cmd.env("TERM", &validated.term);
    for (k, v) in &validated.env {
        if use_egress && is_proxy_env_key(k) {
            continue;
        }
        tmp_cmd.env(k, v);
    }
    tmp_cmd
        .as_std()
        .get_envs()
        .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
        .collect()
}

/// Returns `true` for environment variable names blocked by terminal host policy.
fn is_blocked_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || matches!(
            upper.as_str(),
            "PATH"
                | "IFS"
                | "BASH_ENV"
                | "ENV"
                | "CDPATH"
                | "GLOBIGNORE"
                | "PROMPT_COMMAND"
                | "SHELLOPTS"
                | "BASHOPTS"
        )
}

/// Parse and validate `TerminalOpenParams` for a bound execution environment.
pub(crate) fn parse_terminal_params_in_env(
    params: Option<serde_json::Value>,
    limits: &ChannelLimitsPolicy,
    session_workspace: Option<&Workspace>,
    bound: &BoundEnvironmentInfo,
) -> Result<ValidatedTerminalParams> {
    parse_terminal_params_with_cwd(params, limits, |requested| {
        resolve_environment_cwd(requested, session_workspace, bound)
    })
}

/// Parse and validate `TerminalOpenParams` from raw JSON `params`.
pub(crate) fn parse_terminal_params(
    params: Option<serde_json::Value>,
    limits: &ChannelLimitsPolicy,
    workspace: &Workspace,
    opaque_workspace: bool,
) -> Result<ValidatedTerminalParams> {
    parse_terminal_params_with_cwd(params, limits, |requested| {
        resolve_terminal_cwd(requested, workspace, opaque_workspace)
    })
}

fn parse_terminal_params_with_cwd(
    params: Option<serde_json::Value>,
    limits: &ChannelLimitsPolicy,
    resolve_cwd_fn: impl FnOnce(Option<&str>) -> Result<PathBuf>,
) -> Result<ValidatedTerminalParams> {
    let parsed: TerminalOpenParams = match params {
        None | Some(serde_json::Value::Null) => TerminalOpenParams::default(),
        Some(val) => serde_json::from_value(val).map_err(|e| Error::InvalidParams {
            reason: format!("invalid terminal channel params: {e}"),
        })?,
    };

    let cols = parsed.cols.unwrap_or(DEFAULT_TERMINAL_COLS);
    let rows = parsed.rows.unwrap_or(DEFAULT_TERMINAL_ROWS);
    if cols == 0 || rows == 0 {
        return Err(Error::InvalidParams {
            reason: "terminal cols and rows must be greater than 0".to_owned(),
        });
    }

    let argv = match parsed.argv {
        Some(argv) => {
            if argv.is_empty() || argv[0].is_empty() {
                return Err(Error::InvalidParams {
                    reason: "terminal argv must not be empty".to_owned(),
                });
            }
            if argv.iter().any(|arg| arg.contains('\0')) {
                return Err(Error::InvalidParams {
                    reason: "terminal argv must not contain NUL bytes".to_owned(),
                });
            }
            argv
        }
        None => {
            if limits.default_shell.is_empty() {
                vec!["/bin/sh".to_owned()]
            } else {
                limits.default_shell.clone()
            }
        }
    };

    let term = parsed.term.unwrap_or_else(|| DEFAULT_TERM.to_owned());
    if term.is_empty() || term.contains('\0') {
        return Err(Error::InvalidParams {
            reason: "terminal `term` must be non-empty and contain no NUL bytes".to_owned(),
        });
    }

    let cwd = resolve_cwd_fn(parsed.cwd.as_deref())?;

    let mut env = Vec::new();
    if let Some(raw_env) = parsed.env {
        for (k, v) in raw_env {
            if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
                return Err(Error::InvalidParams {
                    reason: format!("invalid environment variable `{k}`"),
                });
            }
            if !is_blocked_env_key(&k) {
                env.push((k, v));
            }
        }
    }

    Ok(ValidatedTerminalParams {
        argv,
        cwd,
        env,
        cols,
        rows,
        term,
    })
}

#[cfg(unix)]
fn terminal_signal_to_raw(sig: TerminalSignal) -> std::ffi::c_int {
    match sig {
        TerminalSignal::Hup => POSIX_SIGHUP,
        TerminalSignal::Int => POSIX_SIGINT,
        TerminalSignal::Quit => POSIX_SIGQUIT,
        TerminalSignal::Kill => POSIX_SIGKILL,
        TerminalSignal::Term => POSIX_SIGTERM,
    }
}

/// Interactive PTY source backed by [`axp_sandbox::PtyIo`].
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct TerminalSource {
    io: Arc<PtyIo>,
}

#[cfg(unix)]
impl TerminalSource {
    pub(crate) fn new(io: Arc<PtyIo>) -> Self {
        Self { io }
    }
}

#[cfg(unix)]
impl ChannelSource for TerminalSource {
    fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move { self.io.write_all(data).await })
    }

    fn apply_control<'a>(&'a self, ctrl: TerminalControl) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            match ctrl {
                TerminalControl::Resize { cols, rows } => self.io.resize(cols, rows),
                TerminalControl::Signal(sig) => self.io.signal(terminal_signal_to_raw(sig)),
            }
        })
    }

    fn send_hup(&self) {
        let _ = self.io.signal(POSIX_SIGHUP);
    }
}

#[cfg(unix)]
pub(crate) struct PreparedTerminalProxy {
    pub(crate) listeners: Vec<tokio::net::TcpListener>,
    pub(crate) password: String,
    pub(crate) fd_guard: FdBudgetGuard,
    pub(crate) grants: Vec<NetConnectTarget>,
    pub(crate) policy: EgressPolicy,
}

/// Spawn a sandboxed PTY process for a `"terminal"` channel on Unix.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_terminal_pty(
    workspace: &Workspace,
    tier: EnforcementTier,
    capabilities: &CapabilitySet,
    is_v0_2: bool,
    validated: &ValidatedTerminalParams,
    egress_policy: &EgressPolicy,
    egress_state: &EgressRuntimeState,
    spawn_log: Option<&axp_sandbox::SpawnLog>,
) -> Result<(
    Arc<dyn ChannelSource>,
    PtyHandle,
    Option<PreparedTerminalProxy>,
)> {
    let implicit_workspace_read = !is_v0_2;
    let policy = crate::job::build_sandbox_policy(
        tier,
        Some(workspace),
        capabilities,
        implicit_workspace_read,
    )
    .with_tty(true);

    let use_egress = policy.egress_proxy && tier != EnforcementTier::DevNone;
    let (fd_guard, password) = if use_egress {
        let fd_guard = egress_state
            .try_reserve_tree(3)
            .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?;
        let password = generate_proxy_password()?;
        (Some(fd_guard), Some(password))
    } else {
        (None, None)
    };

    let mut cmd = tokio::process::Command::new(&validated.argv[0]);
    if validated.argv.len() > 1 {
        cmd.args(&validated.argv[1..]);
    }
    cmd.current_dir(&validated.cwd);
    crate::job::sanitize_env(&mut cmd, Some(workspace));
    cmd.env("TERM", &validated.term);
    for (k, v) in &validated.env {
        if use_egress && is_proxy_env_key(k) {
            continue;
        }
        cmd.env(k, v);
    }

    let (handle, handoff) = PtyHandle::spawn_recorded(
        cmd,
        &policy,
        validated.cols,
        validated.rows,
        spawn_log,
        |cmd, handoff| {
            if use_egress
                && let (Some(port), Some(pw)) = (handoff.proxy_port(), password.as_deref())
            {
                for (k, v) in proxy_env_vars(port, pw) {
                    cmd.env(k, v);
                }
            }
        },
    )
    .map_err(|e| match e {
        SandboxError::EgressSetup { .. } => {
            let first_net_grant = capabilities
                .grants()
                .iter()
                .find_map(|g| match g {
                    RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
                    _ => None,
                })
                .unwrap_or_else(|| "net.connect".to_owned());
            Error::grant_unenforced_with_cause(&first_net_grant, "egress_setup_failed")
        }
        SandboxError::Unavailable { .. } => Error::SandboxUnavailable { source: e },
        _ => Error::SandboxApply { source: e },
    })?;

    let first_net_grant = capabilities
        .grants()
        .iter()
        .find_map(|g| match g {
            RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
            _ => None,
        })
        .unwrap_or_else(|| "net.connect".to_owned());

    let std_listeners = match handoff.finish() {
        Ok(listeners) => listeners,
        Err(e) => {
            let _ = axp_sandbox::kill_process_group(handle.io().pgid());
            if use_egress {
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            return Err(Error::SandboxApply { source: e });
        }
    };

    let prepared = if use_egress {
        if std_listeners.is_empty() {
            let _ = axp_sandbox::kill_process_group(handle.io().pgid());
            return Err(Error::grant_unenforced_with_cause(
                &first_net_grant,
                "egress_setup_failed",
            ));
        }
        let mut listeners = Vec::with_capacity(std_listeners.len());
        for std_listener in std_listeners {
            if std_listener.set_nonblocking(true).is_err() {
                let _ = axp_sandbox::kill_process_group(handle.io().pgid());
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            match tokio::net::TcpListener::from_std(std_listener) {
                Ok(l) => listeners.push(l),
                Err(_) => {
                    let _ = axp_sandbox::kill_process_group(handle.io().pgid());
                    return Err(Error::grant_unenforced_with_cause(
                        &first_net_grant,
                        "egress_setup_failed",
                    ));
                }
            }
        }
        let grants = capabilities
            .grants()
            .iter()
            .filter_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        Some(PreparedTerminalProxy {
            listeners,
            password: password.unwrap_or_default(),
            fd_guard: fd_guard
                .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?,
            grants,
            policy: egress_policy.clone(),
        })
    } else {
        None
    };

    let source: Arc<dyn ChannelSource> = Arc::new(TerminalSource::new(handle.io()));
    Ok((source, handle, prepared))
}

/// Non-Unix/non-Windows stub: PTY channels are unsupported and fail with [`Error::GrantUnimplemented`].
#[cfg(not(any(unix, windows)))]
pub(crate) fn spawn_terminal_unsupported() -> Error {
    Error::GrantUnimplemented {
        grant: "channel.open(terminal)".to_owned(),
    }
}

#[cfg(windows)]
pub(crate) struct TerminalSource {
    io: Arc<axp_sandbox::windows::WindowsPtyIo>,
    /// The `HUP`, `TERM` or `KILL` signal that a client frame sent, if any.
    ended_by: Arc<std::sync::Mutex<Option<TerminalSignal>>>,
}

#[cfg(windows)]
impl TerminalSource {
    pub(crate) fn new(
        io: Arc<axp_sandbox::windows::WindowsPtyIo>,
        ended_by: Arc<std::sync::Mutex<Option<TerminalSignal>>>,
    ) -> Self {
        Self { io, ended_by }
    }
}

#[cfg(windows)]
impl ChannelSource for TerminalSource {
    fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move { self.io.write_all(data).await })
    }

    fn apply_control<'a>(&'a self, ctrl: TerminalControl) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            match ctrl {
                TerminalControl::Resize { cols, rows } => self.io.resize(cols, rows),
                TerminalControl::Signal(sig) => {
                    if matches!(
                        sig,
                        TerminalSignal::Hup | TerminalSignal::Term | TerminalSignal::Kill
                    ) {
                        *self.ended_by.lock().unwrap_or_else(|p| p.into_inner()) = Some(sig);
                    }
                    self.io
                        .signal_with_grace(sig, axp_sandbox::windows::DEFAULT_CONPTY_SHUTDOWN_GRACE)
                        .await
                }
            }
        })
    }

    fn send_hup(&self) {
        // The channel closes without a client frame, so the pump shuts the
        // tree down. A pseudoconsole close here would race with that.
    }
}

/// The sandbox objects that one Windows terminal tree holds until it ends.
#[cfg(windows)]
pub(crate) struct TerminalSandbox {
    pub(crate) profile: Option<Arc<crate::job::SharedProfile>>,
    pub(crate) tmp: Option<Arc<crate::job::DevNoneTmp>>,
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_terminal_pty(
    session_id: &SessionId,
    channel_id: &ChannelId,
    sandboxes: &crate::job::SessionSandboxes,
    workspace: &Workspace,
    tier: EnforcementTier,
    capabilities: &CapabilitySet,
    is_v0_2: bool,
    validated: &ValidatedTerminalParams,
    _egress_policy: &EgressPolicy,
    _egress_state: &EgressRuntimeState,
) -> Result<(
    Arc<dyn ChannelSource>,
    axp_sandbox::windows::WindowsPtyHandle,
    TerminalSandbox,
    Arc<std::sync::Mutex<Option<TerminalSignal>>>,
)> {
    const GRANT: &str = "channel.open(terminal)";
    let implicit_workspace_read = !is_v0_2;
    let resolved_cwd = validated.cwd.clone();
    let policy = crate::job::build_sandbox_policy(
        tier,
        Some(workspace),
        capabilities,
        implicit_workspace_read,
    )
    .with_tty(true);
    crate::job::require_windows_tier(tier)?;
    let argv = resolve_windows_argv(&validated.argv, &resolved_cwd)?;
    let application_name = PathBuf::from(&argv[0]);
    let limits = axp_sandbox::windows::WindowsJobLimits::from_policy(&policy);
    let job_obj = Arc::new(
        axp_sandbox::windows::WindowsJobObject::create(&limits)
            .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?,
    );
    let (_axp_root, _journal_dir, state_root) =
        axp_sandbox::windows::journal::default_axp_dirs()
            .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?;
    let private_helper_exe = {
        let root = state_root.clone();
        tokio::task::spawn_blocking(move || {
            axp_sandbox::windows::profile::private_helper_exe(&root)
        })
        .await
        .map_err(|e| Error::JobSpawn {
            reason: format!("helper copy task error: {e}"),
        })?
        .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?
    };

    let held = crate::job::held_sandbox(sandboxes, session_id)?;
    let lpac = axp_sandbox::windows_probe_mode() == axp_sandbox::WindowsProbeMode::Lpac;
    let (session_profile, tmp) = held.unwrap_or((None, None));
    let mut profile: Option<Arc<crate::job::SharedProfile>> = None;
    if tier == EnforcementTier::ProcessToken {
        let key = crate::job::FsKey::new(&policy.fs_read, &policy.fs_write);
        match session_profile {
            Some(p) if p.fs_key == key => profile = Some(p),
            other => {
                profile = Some(
                    crate::job::create_profile(
                        &policy.fs_read,
                        &policy.fs_write,
                        session_id.as_str(),
                        Some(&format!("terminal-{}", channel_id.as_str())),
                        None,
                        other,
                        lpac,
                    )
                    .await?,
                );
            }
        }
    }
    let sandbox = TerminalSandbox {
        profile: profile.clone(),
        tmp: tmp.clone(),
    };

    let launched = (|| {
        let command_line =
            axp_sandbox::windows::conpty::WindowsPtySpawnSpec::format_shell_command_line(
                &application_name,
                Some(&argv),
            )
            .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?;
        let system_root = axp_sandbox::windows::process::windows_system_root()
            .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?;
        let system_path = axp_sandbox::windows::process::build_windows_system_path(
            &system_root,
            std::env::var("PATH").ok().as_deref(),
        );
        let temp_dir = match (&profile, &tmp) {
            (Some(p), _) => p.temp_dir.clone(),
            (None, Some(t)) => t.path().to_string_lossy().into_owned(),
            (None, None) => std::env::temp_dir().to_string_lossy().into_owned(),
        };
        let home = axp_sandbox::windows::process::strip_verbatim_drive_prefix(workspace.root())
            .to_string_lossy()
            .into_owned();
        let env = axp_sandbox::windows::process::with_windows_tree_defaults(
            validated.env.clone(),
            Some(&home),
            &axp_sandbox::windows::process::host_windows_env_values(),
            &validated.term,
        );
        let env_block = axp_sandbox::windows::process::build_windows_env_block(
            &env,
            &system_root,
            &temp_dir,
            &system_path,
        );
        let spec = axp_sandbox::windows::conpty::WindowsPtySpawnSpec {
            application_name,
            command_line,
            current_dir: Some(resolved_cwd),
            env_block,
            cols: validated.cols,
            rows: validated.rows,
            allow_proc_spawn: limits.allow_proc_spawn,
            private_helper_exe,
        };
        axp_sandbox::windows::WindowsPtyHandle::spawn(
            spec,
            job_obj,
            profile.as_ref().map(|p| p.launch.clone()),
        )
        .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))
    })();
    let handle = match launched {
        Ok(handle) => handle,
        Err(err) => {
            if let Some(p) = sandbox.profile {
                p.release().await;
            }
            return Err(err);
        }
    };
    let ended_by = Arc::new(std::sync::Mutex::new(None));
    let source: Arc<dyn ChannelSource> =
        Arc::new(TerminalSource::new(handle.io(), Arc::clone(&ended_by)));
    Ok((source, handle, sandbox, ended_by))
}

#[cfg(windows)]
pub(crate) async fn run_terminal_pump(
    channel: Arc<Channel>,
    pty_handle: axp_sandbox::windows::WindowsPtyHandle,
    mut shutdown_rx: watch::Receiver<Option<ChannelCloseReason>>,
    sandbox: TerminalSandbox,
    ended_by: Arc<std::sync::Mutex<Option<TerminalSignal>>>,
) {
    let pty_io = pty_handle.io();
    let chunk_cap = usize::try_from(channel.limits().max_frame_bytes)
        .unwrap_or(65_536)
        .clamp(1, 4 * 1024 * 1024);
    let mut buf = vec![0u8; chunk_cap];
    let mut read_error: Option<String> = None;
    // ConPTY does not always close its output pipe when the shell exits, so the
    // pump also waits on the shell. After the shell exits, the pump reads until
    // end of output or a short quiet period, then shuts the tree down.
    const POST_EXIT_QUIET: std::time::Duration = std::time::Duration::from_millis(250);
    {
        let shell_wait = pty_handle.wait();
        tokio::pin!(shell_wait);
        let mut shell_exited = false;

        loop {
            if shutdown_rx.borrow().is_some() {
                break;
            }
            let read = async {
                if shell_exited {
                    tokio::time::timeout(POST_EXIT_QUIET, pty_io.read(&mut buf))
                        .await
                        .ok()
                } else {
                    Some(pty_io.read(&mut buf).await)
                }
            };
            tokio::select! {
                read_res = read => {
                    match read_res {
                        None | Some(Ok(0)) => break,
                        Some(Ok(n)) => {
                            channel.push_down_chunk(Bytes::copy_from_slice(&buf[..n]));
                        }
                        Some(Err(err)) => {
                            read_error = Some(err.to_string());
                            break;
                        }
                    }
                }
                _ = &mut shell_wait, if !shell_exited => {
                    shell_exited = true;
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
    }

    // End the tree and read the shell's status. Shutdown closes the
    // pseudoconsole, waits the grace period, then kills what remains.
    let exit = pty_handle
        .shutdown(axp_sandbox::windows::DEFAULT_CONPTY_SHUTDOWN_GRACE)
        .await;

    if let Some(reason) = *shutdown_rx.borrow() {
        channel.transition_closed(reason, None);
    } else if let Some(message) = read_error {
        channel.transition_closed(
            ChannelCloseReason::Error,
            Some(serde_json::json!({ "error": message })),
        );
    } else {
        let signal = *ended_by.lock().unwrap_or_else(|p| p.into_inner());
        let detail = match (signal, &exit) {
            (Some(sig), _) => Some(serde_json::json!({ "signal": sig })),
            (None, Ok(axp_sandbox::windows::WindowsJobExit::Exited(code))) => {
                Some(serde_json::json!({ "exit_code": code }))
            }
            (None, Ok(axp_sandbox::windows::WindowsJobExit::CpuTimeLimit)) => {
                Some(serde_json::json!({ "exit_code": 1 }))
            }
            (None, Err(_)) => None,
        };
        channel.transition_closed(ChannelCloseReason::SourceEnded, detail);
    }

    // The tree holds no process now, or `shutdown` logged why it still does.
    // Keep killing a stuck tree before the profile goes (RFC 0007 §3).
    let job = Arc::clone(pty_io.job());
    drop(pty_io);
    drop(pty_handle);
    let mut stuck = job.active_process_count().unwrap_or(0) > 0;
    while stuck {
        match job
            .terminate_and_drain_async(std::time::Duration::from_secs(30))
            .await
        {
            Ok(true) => stuck = false,
            Ok(false) => axp_sandbox::windows::log_line(
                "terminal: processes remain after a kill, the runtime kills again",
            ),
            Err(err) => {
                axp_sandbox::windows::log_line(&format!("terminal: cannot kill the tree: {err}"));
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        }
    }
    if let Some(p) = sandbox.profile {
        p.release().await;
    }
    drop(sandbox.tmp);
    channel.mark_source_finished();
}

/// Background reader and lifecycle task for a Unix PTY terminal channel.
///
/// Enforces controller backpressure before reading each chunk from the PTY
/// master, pushes output into the channel's ring buffer, invokes any registered
/// `on_down_chunk` hook, handles controller stall timeouts, and tears down or
/// reaps the PTY child process cleanly.
#[cfg(unix)]
pub(crate) async fn run_terminal_pump(
    channel: Arc<Channel>,
    mut pty_handle: PtyHandle,
    mut shutdown_rx: watch::Receiver<Option<ChannelCloseReason>>,
    egress_proxy: Option<EgressProxyHandle>,
) {
    let pty_io = pty_handle.io();
    let chunk_cap = usize::try_from(channel.limits().max_frame_bytes)
        .unwrap_or(65_536)
        .clamp(1, 4 * 1024 * 1024);
    let mut buf = vec![0u8; chunk_cap];

    loop {
        if shutdown_rx.borrow().is_some() {
            break;
        }

        match channel.check_controller_backpressure() {
            BackpressureAction::Proceed => {}
            BackpressureAction::Closed => break,
            BackpressureAction::WaitUntil(deadline) => {
                let notified = channel.source_resume_notify().notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if !channel.is_controller_paused() || shutdown_rx.borrow().is_some() {
                    continue;
                }

                tokio::select! {
                    _ = notified => continue,
                    _ = shutdown_rx.changed() => continue,
                    _ = tokio::time::sleep_until(deadline) => continue,
                }
            }
        }

        let read_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                break;
            }
            res = pty_io.read(&mut buf) => res,
        };

        match read_res {
            Ok(0) => {
                // PTY slave closed and all buffered kernel bytes have been drained.
                break;
            }
            Ok(n) => {
                channel.push_down_chunk(Bytes::copy_from_slice(&buf[..n]));
            }
            Err(err) => {
                channel.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({ "error": err.to_string() })),
                );
                break;
            }
        }
    }

    let grace = Duration::from_millis(channel.limits().close_grace_ms);
    let shutdown_reason = *shutdown_rx.borrow();
    if let Some(reason) = shutdown_reason {
        let _ = pty_handle.close_with_grace(grace).await;
        channel.transition_closed(reason, None);
    } else if channel.is_open() {
        enum WaitOutcome {
            Exited(std::io::Result<PtyExitStatus>),
            Shutdown(ChannelCloseReason),
        }

        let outcome = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Client);
                let _ = pty_handle.close_with_grace(grace).await;
                WaitOutcome::Shutdown(reason)
            }
            res = pty_handle.wait() => WaitOutcome::Exited(res),
        };

        match outcome {
            WaitOutcome::Shutdown(reason) => {
                channel.transition_closed(reason, None);
            }
            WaitOutcome::Exited(Ok(PtyExitStatus::Code(code))) => {
                channel.transition_closed(
                    ChannelCloseReason::SourceEnded,
                    Some(serde_json::json!({ "exit_code": code })),
                );
            }
            WaitOutcome::Exited(Ok(PtyExitStatus::Signal(sig))) => {
                channel.transition_closed(
                    ChannelCloseReason::SourceEnded,
                    Some(serde_json::json!({ "signal": sig })),
                );
            }
            WaitOutcome::Exited(Err(err)) => {
                channel.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({ "error": err.to_string() })),
                );
            }
        }
    } else {
        // Channel was already transitioned to Closed (e.g., on an `up` write error
        // or read error); ensure the child process group is torn down cleanly.
        let _ = pty_handle.close_with_grace(grace).await;
    }

    if let Some(proxy) = egress_proxy {
        proxy.shutdown().await;
    }

    channel.mark_source_finished();
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum EnvTerminalCtrl {
    Resize { cols: u16, rows: u16 },
    Signal(TerminalSignal),
}

pub(crate) fn terminal_signal_to_process_signal(sig: TerminalSignal) -> ProcessSignal {
    match sig {
        TerminalSignal::Hup => ProcessSignal::Hangup,
        TerminalSignal::Int => ProcessSignal::Interrupt,
        TerminalSignal::Quit => ProcessSignal::Quit,
        TerminalSignal::Kill => ProcessSignal::Kill,
        TerminalSignal::Term => ProcessSignal::Terminate,
    }
}

/// Portable interactive terminal source backed by [`EnvironmentProcess`] streams.
pub(crate) struct EnvTerminalSource {
    stdin: tokio::sync::Mutex<Option<Pin<Box<dyn AsyncWrite + Send>>>>,
    ctrl_tx: mpsc::UnboundedSender<EnvTerminalCtrl>,
}

impl std::fmt::Debug for EnvTerminalSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvTerminalSource").finish()
    }
}

impl EnvTerminalSource {
    pub(crate) fn new(
        stdin: Option<Pin<Box<dyn AsyncWrite + Send>>>,
        ctrl_tx: mpsc::UnboundedSender<EnvTerminalCtrl>,
    ) -> Self {
        Self {
            stdin: tokio::sync::Mutex::new(stdin),
            ctrl_tx,
        }
    }
}

impl ChannelSource for EnvTerminalSource {
    fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            let mut guard = self.stdin.lock().await;
            let Some(writer) = guard.as_mut() else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "terminal stdin is closed",
                ));
            };
            writer.write_all(data).await?;
            writer.flush().await
        })
    }

    fn apply_control<'a>(&'a self, ctrl: TerminalControl) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            let msg = match ctrl {
                TerminalControl::Resize { cols, rows } => EnvTerminalCtrl::Resize { cols, rows },
                TerminalControl::Signal(sig) => EnvTerminalCtrl::Signal(sig),
            };
            self.ctrl_tx.send(msg).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "terminal process ended")
            })
        })
    }

    fn send_hup(&self) {
        let _ = self
            .ctrl_tx
            .send(EnvTerminalCtrl::Signal(TerminalSignal::Hup));
    }
}

async fn close_env_process_with_grace(proc: &mut Box<dyn EnvironmentProcess>, grace: Duration) {
    let _ = proc.signal(ProcessSignal::Hangup).await;
    if tokio::time::timeout(grace, proc.wait()).await.is_err() {
        let _ = proc.kill_tree().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), proc.wait()).await;
    }
}

/// Background reader and lifecycle task for a bound-environment terminal channel.
pub(crate) async fn run_env_terminal_pump(
    channel: Arc<Channel>,
    mut proc: Box<dyn EnvironmentProcess>,
    mut term_out: Option<Pin<Box<dyn AsyncRead + Send>>>,
    mut ctrl_rx: mpsc::UnboundedReceiver<EnvTerminalCtrl>,
    mut shutdown_rx: watch::Receiver<Option<ChannelCloseReason>>,
    tree_guard: Option<EnvironmentTreeGuard>,
) {
    let chunk_cap = usize::try_from(channel.limits().max_frame_bytes)
        .unwrap_or(65_536)
        .clamp(1, 4 * 1024 * 1024);
    let mut buf = vec![0u8; chunk_cap];

    loop {
        if shutdown_rx.borrow().is_some() {
            break;
        }

        while let Ok(ctrl) = ctrl_rx.try_recv() {
            match ctrl {
                EnvTerminalCtrl::Resize { cols, rows } => {
                    let _ = proc.resize(TerminalSize { cols, rows }).await;
                }
                EnvTerminalCtrl::Signal(sig) => {
                    let _ = proc.signal(terminal_signal_to_process_signal(sig)).await;
                }
            }
        }

        match channel.check_controller_backpressure() {
            BackpressureAction::Proceed => {}
            BackpressureAction::Closed => break,
            BackpressureAction::WaitUntil(deadline) => {
                let notified = channel.source_resume_notify().notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if !channel.is_controller_paused() || shutdown_rx.borrow().is_some() {
                    continue;
                }

                tokio::select! {
                    _ = notified => continue,
                    _ = shutdown_rx.changed() => continue,
                    _ = tokio::time::sleep_until(deadline) => continue,
                }
            }
        }

        let Some(reader) = term_out.as_mut() else {
            break;
        };

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                break;
            }
            Some(ctrl) = ctrl_rx.recv() => {
                match ctrl {
                    EnvTerminalCtrl::Resize { cols, rows } => {
                        let _ = proc.resize(TerminalSize { cols, rows }).await;
                    }
                    EnvTerminalCtrl::Signal(sig) => {
                        let _ = proc
                            .signal(terminal_signal_to_process_signal(sig))
                            .await;
                    }
                }
            }
            read_res = reader.read(&mut buf) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        channel.push_down_chunk(Bytes::copy_from_slice(&buf[..n]));
                    }
                    Err(err) => {
                        channel.transition_closed(
                            ChannelCloseReason::Error,
                            Some(serde_json::json!({ "error": err.to_string() })),
                        );
                        break;
                    }
                }
            }
        }
    }

    let grace = Duration::from_millis(channel.limits().close_grace_ms);
    let shutdown_reason = *shutdown_rx.borrow();
    if let Some(reason) = shutdown_reason {
        close_env_process_with_grace(&mut proc, grace).await;
        channel.transition_closed(reason, None);
    } else if channel.is_open() {
        enum WaitOutcome {
            Exited(Result<crate::environment::ExitStatus>),
            Shutdown(ChannelCloseReason),
        }

        let outcome = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Client);
                close_env_process_with_grace(&mut proc, grace).await;
                WaitOutcome::Shutdown(reason)
            }
            res = proc.wait() => WaitOutcome::Exited(res),
        };

        match outcome {
            WaitOutcome::Shutdown(reason) => {
                channel.transition_closed(reason, None);
            }
            WaitOutcome::Exited(Ok(es)) => {
                let detail = if let Some(code) = es.code {
                    Some(serde_json::json!({ "exit_code": code }))
                } else {
                    es.signal.map(|sig| serde_json::json!({ "signal": sig }))
                };
                channel.transition_closed(ChannelCloseReason::SourceEnded, detail);
            }
            WaitOutcome::Exited(Err(err)) => {
                channel.transition_closed(
                    ChannelCloseReason::Error,
                    Some(serde_json::json!({ "error": err.to_string() })),
                );
            }
        }
    } else {
        close_env_process_with_grace(&mut proc, grace).await;
    }

    if let Some(guard) = tree_guard {
        guard.finish().await;
    }

    channel.mark_source_finished();
}
