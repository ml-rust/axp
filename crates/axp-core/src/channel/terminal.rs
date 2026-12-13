//! Terminal channel kind (`axp.terminal` `0.1`) backed by `axp_sandbox::PtyHandle` on Unix.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use axp_proto::EnforcementTier;
use axp_proto::{ChannelCloseReason, TerminalOpenParams, TerminalSignal};
#[cfg(unix)]
use axp_sandbox::{PtyExitStatus, PtyHandle, PtyIo, SandboxError};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

#[cfg(unix)]
use crate::{
    CapabilitySet, RuntimeCapability,
    capability::NetConnectTarget,
    egress::{
        EgressPolicy, EgressProxyHandle, EgressRuntimeState, FdBudgetGuard,
        generate_proxy_password, proxy_env_vars,
    },
};
use crate::{
    Error, Result, Workspace,
    egress::EnvironmentTreeGuard,
    environment::{
        BoundEnvironmentInfo, EnvironmentProcess, ProcessSignal, TerminalSize,
        resolve_environment_cwd,
    },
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
pub(crate) fn spawn_terminal_pty(
    workspace: &Workspace,
    tier: EnforcementTier,
    capabilities: &CapabilitySet,
    is_v0_2: bool,
    validated: &ValidatedTerminalParams,
    egress_policy: &EgressPolicy,
    egress_state: &EgressRuntimeState,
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

    let (handle, handoff) = PtyHandle::spawn_with_handoff_env(
        cmd,
        &policy,
        validated.cols,
        validated.rows,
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
    channel: std::sync::OnceLock<Arc<Channel>>,
}

#[cfg(windows)]
impl TerminalSource {
    pub(crate) fn new(io: Arc<axp_sandbox::windows::WindowsPtyIo>) -> Self {
        Self {
            io,
            channel: std::sync::OnceLock::new(),
        }
    }
}

#[cfg(windows)]
impl ChannelSource for TerminalSource {
    fn attach_channel(&self, channel: Arc<Channel>) {
        let _ = self.channel.set(channel);
    }

    fn write_up<'a>(
        &'a self,
        data: &'a [u8],
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.io.write_all(data).await.map_err(|e| Error::ChannelIo {
                reason: e.to_string(),
            })
        })
    }

    fn resize<'a>(
        &'a self,
        cols: u16,
        rows: u16,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.io.resize(cols, rows).map_err(|e| Error::ChannelIo {
                reason: e.to_string(),
            })
        })
    }

    fn signal<'a>(
        &'a self,
        signal: axp_proto::TerminalSignal,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let action = axp_sandbox::windows::conpty::classify_terminal_signal(signal);
            self.io.signal(signal).await.map_err(|e| Error::ChannelIo {
                reason: e.to_string(),
            })?;
            if matches!(
                action,
                axp_sandbox::windows::conpty::WindowsTerminalSignalAction::CloseConpty
            ) {
                if let Some(ch) = self.channel.get() {
                    let _ = ch.close(ChannelCloseReason::SourceEnded);
                }
            }
            Ok(())
        })
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_terminal_pty(
    session_id: &SessionId,
    _channel_id: &str,
    workspace: &Workspace,
    effective_caps: &CapabilitySet,
    tier: EnforcementTier,
    _egress_policy: &EgressPolicy,
    _egress_state: &Arc<EgressRuntimeState>,
    cols: u16,
    rows: u16,
    shell: Option<&str>,
    args: &[String],
    cwd: Option<&Path>,
    env: &[(String, String)],
    implicit_workspace_read: bool,
) -> Result<(
    Arc<dyn ChannelSource>,
    axp_sandbox::windows::WindowsPtyHandle,
    Option<axp_sandbox::windows::acl::WindowsProfileHandle>,
)> {
    let resolved_cwd = cwd.unwrap_or_else(|| workspace.root()).to_path_buf();
    let policy = crate::job::build_sandbox_policy(
        tier,
        Some(workspace),
        effective_caps,
        implicit_workspace_read,
    );
    let (shell_prog, shell_args): (String, Vec<String>) = match shell {
        Some(s) => (s.to_owned(), args.to_vec()),
        None => {
            let system_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let cmd_exe = PathBuf::from(&system_root)
                .join("System32")
                .join("cmd.exe")
                .to_string_lossy()
                .into_owned();
            let mut a = vec!["/d".to_owned()];
            a.extend(args.iter().cloned());
            (cmd_exe, a)
        }
    };
    let limits = axp_sandbox::windows::WindowsJobLimits::from_policy(&policy);
    let job_obj = Arc::new(
        axp_sandbox::windows::WindowsJobObject::create(&limits).map_err(|e| {
            crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e)
        })?,
    );
    let (_axp_root, journal_dir, state_root) = axp_sandbox::windows::journal::default_axp_dirs()
        .map_err(|e| crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e))?;
    let private_helper_exe = axp_sandbox::windows::profile::ensure_private_helper_exe(&state_root)
        .map_err(|e| crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e))?;

    let mut profile: Option<axp_sandbox::windows::acl::WindowsProfileHandle> = None;
    if tier == EnforcementTier::ProcessToken {
        let journal = Arc::new(
            axp_sandbox::windows::journal::AclJournal::open(&journal_dir).map_err(|e| {
                crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e)
            })?,
        );
        let host_id = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "axp-host".to_owned());
        let mut grants = Vec::new();
        for p in policy.fs_read() {
            grants.push(axp_sandbox::windows::acl::GrantSpec {
                path: p.clone(),
                access: axp_sandbox::windows::acl::GrantAccess::Read,
            });
        }
        for p in policy.fs_write() {
            grants.push(axp_sandbox::windows::acl::GrantSpec {
                path: p.clone(),
                access: axp_sandbox::windows::acl::GrantAccess::Write,
            });
        }
        let reserved = axp_sandbox::windows::acl::ReservedPathsConfig {
            state_root: state_root.clone(),
            extra_dirs: Vec::new(),
        };
        let handle = axp_sandbox::windows::acl::WindowsProfileHandle::create_and_apply(
            journal,
            &host_id,
            session_id.as_str(),
            None,
            false,
            None,
            &grants,
            &reserved,
            1_000_000,
            None,
        )
        .map_err(|e| crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e))?;
        profile = Some(handle);
    }
    let application_name = PathBuf::from(&shell_prog);
    let argv_opt = if shell.is_some() || !args.is_empty() {
        Some(shell_args.as_slice())
    } else {
        None
    };
    let command_line =
        axp_sandbox::windows::conpty::WindowsPtySpawnSpec::format_shell_command_line(
            &application_name,
            argv_opt,
        )
        .map_err(|e| crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e))?;
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let host_path = std::env::var("PATH").ok();
    let system_path = axp_sandbox::windows::process::build_windows_system_path(
        &system_root,
        host_path.as_deref(),
    );
    let temp_dir = state_root.join("tmp").to_string_lossy().into_owned();
    let env_block = axp_sandbox::windows::process::build_windows_env_block(
        env,
        &system_root,
        &temp_dir,
        &system_path,
    );
    let lpac = axp_sandbox::windows_probe_mode() == axp_sandbox::WindowsProbeMode::Lpac;
    let app_container = profile.as_ref().map(|p| {
        axp_sandbox::windows::process::WindowsAppContainerLaunch::from_profile(p.profile(), lpac)
    });
    let spec = axp_sandbox::windows::conpty::WindowsPtySpawnSpec {
        application_name,
        command_line,
        current_dir: Some(resolved_cwd),
        env_block,
        cols,
        rows,
        allow_proc_spawn: limits.allow_proc_spawn,
        private_helper_exe,
    };
    let handle = axp_sandbox::windows::WindowsPtyHandle::spawn(spec, job_obj, app_container)
        .map_err(|e| crate::job::engine::map_windows_sandbox_error("channel.open(terminal)", e))?;
    let source: Arc<dyn ChannelSource> = Arc::new(TerminalSource::new(handle.io()));
    Ok((source, handle, profile))
}

#[cfg(windows)]
pub(crate) async fn run_terminal_pump(
    channel: Arc<Channel>,
    mut pty_handle: axp_sandbox::windows::WindowsPtyHandle,
    mut shutdown_rx: watch::Receiver<Option<ChannelCloseReason>>,
    profile: Option<axp_sandbox::windows::acl::WindowsProfileHandle>,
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
        tokio::select! {
            read_res = pty_io.read(&mut buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = channel.close(ChannelCloseReason::SourceEnded);
                        break;
                    }
                    Ok(n) => {
                        let _ = channel.push_down_chunk(buf[..n].to_vec());
                    }
                    Err(_) => {
                        let _ = channel.close(ChannelCloseReason::SourceEnded);
                        break;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                break;
            }
        }
    }

    let _ = pty_handle
        .shutdown(axp_sandbox::windows::DEFAULT_CONPTY_SHUTDOWN_GRACE)
        .await;
    if let Some(p) = profile {
        let _ = p.teardown().await;
    }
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

fn terminal_signal_to_process_signal(sig: TerminalSignal) -> ProcessSignal {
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
