//! Terminal channel kind (`axp.terminal` `0.1`) backed by `axp_sandbox::PtyHandle` on Unix.

use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use axp_proto::TerminalOpenParams;
#[cfg(unix)]
use axp_proto::{ChannelCloseReason, EnforcementTier, TerminalSignal};
#[cfg(unix)]
use axp_sandbox::{PtyExitStatus, PtyHandle, PtyIo, SandboxError};
#[cfg(unix)]
use bytes::Bytes;
#[cfg(unix)]
use tokio::sync::watch;

#[cfg(unix)]
use crate::{
    CapabilitySet, RuntimeCapability,
    capability::NetConnectTarget,
    egress::{
        EgressPolicy, EgressProxyHandle, EgressRuntimeState, FdBudgetGuard,
        generate_proxy_password, proxy_env_vars,
    },
};
use crate::{Error, Result, Workspace};

use super::ChannelLimitsPolicy;
#[cfg(unix)]
use super::{BackpressureAction, Channel, ChannelSource, SourceFuture, TerminalControl};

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

/// Parse and validate `TerminalOpenParams` from raw JSON `params`.
pub(crate) fn parse_terminal_params(
    params: Option<serde_json::Value>,
    limits: &ChannelLimitsPolicy,
    workspace: &Workspace,
    opaque_workspace: bool,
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

    let cwd = resolve_terminal_cwd(parsed.cwd.as_deref(), workspace, opaque_workspace)?;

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

/// Non-Unix stub: PTY channels are unsupported and fail with [`Error::GrantUnimplemented`].
#[cfg(not(unix))]
pub(crate) fn spawn_terminal_unsupported() -> Error {
    Error::GrantUnimplemented {
        grant: "channel.open(terminal)".to_owned(),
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
