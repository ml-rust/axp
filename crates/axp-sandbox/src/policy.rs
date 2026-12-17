//! Backend-agnostic sandbox policy.
use crate::{EnforcementTier, SandboxError};
use std::path::PathBuf;

/// Per-child resource limits. Linux and macOS apply them with `setrlimit`, Windows with a job
/// object.
///
/// `RLIMIT_NPROC` is omitted intentionally. Linux enforces `RLIMIT_NPROC` per
/// real UID across all user processes. Setting it can break unrelated jobs
/// running under the same UID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResourceLimits {
    /// Maximum CPU time in seconds (`RLIMIT_CPU`).
    pub cpu_secs: Option<u64>,
    /// Maximum open file descriptor count (`RLIMIT_NOFILE`).
    pub nofile: Option<u64>,
    /// Maximum file size in bytes (`RLIMIT_FSIZE`).
    pub fsize_bytes: Option<u64>,
    /// Maximum core dump size in bytes (`RLIMIT_CORE`).
    pub core_bytes: Option<u64>,
    /// Maximum memory in bytes: `RLIMIT_DATA` on Linux, the job memory limit on Windows. macOS
    /// accepts no such limit, so it has no effect there.
    pub data_bytes: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_secs: Some(300),
            nofile: Some(1024),
            fsize_bytes: Some(256 * 1024 * 1024),
            core_bytes: Some(0),
            data_bytes: Some(2 * 1024 * 1024 * 1024),
        }
    }
}

/// A neutral, backend-agnostic description of what a sandboxed child may do.
///
/// Built by the runtime (which owns the capability model) from a session's
/// workspace + capability set + tier, then handed to [`SandboxPolicy::apply`]
/// to configure the child process. This type deliberately holds only plain
/// primitives (paths + flags + tier) so `axp-sandbox` need not depend on the
/// runtime's capability types.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SandboxPolicy {
    /// The enforcement tier requested for this job.
    pub tier: EnforcementTier,
    /// Absolute, canonical paths the child may READ (subtree access).
    pub fs_read: Vec<PathBuf>,
    /// Absolute, canonical paths the child may WRITE (subtree access).
    pub fs_write: Vec<PathBuf>,
    /// Whether the child may spawn further processes.
    pub allow_proc_spawn: bool,
    /// Whether the sandboxed child receives an egress proxy (isolated network
    /// namespace + listener handoff on Linux, loopback proxy port rule on
    /// macOS). When `false` on sandboxed tiers, IP networking is blocked.
    pub egress_proxy: bool,
    /// Whether the child may open and issue `ioctl`s on `/dev/tty` (for
    /// interactive PTY sessions).
    pub allow_tty: bool,
    /// Resource limits enforced on the child process.
    pub limits: ResourceLimits,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LinuxHandoff {
    parent_fd: std::os::fd::OwnedFd,
    child_fd: std::os::fd::OwnedFd,
    port: u16,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct MacosHandoff {
    egress: Option<MacosEgress>,
    status: crate::macos::StatusPipe,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct MacosEgress {
    listeners: [std::net::TcpListener; 2],
    port: u16,
}

/// Parent-side egress listener handoff returned by [`SandboxPolicy::apply`]
/// and [`crate::PtyHandle::spawn`].
///
/// Callers MUST keep this value alive across `Command::spawn()` and then call
/// [`EgressHandoff::finish`] to obtain the proxy's bound listener(s).
#[derive(Debug)]
pub struct EgressHandoff {
    #[cfg(target_os = "linux")]
    linux: Option<LinuxHandoff>,
    #[cfg(target_os = "macos")]
    macos: Option<MacosHandoff>,
}

impl EgressHandoff {
    /// An empty handoff for unproxied or `DevNone` process trees.
    pub fn none() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            linux: None,
            #[cfg(target_os = "macos")]
            macos: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_linux(
        parent_fd: std::os::fd::OwnedFd,
        child_fd: std::os::fd::OwnedFd,
        port: u16,
    ) -> Self {
        Self {
            linux: Some(LinuxHandoff {
                parent_fd,
                child_fd,
                port,
            }),
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn from_macos(
        egress: Option<([std::net::TcpListener; 2], u16)>,
        status: crate::macos::StatusPipe,
    ) -> Self {
        Self {
            macos: Some(MacosHandoff {
                egress: egress.map(|(listeners, port)| MacosEgress { listeners, port }),
                status,
            }),
        }
    }

    /// Loopback proxy port assigned to the child process tree, if proxied.
    pub fn proxy_port(&self) -> Option<u16> {
        #[cfg(target_os = "linux")]
        {
            self.linux.as_ref().map(|h| h.port)
        }
        #[cfg(target_os = "macos")]
        {
            self.macos
                .as_ref()
                .and_then(|h| h.egress.as_ref())
                .map(|e| e.port)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    }

    /// Returns `true` if the child's Linux namespace `pre_exec` hook wrote a
    /// failure marker before `cmd.spawn()` returned an error.
    pub fn namespace_hook_failed(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let Some(h) = &self.linux else {
                return false;
            };
            // Drain queued datagrams (step 5 may have queued the listener byte
            // before step 6 failed and queued `b'E'`). Calling `recv` without
            // `msg_control` safely discards any `SCM_RIGHTS` fd in the kernel.
            for _ in 0..4 {
                let mut byte = 0u8;
                // SAFETY: `parent_fd` is a valid open `OwnedFd` and `byte` is 1-byte stack storage.
                let n = unsafe {
                    libc::recv(
                        h.parent_fd.as_raw_fd(),
                        (&mut byte as *mut u8).cast::<libc::c_void>(),
                        1,
                        libc::MSG_DONTWAIT,
                    )
                };
                if n == 1 && byte == b'E' {
                    return true;
                }
                if n <= 0 {
                    break;
                }
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Turn the error from `cmd.spawn()` into a message that names the step
    /// that failed. Call it on every OS while the handoff is still alive.
    ///
    /// On macOS the message reads `setrlimit(RLIMIT_x) failed: ...`,
    /// `sandbox_init failed: <text>`, or says the sandbox is active but the
    /// program did not start. Without a hook report, and on other
    /// OSes, it is the plain text of `err`.
    pub fn describe_spawn_error(&self, err: &std::io::Error) -> String {
        #[cfg(target_os = "macos")]
        {
            if let Some(h) = &self.macos {
                return h.status.describe_spawn_error(err);
            }
        }
        err.to_string()
    }

    /// Complete the post-spawn handoff and return non-blocking TCP listener(s)
    /// ready to accept connections from the sandboxed child tree.
    pub fn finish(self) -> Result<Vec<std::net::TcpListener>, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            let Some(h) = self.linux else {
                return Ok(Vec::new());
            };
            // Drop the parent's copy of the child socket end before reading.
            drop(h.child_fd);
            let listener = crate::egress_linux::recv_listener(h.parent_fd)?;
            Ok(vec![listener])
        }
        #[cfg(target_os = "macos")]
        {
            let Some(egress) = self.macos.and_then(|h| h.egress) else {
                return Ok(Vec::new());
            };
            for listener in &egress.listeners {
                listener
                    .set_nonblocking(true)
                    .map_err(|e| SandboxError::Apply {
                        reason: format!("failed to set macOS egress listener nonblocking: {e}"),
                    })?;
            }
            Ok(egress.listeners.into())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(Vec::new())
        }
    }
}

impl SandboxPolicy {
    /// Construct a policy from already-decomposed primitives.
    pub fn from_parts(
        tier: EnforcementTier,
        fs_read: Vec<PathBuf>,
        fs_write: Vec<PathBuf>,
        allow_proc_spawn: bool,
        egress_proxy: bool,
    ) -> Self {
        Self {
            tier,
            fs_read,
            fs_write,
            allow_proc_spawn,
            egress_proxy,
            allow_tty: false,
            limits: ResourceLimits::default(),
        }
    }

    /// A do-nothing policy at the `DevNone` tier (no enforcement).
    pub fn dev_none() -> Self {
        Self {
            tier: EnforcementTier::DevNone,
            fs_read: Vec::new(),
            fs_write: Vec::new(),
            allow_proc_spawn: true,
            egress_proxy: false,
            allow_tty: false,
            limits: ResourceLimits::default(),
        }
    }

    /// Return this policy with `/dev/tty` access enabled or disabled.
    pub fn with_tty(mut self, allow_tty: bool) -> Self {
        self.allow_tty = allow_tty;
        self
    }

    /// Return this policy with egress proxy confinement enabled or disabled.
    pub fn with_egress_proxy(mut self, egress_proxy: bool) -> Self {
        self.egress_proxy = egress_proxy;
        self
    }

    /// Return this policy with overridden child resource limits.
    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Apply this policy to a child command before it is spawned.
    ///
    /// On Unix, every tier first installs a `pre_exec` hook that marks every
    /// descriptor above 2 close-on-exec, so the child starts with stdio only.
    ///
    /// - `DevNone` -> no further enforcement, `Ok(EgressHandoff::none())`.
    /// - `KernelLsm` -> on Linux, installs Landlock filesystem enforcement
    ///   (preceded by the namespace egress hook when `self.egress_proxy` is
    ///   true) followed by a seccomp-bpf syscall filter on `cmd`, each via a
    ///   `pre_exec` hook. If Landlock is unavailable it returns
    ///   `Err(Unavailable)` rather than silently downgrading.
    /// - `ProcessToken` -> on macOS, binds dual-stack loopback listeners when
    ///   `self.egress_proxy` is true and installs Seatbelt confinement +
    ///   resource limits via `pre_exec` (`crate::macos::enforce`). On Windows
    ///   and other platforms it returns `Err(Unavailable)` (fail-closed).
    /// - `Container` -> `Err(Unavailable)` (not yet implemented on this backend).
    pub fn apply(&self, cmd: &mut tokio::process::Command) -> Result<EgressHandoff, SandboxError> {
        #[cfg(unix)]
        crate::fds::install_cloexec_hook(cmd)?;
        match self.tier {
            EnforcementTier::DevNone => Ok(EgressHandoff::none()),
            EnforcementTier::KernelLsm => {
                #[cfg(target_os = "linux")]
                {
                    if !crate::landlock_available() {
                        return Err(SandboxError::Unavailable {
                            tier: self.tier,
                            reason: "Landlock not supported by this kernel".into(),
                        });
                    }
                    let handoff = if self.egress_proxy {
                        crate::egress_linux::install_namespace_hook(cmd)?
                    } else {
                        EgressHandoff::none()
                    };
                    crate::linux::enforce(self, cmd)?;
                    crate::seccomp::apply(self, cmd)?;
                    Ok(handoff)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = cmd;
                    Err(SandboxError::Unavailable {
                        tier: self.tier,
                        reason: "kernel-lsm enforcement requires Linux (Landlock + seccomp); on macOS use process-token for Seatbelt".into(),
                    })
                }
            }
            EnforcementTier::ProcessToken => {
                #[cfg(target_os = "macos")]
                {
                    let status = crate::macos::StatusPipe::new()?;
                    if self.egress_proxy {
                        let (v4, v6, port) = crate::macos::bind_dual_stack_loopback()?;
                        crate::macos::enforce(self, cmd, Some(port), Some(&status))?;
                        Ok(EgressHandoff::from_macos(Some(([v4, v6], port)), status))
                    } else {
                        crate::macos::enforce(self, cmd, None, Some(&status))?;
                        Ok(EgressHandoff::from_macos(None, status))
                    }
                }
                #[cfg(target_os = "windows")]
                {
                    crate::windows::enforce(self, cmd)?;
                    Ok(EgressHandoff::none())
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    let _ = cmd;
                    Err(SandboxError::Unavailable {
                        tier: self.tier,
                        reason: "process-token tier is not supported on this platform; on Linux use kernel-lsm".into(),
                    })
                }
            }
            EnforcementTier::Container => {
                let _ = cmd;
                Err(SandboxError::Unavailable {
                    tier: self.tier,
                    reason: "container/microVM isolation is not yet implemented on this backend"
                        .into(),
                })
            }
            _ => {
                let _ = cmd;
                Err(SandboxError::Unavailable {
                    tier: self.tier,
                    reason: "unrecognized enforcement tier".into(),
                })
            }
        }
    }

    /// Apply this policy to `cmd` using an already-bound macOS egress proxy port.
    ///
    /// Used by a keeper process on macOS so it can hold the dual-stack loopback
    /// listener across server restarts (RFC 0009 §10).
    #[cfg(target_os = "macos")]
    pub fn apply_with_prebound_egress_port(
        &self,
        cmd: &mut tokio::process::Command,
        port: Option<u16>,
    ) -> Result<(), SandboxError> {
        crate::fds::install_cloexec_hook(cmd)?;
        match self.tier {
            EnforcementTier::DevNone => Ok(()),
            EnforcementTier::ProcessToken => crate::macos::enforce(self, cmd, port, None),
            EnforcementTier::KernelLsm => Err(SandboxError::Unavailable {
                tier: self.tier,
                reason: "kernel-lsm enforcement requires Linux (Landlock + seccomp); on macOS use process-token for Seatbelt".into(),
            }),
            EnforcementTier::Container => Err(SandboxError::Unavailable {
                tier: self.tier,
                reason: "container/microVM isolation is not yet implemented on this backend"
                    .into(),
            }),
            _ => Err(SandboxError::Unavailable {
                tier: self.tier,
                reason: "unrecognized enforcement tier".into(),
            }),
        }
    }
}

/// On Unix, raise the process's soft `RLIMIT_NOFILE` toward its hard limit and
/// return the resulting soft limit. Returns `None` on non-Unix or if `getrlimit`
/// fails.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub fn raise_nofile_soft_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` points to writable stack storage for `getrlimit(2)`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    if lim.rlim_cur < lim.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: lim.rlim_max,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: `raised` points to an initialized `libc::rlimit`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            lim.rlim_cur = lim.rlim_max;
        } else {
            #[cfg(target_os = "macos")]
            if lim.rlim_max == libc::RLIM_INFINITY && (lim.rlim_cur as u64) < 10_240 {
                let fallback = libc::rlimit {
                    rlim_cur: 10_240 as libc::rlim_t,
                    rlim_max: lim.rlim_max,
                };
                // SAFETY: `fallback` points to an initialized `libc::rlimit`.
                if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &fallback) } == 0 {
                    lim.rlim_cur = fallback.rlim_cur;
                }
            }
        }
    }
    Some(lim.rlim_cur as u64)
}

/// Non-Unix stub returning `None`.
#[cfg(not(unix))]
pub fn raise_nofile_soft_limit() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_parts_round_trips_fields() {
        let read = vec![PathBuf::from("/ws/src")];
        let write = vec![PathBuf::from("/ws/out")];
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            read.clone(),
            write.clone(),
            true,
            false,
        );
        assert_eq!(policy.tier, EnforcementTier::KernelLsm);
        assert_eq!(policy.fs_read, read);
        assert_eq!(policy.fs_write, write);
        assert!(policy.allow_proc_spawn);
        assert!(!policy.egress_proxy);
    }

    #[test]
    fn dev_none_has_dev_none_tier() {
        let policy = SandboxPolicy::dev_none();
        assert_eq!(policy.tier, EnforcementTier::DevNone);
        assert!(!policy.egress_proxy);
    }

    #[test]
    fn with_egress_proxy_toggles_flag() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            Vec::new(),
            Vec::new(),
            false,
            false,
        )
        .with_egress_proxy(true);
        assert!(policy.egress_proxy);
        assert!(!policy.with_egress_proxy(false).egress_proxy);
    }

    #[test]
    fn egress_handoff_none_has_no_port_and_finishes_empty() {
        let handoff = EgressHandoff::none();
        assert_eq!(handoff.proxy_port(), None);
        assert!(handoff.finish().expect("finish none").is_empty());
    }

    #[test]
    fn raise_nofile_soft_limit_returns_positive_on_unix() {
        let res = raise_nofile_soft_limit();
        #[cfg(unix)]
        {
            let soft = res.expect("RLIMIT_NOFILE should succeed on Unix");
            assert!(soft > 0);
        }
        #[cfg(not(unix))]
        assert!(res.is_none());
    }

    #[test]
    fn apply_dev_none_is_ok() {
        let mut cmd = tokio::process::Command::new("true");
        let policy = SandboxPolicy::dev_none();
        let handoff = policy.apply(&mut cmd).expect("apply dev_none");
        assert_eq!(handoff.proxy_port(), None);
        assert!(handoff.finish().expect("finish").is_empty());
    }

    #[test]
    fn apply_kernel_lsm_matches_landlock_availability() {
        let mut cmd = tokio::process::Command::new("true");
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        let result = policy.apply(&mut cmd);
        if cfg!(target_os = "linux") && crate::landlock_available() {
            // Landlock present: enforcement is installed, so apply succeeds.
            assert!(
                result.is_ok(),
                "expected Ok with Landlock available, got {result:?}"
            );
        } else {
            // No Landlock (or non-Linux): must fail loudly, never silently no-op.
            match result {
                Err(SandboxError::Unavailable { tier, .. }) => {
                    assert_eq!(tier, EnforcementTier::KernelLsm);
                }
                other => panic!("expected Unavailable, got {other:?}"),
            }
        }
    }

    #[test]
    fn apply_container_is_unavailable() {
        let mut cmd = tokio::process::Command::new("true");
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::Container,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        assert!(matches!(
            policy.apply(&mut cmd),
            Err(SandboxError::Unavailable { .. })
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn apply_process_token_is_unavailable() {
        let mut cmd = tokio::process::Command::new("true");
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        assert!(matches!(
            policy.apply(&mut cmd),
            Err(SandboxError::Unavailable {
                tier: EnforcementTier::ProcessToken,
                ..
            })
        ));
    }

    #[test]
    fn apply_matches_probe_capabilities_across_all_tiers() {
        let caps = crate::probe_capabilities();
        for tier in [
            EnforcementTier::DevNone,
            EnforcementTier::KernelLsm,
            EnforcementTier::ProcessToken,
            EnforcementTier::Container,
        ] {
            let mut cmd = tokio::process::Command::new("true");
            let policy = SandboxPolicy::from_parts(tier, Vec::new(), Vec::new(), false, false);
            let result = policy.apply(&mut cmd);
            if caps.supports(tier) {
                assert!(result.is_ok(), "expected Ok for {tier:?}, got {result:?}");
            } else {
                assert!(
                    matches!(result, Err(SandboxError::Unavailable { tier: t, .. }) if t == tier),
                    "expected Unavailable for {tier:?}, got {result:?}"
                );
            }
        }
    }

    #[test]
    fn resource_limits_default_matches_expected_values() {
        let limits = ResourceLimits::default();
        assert_eq!(limits.cpu_secs, Some(300));
        assert_eq!(limits.nofile, Some(1024));
        assert_eq!(limits.fsize_bytes, Some(256 * 1024 * 1024));
        assert_eq!(limits.core_bytes, Some(0));
        assert_eq!(limits.data_bytes, Some(2 * 1024 * 1024 * 1024));
    }

    #[test]
    fn from_parts_and_dev_none_use_default_limits() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        assert_eq!(policy.limits, ResourceLimits::default());
        assert_eq!(SandboxPolicy::dev_none().limits, ResourceLimits::default());
    }

    #[test]
    fn with_limits_overrides_policy_limits() {
        let custom = ResourceLimits {
            cpu_secs: Some(60),
            nofile: Some(128),
            fsize_bytes: None,
            core_bytes: Some(0),
            data_bytes: None,
        };
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            Vec::new(),
            Vec::new(),
            false,
            false,
        )
        .with_limits(custom);
        assert_eq!(policy.limits, custom);
    }

    #[test]
    fn sandbox_policy_json_round_trips_all_fields() {
        let policy = SandboxPolicy {
            tier: EnforcementTier::KernelLsm,
            fs_read: vec![PathBuf::from("/ws/src"), PathBuf::from("/ws/shared")],
            fs_write: vec![PathBuf::from("/ws/out")],
            allow_proc_spawn: false,
            egress_proxy: true,
            allow_tty: true,
            limits: ResourceLimits {
                cpu_secs: Some(120),
                nofile: Some(2048),
                fsize_bytes: Some(64 * 1024 * 1024),
                core_bytes: Some(0),
                data_bytes: Some(512 * 1024 * 1024),
            },
        };
        let json = serde_json::to_string(&policy).expect("serialize SandboxPolicy");
        let decoded: SandboxPolicy =
            serde_json::from_str(&json).expect("deserialize SandboxPolicy");
        assert_eq!(decoded, policy);
    }
}
