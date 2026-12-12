//! Backend-agnostic sandbox policy.
use crate::{EnforcementTier, SandboxError};
use std::path::PathBuf;

/// Per-child resource limits enforced via `setrlimit` on Linux.
///
/// `RLIMIT_NPROC` is omitted intentionally. Linux enforces `RLIMIT_NPROC` per
/// real UID across all user processes. Setting it can break unrelated jobs
/// running under the same UID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum CPU time in seconds (`RLIMIT_CPU`).
    pub cpu_secs: Option<u64>,
    /// Maximum open file descriptor count (`RLIMIT_NOFILE`).
    pub nofile: Option<u64>,
    /// Maximum file size in bytes (`RLIMIT_FSIZE`).
    pub fsize_bytes: Option<u64>,
    /// Maximum core dump size in bytes (`RLIMIT_CORE`).
    pub core_bytes: Option<u64>,
    /// Maximum data segment size in bytes (`RLIMIT_DATA`).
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// The enforcement tier requested for this job.
    pub tier: EnforcementTier,
    /// Absolute, canonical paths the child may READ (subtree access).
    pub fs_read: Vec<PathBuf>,
    /// Absolute, canonical paths the child may WRITE (subtree access).
    pub fs_write: Vec<PathBuf>,
    /// Whether the child may spawn further processes.
    pub allow_proc_spawn: bool,
    /// Whether the child may create network sockets (coarse; domain allowlisting
    /// via the egress proxy is a later unit).
    pub allow_network: bool,
    /// Whether the child may open and issue `ioctl`s on `/dev/tty` (for
    /// interactive PTY sessions).
    pub allow_tty: bool,
    /// Resource limits enforced on the child process.
    pub limits: ResourceLimits,
}

impl SandboxPolicy {
    /// Construct a policy from already-decomposed primitives.
    pub fn from_parts(
        tier: EnforcementTier,
        fs_read: Vec<PathBuf>,
        fs_write: Vec<PathBuf>,
        allow_proc_spawn: bool,
        allow_network: bool,
    ) -> Self {
        Self {
            tier,
            fs_read,
            fs_write,
            allow_proc_spawn,
            allow_network,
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
            allow_network: true,
            allow_tty: false,
            limits: ResourceLimits::default(),
        }
    }

    /// Return this policy with `/dev/tty` access enabled or disabled.
    pub fn with_tty(mut self, allow_tty: bool) -> Self {
        self.allow_tty = allow_tty;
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
    /// - `DevNone` -> no further enforcement, `Ok(())`.
    /// - `KernelLsm` -> on Linux, installs Landlock filesystem enforcement
    ///   (see `crate::linux::enforce`) followed by a seccomp-bpf syscall filter
    ///   (see `crate::seccomp::apply`) on `cmd`, each via a `pre_exec` hook. If
    ///   Landlock is unavailable it returns `Err(Unavailable)` rather than
    ///   silently downgrading. On non-Linux it returns `Err(Unavailable)`.
    /// - `ProcessToken` -> on macOS, installs Seatbelt confinement and resource
    ///   limits via `pre_exec` (`crate::macos::enforce`). On Windows and other
    ///   platforms it returns `Err(Unavailable)` (fail-closed).
    /// - `Container` -> `Err(Unavailable)` (not yet implemented on this backend).
    pub fn apply(&self, cmd: &mut tokio::process::Command) -> Result<(), SandboxError> {
        #[cfg(unix)]
        crate::fds::install_cloexec_hook(cmd)?;
        match self.tier {
            EnforcementTier::DevNone => Ok(()),
            EnforcementTier::KernelLsm => {
                #[cfg(target_os = "linux")]
                {
                    // Landlock hook first, seccomp hook second. Both are
                    // permissive toward the other's syscalls, so order is safe.
                    crate::linux::enforce(self, cmd)?;
                    crate::seccomp::apply(self, cmd)?;
                    Ok(())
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
                    crate::macos::enforce(self, cmd)
                }
                #[cfg(target_os = "windows")]
                {
                    crate::windows::enforce(self, cmd)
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
        }
    }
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
        assert!(!policy.allow_network);
    }

    #[test]
    fn dev_none_has_dev_none_tier() {
        let policy = SandboxPolicy::dev_none();
        assert_eq!(policy.tier, EnforcementTier::DevNone);
    }

    #[test]
    fn apply_dev_none_is_ok() {
        let mut cmd = tokio::process::Command::new("true");
        let policy = SandboxPolicy::dev_none();
        assert!(policy.apply(&mut cmd).is_ok());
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
}
