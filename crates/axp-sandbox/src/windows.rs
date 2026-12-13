//! Windows sandbox policy planning and fail-closed `ProcessToken` stub.
//!
//! [`WindowsSandboxPlan`] and [`WindowsJobLimits`] are pure Rust and compile on
//! all platforms so policy translation and path validation can be unit-tested
//! everywhere. On Windows, `enforce` validates the plan and fails closed
//! until the AppContainer + Job Object process-creation wrapper is wired.
use std::path::{Path, PathBuf};

use crate::{SandboxError, SandboxPolicy};

/// Windows AppContainer confinement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsAppContainerMode {
    #[default]
    Auto,
    Standard,
}

/// Job Object limits derived from [`crate::ResourceLimits`] and
/// [`SandboxPolicy::allow_proc_spawn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsJobLimits {
    /// Per-job user-mode CPU time limit in seconds, if bounded.
    pub cpu_secs: Option<u64>,
    /// Per-job committed memory limit in bytes, if bounded.
    pub memory_bytes: Option<u64>,
    /// Maximum concurrent active processes in the job (`Some(1)` when spawning is disallowed).
    pub active_process_limit: Option<u32>,
    /// Whether closing the last job handle terminates all processes in the job.
    pub kill_on_job_close: bool,
}

/// Platform-neutral description of the Windows confinement plan for a child
/// process (AppContainer ACLs + Job Object limits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    /// Resource and process-count limits to enforce via a Windows Job Object.
    pub job_limits: WindowsJobLimits,
    /// Whether the AppContainer receives network capability.
    pub allow_network: bool,
    /// Validated read-only subtree grants for AppContainer ACLs.
    pub fs_read: Vec<PathBuf>,
    /// Validated read-write subtree grants for AppContainer ACLs.
    pub fs_write: Vec<PathBuf>,
    /// Whether execution requires an AppContainer security token.
    pub requires_app_container: bool,
}

fn is_abs_unix_or_windows(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with("\\\\") {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn validate_path(path: &Path) -> Result<PathBuf, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::Apply {
            reason: "granted path must not be empty".to_string(),
        });
    }
    let raw = path.to_str().ok_or_else(|| SandboxError::Apply {
        reason: format!("granted path is not valid UTF-8: {}", path.display()),
    })?;
    if raw.contains('\0') {
        return Err(SandboxError::Apply {
            reason: format!("granted path contains NUL byte: {}", path.display()),
        });
    }
    if !path.is_absolute() && !is_abs_unix_or_windows(raw) {
        return Err(SandboxError::Apply {
            reason: format!("granted path must be absolute: {}", path.display()),
        });
    }
    Ok(path.to_path_buf())
}

impl WindowsSandboxPlan {
    /// Build and validate a [`WindowsSandboxPlan`] from `policy`.
    pub fn from_policy(policy: &SandboxPolicy) -> Result<Self, SandboxError> {
        let mut fs_read = Vec::with_capacity(policy.fs_read.len());
        for path in &policy.fs_read {
            fs_read.push(validate_path(path)?);
        }

        let mut fs_write = Vec::with_capacity(policy.fs_write.len());
        for path in &policy.fs_write {
            fs_write.push(validate_path(path)?);
        }

        let job_limits = WindowsJobLimits {
            cpu_secs: policy.limits.cpu_secs,
            memory_bytes: policy.limits.data_bytes,
            active_process_limit: if policy.allow_proc_spawn {
                None
            } else {
                Some(1)
            },
            kill_on_job_close: true,
        };

        Ok(Self {
            job_limits,
            allow_network: policy.egress_proxy,
            fs_read,
            fs_write,
            requires_app_container: true,
        })
    }
}

/// Fail-closed `ProcessToken` entrypoint on Windows until the AppContainer +
/// Job Object process-creation wrapper is wired.
#[cfg(target_os = "windows")]
pub(crate) fn enforce(
    policy: &SandboxPolicy,
    _cmd: &mut tokio::process::Command,
) -> Result<(), SandboxError> {
    let _plan = WindowsSandboxPlan::from_policy(policy)?;
    Err(SandboxError::Unavailable {
        tier: policy.tier,
        reason: "Windows ProcessToken enforcement requires an AppContainer + Job Object process-creation wrapper, which is not yet wired; refusing to downgrade".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnforcementTier, ResourceLimits};

    #[test]
    fn from_policy_maps_limits_and_flags_when_proc_spawn_disallowed() {
        let custom_limits = ResourceLimits {
            cpu_secs: Some(45),
            nofile: Some(256),
            fsize_bytes: Some(1024),
            core_bytes: Some(0),
            data_bytes: Some(512 * 1024 * 1024),
        };
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![PathBuf::from(r"C:\ws\src")],
            vec![PathBuf::from(r"C:\ws\out")],
            false,
            false,
        )
        .with_limits(custom_limits);

        let plan = WindowsSandboxPlan::from_policy(&policy).expect("from_policy");
        assert_eq!(plan.job_limits.cpu_secs, Some(45));
        assert_eq!(plan.job_limits.memory_bytes, Some(512 * 1024 * 1024));
        assert_eq!(plan.job_limits.active_process_limit, Some(1));
        assert!(plan.job_limits.kill_on_job_close);
        assert!(plan.requires_app_container);
        assert!(!plan.allow_network);
        assert_eq!(plan.fs_read, vec![PathBuf::from(r"C:\ws\src")]);
        assert_eq!(plan.fs_write, vec![PathBuf::from(r"C:\ws\out")]);
    }

    #[test]
    fn from_policy_propagates_proc_spawn_network_and_unbounded_limits() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            true,
            true,
        )
        .with_limits(ResourceLimits {
            cpu_secs: None,
            nofile: None,
            fsize_bytes: None,
            core_bytes: None,
            data_bytes: None,
        });

        let plan = WindowsSandboxPlan::from_policy(&policy).expect("from_policy");
        assert_eq!(plan.job_limits.cpu_secs, None);
        assert_eq!(plan.job_limits.memory_bytes, None);
        assert_eq!(plan.job_limits.active_process_limit, None);
        assert!(plan.job_limits.kill_on_job_close);
        assert!(plan.requires_app_container);
        assert!(plan.allow_network);
    }

    #[test]
    fn from_policy_accepts_unix_and_windows_absolute_paths() {
        let read = vec![
            PathBuf::from("/ws/src"),
            PathBuf::from(r"C:\ws\src"),
            PathBuf::from(r"\\server\share\ro"),
        ];
        let write = vec![PathBuf::from("D:/ws/out")];
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            read.clone(),
            write.clone(),
            false,
            false,
        );
        let plan = WindowsSandboxPlan::from_policy(&policy).expect("from_policy");
        assert_eq!(plan.fs_read, read);
        assert_eq!(plan.fs_write, write);
    }

    #[test]
    fn from_policy_rejects_empty_relative_and_nul_paths() {
        let invalid_cases = [
            (vec![PathBuf::from("")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("")]),
            (vec![PathBuf::from("relative/path")], Vec::new()),
            (Vec::new(), vec![PathBuf::from(r".\relative")]),
            (vec![PathBuf::from("C:drive_relative")], Vec::new()),
            (vec![PathBuf::from("/ws/bad\0read")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("C:\\ws\\bad\0write")]),
        ];

        for (fs_read, fs_write) in invalid_cases {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::ProcessToken,
                fs_read,
                fs_write,
                false,
                false,
            );
            let err = WindowsSandboxPlan::from_policy(&policy).expect_err("invalid path must fail");
            assert!(
                matches!(err, SandboxError::Apply { .. }),
                "expected Apply error, got {err:?}"
            );
        }
    }
}
