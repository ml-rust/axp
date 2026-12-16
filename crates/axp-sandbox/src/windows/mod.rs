//! Windows `process-token` sandbox backend (RFC 0007).
//!
//! Pure-Rust policy planning, profile ID generation/validation, Job Object
//! limit translation, path-syntax checks, command-line quoting, and environment
//! block construction compile and are unit-tested on all host platforms.
//! Win32 FFI implementations live behind `#[cfg(target_os = "windows")]`.

pub mod acl;
pub mod conpty;
pub mod job;
pub mod journal;
pub mod probe;
pub mod process;
pub mod profile;
#[cfg(target_os = "windows")]
pub(crate) mod win_util;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::{EnforcementTier, SandboxError, SandboxPolicy};

pub use acl::{
    AppliedGrantSet, FileIdentity, GRANT_BATCH_SIZE, GrantAccess, GrantSpec, PinnedGrantRoot,
    ReservedPathsConfig, is_reserved_identity_overlap,
};
#[cfg(target_os = "windows")]
pub use acl::{
    WindowsProfileHandle, apply_grant_set, remove_profile_acls, reopen_and_pin_root,
    rollback_grant_set,
};
pub use conpty::{
    DEFAULT_CONPTY_SHUTDOWN_GRACE, SIGNAL_HELPER_ARG, SIGNAL_HELPER_QUIT_CMD, SignalHelperCommand,
    WindowsPtySpawnSpec, WindowsTerminalSignalAction, classify_terminal_signal,
    parse_signal_helper_line,
};
#[cfg(target_os = "windows")]
pub use conpty::{WindowsPtyHandle, WindowsPtyIo, run_signal_helper_main};
pub use job::{WindowsJobExit, WindowsJobLimits, check_keeper_breakaway_allowed};
#[cfg(target_os = "windows")]
pub use job::{WindowsJobObject, is_peer_in_job};
#[cfg(target_os = "windows")]
pub use journal::{
    AclJournal, FileLockGuard, RestoredSessionProfile, SweepReport, acquire_journal_lock,
    acquire_volume_lock,
};
pub use journal::{
    GrantJournalRecord, GrantState, JournalEntry, JournalReplay, ObjectJournalRecord,
    ProfileJournalRecord, ProfileState, SweepAction, classify_profile_for_sweep,
    decode_journal_line, encode_journal_line, replay_journal_bytes,
};
pub use probe::{
    CHECKER_HANDSHAKE_TIMEOUT, CHECKER_HELPER_ARG, CheckerSuiteInput, CheckerSuiteOutput,
    InternalHelperMode, WindowsProbeReport, parse_helper_mode_from_args, run_helper_if_requested,
    select_windows_probe_mode, windows_probe_mode,
};
#[cfg(target_os = "windows")]
pub use probe::{
    init_windows_sandbox, init_windows_sandbox_restoring, init_windows_sandbox_with_report,
    run_checker_helper_main,
};
pub use process::WindowsAppContainerSpec;
#[cfg(target_os = "windows")]
pub use process::{
    WindowsAppContainerLaunch, WindowsChild, WindowsCommandSpec, WindowsPipeReader,
    WindowsPipeWriter, build_windows_argv_line, build_windows_env_block, build_windows_system_path,
    format_cmd_command_line, spawn_windows_process, windows_system_root,
};
#[cfg(target_os = "windows")]
pub use profile::WindowsAppContainerProfile;
pub use profile::WindowsProfileId;
#[cfg(target_os = "windows")]
pub use win_util::file_object_id;

type LogSink = Box<dyn Fn(&str) + Send + Sync>;

static LOG_SINK: std::sync::OnceLock<LogSink> = std::sync::OnceLock::new();

/// Route runtime log lines of the Windows sandbox to `sink`.
///
/// The first call wins and later calls return `false`. Without a sink, lines
/// go to standard error.
pub fn set_log_sink(sink: impl Fn(&str) + Send + Sync + 'static) -> bool {
    LOG_SINK.set(Box::new(sink)).is_ok()
}

/// Write one runtime log line, for example a stuck teardown or a removal error.
pub fn log_line(message: &str) {
    match LOG_SINK.get() {
        Some(sink) => sink(message),
        None => eprintln!("[axp-sandbox] {message}"),
    }
}

/// Windows AppContainer confinement mode configured via `ServerPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowsAppContainerMode {
    /// Try LPAC startup checks first; fall back to standard AppContainer if
    /// LPAC checks fail and standard checks pass.
    #[default]
    Auto,
    /// Skip LPAC and run startup checks in standard AppContainer mode only.
    Standard,
}

/// Result of the startup probe for Windows sandbox tiers (RFC 0007 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsProbeMode {
    /// Less Privileged AppContainer mode passed all startup checks.
    Lpac,
    /// Standard AppContainer mode passed startup checks (no `fs.*_scope` guarantees).
    Standard,
    /// `process-token` failed startup checks (or probe has not run yet).
    Unavailable {
        /// Whether `dev-none` Job Object checks passed.
        dev_none_available: bool,
    },
}

/// Machine-readable `details.cause` values for Windows `grant_unenforced`
/// errors (RFC 0007 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsGrantCause {
    /// The AXP user cannot modify the ACL of a granted path or descendant.
    AclDenied,
    /// A granted path contains a reparse point or resolved elsewhere after opening.
    AclReparsePoint,
    /// A path form, drive type, or filesystem cannot hold persistent AppContainer ACLs.
    AclUnsupported,
    /// An object below a granted path has a NULL DACL.
    AclNullDacl,
    /// An object's ACL has insufficient space for the AppContainer ACE.
    AclFull,
    /// An ACL journal write failed or its lock wait exceeded 30 seconds.
    AclJournal,
    /// An object changed between directory enumeration and relative open during a walk.
    AclTreeChanged,
    /// A volume lock wait exceeded 120 seconds.
    AclBusy,
    /// A grant set exceeded `max_grant_walk_objects`.
    AclTooManyObjects,
    /// `CreateAppContainerProfile` failed.
    AppContainerFailed,
}

impl WindowsGrantCause {
    /// Wire string representation for `details.cause`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AclDenied => "acl_denied",
            Self::AclReparsePoint => "acl_reparse_point",
            Self::AclUnsupported => "acl_unsupported",
            Self::AclNullDacl => "acl_null_dacl",
            Self::AclFull => "acl_full",
            Self::AclJournal => "acl_journal",
            Self::AclTreeChanged => "acl_tree_changed",
            Self::AclBusy => "acl_busy",
            Self::AclTooManyObjects => "acl_too_many_objects",
            Self::AppContainerFailed => "appcontainer_failed",
        }
    }
}

impl fmt::Display for WindowsGrantCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Partial-walk counters recorded in the `grant_acl_partial` session audit
/// event when any count is non-zero (RFC 0007 §4, §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GrantPartialCounts {
    /// Files skipped because their link count exceeded 1.
    pub skipped_hard_links: u64,
    /// Non-link reparse points (e.g. cloud placeholders) whose ACL write failed and was skipped.
    pub skipped_reparse_points: u64,
    /// Objects carrying an explicit mandatory integrity label.
    pub labelled: u64,
}

impl GrantPartialCounts {
    /// Returns `true` if any partial-grant counter is non-zero.
    pub fn any_nonzero(&self) -> bool {
        self.skipped_hard_links > 0 || self.skipped_reparse_points > 0 || self.labelled > 0
    }

    /// Accumulate counts from another walk into `self`.
    pub fn merge(&mut self, other: Self) {
        self.skipped_hard_links = self
            .skipped_hard_links
            .saturating_add(other.skipped_hard_links);
        self.skipped_reparse_points = self
            .skipped_reparse_points
            .saturating_add(other.skipped_reparse_points);
        self.labelled = self.labelled.saturating_add(other.labelled);
    }
}

/// Errors produced by Windows sandbox planning, profile management, ACL walks,
/// Job Objects, and process creation (RFC 0007 §9).
#[derive(Debug, thiserror::Error)]
pub enum WindowsSandboxError {
    /// A requested filesystem or capability grant cannot be enforced.
    #[error(
        "grant cannot be enforced ({cause}): {}",
        message.as_deref().unwrap_or("unspecified")
    )]
    GrantUnenforced {
        /// Machine-readable cause.
        cause: WindowsGrantCause,
        /// Optional path associated with the failure.
        path: Option<PathBuf>,
        /// Optional diagnostic message (e.g. Win32 error for `appcontainer_failed`).
        message: Option<String>,
    },
    /// A granted path overlaps a reserved Windows or AXP runtime directory.
    #[error("granted path overlaps reserved directory: {}", path.display())]
    PathReserved {
        /// The offending granted path.
        path: PathBuf,
    },
    /// A program or terminal `argv[0]` resolved to a `.bat` or `.cmd` file.
    #[error("batch program cannot be executed directly: `{program}`")]
    BatchProgram {
        /// The offending program name or path.
        program: String,
    },
    /// A Windows `command` string contains CR, LF, or NUL.
    #[error("command must be a single line")]
    CommandMultiline,
    /// A Windows `command` line exceeds the 8191 UTF-16 code unit limit.
    #[error("command line length {len} exceeds maximum {max} UTF-16 code units")]
    CommandTooLong {
        /// Actual command line length in UTF-16 code units.
        len: usize,
        /// Maximum permitted length (`8191`).
        max: usize,
    },
    /// A program or `argv[0]` could not be resolved to a valid Windows path.
    #[error("program not found: `{program}`")]
    ProgramNotFound {
        /// The requested program name or path.
        program: String,
    },
    /// The requested enforcement tier cannot be honored on this Windows host.
    #[error("sandbox tier {tier:?} unavailable: {reason}")]
    Unavailable {
        /// The unavailable tier.
        tier: EnforcementTier,
        /// Human-readable reason.
        reason: String,
    },
    /// Invalid sandbox policy input (empty, non-UTF-8, or NUL-containing path).
    #[error("invalid sandbox policy: {reason}")]
    InvalidPolicy {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Process creation, Job Object configuration, or profile operation failed.
    #[error("windows sandbox operation failed: {reason}")]
    Apply {
        /// Human-readable reason.
        reason: String,
    },
}

impl From<WindowsSandboxError> for SandboxError {
    fn from(err: WindowsSandboxError) -> Self {
        match err {
            WindowsSandboxError::Unavailable { tier, reason } => {
                SandboxError::Unavailable { tier, reason }
            }
            other => SandboxError::Apply {
                reason: other.to_string(),
            },
        }
    }
}

/// Platform-neutral description of the Windows confinement plan for a child
/// process (AppContainer ACLs + Job Object limits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    /// Resource and process-count limits to enforce via a Windows Job Object.
    pub job_limits: WindowsJobLimits,
    /// Validated read-only subtree grants for AppContainer ACLs.
    pub fs_read: Vec<PathBuf>,
    /// Validated read-write subtree grants for AppContainer ACLs.
    pub fs_write: Vec<PathBuf>,
    /// Whether execution requires an AppContainer security token.
    pub requires_app_container: bool,
}

/// Validate pure-syntax requirements for a Windows granted path (RFC 0007 §4).
///
/// Accepts only absolute Windows drive-letter paths below a drive root
/// (e.g. `C:\ws\src` or `D:/ws/out`). Refuses empty, non-UTF-8, NUL-containing,
/// relative, `/`-rooted, `\`-rooted, UNC (`\\server\share`), device (`\\.\`),
/// verbatim (`\\?\`), drive-relative (`C:foo`), and volume-root (`C:\`) paths.
pub fn validate_grant_path_syntax(path: &Path) -> Result<PathBuf, WindowsSandboxError> {
    if path.as_os_str().is_empty() {
        return Err(WindowsSandboxError::InvalidPolicy {
            reason: "granted path must not be empty".to_string(),
        });
    }
    let raw = path
        .to_str()
        .ok_or_else(|| WindowsSandboxError::InvalidPolicy {
            reason: format!("granted path is not valid UTF-8: {}", path.display()),
        })?;
    if raw.contains('\0') {
        return Err(WindowsSandboxError::InvalidPolicy {
            reason: format!("granted path contains NUL byte: {}", path.display()),
        });
    }

    // Refuse verbatim (`\\?\`), device (`\\.\`), and UNC (`\\server\share`) paths.
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclUnsupported,
            path: Some(path.to_path_buf()),
            message: Some(format!(
                "UNC, verbatim, and device paths are unsupported: {raw}"
            )),
        });
    }

    // Refuse `/` or `\` rooted paths without a drive letter.
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(WindowsSandboxError::GrantUnenforced {
            cause: WindowsGrantCause::AclUnsupported,
            path: Some(path.to_path_buf()),
            message: Some(format!(
                "path without drive letter is unsupported on Windows: {raw}"
            )),
        });
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || (bytes[2] != b'\\' && bytes[2] != b'/') {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!("drive-relative path is unsupported: {raw}")),
            });
        }
        let rest = raw[3..].trim_matches(['\\', '/']);
        if rest.is_empty() || rest == "." {
            return Err(WindowsSandboxError::GrantUnenforced {
                cause: WindowsGrantCause::AclUnsupported,
                path: Some(path.to_path_buf()),
                message: Some(format!("cannot grant a volume root: {raw}")),
            });
        }
        return Ok(path.to_path_buf());
    }

    Err(WindowsSandboxError::InvalidPolicy {
        reason: format!("granted path must be an absolute drive path: {raw}"),
    })
}

impl WindowsSandboxPlan {
    /// Build and validate a [`WindowsSandboxPlan`] from `policy`.
    pub fn from_policy(policy: &SandboxPolicy) -> Result<Self, SandboxError> {
        let requires_app_container = match policy.tier {
            EnforcementTier::ProcessToken => {
                if policy.egress_proxy {
                    return Err(SandboxError::Unavailable {
                        tier: policy.tier,
                        reason: "egress_proxy is not supported on Windows process-token (egress_backend_unavailable)".into(),
                    });
                }
                true
            }
            EnforcementTier::DevNone => false,
            EnforcementTier::KernelLsm | EnforcementTier::Container | _ => {
                return Err(SandboxError::Unavailable {
                    tier: policy.tier,
                    reason: format!(
                        "tier {:?} cannot be planned by the Windows process-token backend",
                        policy.tier
                    ),
                });
            }
        };

        let mut fs_read = Vec::with_capacity(policy.fs_read.len());
        for path in &policy.fs_read {
            fs_read.push(validate_grant_path_syntax(path)?);
        }

        let mut fs_write = Vec::with_capacity(policy.fs_write.len());
        for path in &policy.fs_write {
            fs_write.push(validate_grant_path_syntax(path)?);
        }

        Ok(Self {
            job_limits: WindowsJobLimits::from_policy(policy),
            fs_read,
            fs_write,
            requires_app_container,
        })
    }
}

/// Fail-closed `SandboxPolicy::apply` hook on Windows.
///
/// `tokio::process::Command` cannot carry the `STARTUPINFOEXW` proc-thread
/// attributes required for AppContainer + Job Object launches (RFC 0007 §3),
/// so callers on Windows must launch through
/// [`process::spawn_windows_process`] rather than `SandboxPolicy::apply`.
#[cfg(target_os = "windows")]
pub(crate) fn enforce(
    policy: &SandboxPolicy,
    _cmd: &mut tokio::process::Command,
) -> Result<(), SandboxError> {
    let _plan = WindowsSandboxPlan::from_policy(policy)?;
    Err(SandboxError::Unavailable {
        tier: policy.tier,
        reason: "Windows ProcessToken enforcement must launch via axp_sandbox::windows::process::spawn_windows_process rather than tokio::process::Command".into(),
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
        assert_eq!(plan.job_limits.data_bytes, Some(512 * 1024 * 1024));
        assert!(!plan.job_limits.allow_proc_spawn);
        assert_eq!(plan.job_limits.active_process_limit(), Some(1));
        assert!(plan.requires_app_container);
        assert_eq!(plan.fs_read, vec![PathBuf::from(r"C:\ws\src")]);
        assert_eq!(plan.fs_write, vec![PathBuf::from(r"C:\ws\out")]);
    }

    #[test]
    fn from_policy_rejects_egress_proxy_on_process_token_and_ignores_on_dev_none() {
        let pt_policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            true,
            true,
        );
        let err = WindowsSandboxPlan::from_policy(&pt_policy)
            .expect_err("process-token must reject egress_proxy");
        assert!(
            matches!(
                err,
                SandboxError::Unavailable {
                    tier: EnforcementTier::ProcessToken,
                    ..
                }
            ),
            "expected Unavailable, got {err:?}"
        );

        let dn_policy =
            SandboxPolicy::from_parts(EnforcementTier::DevNone, Vec::new(), Vec::new(), true, true)
                .with_limits(ResourceLimits {
                    cpu_secs: None,
                    nofile: None,
                    fsize_bytes: None,
                    core_bytes: None,
                    data_bytes: None,
                });
        let plan = WindowsSandboxPlan::from_policy(&dn_policy).expect("dev-none ignores egress");
        assert!(!plan.requires_app_container);
        assert!(plan.job_limits.allow_proc_spawn);
        assert_eq!(plan.job_limits.active_process_limit(), None);
        assert_eq!(plan.job_limits.cpu_secs, None);
        assert_eq!(plan.job_limits.data_bytes, None);
    }

    #[test]
    fn from_policy_accepts_windows_drive_paths_only() {
        let read = vec![PathBuf::from(r"C:\ws\src"), PathBuf::from("E:/ws/ro")];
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
    fn from_policy_rejects_rfc0007_section4_unsupported_and_invalid_paths() {
        let invalid_cases = [
            (vec![PathBuf::from("")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("")]),
            (vec![PathBuf::from("relative/path")], Vec::new()),
            (Vec::new(), vec![PathBuf::from(r".\relative")]),
            (vec![PathBuf::from("/ws/src")], Vec::new()),
            (vec![PathBuf::from(r"\ws\src")], Vec::new()),
            (vec![PathBuf::from(r"\\server\share\ro")], Vec::new()),
            (vec![PathBuf::from(r"\\?\C:\ws\src")], Vec::new()),
            (vec![PathBuf::from(r"\\.\C:\ws\src")], Vec::new()),
            (vec![PathBuf::from("C:drive_relative")], Vec::new()),
            (vec![PathBuf::from(r"C:\")], Vec::new()),
            (vec![PathBuf::from("D:/")], Vec::new()),
            (vec![PathBuf::from("C:\\ws\\bad\0read")], Vec::new()),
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

    #[test]
    fn grant_cause_strings_match_rfc0007_section9() {
        let expected = [
            (WindowsGrantCause::AclDenied, "acl_denied"),
            (WindowsGrantCause::AclReparsePoint, "acl_reparse_point"),
            (WindowsGrantCause::AclUnsupported, "acl_unsupported"),
            (WindowsGrantCause::AclNullDacl, "acl_null_dacl"),
            (WindowsGrantCause::AclFull, "acl_full"),
            (WindowsGrantCause::AclJournal, "acl_journal"),
            (WindowsGrantCause::AclTreeChanged, "acl_tree_changed"),
            (WindowsGrantCause::AclBusy, "acl_busy"),
            (WindowsGrantCause::AclTooManyObjects, "acl_too_many_objects"),
            (WindowsGrantCause::AppContainerFailed, "appcontainer_failed"),
        ];
        for (cause, wire) in expected {
            assert_eq!(cause.as_str(), wire);
            assert_eq!(cause.to_string(), wire);
        }
    }

    #[test]
    fn appcontainer_mode_serde_roundtrip_lowercase() {
        let auto_json = serde_json::to_string(&WindowsAppContainerMode::Auto).unwrap();
        let std_json = serde_json::to_string(&WindowsAppContainerMode::Standard).unwrap();
        assert_eq!(auto_json, "\"auto\"");
        assert_eq!(std_json, "\"standard\"");
        assert_eq!(
            serde_json::from_str::<WindowsAppContainerMode>(&auto_json).unwrap(),
            WindowsAppContainerMode::Auto
        );
        assert_eq!(
            serde_json::from_str::<WindowsAppContainerMode>(&std_json).unwrap(),
            WindowsAppContainerMode::Standard
        );
    }

    #[test]
    fn partial_counts_merge_and_nonzero_check() {
        let mut counts = GrantPartialCounts::default();
        assert!(!counts.any_nonzero());
        counts.merge(GrantPartialCounts {
            skipped_hard_links: 2,
            skipped_reparse_points: 0,
            labelled: 1,
        });
        assert!(counts.any_nonzero());
        assert_eq!(counts.skipped_hard_links, 2);
        assert_eq!(counts.labelled, 1);
    }
}
