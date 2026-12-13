//! Linux Landlock and resource-limit enforcement.
//!
//! Parent setup builds the Landlock ruleset and clamps `rlimit` bounds. The
//! child `pre_exec` hook applies `setrlimit` and `restrict_self` after fork.
//!
//! # Safety
//! Parent setup calls `libc::fstat` on open `O_PATH` descriptors to avoid
//! TOCTOU races. It also calls `libc::getrlimit` to clamp child limits. The
//! `pre_exec` hook runs only `setrlimit` and `restrict_self` syscalls on
//! pre-fork state. It holds no locks and allocates nothing on any path.
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::policy::ResourceLimits;
use crate::{SandboxError, SandboxPolicy};

#[cfg(any(target_env = "gnu", target_env = "uclibc"))]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(any(target_env = "gnu", target_env = "uclibc")))]
type RlimitResource = libc::c_int;

/// Baseline system paths granted read+execute so programs (shells, coreutils,
/// shared libraries, the dynamic loader) can load and run inside the sandbox.
/// Best-effort: absent paths are skipped.
const BASELINE_READ_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/dev/zero",
    "/dev/urandom",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/sys/kernel/random",
];

/// CA certificate paths granted read-only when `egress_proxy` is true.
/// `/etc/resolv.conf` and `/etc/hosts` are intentionally excluded because
/// the egress proxy resolves names in the host namespace.
/// Best-effort: absent paths are skipped.
const BASELINE_CA_READ_PATHS: &[&str] = &["/etc/ssl", "/etc/ca-certificates"];

/// Returns `true` if the running kernel supports Landlock ABI V9
/// (`AccessFs::ResolveUnix` for pathname Unix socket restriction).
pub fn landlock_abi_v9_available() -> bool {
    static ABI_V9_AVAILABLE: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::ResolveUnix)
            .and_then(|r| r.create())
            .is_ok()
    });
    *ABI_V9_AVAILABLE
}

/// Opaque Landlock ruleset restricting `AccessFs::ResolveUnix` (pathname Unix sockets).
pub struct ResolveUnixRuleset(RulesetCreated);

impl ResolveUnixRuleset {
    /// Enforce the `ResolveUnix` Landlock ruleset on the current thread/process.
    pub fn apply(self) -> crate::Result<()> {
        match self.0.restrict_self() {
            Ok(status) if status.ruleset != RulesetStatus::NotEnforced => Ok(()),
            Ok(_) => Err(SandboxError::Apply {
                reason: "Landlock ResolveUnix ruleset was not enforced".to_string(),
            }),
            Err(e) => Err(SandboxError::Apply {
                reason: format!("Landlock ResolveUnix restrict_self failed: {e}"),
            }),
        }
    }
}

/// Kernel support status for Landlock `AccessFs::ResolveUnix` (ABI V9, Linux 7.1+).
pub enum ResolveUnixSupport {
    /// Kernel supports ABI V9; holds the ready-to-apply ruleset.
    Supported(ResolveUnixRuleset),
    /// Kernel lacks ABI V9 (`AccessFs::ResolveUnix` unavailable).
    Unsupported,
}

/// Build a Landlock ruleset handling `AccessFs::ResolveUnix` with no path grants.
///
/// Returns [`ResolveUnixSupport::Unsupported`] on kernels lacking Landlock ABI V9
/// (Linux < 7.1), or [`ResolveUnixSupport::Supported`] on Linux 7.1+.
pub fn build_resolve_unix_ruleset() -> crate::Result<ResolveUnixSupport> {
    match Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::ResolveUnix)
        .and_then(|r| r.create())
    {
        Ok(ruleset) => Ok(ResolveUnixSupport::Supported(ResolveUnixRuleset(ruleset))),
        Err(_) => Ok(ResolveUnixSupport::Unsupported),
    }
}

/// Add a single `PathBeneath` rule to the ruleset.
///
/// `required` sets error handling when the path is invalid or cannot open:
/// - `true` (policy-granted paths): fail closed with [`SandboxError::Apply`].
/// - `false` (baseline best-effort paths): skip silently when missing.
fn add_path_rule(
    ruleset: RulesetCreated,
    path: &Path,
    rights: BitFlags<AccessFs>,
    required: bool,
) -> Result<RulesetCreated, SandboxError> {
    if required && !path.is_absolute() {
        return Err(SandboxError::Apply {
            reason: format!("granted path must be absolute: {}", path.display()),
        });
    }
    let path_fd = match PathFd::new(path) {
        Ok(fd) => fd,
        Err(e) => {
            if required {
                return Err(SandboxError::Apply {
                    reason: format!(
                        "cannot open granted path {} for landlock: {e}",
                        path.display()
                    ),
                });
            }
            // Baseline path absent on this host: skip it.
            return Ok(ruleset);
        }
    };
    // Stat the opened O_PATH fd rather than re-resolving `path` to prevent TOCTOU.
    // SAFETY: `libc::stat` is POD where zeroed bytes are valid, `path_fd` is an
    // open descriptor, and `&mut stat` points to writable stack storage.
    let (fstat_rc, stat) = unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        let rc = libc::fstat(path_fd.as_fd().as_raw_fd(), &mut stat);
        (rc, stat)
    };
    if fstat_rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::Apply {
            reason: format!("fstat failed for {}: {err}", path.display()),
        });
    }
    // Landlock rejects directory-only rights (e.g. `ReadDir`) on non-directory
    // paths. Mask non-directories to file-applicable rights so rules only
    // narrow access.
    let is_dir = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let effective = if is_dir {
        rights & !AccessFs::ResolveUnix
    } else {
        rights
            & (AccessFs::Execute
                | AccessFs::ReadFile
                | AccessFs::WriteFile
                | AccessFs::Truncate
                | AccessFs::IoctlDev)
    };
    ruleset
        .add_rule(PathBeneath::new(path_fd, effective))
        .map_err(|e| SandboxError::Apply {
            reason: format!("landlock add_rule for {} failed: {e}", path.display()),
        })
}

/// Resolve and clamp resource limits in the parent before fork so `setrlimit`
/// never fails with `EPERM` on constrained hosts.
// `libc::rlim_t` is `u64` on 64-bit targets (where casts are no-ops) and
// `c_ulong` on 32-bit targets.
#[allow(clippy::unnecessary_cast)]
fn resolve_rlimits(
    limits: ResourceLimits,
) -> Result<[Option<(RlimitResource, libc::rlimit)>; 5], SandboxError> {
    let specs: [(RlimitResource, Option<u64>); 5] = [
        (libc::RLIMIT_CPU, limits.cpu_secs),
        (libc::RLIMIT_NOFILE, limits.nofile),
        (libc::RLIMIT_FSIZE, limits.fsize_bytes),
        (libc::RLIMIT_CORE, limits.core_bytes),
        (libc::RLIMIT_DATA, limits.data_bytes),
    ];
    let mut resolved: [Option<(RlimitResource, libc::rlimit)>; 5] = [None; 5];
    for (idx, (res, opt_val)) in specs.into_iter().enumerate() {
        let Some(val) = opt_val else {
            continue;
        };
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` points to writable stack storage for `getrlimit(2)`.
        let rc = unsafe { libc::getrlimit(res, &mut cur) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(SandboxError::Apply {
                reason: format!("getrlimit({res}) failed: {err}"),
            });
        }
        let clamped = val.min(cur.rlim_max as u64) as libc::rlim_t;
        resolved[idx] = Some((
            res,
            libc::rlimit {
                rlim_cur: clamped,
                rlim_max: clamped,
            },
        ));
    }
    Ok(resolved)
}

/// Build a Landlock ruleset confining `cmd` to `policy`'s allowed paths and
/// install resource limits plus Landlock via a `pre_exec` hook.
///
/// The ruleset and clamped limits are constructed in the parent (where
/// allocation is safe). Returns [`SandboxError::Unavailable`] if the Landlock
/// V1 floor is unsupported by the running kernel.
pub(crate) fn enforce(
    policy: &SandboxPolicy,
    cmd: &mut tokio::process::Command,
) -> Result<(), SandboxError> {
    // Availability gate: require at least the V1 ABI floor rather than no-op.
    if !crate::landlock_available() {
        return Err(SandboxError::Unavailable {
            tier: policy.tier,
            reason: "Landlock not supported by this kernel".into(),
        });
    }

    // Request V9 rights and scopes under BestEffort over the V1 floor.
    // `handle_access` includes `ResolveUnix` so kernels supporting ABI V9 deny
    // pathname Unix socket connections outside the sandbox domain by default;
    // `ResolveUnix` is stripped from all `PathBeneath` rule rights below.
    let handled_read = AccessFs::from_read(ABI::V9);
    let handled_write = AccessFs::from_write(ABI::V9);
    let read_rights = handled_read & !AccessFs::ResolveUnix;
    let write_rights = handled_write & !AccessFs::ResolveUnix;

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(handled_read | handled_write)
        .map_err(|e| SandboxError::Apply {
            reason: format!("landlock handle_access failed: {e}"),
        })?
        .scope(Scope::from_all(ABI::V9))
        .map_err(|e| SandboxError::Apply {
            reason: format!("landlock scope failed: {e}"),
        })?
        .create()
        .map_err(|e| SandboxError::Apply {
            reason: format!("landlock ruleset create failed: {e}"),
        })?;

    for raw in BASELINE_READ_PATHS {
        ruleset = add_path_rule(ruleset, Path::new(raw), read_rights, false)?;
    }
    if policy.egress_proxy {
        for raw in BASELINE_CA_READ_PATHS {
            ruleset = add_path_rule(ruleset, Path::new(raw), read_rights, false)?;
        }
    }
    ruleset = add_path_rule(
        ruleset,
        Path::new("/dev/null"),
        AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate,
        false,
    )?;
    if policy.allow_tty {
        ruleset = add_path_rule(
            ruleset,
            Path::new("/dev/tty"),
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev,
            false,
        )?;
    }

    // Policy-granted paths are required: relative or unreadable paths fail closed.
    for path in &policy.fs_read {
        ruleset = add_path_rule(ruleset, path, read_rights, true)?;
    }
    for path in &policy.fs_write {
        ruleset = add_path_rule(ruleset, path, write_rights, true)?;
    }

    let rlimits = resolve_rlimits(policy.limits)?;

    // `restrict_self` consumes the `RulesetCreated` by value, so move it into
    // an `Option` and `take()` it on first run.
    let mut ruleset = Some(ruleset);
    let hook = move || -> std::io::Result<()> {
        for (res, lim) in rlimits.into_iter().flatten() {
            // SAFETY: `lim` is stack-local `Copy` data resolved in the parent
            // before fork, and `setrlimit(2)` is async-signal-safe.
            if unsafe { libc::setrlimit(res, &lim) } != 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
        }
        match ruleset.take() {
            Some(r) => match r.restrict_self() {
                Ok(status) if status.ruleset != RulesetStatus::NotEnforced => Ok(()),
                Ok(_) | Err(_) => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            },
            // Unreachable in practice; fail closed without allocating or panicking.
            None => Err(std::io::Error::from(std::io::ErrorKind::Other)),
        }
    };

    // SAFETY: `hook` runs post-fork, pre-exec using only pre-fork `Copy`
    // rlimits and the pre-built ruleset; it invokes only `setrlimit` and
    // `restrict_self`, holds no locks, and allocates nothing on any path.
    unsafe {
        cmd.pre_exec(hook);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnforcementTier;

    #[test]
    fn ca_paths_exclude_resolver_files_and_rights_strip_resolve_unix() {
        assert!(!BASELINE_CA_READ_PATHS.contains(&"/etc/resolv.conf"));
        assert!(!BASELINE_CA_READ_PATHS.contains(&"/etc/hosts"));
        assert!(BASELINE_CA_READ_PATHS.contains(&"/etc/ssl"));
        assert!(BASELINE_CA_READ_PATHS.contains(&"/etc/ca-certificates"));

        let write_rights = AccessFs::from_write(ABI::V9) & !AccessFs::ResolveUnix;
        assert!(!write_rights.contains(AccessFs::ResolveUnix));
        let read_rights = AccessFs::from_read(ABI::V9) & !AccessFs::ResolveUnix;
        assert!(!read_rights.contains(AccessFs::ResolveUnix));
    }

    #[test]
    fn add_path_rule_rejects_relative_required_path() {
        let read_rights = AccessFs::from_read(ABI::V9) & !AccessFs::ResolveUnix;
        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(read_rights)
            .expect("handle_access")
            .create()
            .expect("create");
        let err = add_path_rule(ruleset, Path::new("relative/dir"), read_rights, true)
            .expect_err("relative required path must fail");
        match err {
            SandboxError::Apply { reason } => {
                assert!(
                    reason.contains("absolute"),
                    "expected absolute-path error, got: {reason}"
                );
            }
            other => panic!("expected Apply error, got {other:?}"),
        }
    }

    #[test]
    fn enforce_rejects_relative_paths() {
        if !crate::landlock_available() {
            return;
        }
        for (fs_read, fs_write) in [
            (vec![Path::new("rel/read").to_path_buf()], Vec::new()),
            (Vec::new(), vec![Path::new("rel/write").to_path_buf()]),
        ] {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::KernelLsm,
                fs_read,
                fs_write,
                false,
                false,
            );
            let mut cmd = tokio::process::Command::new("true");
            let err = enforce(&policy, &mut cmd).expect_err("relative path must fail");
            assert!(
                matches!(err, SandboxError::Apply { .. }),
                "expected Apply error, got {err:?}"
            );
        }
    }

    #[test]
    fn resolve_rlimits_clamps_to_hard_limit_and_skips_none() {
        let limits = ResourceLimits {
            cpu_secs: None,
            nofile: Some(u64::MAX),
            fsize_bytes: Some(1024),
            core_bytes: Some(0),
            data_bytes: None,
        };
        let resolved = resolve_rlimits(limits).expect("resolve_rlimits");
        assert!(resolved[0].is_none(), "cpu_secs None must stay None");
        assert!(resolved[4].is_none(), "data_bytes None must stay None");

        let (nofile_res, nofile_lim) = resolved[1].expect("nofile entry");
        assert_eq!(nofile_res, libc::RLIMIT_NOFILE);
        assert_eq!(nofile_lim.rlim_cur, nofile_lim.rlim_max);
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` points to writable stack storage for `getrlimit(2)`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) };
        assert_eq!(rc, 0, "getrlimit(RLIMIT_NOFILE) failed");
        assert_eq!(nofile_lim.rlim_max, cur.rlim_max);

        let (core_res, core_lim) = resolved[3].expect("core_bytes entry");
        assert_eq!(core_res, libc::RLIMIT_CORE);
        assert_eq!(core_lim.rlim_cur, 0);
        assert_eq!(core_lim.rlim_max, 0);
    }

    #[test]
    fn build_resolve_unix_ruleset_matches_abi_v9_availability() {
        let support = build_resolve_unix_ruleset().expect("build_resolve_unix_ruleset");
        assert_eq!(
            matches!(support, ResolveUnixSupport::Supported(_)),
            landlock_abi_v9_available()
        );
    }
}
