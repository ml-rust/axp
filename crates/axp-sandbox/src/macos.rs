//! macOS Seatbelt (`sandbox_init`) policy generation and process confinement.
//!
//! [`build_sbpl_profile`] is pure Rust and compiles on all platforms so SBPL
//! profile generation and escaping can be unit-tested everywhere. On macOS,
//! `enforce` clamps resource limits in the parent and installs a `pre_exec`
//! hook that applies `setrlimit` and `sandbox_init` in the child before `exec`.
//!
//! # Safety
//! On macOS, parent setup calls `libc::getrlimit` to clamp child limits. The
//! `pre_exec` hook runs only `libc::setrlimit`, `sandbox_init`, and (on error)
//! `sandbox_free_error` on pre-fork data without locks or Rust allocations.
use std::path::Path;

use crate::{SandboxError, SandboxPolicy};

/// Baseline system paths granted `file-read*` so dynamically linked binaries
/// can start inside a `(deny default)` Seatbelt profile.
const BASELINE_READ_PATHS: &[&str] = &[
    "/usr/lib",
    "/usr/bin",
    "/bin",
    "/System/Library",
    "/Library/Preferences",
    "/dev/null",
    "/dev/urandom",
    "/private/var/db/dyld",
];

/// CA certificate paths granted `file-read*` when an egress proxy is active.
/// `/etc/resolv.conf` and `/etc/hosts` are intentionally excluded because the
/// egress proxy resolves names in the host stack.
const BASELINE_CA_READ_PATHS: &[&str] = &["/etc/ssl", "/System/Library/OpenSSL"];

/// Strict allowlist of local Mach global service names permitted under every
/// `ProcessToken` Seatbelt profile.
///
/// Contains only local logging, notification, and filesystem-event services
/// that never open network connections or resolve DNS names on behalf of the
/// sandboxed process.
pub const MACOS_MACH_LOOKUP_ALLOWLIST: &[&str] = &[
    "com.apple.system.logger",
    "com.apple.logd",
    "com.apple.system.notification_center",
    "com.apple.distributed_notifications@Uv3",
    "com.apple.FSEvents",
];

fn escape_sbpl_string(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn validate_and_escape_path(path: &Path) -> Result<String, SandboxError> {
    let raw = path.to_str().ok_or_else(|| SandboxError::Apply {
        reason: format!("granted path is not valid UTF-8: {}", path.display()),
    })?;
    if raw.contains('\0') {
        return Err(SandboxError::Apply {
            reason: format!("granted path contains NUL byte: {}", path.display()),
        });
    }
    if !raw.starts_with('/') {
        return Err(SandboxError::Apply {
            reason: format!("granted path must be absolute: {}", path.display()),
        });
    }
    Ok(escape_sbpl_string(raw))
}

/// Build a macOS Seatbelt Profile Language (SBPL) policy string from `policy`.
///
/// Validates that every `fs_read` and `fs_write` entry is an absolute UTF-8
/// path without NUL bytes, then emits a `(deny default)` profile granting only
/// minimal system read paths, execution/sysctl primitives, the strict Mach
/// lookup allowlist ([`MACOS_MACH_LOOKUP_ALLOWLIST`]), and — when `proxy_port`
/// is `Some(port)` — outbound TCP to `localhost:<port>` plus CA read paths.
pub fn build_sbpl_profile(
    policy: &SandboxPolicy,
    proxy_port: Option<u16>,
) -> Result<String, SandboxError> {
    if proxy_port == Some(0) {
        return Err(SandboxError::Apply {
            reason: "egress proxy port must be non-zero".into(),
        });
    }

    let mut read_paths = Vec::with_capacity(policy.fs_read.len());
    for path in &policy.fs_read {
        read_paths.push(validate_and_escape_path(path)?);
    }

    let mut write_paths = Vec::with_capacity(policy.fs_write.len());
    for path in &policy.fs_write {
        write_paths.push(validate_and_escape_path(path)?);
    }

    let mut profile = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow sysctl-read)\n",
    );

    for service in MACOS_MACH_LOOKUP_ALLOWLIST {
        profile.push_str("(allow mach-lookup (global-name \"");
        profile.push_str(service);
        profile.push_str("\"))\n");
    }

    for base in BASELINE_READ_PATHS {
        profile.push_str("(allow file-read* (subpath \"");
        profile.push_str(base);
        profile.push_str("\"))\n");
    }

    if policy.allow_proc_spawn {
        profile.push_str("(allow process-fork)\n");
    }
    if let Some(port) = proxy_port {
        use std::fmt::Write;
        let _ = writeln!(
            profile,
            "(allow network-outbound (remote tcp \"localhost:{port}\"))"
        );
        for ca_path in BASELINE_CA_READ_PATHS {
            profile.push_str("(allow file-read* (subpath \"");
            profile.push_str(ca_path);
            profile.push_str("\"))\n");
        }
    }
    if policy.allow_tty {
        profile.push_str("(allow file-read* file-write* file-ioctl (literal \"/dev/tty\"))\n");
    }

    for path in &read_paths {
        profile.push_str("(allow file-read* (subpath \"");
        profile.push_str(path);
        profile.push_str("\"))\n");
    }
    for path in &write_paths {
        profile.push_str("(allow file-write* (subpath \"");
        profile.push_str(path);
        profile.push_str("\"))\n");
    }

    Ok(profile)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, TcpListener};

    use crate::policy::ResourceLimits;
    use crate::{SandboxError, SandboxPolicy};

    use super::build_sbpl_profile;

    const DUAL_STACK_BIND_RETRIES: usize = 16;

    /// Bind an ephemeral port on both `127.0.0.1:<port>` and `[::1]:<port>` so
    /// Seatbelt's `localhost:<port>` rule maps exclusively to the AXP proxy.
    pub fn bind_dual_stack_loopback() -> Result<(TcpListener, TcpListener, u16), SandboxError> {
        for _ in 0..DUAL_STACK_BIND_RETRIES {
            let v4 = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).map_err(|e| {
                SandboxError::Apply {
                    reason: format!("failed to bind 127.0.0.1:0 for macOS egress proxy: {e}"),
                }
            })?;
            let port = v4
                .local_addr()
                .map_err(|e| SandboxError::Apply {
                    reason: format!("failed to query macOS v4 proxy port: {e}"),
                })?
                .port();
            match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)) {
                Ok(v6) => {
                    v4.set_nonblocking(true).map_err(|e| SandboxError::Apply {
                        reason: format!("failed to set macOS v4 listener nonblocking: {e}"),
                    })?;
                    v6.set_nonblocking(true).map_err(|e| SandboxError::Apply {
                        reason: format!("failed to set macOS v6 listener nonblocking: {e}"),
                    })?;
                    return Ok((v4, v6, port));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => {
                    return Err(SandboxError::Apply {
                        reason: format!("failed to bind [::1]:{port} for macOS egress proxy: {e}"),
                    });
                }
            }
        }
        Err(SandboxError::Apply {
            reason: format!(
                "failed to bind dual-stack loopback after {DUAL_STACK_BIND_RETRIES} attempts"
            ),
        })
    }

    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    /// Resolve and clamp resource limits in the parent before fork so
    /// `setrlimit` never fails with `EPERM` on constrained hosts.
    // `libc::rlim_t` is `u64` on 64-bit targets (where casts are no-ops).
    #[allow(clippy::unnecessary_cast)]
    fn resolve_rlimits(
        limits: ResourceLimits,
    ) -> Result<[Option<(libc::c_int, libc::rlimit)>; 5], SandboxError> {
        let specs: [(libc::c_int, Option<u64>); 5] = [
            (libc::RLIMIT_CPU, limits.cpu_secs),
            (libc::RLIMIT_NOFILE, limits.nofile),
            (libc::RLIMIT_FSIZE, limits.fsize_bytes),
            (libc::RLIMIT_CORE, limits.core_bytes),
            (libc::RLIMIT_DATA, limits.data_bytes),
        ];
        let mut resolved: [Option<(libc::c_int, libc::rlimit)>; 5] = [None; 5];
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

    /// Build the SBPL profile and clamped `rlimit` bounds in the parent, then
    /// install a `pre_exec` hook applying `setrlimit` and `sandbox_init`.
    pub(crate) fn enforce(
        policy: &SandboxPolicy,
        cmd: &mut tokio::process::Command,
        proxy_port: Option<u16>,
    ) -> Result<(), SandboxError> {
        if policy.egress_proxy && proxy_port.is_none() {
            return Err(SandboxError::Apply {
                reason: "macOS egress_proxy requires a bound proxy port".into(),
            });
        }
        let profile = build_sbpl_profile(policy, proxy_port)?;
        let c_profile = CString::new(profile).map_err(|e| SandboxError::Apply {
            reason: format!("SBPL profile contains interior NUL: {e}"),
        })?;
        let rlimits = resolve_rlimits(policy.limits)?;

        let hook = move || -> std::io::Result<()> {
            for (res, lim) in rlimits.into_iter().flatten() {
                // SAFETY: `lim` is stack-local `Copy` data resolved in the
                // parent before fork, and `setrlimit(2)` is async-signal-safe.
                if unsafe { libc::setrlimit(res, &lim) } != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
            }
            let mut errbuf: *mut libc::c_char = std::ptr::null_mut();
            // SAFETY: `c_profile` is a valid NUL-terminated SBPL string built
            // before fork and owned by this closure; `errbuf` is writable stack
            // storage, and any error buffer is freed via `sandbox_free_error`
            // without Rust heap allocation.
            let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut errbuf) };
            if rc != 0 {
                if !errbuf.is_null() {
                    // SAFETY: `errbuf` was allocated by `sandbox_init` on failure.
                    unsafe { sandbox_free_error(errbuf) };
                }
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        };

        // SAFETY: `hook` runs post-fork, pre-exec using pre-fork `Copy` rlimits
        // and the pre-built `CString` profile; it invokes only `setrlimit`,
        // `sandbox_init`, and `sandbox_free_error`, holds no locks, and
        // allocates nothing in Rust on any path.
        unsafe {
            cmd.pre_exec(hook);
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub use imp::bind_dual_stack_loopback;
#[cfg(target_os = "macos")]
pub(crate) use imp::enforce;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::EnforcementTier;

    #[test]
    fn default_deny_and_minimal_system_reads_with_mach_allowlist() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        let profile = build_sbpl_profile(&policy, None).expect("build_sbpl_profile");
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));
        assert!(profile.contains("(allow process-exec)\n"));
        assert!(profile.contains("(allow sysctl-read)\n"));
        assert!(
            !profile.contains("(allow mach-lookup)\n"),
            "wildcard mach-lookup must never be emitted:\n{profile}"
        );
        for service in MACOS_MACH_LOOKUP_ALLOWLIST {
            let expected = format!("(allow mach-lookup (global-name \"{service}\"))\n");
            assert!(
                profile.contains(&expected),
                "missing allowlist service {expected} in:\n{profile}"
            );
        }
        for path in [
            "/usr/lib",
            "/usr/bin",
            "/bin",
            "/System/Library",
            "/Library/Preferences",
            "/dev/null",
            "/dev/urandom",
            "/private/var/db/dyld",
        ] {
            let expected = format!("(allow file-read* (subpath \"{path}\"))");
            assert!(
                profile.contains(&expected),
                "missing {expected} in:\n{profile}"
            );
        }
        assert!(!profile.contains("(allow process-fork)"));
        assert!(!profile.contains("(allow network"));
        assert!(!profile.contains("file-write*"));
        assert!(!profile.contains("/etc/resolv.conf"));
        assert!(!profile.contains("/etc/hosts"));
    }

    #[test]
    fn fs_read_and_fs_write_emit_subpath_rules() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![PathBuf::from("/ws/src"), PathBuf::from("/ws/shared")],
            vec![PathBuf::from("/ws/out")],
            false,
            false,
        );
        let profile = build_sbpl_profile(&policy, None).expect("build_sbpl_profile");
        assert!(profile.contains("(allow file-read* (subpath \"/ws/src\"))\n"));
        assert!(profile.contains("(allow file-read* (subpath \"/ws/shared\"))\n"));
        assert!(profile.contains("(allow file-write* (subpath \"/ws/out\"))\n"));
    }

    #[test]
    fn escapes_quotes_and_backslashes_in_paths() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![PathBuf::from("/ws/read\"dir\\sub")],
            vec![PathBuf::from("/ws/write\\dir\"sub")],
            false,
            false,
        );
        let profile = build_sbpl_profile(&policy, None).expect("build_sbpl_profile");
        assert!(
            profile.contains(r#"(allow file-read* (subpath "/ws/read\"dir\\sub"))"#),
            "unexpected escaped read rule:\n{profile}"
        );
        assert!(
            profile.contains(r#"(allow file-write* (subpath "/ws/write\\dir\"sub"))"#),
            "unexpected escaped write rule:\n{profile}"
        );
    }

    #[test]
    fn rejects_relative_and_empty_paths() {
        for (fs_read, fs_write) in [
            (vec![PathBuf::from("relative/read")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("relative/write")]),
            (vec![PathBuf::from("")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("./local")]),
        ] {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::ProcessToken,
                fs_read,
                fs_write,
                false,
                false,
            );
            let err = build_sbpl_profile(&policy, None).expect_err("relative path must fail");
            assert!(
                matches!(err, SandboxError::Apply { .. }),
                "expected Apply error, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_nul_bytes_in_paths() {
        for (fs_read, fs_write) in [
            (vec![PathBuf::from("/ws/bad\0read")], Vec::new()),
            (Vec::new(), vec![PathBuf::from("/ws/bad\0write")]),
        ] {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::ProcessToken,
                fs_read,
                fs_write,
                false,
                false,
            );
            let err = build_sbpl_profile(&policy, None).expect_err("NUL byte must fail");
            assert!(
                matches!(err, SandboxError::Apply { .. }),
                "expected Apply error, got {err:?}"
            );
        }
    }

    #[test]
    fn proxy_port_emits_localhost_rule_and_ca_paths_never_wildcard_network() {
        for allow_proc_spawn in [false, true] {
            for proxy_port in [None, Some(12345)] {
                let policy = SandboxPolicy::from_parts(
                    EnforcementTier::ProcessToken,
                    Vec::new(),
                    Vec::new(),
                    allow_proc_spawn,
                    proxy_port.is_some(),
                );
                let profile = build_sbpl_profile(&policy, proxy_port).expect("build_sbpl_profile");
                assert_eq!(
                    profile.contains("(allow process-fork)\n"),
                    allow_proc_spawn,
                    "allow_proc_spawn={allow_proc_spawn} mismatch in:\n{profile}"
                );
                assert!(
                    !profile.contains("(allow network*)"),
                    "wildcard network* must never be emitted:\n{profile}"
                );
                assert!(
                    !profile.contains("(allow mach-lookup)\n"),
                    "wildcard mach-lookup must never be emitted:\n{profile}"
                );
                if let Some(port) = proxy_port {
                    let expected =
                        format!("(allow network-outbound (remote tcp \"localhost:{port}\"))\n");
                    assert!(
                        profile.contains(&expected),
                        "missing {expected} in:\n{profile}"
                    );
                    assert!(profile.contains("(allow file-read* (subpath \"/etc/ssl\"))\n"));
                    assert!(
                        profile
                            .contains("(allow file-read* (subpath \"/System/Library/OpenSSL\"))\n")
                    );
                } else {
                    assert!(!profile.contains("network-outbound"));
                    assert!(!profile.contains("/etc/ssl"));
                }
                assert!(!profile.contains("/etc/resolv.conf"));
                assert!(!profile.contains("/etc/hosts"));
            }
        }
    }

    #[test]
    fn rejects_zero_proxy_port() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            false,
            true,
        );
        let err = build_sbpl_profile(&policy, Some(0)).expect_err("port 0 must fail");
        assert!(matches!(err, SandboxError::Apply { .. }));
    }

    #[test]
    fn toggles_allow_tty_rule() {
        let tty_rule = "(allow file-read* file-write* file-ioctl (literal \"/dev/tty\"))\n";
        for allow_tty in [false, true] {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::ProcessToken,
                Vec::new(),
                Vec::new(),
                false,
                false,
            )
            .with_tty(allow_tty);
            let profile = build_sbpl_profile(&policy, None).expect("build_sbpl_profile");
            assert_eq!(
                profile.contains(tty_rule),
                allow_tty,
                "allow_tty={allow_tty} mismatch in:\n{profile}"
            );
        }
    }
}
