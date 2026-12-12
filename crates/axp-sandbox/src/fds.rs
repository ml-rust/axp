//! Close-on-exec for inherited descriptors.
//!
//! A child must start with stdio only. A descriptor the AXP process holds
//! without `FD_CLOEXEC` (one opened by a C library, or inherited from the
//! process that launched AXP) would otherwise survive `exec` and hand the
//! sandboxed program a file, pipe or socket outside its grants.
//!
//! The `pre_exec` hook marks every descriptor above 2 close-on-exec. It runs
//! after `std` has placed stdio on 0-2, so stdio is unaffected.
//!
//! # Fallback scan limits
//! Without `close_range` (macOS, Linux before 5.11, or a seccomp profile that
//! denies it) the hook calls `fcntl` on each descriptor below the soft
//! `RLIMIT_NOFILE`, capped at 2^20. A descriptor above that bound (opened
//! before the limit was lowered) is not marked. With a soft limit of 2^20 the
//! scan costs up to 2^20 `fcntl` calls per spawn.
//!
//! # Safety
//! The hook runs post-fork, pre-exec. It calls only `close_range(2)` (Linux)
//! and `fcntl(2)`, both async-signal-safe. It allocates nothing, holds no
//! locks, and reads only the `Copy` descriptor bound computed in the parent.

use crate::SandboxError;

/// Upper bound on descriptor numbers scanned when `close_range` is missing
/// and `RLIMIT_NOFILE` is unlimited. Linux caps descriptors at `fs.nr_open`,
/// default 2^20.
const MAX_SCAN_FD: libc::c_int = 1 << 20;

/// First descriptor marked close-on-exec. 0-2 are stdio.
const FIRST_NON_STDIO_FD: libc::c_int = 3;

/// Install a `pre_exec` hook on `cmd` that marks every descriptor above 2
/// close-on-exec.
pub(crate) fn install_cloexec_hook(cmd: &mut tokio::process::Command) -> Result<(), SandboxError> {
    let scan_end = scan_bound()?;
    let hook = move || -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `close_range(2)` takes plain integers and only changes
            // descriptor flags. It is async-signal-safe.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    FIRST_NON_STDIO_FD as libc::c_uint,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            // Any error falls back to the scan below: kernels before 5.11
            // lack `CLOSE_RANGE_CLOEXEC` (EINVAL) or the syscall (ENOSYS), and
            // a container seccomp profile can deny it (EPERM).
        }
        mark_cloexec_scan(scan_end)
    };
    // SAFETY: see the module docs. The closure captures only `scan_end`.
    unsafe {
        cmd.pre_exec(hook);
    }
    Ok(())
}

/// Mark descriptors `3..scan_end` close-on-exec with `fcntl(2)`.
fn mark_cloexec_scan(scan_end: libc::c_int) -> std::io::Result<()> {
    for fd in FIRST_NON_STDIO_FD..scan_end {
        // SAFETY: `F_GETFD` on any integer is defined. A closed descriptor
        // returns -1 with `EBADF`, which is skipped.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1 || flags & libc::FD_CLOEXEC != 0 {
            continue;
        }
        // SAFETY: `fd` is open, as `F_GETFD` succeeded. `F_SETFD` only
        // changes its descriptor flags.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Compute the end of the descriptor scan in the parent: the soft
/// `RLIMIT_NOFILE`, capped at [`MAX_SCAN_FD`].
fn scan_bound() -> Result<libc::c_int, SandboxError> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(SandboxError::Apply {
            reason: format!(
                "getrlimit(RLIMIT_NOFILE) failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    if lim.rlim_cur == libc::RLIM_INFINITY {
        return Ok(MAX_SCAN_FD);
    }
    Ok(libc::c_int::try_from(lim.rlim_cur)
        .unwrap_or(MAX_SCAN_FD)
        .min(MAX_SCAN_FD))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_bound_is_positive_and_capped() {
        let end = scan_bound().expect("getrlimit");
        assert!(
            end > FIRST_NON_STDIO_FD,
            "scan bound {end} leaves no descriptors"
        );
        assert!(end <= MAX_SCAN_FD, "scan bound {end} exceeds the cap");
    }
}
