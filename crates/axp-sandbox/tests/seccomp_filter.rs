//! Real seccomp-bpf enforcement tests for `axp-sandbox`.
//!
//! These spawn a child self-reexec under `KernelLsm` or `DevNone` and check
//! `PR_GET_SECCOMP` plus `SYS_io_uring_setup` (`EPERM`) via syscalls without
//! reading `/proc`. They skip gracefully when Landlock is unavailable.
#![allow(unsafe_code)]

#[cfg(target_os = "linux")]
use axp_sandbox::{EnforcementTier, SandboxPolicy};
#[cfg(target_os = "linux")]
use tempfile::tempdir;

#[cfg(target_os = "linux")]
const PROBE_ENV: &str = "AXP_SECCOMP_PROBE";

#[cfg(target_os = "linux")]
#[test]
fn seccomp_probe_child() {
    let Ok(mode_expected) = std::env::var(PROBE_ENV) else {
        return;
    };

    // SAFETY: `PR_GET_SECCOMP` takes no pointer arguments and queries the
    // calling thread's seccomp mode.
    let mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };

    match mode_expected.as_str() {
        "active" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            // SAFETY: `SYS_io_uring_setup` with null parameters is denied by
            // the seccomp filter before kernel pointer dereference.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_setup,
                    0,
                    std::ptr::null::<libc::c_void>(),
                )
            };
            let err = std::io::Error::last_os_error();
            assert_eq!(rc, -1, "expected SYS_io_uring_setup to return -1");
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EPERM),
                "expected EPERM from SYS_io_uring_setup, got {err:?}"
            );
            println!("SECCOMP_PROBE_ACTIVE_OK");
        }
        "none" => {
            assert_eq!(mode, 0, "expected seccomp mode 0 (disabled) under DevNone");
            println!("SECCOMP_PROBE_NONE_OK");
        }
        other => panic!("unexpected {PROBE_ENV} value: {other}"),
    }
}

#[cfg(target_os = "linux")]
async fn run_seccomp_probe(policy: &SandboxPolicy, mode: &str, expected_marker: &str) {
    let exe = std::env::current_exe().expect("resolve current_exe");
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.arg("--exact")
        .arg("seccomp_probe_child")
        .arg("--test-threads=1")
        .arg("--nocapture")
        .env(PROBE_ENV, mode)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    policy.apply(&mut cmd).expect("apply policy");

    let out = cmd.output().await.expect("spawn seccomp probe child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "child failed for mode {mode}: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    assert!(
        stdout.contains(expected_marker),
        "probe did not run:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// A child spawned under `KernelLsm` must observe seccomp mode 2 and `EPERM`
/// on `io_uring_setup`.
#[tokio::test]
async fn seccomp_filter_active_under_kernel_lsm() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable (KernelLsm needs it)");
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().expect("resolve current_exe");
        let work = tempdir().expect("create work dir");
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            vec![work.path().to_path_buf(), exe],
            vec![],
            true,
            false,
        );

        run_seccomp_probe(&policy, "active", "SECCOMP_PROBE_ACTIVE_OK").await;
    }
}

/// The `DevNone` tier installs no seccomp filter: the child reports mode 0.
#[tokio::test]
async fn dev_none_has_no_seccomp_filter() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: PR_GET_SECCOMP is Linux-only");
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_seccomp_probe(&SandboxPolicy::dev_none(), "none", "SECCOMP_PROBE_NONE_OK").await;
    }
}
