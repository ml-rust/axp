//! Real Landlock filesystem confinement tests for `axp-sandbox`.
//!
//! These spawn a child under a `KernelLsm` policy and assert the kernel actually
//! denies reads outside the granted workspace. They skip gracefully when
//! Landlock is unavailable on the host, so they are safe in any CI.
use std::fs;

use axp_sandbox::{EnforcementTier, ResourceLimits, SandboxPolicy};
use tempfile::tempdir;

/// A child confined to a workspace must be denied reading a file OUTSIDE it,
/// but allowed to read a file INSIDE it (positive control proves the baseline
/// system allowlist lets `cat` and its loader run).
#[tokio::test]
async fn confines_child_to_workspace() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let work = tempdir().expect("create work dir");
    let outside = tempdir().expect("create outside dir");

    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "TOPSECRET").expect("write secret");
    let allowed = work.path().join("allowed.txt");
    fs::write(&allowed, "OK").expect("write allowed");

    // Workspace is readable; nothing else is granted.
    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        vec![work.path().to_path_buf()],
        vec![],
        true,
        false,
    );

    // Negative: reading the outside path must fail and leak no secret bytes.
    {
        let mut cmd = tokio::process::Command::new("cat");
        cmd.arg(&secret);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::null());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn cat outside");
        assert!(
            !out.status.success(),
            "expected cat of outside path to FAIL under Landlock, status={:?}",
            out.status
        );
        assert!(
            !out.stdout
                .windows(b"TOPSECRET".len())
                .any(|w| w == b"TOPSECRET"),
            "secret leaked through Landlock confinement: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Positive control: reading the granted workspace path must succeed.
    {
        let mut cmd = tokio::process::Command::new("cat");
        cmd.arg(&allowed);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::null());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn cat inside");
        assert!(
            out.status.success(),
            "expected cat of granted workspace path to SUCCEED, status={:?} stderr-suppressed",
            out.status
        );
        assert!(
            out.stdout.windows(b"OK".len()).any(|w| w == b"OK"),
            "expected workspace file contents, got: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

/// The `DevNone` tier applies no enforcement: a child can read anywhere.
#[tokio::test]
async fn dev_none_does_not_confine() {
    let outside = tempdir().expect("create outside dir");
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "TOPSECRET").expect("write secret");

    let mut cmd = tokio::process::Command::new("cat");
    cmd.arg(&secret);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::null());
    SandboxPolicy::dev_none()
        .apply(&mut cmd)
        .expect("apply dev_none");

    let out = cmd.output().await.expect("spawn cat");
    assert!(
        out.status.success(),
        "dev_none must not confine, status={:?}",
        out.status
    );
    assert!(
        out.stdout
            .windows(b"TOPSECRET".len())
            .any(|w| w == b"TOPSECRET"),
        "expected unconfined read to see the secret, got: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// `fs_write` allows writing inside the granted dir and denies writes to
/// `fs_read`-only and outside dirs.
#[tokio::test]
async fn fs_write_confines_writes_to_granted_dir() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let read_dir = tempdir().expect("create read dir");
    let write_dir = tempdir().expect("create write dir");
    let outside_dir = tempdir().expect("create outside dir");

    let ro_existing = read_dir.path().join("existing.txt");
    fs::write(&ro_existing, "ORIGINAL").expect("write existing");

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        vec![read_dir.path().to_path_buf()],
        vec![write_dir.path().to_path_buf()],
        true,
        false,
    );

    let granted_out = write_dir.path().join("out.txt");
    {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c")
            .arg("printf written > \"$1\"")
            .arg("sh")
            .arg(&granted_out);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn write granted");
        assert!(
            out.status.success(),
            "expected write inside fs_write dir to succeed, status={:?}, stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&granted_out).expect("read granted_out"),
            "written"
        );
    }

    let ro_new = read_dir.path().join("denied.txt");
    for (label, target) in [
        ("new file in fs_read dir", ro_new.as_path()),
        ("existing file in fs_read dir", ro_existing.as_path()),
        (
            "outside dir",
            outside_dir.path().join("denied.txt").as_path(),
        ),
    ] {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c")
            .arg("printf denied > \"$1\"")
            .arg("sh")
            .arg(target);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn denied write");
        assert!(
            !out.status.success(),
            "expected write to {label} to fail under Landlock"
        );
    }
    assert!(!ro_new.exists(), "fs_read dir must not allow file creation");
    assert_eq!(
        fs::read_to_string(&ro_existing).expect("read ro_existing"),
        "ORIGINAL"
    );
}

/// `truncate -s 0` fails on an `fs_read`-only file (leaving size unchanged)
/// and succeeds on a file in `fs_write`.
#[tokio::test]
async fn truncate_enforced_by_landlock() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let read_dir = tempdir().expect("create read dir");
    let write_dir = tempdir().expect("create write dir");

    let ro_file = read_dir.path().join("ro.txt");
    fs::write(&ro_file, "KEEP_DATA").expect("write ro_file");
    let rw_file = write_dir.path().join("rw.txt");
    fs::write(&rw_file, "DROP_DATA").expect("write rw_file");

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        vec![read_dir.path().to_path_buf()],
        vec![write_dir.path().to_path_buf()],
        true,
        false,
    );

    {
        let mut cmd = tokio::process::Command::new("truncate");
        cmd.arg("-s").arg("0").arg(&ro_file);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn truncate ro");
        assert!(
            !out.status.success(),
            "truncate on fs_read dir must fail under Landlock"
        );
        assert_eq!(
            fs::metadata(&ro_file).expect("stat ro_file").len(),
            9,
            "ro_file size must remain unchanged"
        );
    }

    {
        let mut cmd = tokio::process::Command::new("truncate");
        cmd.arg("-s").arg("0").arg(&rw_file);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::piped());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn truncate rw");
        assert!(
            out.status.success(),
            "truncate on fs_write dir must succeed, status={:?}, stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::metadata(&rw_file).expect("stat rw_file").len(),
            0,
            "rw_file must be truncated to zero bytes"
        );
    }
}

/// Writing to `/dev/null` succeeds under `KernelLsm`.
#[tokio::test]
async fn dev_null_write_succeeds_under_kernel_lsm() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        Vec::new(),
        Vec::new(),
        true,
        false,
    );

    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg("printf ok > /dev/null");
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    policy.apply(&mut cmd).expect("apply");

    let out = cmd.output().await.expect("spawn sh > /dev/null");
    assert!(
        out.status.success(),
        "writing to /dev/null must succeed under KernelLsm, status={:?}, stderr={:?}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Reading `/proc/<parent_pid>/environ` fails while `/proc/cpuinfo` succeeds.
#[tokio::test]
async fn proc_is_narrowed_under_kernel_lsm() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        Vec::new(),
        Vec::new(),
        true,
        false,
    );

    let parent_environ = format!("/proc/{}/environ", std::process::id());
    {
        let mut cmd = tokio::process::Command::new("cat");
        cmd.arg(&parent_environ);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::null());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn cat environ");
        assert!(
            !out.status.success(),
            "reading {parent_environ} must fail under narrowed /proc"
        );
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout when reading {parent_environ}"
        );
    }

    {
        let mut cmd = tokio::process::Command::new("cat");
        cmd.arg("/proc/cpuinfo");
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        policy.apply(&mut cmd).expect("apply");
        let out = cmd.output().await.expect("spawn cat cpuinfo");
        assert!(
            out.status.success(),
            "reading /proc/cpuinfo must succeed, status={:?}, stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stdout.is_empty(),
            "expected non-empty /proc/cpuinfo output"
        );
    }
}

async fn read_ulimits(nofile: Option<u64>, label: &str) -> Vec<String> {
    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        Vec::new(),
        Vec::new(),
        true,
        false,
    )
    .with_limits(ResourceLimits {
        nofile,
        ..ResourceLimits::default()
    });
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg("ulimit -c; ulimit -n");
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    policy.apply(&mut cmd).expect("apply");
    let out = cmd.output().await.expect("spawn ulimit check");
    assert!(
        out.status.success(),
        "{label} ulimit check failed, status={:?}, stderr={:?}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// `ResourceLimits` enforces `core_bytes`, `nofile`, and clamps `u64::MAX`.
#[tokio::test]
async fn resource_limits_enforced_and_clamped() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }

    let lines = read_ulimits(Some(256), "explicit").await;
    assert_eq!(lines, vec!["0", "256"]);

    let lines = read_ulimits(Some(u64::MAX), "clamped").await;
    assert_eq!(lines.len(), 2, "unexpected ulimit output: {lines:?}");
    assert_eq!(lines[0], "0");
    assert!(
        lines[1] == "unlimited" || lines[1].parse::<u64>().is_ok_and(|n| n > 0),
        "expected clamped nofile limit, got {:?}",
        lines[1]
    );
}
