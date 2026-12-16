//! A sandboxed child must start with stdio only.
//!
//! Each test places a pipe's write end on a descriptor above 100 WITHOUT
//! `FD_CLOEXEC`, then runs `bash -c 'printf x >&N'`. `bash`, unlike `dash`,
//! accepts multi-digit descriptors in a redirection. With the close-on-exec
//! hook the descriptor is closed at exec, so `bash` reports
//! `Bad file descriptor` and nothing reaches the pipe. A control test without
//! a policy shows the descriptor does leak when no hook runs.
#![cfg(unix)]
#![allow(unsafe_code)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use axp_sandbox::SandboxPolicy;

/// Lowest descriptor number used for the leaked write end. Well above what
/// `bash` opens on its own, and below the macOS default soft limit of 256.
const LEAK_FD_MIN: libc::c_int = 100;

/// Set `FD_CLOEXEC` on `fd`, so children of parallel tests never inherit it.
fn set_cloexec(fd: &OwnedFd) {
    // SAFETY: `F_SETFD` on an open descriptor only changes its flags.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    assert_eq!(rc, 0, "fcntl FD_CLOEXEC failed");
}

/// Create a pipe and duplicate its write end onto the lowest free descriptor
/// at or above [`LEAK_FD_MIN`], without `FD_CLOEXEC`. Return the read end and
/// the leaked write end.
fn leaked_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a writable array of two `c_int`.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe failed");
    // SAFETY: `pipe` returned two fresh descriptors that nothing else owns.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    set_cloexec(&read);
    set_cloexec(&write);
    // SAFETY: `F_DUPFD` returns a new descriptor without `FD_CLOEXEC`, which
    // is the condition under test.
    let raw = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_DUPFD, LEAK_FD_MIN) };
    assert!(raw >= LEAK_FD_MIN, "F_DUPFD failed: {raw}");
    // SAFETY: `F_DUPFD` returned a fresh descriptor this test now owns.
    let leaked = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `F_GETFD` on an open descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, 0, "test setup: FD_CLOEXEC is set");
    drop(write);
    // Non-blocking read end, so an empty pipe reads as `EAGAIN`.
    // SAFETY: `F_SETFL` on an open descriptor.
    let rc = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    assert_eq!(rc, 0, "fcntl O_NONBLOCK failed");
    (read, leaked)
}

/// Outcome of one `bash` run against a leaked descriptor.
struct Outcome {
    fd: libc::c_int,
    code: Option<i32>,
    stderr: String,
    bytes: isize,
}

/// Run `bash` writing to a leaked descriptor, under `policy` when given.
async fn write_through_leaked_fd(policy: Option<&SandboxPolicy>) -> Outcome {
    let (read, leaked) = leaked_pipe();
    let fd = leaked.as_raw_fd();
    let mut cmd = tokio::process::Command::new("bash");
    cmd.arg("-c").arg(format!("printf x >&{fd}"));
    cmd.env("LC_ALL", "C");
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());
    if let Some(policy) = policy {
        policy.apply(&mut cmd).expect("apply policy");
    }
    let out = cmd.output().await.expect("spawn bash");
    drop(leaked);
    let mut buf = [0u8; 8];
    // SAFETY: `buf` is a writable 8-byte buffer and `read` is an open descriptor.
    let n = unsafe { libc::read(read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    Outcome {
        fd,
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        bytes: n.max(0),
    }
}

/// Assert that `bash` failed on a closed descriptor and wrote nothing.
fn assert_not_inherited(out: &Outcome) {
    let fd = out.fd;
    assert_eq!(
        out.code,
        Some(1),
        "expected bash to exit 1 on closed descriptor {fd}, stderr: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("Bad file descriptor"),
        "expected `Bad file descriptor` for descriptor {fd}, stderr: {}",
        out.stderr
    );
    assert_eq!(
        out.bytes, 0,
        "bytes reached the pipe through descriptor {fd}"
    );
}

/// Control: without a policy the descriptor leaks, which proves the setup
/// reproduces the condition the other tests guard against.
#[tokio::test]
async fn unsandboxed_child_inherits_descriptor_control() {
    let out = write_through_leaked_fd(None).await;
    assert_eq!(
        out.code,
        Some(0),
        "control: bash could not write to inherited descriptor {}, stderr: {}",
        out.fd,
        out.stderr
    );
    assert_eq!(out.bytes, 1, "control: no byte reached the pipe");
}

#[tokio::test]
async fn dev_none_child_does_not_inherit_descriptors() {
    let out = write_through_leaked_fd(Some(&SandboxPolicy::dev_none())).await;
    assert_not_inherited(&out);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn kernel_lsm_child_does_not_inherit_descriptors() {
    if !axp_sandbox::landlock_available() {
        if std::env::var("AXP_LINUX_SANDBOX_REQUIRED").ok().as_deref() == Some("1") {
            panic!(
                "kernel_lsm_child_does_not_inherit_descriptors: Landlock unavailable with AXP_LINUX_SANDBOX_REQUIRED=1"
            );
        }
        eprintln!("skipping: Landlock unavailable");
        return;
    }
    let policy = SandboxPolicy::from_parts(
        axp_sandbox::EnforcementTier::KernelLsm,
        vec![],
        vec![],
        false,
        false,
    );
    let out = write_through_leaked_fd(Some(&policy)).await;
    assert_not_inherited(&out);
}
