//! Real seccomp-bpf enforcement tests for `axp-sandbox`.
//!
//! These spawn a child self-reexec under `KernelLsm` or `DevNone` and check
//! `PR_GET_SECCOMP`, the expanded baseline denylist, the `x86_64` x32 ABI
//! guard, `egress_proxy` socket rules, and `allow_proc_spawn` enforcement
//! without reading `/proc`. They skip gracefully when Landlock is unavailable.
#![allow(unsafe_code)]

#[cfg(target_os = "linux")]
use axp_sandbox::{EnforcementTier, SandboxPolicy};
#[cfg(target_os = "linux")]
use tempfile::tempdir;

#[cfg(target_os = "linux")]
const PROBE_ENV: &str = "AXP_SECCOMP_PROBE";
#[cfg(target_os = "linux")]
const PROBE_SOCK_ENV: &str = "AXP_SECCOMP_PROBE_SOCK";
#[cfg(target_os = "linux")]
const PROBE_DGRAM_SOCK_ENV: &str = "AXP_SECCOMP_PROBE_DGRAM_SOCK";

#[cfg(target_os = "linux")]
fn assert_eperm(label: &str, rc: libc::c_long) {
    let err = std::io::Error::last_os_error();
    assert_eq!(rc, -1, "expected {label} to return -1, got {rc}");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EPERM),
        "expected EPERM from {label}, got {err:?}"
    );
}

#[cfg(target_os = "linux")]
fn probe_baseline_denylist_and_x32() {
    // SAFETY: each syscall is intercepted by the active seccomp filter before
    // kernel entry and returns `-1` (`EPERM`); invalid/null arguments guard
    // against dereference even if unfiltered.
    unsafe {
        assert_eperm(
            "SYS_io_uring_setup",
            libc::syscall(
                libc::SYS_io_uring_setup,
                0u32,
                std::ptr::null::<libc::c_void>(),
            ),
        );
        assert_eperm(
            "SYS_ptrace",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0i32, 0usize, 0usize),
        );
        assert_eperm(
            "SYS_bpf",
            libc::syscall(libc::SYS_bpf, 0i32, std::ptr::null::<libc::c_void>(), 0u32),
        );
        assert_eperm(
            "SYS_userfaultfd",
            libc::syscall(libc::SYS_userfaultfd, 0i32),
        );
        assert_eperm("SYS_unshare", libc::syscall(libc::SYS_unshare, 0i32));
        assert_eperm("SYS_setns", libc::syscall(libc::SYS_setns, -1i32, 0i32));
        assert_eperm(
            "SYS_mount",
            libc::syscall(
                libc::SYS_mount,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                0usize,
                std::ptr::null::<libc::c_void>(),
            ),
        );
        assert_eperm(
            "SYS_open_by_handle_at",
            libc::syscall(
                libc::SYS_open_by_handle_at,
                -1i32,
                std::ptr::null::<libc::c_void>(),
                0i32,
            ),
        );
        assert_eperm(
            "SYS_keyctl",
            libc::syscall(libc::SYS_keyctl, 0i32, 0usize, 0usize, 0usize, 0usize),
        );
        assert_eperm(
            "SYS_pidfd_getfd",
            libc::syscall(libc::SYS_pidfd_getfd, -1i32, 0i32, 0u32),
        );

        #[cfg(target_arch = "x86_64")]
        assert_eperm(
            "x32 SYS_getpid",
            libc::syscall(0x4000_0000 | libc::SYS_getpid),
        );
    }
}

#[cfg(target_os = "linux")]
fn probe_network_denied() {
    for (label, domain, ty) in [
        ("socket(AF_INET)", libc::AF_INET, libc::SOCK_STREAM),
        ("socket(AF_INET6)", libc::AF_INET6, libc::SOCK_STREAM),
        ("socket(AF_NETLINK)", libc::AF_NETLINK, libc::SOCK_DGRAM),
        ("socket(AF_PACKET)", libc::AF_PACKET, libc::SOCK_DGRAM),
        ("socket(AF_VSOCK)", libc::AF_VSOCK, libc::SOCK_STREAM),
        ("socket(AF_ALG)", libc::AF_ALG, libc::SOCK_SEQPACKET),
        (
            "socket(AF_BLUETOOTH)",
            libc::AF_BLUETOOTH,
            libc::SOCK_STREAM,
        ),
    ] {
        // SAFETY: `socket` creates no state on denial; unexpected fds are closed.
        let fd = unsafe { libc::socket(domain, ty, 0) };
        if fd >= 0 {
            // SAFETY: `fd` is a valid descriptor returned by `socket`.
            unsafe { libc::close(fd) };
        }
        assert_eperm(label, libc::c_long::from(fd));
    }

    for (label, domain, ty) in [
        ("socketpair(AF_INET)", libc::AF_INET, libc::SOCK_STREAM),
        ("socketpair(AF_ALG)", libc::AF_ALG, libc::SOCK_SEQPACKET),
    ] {
        let mut blocked_sv = [-1i32; 2];
        // SAFETY: `blocked_sv` points to writable 2-element stack storage.
        let rc = unsafe { libc::socketpair(domain, ty, 0, blocked_sv.as_mut_ptr()) };
        if rc == 0 {
            // SAFETY: unexpected success populated both fds; close before failing.
            unsafe {
                libc::close(blocked_sv[0]);
                libc::close(blocked_sv[1]);
            }
        }
        assert_eperm(label, libc::c_long::from(rc));
    }

    #[cfg(target_pointer_width = "64")]
    {
        // SAFETY: passes a 64-bit domain with bit 32 set; Dword matching checks
        // only the low 32 bits and denies with EPERM.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_socket,
                (1u64 << 32) | (libc::AF_INET as u64),
                libc::SOCK_STREAM,
                0i32,
            )
        };
        if rc >= 0 {
            // SAFETY: unexpected success returned a valid fd; close before failing.
            unsafe { libc::close(rc as libc::c_int) };
        }
        assert_eperm("socket((1u64<<32)|AF_INET)", rc);
    }

    let mut unix_sv = [-1i32; 2];
    // SAFETY: `unix_sv` points to writable 2-element stack storage for AF_UNIX pair.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, unix_sv.as_mut_ptr()) };
    let err = std::io::Error::last_os_error();
    assert_eq!(rc, 0, "expected AF_UNIX socketpair to succeed, got {err:?}");
    // SAFETY: `socketpair` succeeded and populated both file descriptors.
    unsafe {
        libc::close(unix_sv[0]);
        libc::close(unix_sv[1]);
    }

    // Host pathname Unix socket connect must be denied:
    // - On kernels < Landlock ABI 9: `socket(AF_UNIX)` fails with `EPERM`.
    // - On kernels >= Landlock ABI 9: `connect()` to a host socket fails with `EACCES`/`EPERM`.
    if let Ok(sock_path) = std::env::var(PROBE_SOCK_ENV) {
        // SAFETY: `socket(AF_UNIX)` is either denied by seccomp or closed below.
        let ufd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if ufd < 0 {
            assert_eperm(
                "socket(AF_UNIX) without ResolveUnix",
                libc::c_long::from(ufd),
            );
        } else {
            let connect_err = std::os::unix::net::UnixStream::connect(&sock_path)
                .expect_err("connect to host pathname Unix socket must be denied");
            // SAFETY: `ufd` is a valid fd owned by this probe.
            unsafe { libc::close(ufd) };
            assert!(
                matches!(
                    connect_err.raw_os_error(),
                    Some(libc::EACCES) | Some(libc::EPERM)
                ),
                "expected EACCES or EPERM connecting to host Unix socket, got {connect_err:?}"
            );
        }
    }

    // Host pathname Unix datagram socket send must also be denied:
    // - On kernels < Landlock ABI 9: `socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC)` fails with `EPERM`.
    // - On kernels >= Landlock ABI 9: Landlock `ResolveUnix` denies `send_to()` with `EACCES`/`EPERM`.
    if let Ok(dgram_path) = std::env::var(PROBE_DGRAM_SOCK_ENV) {
        let mut dgram_sv = [-1i32; 2];
        // SAFETY: `dgram_sv` points to writable 2-element stack storage.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                dgram_sv.as_mut_ptr(),
            )
        };
        if rc < 0 {
            assert_eperm(
                "socketpair(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC) without ResolveUnix",
                libc::c_long::from(rc),
            );
        } else {
            // SAFETY: `socketpair` succeeded and populated both fds; close peer fd and wrap [0].
            unsafe { libc::close(dgram_sv[1]) };
            use std::os::fd::FromRawFd;
            let sock = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(dgram_sv[0]) };
            let send_err = sock
                .send_to(b"probe", &dgram_path)
                .expect_err("send_to host pathname Unix datagram socket must be denied");
            assert!(
                matches!(
                    send_err.raw_os_error(),
                    Some(libc::EACCES) | Some(libc::EPERM)
                ),
                "expected EACCES or EPERM sending to host Unix datagram socket, got {send_err:?}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_network_allowed() {
    const NETLINK_ROUTE: libc::c_int = 0;
    const NETLINK_AUDIT: libc::c_int = 9;

    // Allowed families when egress_proxy=true: AF_INET, AF_INET6, AF_NETLINK(NETLINK_ROUTE).
    for (label, domain, ty, proto) in [
        ("socket(AF_INET)", libc::AF_INET, libc::SOCK_STREAM, 0),
        ("socket(AF_INET6)", libc::AF_INET6, libc::SOCK_STREAM, 0),
        (
            "socket(AF_NETLINK, NETLINK_ROUTE)",
            libc::AF_NETLINK,
            libc::SOCK_DGRAM,
            NETLINK_ROUTE,
        ),
    ] {
        // SAFETY: `socket` creates an unbound socket of an allowed family.
        let fd = unsafe { libc::socket(domain, ty, proto) };
        let err = std::io::Error::last_os_error();
        assert!(
            fd >= 0,
            "expected {label} to succeed when egress_proxy=true, got {err:?}"
        );
        // SAFETY: `fd` is a valid open descriptor returned by `socket`.
        unsafe { libc::close(fd) };
    }

    // Disallowed families/protocols when egress_proxy=true: AF_VSOCK, AF_PACKET, NETLINK_AUDIT.
    for (label, domain, ty, proto) in [
        ("socket(AF_VSOCK)", libc::AF_VSOCK, libc::SOCK_STREAM, 0),
        ("socket(AF_PACKET)", libc::AF_PACKET, libc::SOCK_DGRAM, 0),
        (
            "socket(AF_NETLINK, NETLINK_AUDIT)",
            libc::AF_NETLINK,
            libc::SOCK_DGRAM,
            NETLINK_AUDIT,
        ),
    ] {
        // SAFETY: `socket` is intercepted by seccomp with EPERM.
        let fd = unsafe { libc::socket(domain, ty, proto) };
        if fd >= 0 {
            // SAFETY: unexpected success must close fd before assertion fails.
            unsafe { libc::close(fd) };
        }
        assert_eperm(label, libc::c_long::from(fd));
    }

    // socketpair(AF_UNIX) allowed; socketpair(AF_INET) denied.
    let mut unix_sv = [-1i32; 2];
    // SAFETY: `unix_sv` points to writable 2-element stack storage.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, unix_sv.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair(AF_UNIX) must succeed");
    // SAFETY: `socketpair` succeeded and populated both fds.
    unsafe {
        libc::close(unix_sv[0]);
        libc::close(unix_sv[1]);
    }
    let mut inet_sv = [-1i32; 2];
    // SAFETY: `inet_sv` points to writable 2-element stack storage.
    let rc = unsafe { libc::socketpair(libc::AF_INET, libc::SOCK_STREAM, 0, inet_sv.as_mut_ptr()) };
    assert_eperm("socketpair(AF_INET)", libc::c_long::from(rc));
}

#[cfg(target_os = "linux")]
fn probe_proc_spawn_denied() {
    let spawn_err = std::process::Command::new("true")
        .spawn()
        .expect_err("Command::spawn must fail when allow_proc_spawn=false");
    assert_eq!(
        spawn_err.raw_os_error(),
        Some(libc::EPERM),
        "expected EPERM from Command::spawn, got {spawn_err:?}"
    );

    // SAFETY: `SYS_clone3` is intercepted by the secondary filter with ENOSYS
    // before reading `cl_args`.
    let c3_rc =
        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0usize) };
    let c3_err = std::io::Error::last_os_error();
    assert_eq!(c3_rc, -1, "expected SYS_clone3 to return -1");
    assert_eq!(
        c3_err.raw_os_error(),
        Some(libc::ENOSYS),
        "expected ENOSYS from SYS_clone3, got {c3_err:?}"
    );

    let sigchld_flags = usize::try_from(libc::SIGCHLD).expect("SIGCHLD non-negative");
    // SAFETY: `SYS_clone` without `CLONE_THREAD` is intercepted by seccomp with
    // EPERM before kernel task creation; null pointers are never dereferenced.
    let clone_rc = unsafe {
        libc::syscall(
            libc::SYS_clone,
            sigchld_flags,
            0usize,
            std::ptr::null::<libc::c_void>(),
            std::ptr::null::<libc::c_void>(),
            0usize,
        )
    };
    if clone_rc == 0 {
        // SAFETY: only reachable if seccomp failed to block `SYS_clone`; abort child.
        unsafe { libc::_exit(1) };
    }
    assert_eperm("SYS_clone(SIGCHLD)", clone_rc);

    let joined = std::thread::spawn(|| 42)
        .join()
        .expect("std::thread::spawn must succeed when allow_proc_spawn=false");
    assert_eq!(joined, 42);
}

/// With `allow_proc_spawn == true`, `clone` with any namespace flag fails
/// with `EPERM` and `clone3` returns `ENOSYS`, while a plain process spawn
/// still works. `unshare` and `setns` are baseline-denied, so `clone` must not
/// create namespaces either.
#[cfg(target_os = "linux")]
fn probe_namespace_clone_denied() {
    let sigchld = libc::SIGCHLD as libc::c_int;
    for (label, flag) in [
        ("CLONE_NEWUSER", libc::CLONE_NEWUSER),
        ("CLONE_NEWNET", libc::CLONE_NEWNET),
        ("CLONE_NEWNS", libc::CLONE_NEWNS),
        ("CLONE_NEWPID", libc::CLONE_NEWPID),
        ("CLONE_NEWUTS", libc::CLONE_NEWUTS),
        ("CLONE_NEWIPC", libc::CLONE_NEWIPC),
        ("CLONE_NEWCGROUP", libc::CLONE_NEWCGROUP),
    ] {
        let flags = usize::try_from(flag | sigchld).expect("clone flags fit in usize");
        // SAFETY: seccomp intercepts `SYS_clone` with a namespace flag before
        // the kernel creates a task. Null pointers are never dereferenced.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_clone,
                flags,
                0usize,
                std::ptr::null::<libc::c_void>(),
                std::ptr::null::<libc::c_void>(),
                0usize,
            )
        };
        if rc == 0 {
            // SAFETY: only reachable if seccomp failed to block the clone; the
            // new child exits at once.
            unsafe { libc::_exit(1) };
        }
        assert_eperm(&format!("SYS_clone({label} | SIGCHLD)"), rc);
    }

    // SAFETY: `SYS_clone3` is intercepted by the secondary filter with ENOSYS
    // before reading `cl_args`.
    let c3_rc =
        unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0usize) };
    let c3_err = std::io::Error::last_os_error();
    assert_eq!(c3_rc, -1, "expected SYS_clone3 to return -1");
    assert_eq!(
        c3_err.raw_os_error(),
        Some(libc::ENOSYS),
        "expected ENOSYS from SYS_clone3 with allow_proc_spawn=true, got {c3_err:?}"
    );

    let status = std::process::Command::new("true")
        .status()
        .expect("Command::status must still succeed without namespace flags");
    assert!(
        status.success(),
        "expected `true` to exit 0, got {status:?}"
    );
}

#[cfg(target_os = "linux")]
fn probe_proc_spawn_allowed() {
    let status = std::process::Command::new("true")
        .status()
        .expect("Command::status must succeed when allow_proc_spawn=true");
    assert!(
        status.success(),
        "expected `true` to exit 0 when allow_proc_spawn=true, got {status:?}"
    );
}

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
            probe_baseline_denylist_and_x32();
            println!("SECCOMP_PROBE_ACTIVE_OK");
        }
        "net_deny" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            probe_network_denied();
            println!("SECCOMP_PROBE_NET_DENY_OK");
        }
        "net_allow" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            probe_network_allowed();
            println!("SECCOMP_PROBE_NET_ALLOW_OK");
        }
        "proc_deny" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            probe_proc_spawn_denied();
            println!("SECCOMP_PROBE_PROC_DENY_OK");
        }
        "proc_allow" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            probe_proc_spawn_allowed();
            println!("SECCOMP_PROBE_PROC_ALLOW_OK");
        }
        "ns_deny" => {
            assert_eq!(mode, 2, "expected seccomp mode 2 (filter active)");
            probe_namespace_clone_denied();
            println!("SECCOMP_PROBE_NS_DENY_OK");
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
    let handoff = policy.apply(&mut cmd).expect("apply policy");

    let out = cmd.output().await.expect("spawn seccomp probe child");
    let _listeners = handoff.finish();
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

#[cfg(target_os = "linux")]
async fn run_kernel_lsm_probe(
    allow_proc_spawn: bool,
    egress_proxy: bool,
    mode: &str,
    expected_marker: &str,
) {
    let exe = std::env::current_exe().expect("resolve current_exe");
    let work = tempdir().expect("create work dir");
    let policy = SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        vec![work.path().to_path_buf(), exe],
        vec![],
        allow_proc_spawn,
        egress_proxy,
    );
    run_seccomp_probe(&policy, mode, expected_marker).await;
}

fn require_landlock(test_name: &str) -> bool {
    if axp_sandbox::landlock_available() {
        return true;
    }
    if std::env::var("AXP_LINUX_SANDBOX_REQUIRED").ok().as_deref() == Some("1") {
        panic!("{test_name}: Landlock unavailable with AXP_LINUX_SANDBOX_REQUIRED=1");
    }
    eprintln!("skipping {test_name}: Landlock unavailable (KernelLsm needs it)");
    false
}

#[cfg(target_os = "linux")]
async fn require_egress(test_name: &str) -> bool {
    if axp_sandbox::probe_egress(EnforcementTier::KernelLsm).await {
        return true;
    }
    if std::env::var("AXP_LINUX_SANDBOX_REQUIRED").ok().as_deref() == Some("1") {
        panic!("{test_name}: KernelLsm egress probe unavailable with AXP_LINUX_SANDBOX_REQUIRED=1");
    }
    eprintln!(
        "skipping {test_name}: KernelLsm egress probe unavailable (Landlock or userns disabled)"
    );
    false
}

/// A child spawned under `KernelLsm` observes seccomp mode 2, `EPERM` on all
/// baseline denied syscalls, and `EPERM` on x32-tagged syscalls on `x86_64`.
#[tokio::test]
async fn seccomp_filter_active_under_kernel_lsm() {
    if !require_landlock("seccomp_filter_active_under_kernel_lsm") {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_kernel_lsm_probe(true, false, "active", "SECCOMP_PROBE_ACTIVE_OK").await;
    }
}

/// `egress_proxy == false` enforces a strict socket allowlist: denies all
/// non-Unix families (`AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_PACKET`,
/// `AF_VSOCK`, `AF_ALG`, `AF_BLUETOOTH`), upper-32-bit bypasses, and host
/// pathname Unix stream/datagram sockets (even inside a granted workspace
/// directory), while keeping `AF_UNIX` `SOCK_STREAM` `socketpair` allowed.
#[tokio::test]
async fn seccomp_denies_network_when_disallowed() {
    if !require_landlock("seccomp_denies_network_when_disallowed") {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let ws = tempdir().expect("workspace tempdir");
        let host_sock = ws.path().join("host.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&host_sock).expect("bind host unix socket");
        let host_dgram = ws.path().join("host_dgram.sock");
        let _dgram_listener = std::os::unix::net::UnixDatagram::bind(&host_dgram)
            .expect("bind host unix dgram socket");

        let exe = std::env::current_exe().expect("resolve current_exe");
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            vec![ws.path().to_path_buf(), exe.clone()],
            vec![ws.path().to_path_buf()],
            true,
            false,
        );
        let mut cmd = tokio::process::Command::new(&exe);
        cmd.arg("--exact")
            .arg("seccomp_probe_child")
            .arg("--test-threads=1")
            .arg("--nocapture")
            .env(PROBE_ENV, "net_deny")
            .env(PROBE_SOCK_ENV, &host_sock)
            .env(PROBE_DGRAM_SOCK_ENV, &host_dgram)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply policy");
        let out = cmd.output().await.expect("spawn seccomp probe child");
        let _listeners = handoff.finish();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "child failed for mode net_deny: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
        assert!(
            stdout.contains("SECCOMP_PROBE_NET_DENY_OK"),
            "missing marker in stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// `egress_proxy == true` permits `AF_INET`, `AF_INET6`, `NETLINK_ROUTE`, and
/// `socketpair(AF_UNIX)` while denying `AF_VSOCK`, `AF_PACKET`,
/// `NETLINK_AUDIT`, and `socketpair(AF_INET)` with `EPERM`.
#[tokio::test]
async fn seccomp_allows_network_when_enabled() {
    #[cfg(target_os = "linux")]
    {
        if !require_egress("seccomp_allows_network_when_enabled").await {
            return;
        }
        run_kernel_lsm_probe(true, true, "net_allow", "SECCOMP_PROBE_NET_ALLOW_OK").await;
    }
}

/// `allow_proc_spawn == false` denies `Command::spawn` (`EPERM`), returns
/// `ENOSYS` for `clone3` and `EPERM` for `clone(SIGCHLD)`, and allows threads.
#[tokio::test]
async fn seccomp_denies_proc_spawn_but_allows_threads() {
    if !require_landlock("seccomp_denies_proc_spawn_but_allows_threads") {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_kernel_lsm_probe(false, false, "proc_deny", "SECCOMP_PROBE_PROC_DENY_OK").await;
    }
}

/// `allow_proc_spawn == true` permits spawning child commands.
#[tokio::test]
async fn seccomp_allows_proc_spawn_when_enabled() {
    if !require_landlock("seccomp_allows_proc_spawn_when_enabled") {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_kernel_lsm_probe(true, false, "proc_allow", "SECCOMP_PROBE_PROC_ALLOW_OK").await;
    }
}

/// `clone` with a namespace flag fails and `clone3` returns `ENOSYS` even
/// when `allow_proc_spawn == true`.
#[tokio::test]
async fn seccomp_denies_namespace_clone_with_proc_spawn() {
    if !require_landlock("seccomp_denies_namespace_clone_with_proc_spawn") {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        run_kernel_lsm_probe(true, false, "ns_deny", "SECCOMP_PROBE_NS_DENY_OK").await;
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

#[cfg(target_os = "linux")]
fn run_env_tree_seccomp_in_fork(allow_unix: bool) {
    let filter = axp_sandbox::build_env_tree_seccomp(allow_unix)
        .expect("build_env_tree_seccomp must succeed");

    // SAFETY: single-threaded test child immediately applies seccomp, runs
    // raw libc syscalls, and exits via `_exit` without touching stdio/allocators
    // on failure paths other than panic-free status codes.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        if filter.apply().is_err() {
            unsafe { libc::_exit(2) };
        }

        unsafe {
            // AF_INET allowed.
            let inet_fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if inet_fd < 0 {
                libc::_exit(3);
            }
            libc::close(inet_fd);

            // AF_VSOCK, AF_PACKET, NETLINK_AUDIT -> EPERM.
            for (domain, ty, proto, code) in [
                (libc::AF_VSOCK, libc::SOCK_STREAM, 0, 4),
                (libc::AF_PACKET, libc::SOCK_RAW, 0, 5),
                (libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_AUDIT, 6),
            ] {
                let rc = libc::socket(domain, ty, proto);
                if rc != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    libc::_exit(code);
                }
            }

            // AF_UNIX socket & socketpair per `allow_unix`.
            let unix_fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            let mut sv = [-1i32; 2];
            let sp_rc = libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr());
            if allow_unix {
                if unix_fd < 0 {
                    libc::_exit(7);
                }
                libc::close(unix_fd);
                if sp_rc != 0 {
                    libc::_exit(8);
                }
                libc::close(sv[0]);
                libc::close(sv[1]);
            } else {
                if unix_fd != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    libc::_exit(9);
                }
                if sp_rc != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    libc::_exit(10);
                }
            }

            // unshare(CLONE_NEWUSER) -> EPERM.
            let unshare_rc = libc::unshare(libc::CLONE_NEWUSER);
            if unshare_rc != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(11);
            }

            // clone3 -> ENOSYS.
            let clone3_rc =
                libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0usize);
            if clone3_rc != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
            {
                libc::_exit(12);
            }

            libc::_exit(0);
        }
    }

    let mut status: libc::c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "waitpid failed");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "env_tree_seccomp child failed with status {status:#x} (exit code {})",
        libc::WEXITSTATUS(status)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn env_tree_seccomp_enforces_rules_with_unix_allowed() {
    run_env_tree_seccomp_in_fork(true);
}

#[cfg(target_os = "linux")]
#[test]
fn env_tree_seccomp_enforces_rules_with_unix_denied() {
    run_env_tree_seccomp_in_fork(false);
}
