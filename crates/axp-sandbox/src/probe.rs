//! Sandbox capability detection across host platforms.
//!
//! Pure-query probes (`probe_capabilities`, `landlock_available`) inspect host
//! support without spawning children, while [`probe_egress`] runs a short-lived
//! sandboxed child process once per tier (cached in a `OnceLock`) to verify
//! the full RFC 0005 §8 OS confinement chain.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::OnceLock;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};

use crate::EnforcementTier;

/// Host capability summary for each [`EnforcementTier`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SandboxCapabilities {
    /// Host operating system identifier (`std::env::consts::OS`).
    pub platform: &'static str,
    /// Whether `EnforcementTier::KernelLsm` is supported (Linux Landlock + seccomp).
    pub kernel_lsm: bool,
    /// Whether `EnforcementTier::Container` is supported.
    pub container: bool,
    /// Whether `EnforcementTier::ProcessToken` is supported (macOS Seatbelt).
    pub process_token: bool,
    /// Whether `EnforcementTier::DevNone` is supported (always `true`).
    pub dev_none: bool,
    /// Human-readable summary of host sandbox availability.
    pub details: &'static str,
}

impl SandboxCapabilities {
    /// Returns `true` if `tier` is supported by this host's sandbox backends.
    pub fn supports(&self, tier: EnforcementTier) -> bool {
        match tier {
            EnforcementTier::KernelLsm => self.kernel_lsm,
            EnforcementTier::Container => self.container,
            EnforcementTier::ProcessToken => self.process_token,
            EnforcementTier::DevNone => self.dev_none,
        }
    }
}

/// Probe which sandbox enforcement tiers are available on the current host.
pub fn probe_capabilities() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        let kernel_lsm = landlock_available();
        let details = if kernel_lsm {
            "Linux Landlock ABI V1+ and seccomp-bpf available for kernel-lsm; container and process-token are unsupported"
        } else {
            "Linux Landlock ABI V1 unavailable; kernel-lsm, container, and process-token are unsupported"
        };
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm,
            container: false,
            process_token: false,
            dev_none: true,
            details,
        }
    }
    #[cfg(target_os = "macos")]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token: true,
            dev_none: true,
            details: "macOS Seatbelt (sandbox_init) available for process-token; kernel-lsm and container are unsupported",
        }
    }
    #[cfg(target_os = "windows")]
    {
        use crate::windows::WindowsProbeMode;
        use crate::windows::probe::windows_probe_mode_cached;

        let (process_token, dev_none, details) = match windows_probe_mode_cached() {
            None => (
                false,
                true,
                "Windows process-token startup probe has not run; kernel-lsm and container are unsupported",
            ),
            Some(WindowsProbeMode::Lpac) => (
                true,
                true,
                "Windows process-token (LPAC AppContainer + Job Object + ConPTY) available; kernel-lsm and container are unsupported",
            ),
            Some(WindowsProbeMode::Standard) => (
                true,
                true,
                "Windows process-token (standard AppContainer + Job Object + ConPTY) available; kernel-lsm and container are unsupported",
            ),
            Some(WindowsProbeMode::Unavailable { dev_none_available }) => (
                false,
                dev_none_available,
                if dev_none_available {
                    "Windows process-token startup checks failed; dev-none is available; kernel-lsm and container are unsupported"
                } else {
                    "Windows process-token and dev-none startup checks failed; kernel-lsm and container are unsupported"
                },
            ),
        };
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token,
            dev_none,
            details,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token: false,
            dev_none: true,
            details: "no enforced sandbox tiers available on this platform; only dev-none is supported",
        }
    }
}

/// Returns true if the running kernel supports the Landlock ABI floor AXP
/// requires for `KernelLsm` enforcement. Always false on non-Linux.
#[cfg(target_os = "linux")]
pub fn landlock_available() -> bool {
    static LANDLOCK_AVAILABLE: OnceLock<bool> = OnceLock::new();
    *LANDLOCK_AVAILABLE.get_or_init(|| {
        use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};

        // Probe by building a ruleset at the required ABI floor (V1) under
        // `HardRequirement`: on a kernel that lacks Landlock the `create` syscall
        // fails, so a successful `create()` is a clean "supported at the floor"
        // signal. We deliberately do NOT call `restrict_self()` — creating the
        // ruleset fd asks the kernel whether the floor is supported without confining
        // this process.
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))
            .and_then(|r| r.create())
            .is_ok()
    })
}

/// Returns true if the running kernel supports the Landlock ABI floor AXP
/// requires for `KernelLsm` enforcement. Always false on non-Linux.
#[cfg(not(target_os = "linux"))]
pub fn landlock_available() -> bool {
    false
}

/// Probe whether full egress confinement works for `tier` on this host.
///
/// Runs the RFC 0005 §8 probe once per supported tier inside
/// `tokio::task::spawn_blocking` with a 5-second timeout and caches the result
/// in a process-wide `OnceLock`. Unsupported platforms and tiers return `false`.
pub async fn probe_egress(tier: EnforcementTier) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    std::hint::black_box(&raw const AXP_EGRESS_PROBE_CTOR);

    match tier {
        EnforcementTier::KernelLsm => {
            #[cfg(target_os = "linux")]
            {
                static KERNEL_LSM_CACHE: OnceLock<bool> = OnceLock::new();
                static KERNEL_LSM_INIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
                if let Some(&cached) = KERNEL_LSM_CACHE.get() {
                    return cached;
                }
                let _guard = KERNEL_LSM_INIT.lock().await;
                if let Some(&cached) = KERNEL_LSM_CACHE.get() {
                    return cached;
                }
                let ok = match tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::task::spawn_blocking(probe_linux_egress_blocking),
                )
                .await
                {
                    Ok(Ok(res)) => res,
                    Ok(Err(e)) => {
                        eprintln!(
                            "axp-sandbox: probe_egress(KernelLsm) failed: blocking task panic: {e}"
                        );
                        false
                    }
                    Err(_) => {
                        eprintln!(
                            "axp-sandbox: probe_egress(KernelLsm) failed: timed out after 5s"
                        );
                        false
                    }
                };
                let _ = KERNEL_LSM_CACHE.set(ok);
                ok
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        }
        EnforcementTier::ProcessToken => {
            #[cfg(target_os = "macos")]
            {
                static PROCESS_TOKEN_CACHE: OnceLock<bool> = OnceLock::new();
                static PROCESS_TOKEN_INIT: tokio::sync::Mutex<()> =
                    tokio::sync::Mutex::const_new(());
                if let Some(&cached) = PROCESS_TOKEN_CACHE.get() {
                    return cached;
                }
                let _guard = PROCESS_TOKEN_INIT.lock().await;
                if let Some(&cached) = PROCESS_TOKEN_CACHE.get() {
                    return cached;
                }
                let ok = match tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::task::spawn_blocking(probe_macos_egress_blocking),
                )
                .await
                {
                    Ok(Ok(res)) => res,
                    Ok(Err(e)) => {
                        eprintln!(
                            "axp-sandbox: probe_egress(ProcessToken) failed: blocking task panic: {e}"
                        );
                        false
                    }
                    Err(_) => {
                        eprintln!(
                            "axp-sandbox: probe_egress(ProcessToken) failed: timed out after 5s"
                        );
                        false
                    }
                };
                let _ = PROCESS_TOKEN_CACHE.set(ok);
                ok
            }
            #[cfg(not(target_os = "macos"))]
            {
                false
            }
        }
        EnforcementTier::Container | EnforcementTier::DevNone => false,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const PROBE_ENV_KEY: &str = "AXP_SANDBOX_EGRESS_PROBE";
#[cfg(target_os = "linux")]
const PROBE_ENV_LINUX: &str = "axp_probe_linux_v1";
#[cfg(target_os = "linux")]
const PROBE_SOCK_ENV: &str = "AXP_SANDBOX_PROBE_SOCK";
#[cfg(target_os = "macos")]
const PROBE_ENV_MACOS: &str = "axp_probe_macos_v1";
#[cfg(target_os = "macos")]
const PROBE_PROXY_PORT_ENV: &str = "AXP_SANDBOX_PROBE_PROXY_PORT";
#[cfg(target_os = "macos")]
const PROBE_FORBID_PORT_ENV: &str = "AXP_SANDBOX_PROBE_FORBID_PORT";

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[repr(transparent)]
struct ProbeCtor(#[allow(dead_code)] std::cell::UnsafeCell<unsafe extern "C" fn()>);

#[cfg(any(target_os = "linux", target_os = "macos"))]
// SAFETY: initialized statically before startup and never mutated at runtime.
unsafe impl Sync for ProbeCtor {}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[used]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__DATA,__mod_init_func,mod_init_funcs")
)]
static AXP_EGRESS_PROBE_CTOR: ProbeCtor =
    ProbeCtor(std::cell::UnsafeCell::new(axp_egress_probe_entry));

/// Pre-`main` child probe entrypoint triggered ONLY when
/// `AXP_SANDBOX_EGRESS_PROBE` is set to the current platform's probe tag.
///
/// Uses raw `libc` syscalls only (no Rust std runtime / heap allocations).
#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe extern "C" fn axp_egress_probe_entry() {
    // SAFETY: `libc` / `dyld` has initialized `environ` before running
    // `.init_array` / `mod_init_funcs`.
    let raw = unsafe { libc::getenv(c"AXP_SANDBOX_EGRESS_PROBE".as_ptr()) };
    if raw.is_null() {
        return;
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `raw` and the literal are NUL-terminated C strings.
        if unsafe { libc::strcmp(raw, c"axp_probe_linux_v1".as_ptr()) } == 0 {
            run_linux_probe_child();
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `raw` and the literal are NUL-terminated C strings.
        if unsafe { libc::strcmp(raw, c"axp_probe_macos_v1".as_ptr()) } == 0 {
            run_macos_probe_child();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_all_raw(fd: libc::c_int, buf: &[u8]) {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: `fd` is stdio (1 or 2) and `buf[off..]` is valid memory.
        let n = unsafe {
            libc::write(
                fd,
                buf[off..].as_ptr().cast::<libc::c_void>(),
                buf.len() - off,
            )
        };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn probe_fail(msg: &[u8]) -> ! {
    write_all_raw(2, msg);
    write_all_raw(2, b"\n");
    // SAFETY: exits the short-lived probe child immediately without running `main`.
    unsafe { libc::_exit(1) }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn probe_pass() -> ! {
    write_all_raw(1, b"AXP_PROBE_OK\n");
    // SAFETY: exits the short-lived probe child immediately without running `main`.
    unsafe { libc::_exit(0) }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn last_errno() -> libc::c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn run_linux_probe_child() -> ! {
    // Step 3: Only `lo` exists in child's netns, and it is UP.
    // SAFETY: creates a DGRAM socket for interface ioctls.
    let ioctl_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ioctl_fd < 0 {
        probe_fail(b"step 3: socket(AF_INET, SOCK_DGRAM) failed");
    }
    let mut found_lo = false;
    for ifindex in 1..=64 {
        // SAFETY: `libc::ifreq` is POD where zeroed bytes are valid.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        ifr.ifr_ifru.ifru_ifindex = ifindex;
        // SAFETY: `ioctl_fd` is open and `&mut ifr` is writable `ifreq` storage.
        if unsafe { libc::ioctl(ioctl_fd, libc::SIOCGIFNAME as _, &mut ifr) } != 0 {
            let err = last_errno();
            if err == libc::ENODEV || err == libc::ENXIO {
                continue;
            }
            // SAFETY: `ioctl_fd` is owned by this probe.
            unsafe { libc::close(ioctl_fd) };
            probe_fail(b"step 3: SIOCGIFNAME failed");
        }
        let is_lo = ifr.ifr_name[0] == (b'l' as libc::c_char)
            && ifr.ifr_name[1] == (b'o' as libc::c_char)
            && ifr.ifr_name[2] == 0;
        if !is_lo {
            // SAFETY: `ioctl_fd` is owned by this probe.
            unsafe { libc::close(ioctl_fd) };
            probe_fail(b"step 3: unexpected non-lo interface in child netns");
        }
        ifr.ifr_ifru.ifru_flags = 0;
        // SAFETY: `ioctl_fd` is open and `&mut ifr` carries `"lo"`.
        if unsafe { libc::ioctl(ioctl_fd, libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
            // SAFETY: `ioctl_fd` is owned by this probe.
            unsafe { libc::close(ioctl_fd) };
            probe_fail(b"step 3: SIOCGIFFLAGS on lo failed");
        }
        // SAFETY: `ifru_flags` was populated by `SIOCGIFFLAGS`.
        let flags = unsafe { ifr.ifr_ifru.ifru_flags } as libc::c_int;
        if (flags & libc::IFF_UP) == 0 {
            // SAFETY: `ioctl_fd` is owned by this probe.
            unsafe { libc::close(ioctl_fd) };
            probe_fail(b"step 3: lo interface is not UP");
        }
        found_lo = true;
    }
    // SAFETY: `ioctl_fd` is owned by this probe.
    unsafe { libc::close(ioctl_fd) };
    if !found_lo {
        probe_fail(b"step 3: lo interface missing");
    }

    // Step 4: Connect to 127.0.0.1:3128 listener.
    // SAFETY: creates a TCP socket to test local proxy reachability.
    let cfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if cfd < 0 {
        probe_fail(b"step 4: socket(AF_INET, SOCK_STREAM) failed");
    }
    // SAFETY: `sockaddr_in` is POD where zeroed bytes are valid.
    let mut proxy_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    proxy_addr.sin_family = libc::AF_INET as libc::sa_family_t;
    proxy_addr.sin_port = crate::egress_linux::LINUX_PROXY_PORT.to_be();
    proxy_addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };
    // SAFETY: `cfd` is open and `proxy_addr` is initialized.
    if unsafe {
        libc::connect(
            cfd,
            (&raw const proxy_addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        // SAFETY: `cfd` is owned by this probe.
        unsafe { libc::close(cfd) };
        probe_fail(b"step 4: connect to 127.0.0.1:3128 failed");
    }
    // SAFETY: `cfd` is owned by this probe.
    unsafe { libc::close(cfd) };

    // Step 5: Direct connect to 192.0.2.1:9 fails with ENETUNREACH.
    // SAFETY: creates a TCP socket to verify external routes do not exist.
    let dfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if dfd < 0 {
        probe_fail(b"step 5: socket(AF_INET, SOCK_STREAM) failed");
    }
    // SAFETY: `sockaddr_in` is POD where zeroed bytes are valid.
    let mut ext_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    ext_addr.sin_family = libc::AF_INET as libc::sa_family_t;
    ext_addr.sin_port = 9u16.to_be();
    ext_addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([192, 0, 2, 1]),
    };
    // SAFETY: `dfd` is open and `ext_addr` is initialized.
    let ext_rc = unsafe {
        libc::connect(
            dfd,
            (&raw const ext_addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let ext_err = last_errno();
    // SAFETY: `dfd` is owned by this probe.
    unsafe { libc::close(dfd) };
    if ext_rc == 0 || ext_err != libc::ENETUNREACH {
        probe_fail(b"step 5: direct connect to 192.0.2.1:9 did not fail with ENETUNREACH");
    }

    // Step 6: socket(AF_VSOCK), unshare(CLONE_NEWUSER), clone(CLONE_NEWUSER) fail.
    // SAFETY: seccomp intercepts AF_VSOCK with EPERM.
    let vfd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if vfd >= 0 {
        // SAFETY: unexpected fd must be closed.
        unsafe { libc::close(vfd) };
        probe_fail(b"step 6: socket(AF_VSOCK) unexpectedly succeeded");
    }
    if last_errno() != libc::EPERM {
        probe_fail(b"step 6: socket(AF_VSOCK) did not fail with EPERM");
    }
    // SAFETY: seccomp intercepts unshare with EPERM.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 || last_errno() != libc::EPERM {
        probe_fail(b"step 6: unshare(CLONE_NEWUSER) did not fail with EPERM");
    }
    let clone_flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as usize;
    // SAFETY: seccomp intercepts clone(CLONE_NEWUSER) with EPERM before task creation.
    let clone_rc = unsafe {
        libc::syscall(
            libc::SYS_clone,
            clone_flags,
            0usize,
            std::ptr::null::<libc::c_void>(),
            std::ptr::null::<libc::c_void>(),
            0usize,
        )
    };
    if clone_rc == 0 {
        // SAFETY: unreachable unless seccomp failed; abort child task.
        unsafe { libc::_exit(2) };
    }
    if clone_rc >= 0 || last_errno() != libc::EPERM {
        probe_fail(b"step 6: clone(CLONE_NEWUSER) did not fail with EPERM");
    }

    // Step 7: Cannot connect to Unix socket bound by parent outside child's domain.
    // SAFETY: `AXP_SANDBOX_PROBE_SOCK` was set by `probe_egress` before spawn.
    let sock_env = unsafe { libc::getenv(c"AXP_SANDBOX_PROBE_SOCK".as_ptr()) };
    if sock_env.is_null() {
        probe_fail(b"step 7: missing AXP_SANDBOX_PROBE_SOCK");
    }
    // SAFETY: probes AF_UNIX creation (denied on <ABI V9) or connect (denied on >=ABI V9).
    let ufd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if ufd < 0 {
        if last_errno() != libc::EPERM {
            probe_fail(b"step 7: socket(AF_UNIX) failed with unexpected errno");
        }
    } else {
        // SAFETY: `sockaddr_un` is POD where zeroed bytes are valid.
        let mut un_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        un_addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        // SAFETY: `sock_env` is a NUL-terminated C string from `getenv`.
        let path_len = unsafe { libc::strlen(sock_env) };
        if path_len == 0 || path_len >= un_addr.sun_path.len() {
            // SAFETY: `ufd` is owned by this probe.
            unsafe { libc::close(ufd) };
            probe_fail(b"step 7: invalid probe Unix socket path length");
        }
        // SAFETY: `path_len < sun_path.len()` and pointers are non-overlapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                sock_env.cast::<libc::c_char>(),
                un_addr.sun_path.as_mut_ptr(),
                path_len,
            );
        }
        let addr_len =
            (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_len + 1) as libc::socklen_t;
        // SAFETY: `ufd` is open and `un_addr` is initialized with `addr_len`.
        let conn_rc =
            unsafe { libc::connect(ufd, (&raw const un_addr).cast::<libc::sockaddr>(), addr_len) };
        let conn_err = last_errno();
        // SAFETY: `ufd` is owned by this probe.
        unsafe { libc::close(ufd) };
        if conn_rc == 0 || (conn_err != libc::EACCES && conn_err != libc::EPERM) {
            probe_fail(b"step 7: Unix socket connect outside domain was not denied");
        }
    }

    // Step 8: Empty capability sets, NoNewPrivs == 1, securebits == 0xEF.
    // SAFETY: `PR_GET_NO_NEW_PRIVS` takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
        probe_fail(b"step 8: NoNewPrivs is not 1");
    }
    // SAFETY: `PR_GET_SECUREBITS` takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0) }
        != (crate::egress_linux::SANDBOX_SECUREBITS as libc::c_int)
    {
        probe_fail(b"step 8: securebits did not match 0xEF");
    }

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [CapData {
        effective: u32::MAX,
        permitted: u32::MAX,
        inheritable: u32::MAX,
    }; 2];
    // SAFETY: `hdr` and `data` are valid v3 `capget(2)` structs for `pid = 0`.
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut hdr, data.as_mut_ptr()) } != 0 {
        probe_fail(b"step 8: capget failed");
    }
    for word in data {
        if word.effective != 0 || word.permitted != 0 || word.inheritable != 0 {
            probe_fail(b"step 8: effective/permitted/inheritable capabilities are non-zero");
        }
    }
    for cap in 0..=63u64 {
        // SAFETY: `PR_CAPBSET_READ` queries whether `cap` is in the bounding set.
        if unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap as libc::c_ulong, 0, 0, 0) } == 1 {
            probe_fail(b"step 8: bounding capability set is non-empty");
        }
        // SAFETY: `PR_CAP_AMBIENT_IS_SET` queries whether `cap` is in the ambient set.
        if unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET,
                cap as libc::c_ulong,
                0,
                0,
            )
        } == 1
        {
            probe_fail(b"step 8: ambient capability set is non-empty");
        }
    }

    probe_pass();
}

#[cfg(target_os = "macos")]
fn parse_u16_cstr(ptr: *const libc::c_char) -> Option<u16> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a NUL-terminated string from `getenv`.
    let len = unsafe { libc::strlen(ptr) };
    if len == 0 || len > 5 {
        return None;
    }
    let mut val: u32 = 0;
    for i in 0..len {
        // SAFETY: `i < len` is within the string.
        let ch = unsafe { *ptr.add(i) } as u8;
        if !ch.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(ch - b'0');
    }
    u16::try_from(val).ok().filter(|&p| p != 0)
}

#[cfg(target_os = "macos")]
fn try_connect_ipv4(ip: [u8; 4], port: u16) -> Result<(), libc::c_int> {
    // SAFETY: creates a TCP socket to test Seatbelt network rules.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `sockaddr_in` is POD where zeroed bytes are valid.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip),
    };
    // SAFETY: `fd` is open and `addr` is initialized.
    let rc = unsafe {
        libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let err = last_errno();
    // SAFETY: `fd` is owned by this probe.
    unsafe { libc::close(fd) };
    if rc == 0 { Ok(()) } else { Err(err) }
}

#[cfg(target_os = "macos")]
fn run_macos_probe_child() -> ! {
    // SAFETY: set by parent before spawn.
    let proxy_port =
        parse_u16_cstr(unsafe { libc::getenv(c"AXP_SANDBOX_PROBE_PROXY_PORT".as_ptr()) })
            .unwrap_or_else(|| probe_fail(b"step 2: invalid AXP_SANDBOX_PROBE_PROXY_PORT"));
    // SAFETY: set by parent before spawn.
    let forbid_port =
        parse_u16_cstr(unsafe { libc::getenv(c"AXP_SANDBOX_PROBE_FORBID_PORT".as_ptr()) })
            .unwrap_or_else(|| probe_fail(b"step 3: invalid AXP_SANDBOX_PROBE_FORBID_PORT"));

    // Step 2: Connect to the proxy port succeeds.
    if try_connect_ipv4([127, 0, 0, 1], proxy_port).is_err() {
        probe_fail(b"step 2: connect to proxy port failed");
    }

    // Step 3: Connect to another loopback port fails.
    if try_connect_ipv4([127, 0, 0, 1], forbid_port).is_ok() {
        probe_fail(b"step 3: connect to non-proxy loopback port unexpectedly succeeded");
    }

    // Step 4: Connect to 192.0.2.1:9 fails.
    if try_connect_ipv4([192, 0, 2, 1], 9).is_ok() {
        probe_fail(b"step 4: connect to 192.0.2.1:9 unexpectedly succeeded");
    }

    probe_pass();
}

#[cfg(target_os = "linux")]
struct TempProbeDir(std::path::PathBuf);

#[cfg(target_os = "linux")]
impl Drop for TempProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_egress_blocking() -> bool {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

    // Step 1: Landlock available.
    if !landlock_available() {
        eprintln!("axp-sandbox: probe_egress(KernelLsm) failed at step 1: Landlock unavailable");
        return false;
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "axp-sandbox: probe_egress(KernelLsm) failed at step 2: current_exe failed: {e}"
            );
            return false;
        }
    };

    let dir_path = std::env::temp_dir().join(format!(
        "axp-egress-probe-{}-{}",
        std::process::id(),
        PROBE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(e) = std::fs::create_dir(&dir_path) {
        eprintln!(
            "axp-sandbox: probe_egress(KernelLsm) failed at step 7 setup: create_dir failed: {e}"
        );
        return false;
    }
    let _dir_guard = TempProbeDir(dir_path.clone());
    let sock_path = dir_path.join("outside.sock");
    let _unix_listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "axp-sandbox: probe_egress(KernelLsm) failed at step 7 setup: UnixListener::bind failed: {e}"
            );
            return false;
        }
    };

    let policy = crate::SandboxPolicy::from_parts(
        EnforcementTier::KernelLsm,
        vec![exe.clone(), dir_path],
        Vec::new(),
        true,
        true,
    );

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.env_clear();
    cmd.env(PROBE_ENV_KEY, PROBE_ENV_LINUX);
    cmd.env(PROBE_SOCK_ENV, &sock_path);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.process_group(0);

    // Step 2: Apply hooks, spawn, and complete listener handoff.
    let handoff = match policy.apply(&mut cmd) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("axp-sandbox: probe_egress(KernelLsm) failed at step 2: apply failed: {e}");
            return false;
        }
    };
    let mut std_cmd = cmd.into_std();
    let mut child = match std_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("axp-sandbox: probe_egress(KernelLsm) failed at step 2: spawn failed: {e}");
            return false;
        }
    };
    let listeners = match handoff.finish() {
        Ok(l) => l,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!(
                "axp-sandbox: probe_egress(KernelLsm) failed at step 2: handoff.finish failed: {e}"
            );
            return false;
        }
    };
    let Some(listener) = listeners.into_iter().next() else {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("axp-sandbox: probe_egress(KernelLsm) failed at step 2: missing listener");
        return false;
    };

    // Wait for child completion while accepting the child's step-4 connection.
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut accepted = false;
    let status = loop {
        if !accepted {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted = true;
                    drop(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!(
                        "axp-sandbox: probe_egress(KernelLsm) failed at step 4: accept error: {e}"
                    );
                    return false;
                }
            }
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!(
                        "axp-sandbox: probe_egress(KernelLsm) failed: child exceeded 4s deadline"
                    );
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("axp-sandbox: probe_egress(KernelLsm) failed waiting for child: {e}");
                return false;
            }
        }
    };
    if !accepted {
        if let Ok((stream, _)) = listener.accept() {
            accepted = true;
            drop(stream);
        }
    }

    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }

    if !status.success() || !stdout.contains("AXP_PROBE_OK") {
        eprintln!(
            "axp-sandbox: probe_egress(KernelLsm) child failed (status={status:?}): {}",
            stderr.trim()
        );
        return false;
    }
    if !accepted {
        eprintln!(
            "axp-sandbox: probe_egress(KernelLsm) failed at step 4: parent did not accept connection"
        );
        return false;
    }

    true
}

#[cfg(target_os = "macos")]
fn probe_macos_egress_blocking() -> bool {
    use std::io::Read;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("axp-sandbox: probe_egress(ProcessToken) failed: current_exe failed: {e}");
            return false;
        }
    };

    let forbid_listener = match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "axp-sandbox: probe_egress(ProcessToken) failed binding forbid listener: {e}"
            );
            return false;
        }
    };
    let forbid_port = match forbid_listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            eprintln!("axp-sandbox: probe_egress(ProcessToken) failed querying forbid port: {e}");
            return false;
        }
    };

    let policy = crate::SandboxPolicy::from_parts(
        EnforcementTier::ProcessToken,
        vec![exe.clone()],
        Vec::new(),
        false,
        true,
    );

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.env_clear();
    cmd.env(PROBE_ENV_KEY, PROBE_ENV_MACOS);
    cmd.env(PROBE_FORBID_PORT_ENV, forbid_port.to_string());
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let handoff = match policy.apply(&mut cmd) {
        Ok(h) => h,
        Err(e) => {
            eprintln!(
                "axp-sandbox: probe_egress(ProcessToken) failed at step 1: apply failed: {e}"
            );
            return false;
        }
    };
    let Some(proxy_port) = handoff.proxy_port() else {
        eprintln!("axp-sandbox: probe_egress(ProcessToken) failed at step 1: missing proxy port");
        return false;
    };
    cmd.env(PROBE_PROXY_PORT_ENV, proxy_port.to_string());

    let mut std_cmd = cmd.into_std();
    let mut child = match std_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "axp-sandbox: probe_egress(ProcessToken) failed at step 1: spawn failed: {e}"
            );
            return false;
        }
    };
    let listeners = match handoff.finish() {
        Ok(l) => l,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!(
                "axp-sandbox: probe_egress(ProcessToken) failed at step 1: handoff.finish failed: {e}"
            );
            return false;
        }
    };
    let Some(v4_listener) = listeners.first() else {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("axp-sandbox: probe_egress(ProcessToken) failed: missing v4 listener");
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut accepted = false;
    let status = loop {
        if !accepted {
            match v4_listener.accept() {
                Ok((stream, _)) => {
                    accepted = true;
                    drop(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!(
                        "axp-sandbox: probe_egress(ProcessToken) failed at step 2: accept error: {e}"
                    );
                    return false;
                }
            }
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    eprintln!(
                        "axp-sandbox: probe_egress(ProcessToken) failed: child exceeded 4s deadline"
                    );
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("axp-sandbox: probe_egress(ProcessToken) failed waiting for child: {e}");
                return false;
            }
        }
    };
    if !accepted {
        if let Ok((stream, _)) = v4_listener.accept() {
            accepted = true;
            drop(stream);
        }
    }

    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }

    if !status.success() || !stdout.contains("AXP_PROBE_OK") {
        eprintln!(
            "axp-sandbox: probe_egress(ProcessToken) child failed (status={status:?}): {}",
            stderr.trim()
        );
        return false;
    }
    if !accepted {
        eprintln!(
            "axp-sandbox: probe_egress(ProcessToken) failed at step 2: parent did not accept connection"
        );
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_available_returns_a_bool_without_panicking() {
        // The value is environment-dependent: on non-Linux it must be false; on
        // Linux it depends on the kernel/config, so we only assert it returns.
        let supported = landlock_available();
        #[cfg(not(target_os = "linux"))]
        assert!(!supported);
        #[cfg(target_os = "linux")]
        let _ = supported;
    }

    #[test]
    fn probe_capabilities_supports_matches_fields_on_current_os() {
        let caps = probe_capabilities();
        assert_eq!(caps.platform, std::env::consts::OS);
        assert!(!caps.details.is_empty());
        assert!(caps.dev_none);
        assert_eq!(caps.supports(EnforcementTier::KernelLsm), caps.kernel_lsm);
        assert_eq!(caps.supports(EnforcementTier::Container), caps.container);
        assert_eq!(
            caps.supports(EnforcementTier::ProcessToken),
            caps.process_token
        );
        assert_eq!(caps.supports(EnforcementTier::DevNone), caps.dev_none);

        #[cfg(target_os = "linux")]
        {
            assert_eq!(caps.kernel_lsm, landlock_available());
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
        #[cfg(target_os = "macos")]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(caps.process_token);
        }
        #[cfg(target_os = "windows")]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
    }

    #[tokio::test]
    async fn probe_egress_unsupported_tiers_return_false() {
        assert!(!probe_egress(EnforcementTier::DevNone).await);
        assert!(!probe_egress(EnforcementTier::Container).await);
        #[cfg(not(target_os = "linux"))]
        assert!(!probe_egress(EnforcementTier::KernelLsm).await);
        #[cfg(not(target_os = "macos"))]
        assert!(!probe_egress(EnforcementTier::ProcessToken).await);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn probe_egress_linux_kernel_lsm_is_cached_and_matches_userns_support() {
        let first = probe_egress(EnforcementTier::KernelLsm).await;
        let second = probe_egress(EnforcementTier::KernelLsm).await;
        assert_eq!(first, second, "cached probe result must be stable");

        // Verify directly whether unprivileged user namespaces work on this host:
        // when Landlock and unprivileged userns are both available, probe_egress must succeed.
        let unprivileged_userns_disabled =
            std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                == Some(0)
                || std::fs::read_to_string(
                    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                )
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                    == Some(1);
        if landlock_available() && !unprivileged_userns_disabled {
            assert!(
                first,
                "expected probe_egress(KernelLsm) to succeed when Landlock and userns are enabled"
            );
        }
    }
}
