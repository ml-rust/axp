//! macOS Seatbelt (`sandbox_init`) policy generation and process confinement.
//!
//! [`build_sbpl_profile`] is pure Rust and compiles on all platforms so SBPL
//! profile generation and escaping can be unit-tested everywhere. On macOS,
//! `enforce` clamps resource limits in the parent and installs a `pre_exec`
//! hook that applies `setrlimit` and `sandbox_init` in the child before `exec`.
//!
//! # Hook status pipe
//! The parent creates a close-on-exec pipe before fork ([`StatusPipe`]). The
//! hook writes one fixed-size record to it with a single `write(2)`: the
//! failed stage, the real errno and up to 256 bytes of `sandbox_init` error
//! text, or an "applied" record once the profile is active. The parent reads
//! the record without blocking after `spawn` fails and names the failed step.
//!
//! # Safety
//! On macOS, parent setup calls `libc::getrlimit` to clamp child limits and
//! `libc::pipe`/`libc::fcntl` for the status pipe. The `pre_exec` hook runs
//! only `libc::setrlimit`, `sandbox_init`, `libc::write`, and (on error)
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

/// Read-only trees that hold the dyld shared cache and system libraries on
/// current macOS (Cryptex volumes). dyld opens and maps them at process start.
/// Rule shape taken from Apple's `dyld-support.sb` as quoted in Chromium's
/// `sandbox/policy/mac/common.sb`.
const CRYPTEX_PATHS: &[&str] = &["/System/Volumes/Preboot/Cryptexes", "/System/Cryptexes"];

/// Paths whose files a process may map executable. `file-map-executable` is a
/// separate operation from `file-read*`, and dyld needs it for every library.
const BASELINE_MAP_EXEC_PATHS: &[&str] = &[
    "/usr/lib",
    "/usr/bin",
    "/bin",
    "/System/Library",
    "/private/var/db/dyld",
];

/// Symlinks that macOS resolves to `/private/...`. A process that stats the
/// link needs `file-read-metadata` on the link itself.
const SYMLINKED_ROOT_DIRS: &[&str] = &["/etc", "/tmp", "/var"];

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

/// Directories that need `file-read-metadata`: `/`, the symlinked root
/// directories, and every ancestor of each path in `roots` (the path itself
/// included). Duplicates are removed and first-seen order is kept.
fn metadata_dirs(roots: &[&str]) -> Vec<String> {
    let mut dirs: Vec<String> = Vec::new();
    let mut push = |dir: &str| {
        if !dir.is_empty() && !dirs.iter().any(|seen| seen == dir) {
            dirs.push(dir.to_owned());
        }
    };
    push("/");
    for link in SYMLINKED_ROOT_DIRS {
        push(link);
    }
    for root in roots {
        for ancestor in Path::new(root).ancestors() {
            if let Some(dir) = ancestor.to_str() {
                push(dir);
            }
        }
    }
    dirs
}

/// Fixed-size record the `pre_exec` hook sends to the parent, and the message
/// text built from it. Pure Rust so the layout and wording are tested on every
/// platform.
#[cfg(any(target_os = "macos", test))]
pub(crate) mod hook_report {
    /// Bytes of `sandbox_init` error text a record carries.
    pub(crate) const TEXT_CAP: usize = 256;
    const HEADER_LEN: usize = 24;
    /// Size of one record. Under `PIPE_BUF`, so one `write(2)` is atomic.
    pub(crate) const REPORT_LEN: usize = HEADER_LEN + TEXT_CAP;
    const MAGIC: u32 = 0x4158_5342;

    /// Stage code: `setrlimit` failed.
    pub(crate) const STAGE_SETRLIMIT: u32 = 1;
    /// Stage code: `sandbox_init` failed.
    pub(crate) const STAGE_SANDBOX_INIT: u32 = 2;
    /// Stage code: both steps succeeded and the profile is active.
    pub(crate) const STAGE_APPLIED: u32 = 3;

    /// Resource names, indexed in the order the hook applies limits.
    const RLIMIT_NAMES: [&str; 4] = ["RLIMIT_CPU", "RLIMIT_NOFILE", "RLIMIT_FSIZE", "RLIMIT_CORE"];

    /// What the hook reported.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Outcome {
        /// `setrlimit` failed for the limit at `index` with resource id `resource`.
        Setrlimit {
            index: u32,
            resource: i32,
            errno: i32,
        },
        /// `sandbox_init` failed.
        SandboxInit { errno: i32, text: String },
        /// The profile is active. A later spawn error came from `execve`.
        Applied,
    }

    /// Build one record. Text beyond [`TEXT_CAP`] bytes is cut.
    pub(crate) fn encode(
        stage: u32,
        index: u32,
        resource: i32,
        errno: i32,
        text: &[u8],
    ) -> [u8; REPORT_LEN] {
        let mut buf = [0u8; REPORT_LEN];
        let len = text.len().min(TEXT_CAP);
        let words = [
            MAGIC.to_ne_bytes(),
            stage.to_ne_bytes(),
            index.to_ne_bytes(),
            resource.to_ne_bytes(),
            errno.to_ne_bytes(),
            (len as u32).to_ne_bytes(),
        ];
        for (n, word) in words.iter().enumerate() {
            if let Some(slot) = buf.get_mut(n * 4..n * 4 + 4) {
                slot.copy_from_slice(word);
            }
        }
        if let (Some(dst), Some(src)) = (buf.get_mut(HEADER_LEN..HEADER_LEN + len), text.get(..len))
        {
            dst.copy_from_slice(src);
        }
        buf
    }

    fn word(buf: &[u8], n: usize) -> Option<[u8; 4]> {
        buf.get(n * 4..n * 4 + 4)?.try_into().ok()
    }

    /// Parse one record. Returns `None` for a short or foreign buffer.
    pub(crate) fn decode(buf: &[u8]) -> Option<Outcome> {
        if buf.len() != REPORT_LEN || u32::from_ne_bytes(word(buf, 0)?) != MAGIC {
            return None;
        }
        let stage = u32::from_ne_bytes(word(buf, 1)?);
        let index = u32::from_ne_bytes(word(buf, 2)?);
        let resource = i32::from_ne_bytes(word(buf, 3)?);
        let errno = i32::from_ne_bytes(word(buf, 4)?);
        let len = usize::try_from(u32::from_ne_bytes(word(buf, 5)?)).ok()?;
        let text = buf.get(HEADER_LEN..HEADER_LEN + len.min(TEXT_CAP))?;
        match stage {
            STAGE_SETRLIMIT => Some(Outcome::Setrlimit {
                index,
                resource,
                errno,
            }),
            STAGE_SANDBOX_INIT => Some(Outcome::SandboxInit {
                errno,
                text: String::from_utf8_lossy(text).into_owned(),
            }),
            STAGE_APPLIED => Some(Outcome::Applied),
            _ => None,
        }
    }

    /// Turn a spawn error into a message that names the failed step.
    pub(crate) fn describe(outcome: Option<&Outcome>, err: &std::io::Error) -> String {
        match outcome {
            Some(Outcome::Setrlimit {
                index,
                resource,
                errno,
            }) => {
                let name = usize::try_from(*index)
                    .ok()
                    .and_then(|i| RLIMIT_NAMES.get(i).copied())
                    .map_or_else(|| format!("resource {resource}"), str::to_owned);
                format!(
                    "setrlimit({name}) failed: {}",
                    std::io::Error::from_raw_os_error(*errno)
                )
            }
            Some(Outcome::SandboxInit { errno, text }) if text.is_empty() => format!(
                "sandbox_init failed: no error text, {}",
                std::io::Error::from_raw_os_error(*errno)
            ),
            Some(Outcome::SandboxInit { text, .. }) => format!("sandbox_init failed: {text}"),
            Some(Outcome::Applied) => {
                format!("the sandbox is active, but the program did not start: {err}")
            }
            None => format!(
                "the spawn failed and the sandbox hook reported no step, so it failed before the hook ran or the report was lost: {err}"
            ),
        }
    }
}

/// Append `(allow <op> (<filter> "<path>"))`. `path` must already be escaped.
fn push_rule(profile: &mut String, op: &str, filter: &str, path: &str) {
    profile.push_str("(allow ");
    profile.push_str(op);
    profile.push_str(" (");
    profile.push_str(filter);
    profile.push_str(" \"");
    profile.push_str(path);
    profile.push_str("\"))\n");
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

    // dyld reads the root directory itself. A `literal` rule exposes only the
    // names in `/`, never the contents of its children. Same re-allow shape as
    // the root rule in Anthropic's sandbox-runtime profile generator.
    profile.push_str("(allow file-read* (literal \"/\"))\n");

    // Path resolution stats every ancestor directory. Metadata is granted per
    // literal directory so no unfiltered `file-read-metadata` is needed.
    let mut metadata_roots: Vec<&str> = Vec::new();
    metadata_roots.extend(BASELINE_READ_PATHS);
    metadata_roots.extend(CRYPTEX_PATHS);
    metadata_roots.extend(BASELINE_MAP_EXEC_PATHS);
    if proxy_port.is_some() {
        metadata_roots.extend(BASELINE_CA_READ_PATHS);
    }
    if policy.allow_tty {
        metadata_roots.push("/dev/tty");
    }
    metadata_roots.extend(policy.fs_read.iter().filter_map(|p| p.to_str()));
    metadata_roots.extend(policy.fs_write.iter().filter_map(|p| p.to_str()));
    for dir in metadata_dirs(&metadata_roots) {
        push_rule(
            &mut profile,
            "file-read-metadata",
            "literal",
            &escape_sbpl_string(&dir),
        );
    }

    for base in BASELINE_READ_PATHS {
        push_rule(&mut profile, "file-read*", "subpath", base);
    }
    for cryptex in CRYPTEX_PATHS {
        push_rule(&mut profile, "file-read*", "subpath", cryptex);
        push_rule(&mut profile, "file-map-executable", "subpath", cryptex);
    }
    for base in BASELINE_MAP_EXEC_PATHS {
        push_rule(&mut profile, "file-map-executable", "subpath", base);
    }
    // A job can run a program from a granted read directory: a workspace
    // binary or a toolchain with its own dylibs. `(deny default)` also denies
    // mapping those files, so the read grants carry `file-map-executable`.
    // `process-exec` is already allowed without a filter, so this adds no
    // ability to run code.
    for path in &read_paths {
        push_rule(&mut profile, "file-map-executable", "subpath", path);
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
            push_rule(&mut profile, "file-read*", "subpath", ca_path);
        }
    }
    if policy.allow_tty {
        profile.push_str("(allow file-read* file-write* file-ioctl (literal \"/dev/tty\"))\n");
    }

    for path in &read_paths {
        push_rule(&mut profile, "file-read*", "subpath", path);
    }
    for path in &write_paths {
        push_rule(&mut profile, "file-write*", "subpath", path);
    }

    Ok(profile)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::OnceLock;

    use crate::policy::ResourceLimits;
    use crate::{SandboxError, SandboxPolicy};

    use super::build_sbpl_profile;
    use super::hook_report::{
        self, Outcome, REPORT_LEN, STAGE_APPLIED, STAGE_SANDBOX_INIT, STAGE_SETRLIMIT, TEXT_CAP,
    };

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
    ///
    /// `data_bytes` is not applied. macOS compares `RLIMIT_DATA` with the address space that a
    /// process has reserved, which is far above any useful limit, and answers `EINVAL`.
    // `libc::rlim_t` is `u64` on 64-bit targets (where casts are no-ops).
    #[allow(clippy::unnecessary_cast)]
    fn resolve_rlimits(
        limits: ResourceLimits,
    ) -> Result<[Option<(libc::c_int, libc::rlimit)>; 4], SandboxError> {
        let specs: [(libc::c_int, Option<u64>); 4] = [
            (libc::RLIMIT_CPU, limits.cpu_secs),
            (libc::RLIMIT_NOFILE, limits.nofile),
            (libc::RLIMIT_FSIZE, limits.fsize_bytes),
            (libc::RLIMIT_CORE, limits.core_bytes),
        ];
        let mut resolved: [Option<(libc::c_int, libc::rlimit)>; 4] = [None; 4];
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

    /// Parent-side end of the hook status pipe.
    ///
    /// Both ends are close-on-exec and above descriptor 2, so `std` stdio
    /// setup cannot clobber them and the sandboxed program never inherits
    /// them. The write end stays open until this value drops. Callers keep
    /// the owning handoff alive across `Command::spawn`, as they do for
    /// egress listeners. Dropping it closes both ends, so a spawn that never
    /// happens leaks nothing.
    #[derive(Debug)]
    pub(crate) struct StatusPipe {
        read: OwnedFd,
        write: OwnedFd,
        outcome: OnceLock<Option<Outcome>>,
    }

    /// Move `fd` to a close-on-exec descriptor numbered 3 or higher.
    fn dup_cloexec_above_stdio(fd: OwnedFd) -> Result<OwnedFd, SandboxError> {
        // SAFETY: `fd` is a valid open descriptor and `F_DUPFD_CLOEXEC` only
        // creates a new one.
        let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err(SandboxError::Apply {
                reason: format!(
                    "failed to duplicate macOS status pipe end: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        // SAFETY: `dup` is a fresh descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    impl StatusPipe {
        /// Create the pipe in the parent, before fork.
        pub(crate) fn new() -> Result<Self, SandboxError> {
            let mut fds: [libc::c_int; 2] = [-1; 2];
            // SAFETY: `fds` is a writable array of two `c_int`, as `pipe(2)` requires.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(SandboxError::Apply {
                    reason: format!(
                        "failed to create macOS status pipe: {}",
                        std::io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: `pipe` succeeded, so both descriptors are open and owned by no one else.
            let (raw_read, raw_write) =
                unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            let read = dup_cloexec_above_stdio(raw_read)?;
            let write = dup_cloexec_above_stdio(raw_write)?;
            // SAFETY: `read` is a valid open descriptor; `F_GETFL` has no side effects.
            let flags = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_GETFL) };
            // SAFETY: `read` is valid; `F_SETFL` only changes its status flags.
            if flags < 0
                || unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                    < 0
            {
                return Err(SandboxError::Apply {
                    reason: format!(
                        "failed to set macOS status pipe nonblocking: {}",
                        std::io::Error::last_os_error()
                    ),
                });
            }
            Ok(Self {
                read,
                write,
                outcome: OnceLock::new(),
            })
        }

        /// Read the hook record once, without blocking.
        fn outcome(&self) -> Option<&Outcome> {
            self.outcome
                .get_or_init(|| {
                    let mut buf = [0u8; REPORT_LEN];
                    loop {
                        // SAFETY: `read` is a valid open descriptor and `buf`
                        // is writable stack storage of `REPORT_LEN` bytes.
                        let n = unsafe {
                            libc::read(
                                self.read.as_raw_fd(),
                                buf.as_mut_ptr().cast::<libc::c_void>(),
                                REPORT_LEN,
                            )
                        };
                        if n < 0
                            && std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        return usize::try_from(n)
                            .ok()
                            .and_then(|n| buf.get(..n))
                            .and_then(hook_report::decode);
                    }
                })
                .as_ref()
        }

        /// Message naming the step that made `spawn` fail with `err`.
        pub(crate) fn describe_spawn_error(&self, err: &std::io::Error) -> String {
            hook_report::describe(self.outcome(), err)
        }
    }

    /// Send one record with a single `write(2)`. A negative `fd` disables reports.
    fn send_report(fd: RawFd, record: &[u8; REPORT_LEN]) {
        if fd < 0 {
            return;
        }
        // SAFETY: `record` is stack storage of `REPORT_LEN` bytes, and
        // `write(2)` is async-signal-safe. A failed write only loses the report.
        let _ = unsafe { libc::write(fd, record.as_ptr().cast::<libc::c_void>(), REPORT_LEN) };
    }

    /// The errno of the call that just failed, or `EPERM` if it left none.
    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .filter(|e| *e != 0)
            .unwrap_or(libc::EPERM)
    }

    /// Build the SBPL profile and clamped `rlimit` bounds in the parent, then
    /// install a `pre_exec` hook applying `setrlimit` and `sandbox_init`.
    ///
    /// With `status`, the hook reports its stage and errno through the pipe.
    /// The pipe write end must outlive `cmd.spawn()`. This hook runs after
    /// the close-on-exec hook from `fds.rs`. That sweep only adds
    /// `FD_CLOEXEC`, which the pipe ends already carry, so it leaves them open
    /// for this hook and `exec` closes them.
    pub(crate) fn enforce(
        policy: &SandboxPolicy,
        cmd: &mut tokio::process::Command,
        proxy_port: Option<u16>,
        status: Option<&StatusPipe>,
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

        let report_fd: RawFd = status.map_or(-1, |s| s.write.as_raw_fd());

        let hook = move || -> std::io::Result<()> {
            for (index, slot) in rlimits.into_iter().enumerate() {
                let Some((res, lim)) = slot else {
                    continue;
                };
                // SAFETY: `lim` is stack-local `Copy` data resolved in the
                // parent before fork, and `setrlimit(2)` is async-signal-safe.
                if unsafe { libc::setrlimit(res, &lim) } != 0 {
                    let errno = last_errno();
                    send_report(
                        report_fd,
                        &hook_report::encode(STAGE_SETRLIMIT, index as u32, res, errno, &[]),
                    );
                    return Err(std::io::Error::from_raw_os_error(errno));
                }
            }
            let mut errbuf: *mut libc::c_char = std::ptr::null_mut();
            // SAFETY: `c_profile` is a valid NUL-terminated SBPL string built
            // before fork and owned by this closure; `errbuf` is writable stack
            // storage, and any error buffer is freed via `sandbox_free_error`
            // without Rust heap allocation.
            let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut errbuf) };
            if rc != 0 {
                let errno = last_errno();
                let mut text = [0u8; TEXT_CAP];
                let mut len = 0;
                if !errbuf.is_null() {
                    while len < TEXT_CAP {
                        // SAFETY: `errbuf` is a NUL-terminated string from
                        // `sandbox_init`. The loop stops at the NUL, so each
                        // read is inside the string.
                        let byte = unsafe { *errbuf.add(len) } as u8;
                        if byte == 0 {
                            break;
                        }
                        if let Some(dst) = text.get_mut(len) {
                            *dst = byte;
                        }
                        len += 1;
                    }
                    // SAFETY: `errbuf` was allocated by `sandbox_init` on failure.
                    unsafe { sandbox_free_error(errbuf) };
                }
                let shown = text.get(..len).unwrap_or(&[]);
                send_report(
                    report_fd,
                    &hook_report::encode(STAGE_SANDBOX_INIT, 0, 0, errno, shown),
                );
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            send_report(report_fd, &hook_report::encode(STAGE_APPLIED, 0, 0, 0, &[]));
            Ok(())
        };

        // SAFETY: `hook` runs post-fork, pre-exec using pre-fork `Copy` rlimits,
        // the pre-built `CString` profile and the status pipe descriptor
        // number; it invokes only `setrlimit`, `sandbox_init`,
        // `sandbox_free_error` and `write`, holds no locks, and allocates
        // nothing in Rust on any path (records are stack arrays).
        unsafe {
            cmd.pre_exec(hook);
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub use imp::bind_dual_stack_loopback;
#[cfg(target_os = "macos")]
pub(crate) use imp::{StatusPipe, enforce};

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

    fn sample_policy() -> SandboxPolicy {
        SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![PathBuf::from("/Users/ci/work/src")],
            vec![PathBuf::from("/Users/ci/work/out")],
            false,
            false,
        )
    }

    fn lines_with<'a>(profile: &'a str, op: &str) -> Vec<&'a str> {
        profile
            .lines()
            .filter(|l| l.starts_with(&format!("(allow {op}")))
            .collect()
    }

    #[test]
    fn metadata_rules_cover_root_and_every_ancestor_once() {
        let profile = build_sbpl_profile(&sample_policy(), None).expect("build_sbpl_profile");
        let rules = lines_with(&profile, "file-read-metadata");
        for dir in [
            "/",
            "/etc",
            "/tmp",
            "/var",
            "/usr",
            "/usr/lib",
            "/System",
            "/System/Library",
            "/System/Volumes",
            "/System/Volumes/Preboot",
            "/System/Volumes/Preboot/Cryptexes",
            "/System/Cryptexes",
            "/private",
            "/private/var",
            "/private/var/db",
            "/private/var/db/dyld",
            "/Users",
            "/Users/ci",
            "/Users/ci/work",
            "/Users/ci/work/src",
            "/Users/ci/work/out",
        ] {
            let expected = format!("(allow file-read-metadata (literal \"{dir}\"))");
            assert_eq!(
                rules.iter().filter(|l| **l == expected).count(),
                1,
                "{expected} must appear exactly once in:\n{profile}"
            );
        }
        let mut sorted = rules.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), rules.len(), "duplicate metadata rule");
    }

    #[test]
    fn metadata_dirs_order_is_stable() {
        let first = metadata_dirs(&["/a/b", "/a/c", "/a/b"]);
        assert_eq!(first, metadata_dirs(&["/a/b", "/a/c", "/a/b"]));
        assert_eq!(
            first,
            ["/", "/etc", "/tmp", "/var", "/a/b", "/a", "/a/c"].map(str::to_owned)
        );
    }

    #[test]
    fn no_read_rule_is_unfiltered() {
        for proxy_port in [None, Some(4242)] {
            let policy = SandboxPolicy::from_parts(
                EnforcementTier::ProcessToken,
                vec![PathBuf::from("/ws/src")],
                vec![PathBuf::from("/ws/out")],
                true,
                proxy_port.is_some(),
            )
            .with_tty(true);
            let profile = build_sbpl_profile(&policy, proxy_port).expect("build_sbpl_profile");
            for line in profile.lines().filter(|l| {
                l.starts_with("(allow file-read")
                    || l.starts_with("(allow file-map-executable")
                    || l.starts_with("(allow file-write")
            }) {
                assert!(
                    line.contains("(subpath \"") || line.contains("(literal \""),
                    "unfiltered file rule {line:?} in:\n{profile}"
                );
            }
            assert!(!profile.contains("(subpath \"/\")"));
        }
    }

    #[test]
    fn root_literal_and_cryptex_rules_are_present() {
        let profile = build_sbpl_profile(&sample_policy(), None).expect("build_sbpl_profile");
        for rule in [
            "(allow file-read* (literal \"/\"))\n",
            "(allow file-read* (subpath \"/System/Volumes/Preboot/Cryptexes\"))\n",
            "(allow file-read* (subpath \"/System/Cryptexes\"))\n",
            "(allow file-map-executable (subpath \"/System/Volumes/Preboot/Cryptexes\"))\n",
            "(allow file-map-executable (subpath \"/System/Cryptexes\"))\n",
            "(allow file-map-executable (subpath \"/usr/lib\"))\n",
            "(allow file-map-executable (subpath \"/System/Library\"))\n",
            "(allow file-map-executable (subpath \"/private/var/db/dyld\"))\n",
        ] {
            assert!(profile.contains(rule), "missing {rule:?} in:\n{profile}");
        }
    }

    #[test]
    fn granted_read_paths_may_map_executable_but_write_paths_may_not() {
        let profile = build_sbpl_profile(&sample_policy(), None).expect("build_sbpl_profile");
        assert!(profile.contains("(allow file-map-executable (subpath \"/Users/ci/work/src\"))\n"));
        assert!(!profile.contains("(allow file-map-executable (subpath \"/Users/ci/work/out\"))"));
    }

    #[test]
    fn hook_report_round_trips() {
        use hook_report::{Outcome, STAGE_APPLIED, STAGE_SANDBOX_INIT, STAGE_SETRLIMIT};
        let rec = hook_report::encode(STAGE_SETRLIMIT, 1, 8, 22, &[]);
        assert_eq!(rec.len(), hook_report::REPORT_LEN);
        assert_eq!(
            hook_report::decode(&rec),
            Some(Outcome::Setrlimit {
                index: 1,
                resource: 8,
                errno: 22
            })
        );
        let rec = hook_report::encode(STAGE_SANDBOX_INIT, 0, 0, 1, b"bad profile");
        assert_eq!(
            hook_report::decode(&rec),
            Some(Outcome::SandboxInit {
                errno: 1,
                text: "bad profile".into()
            })
        );
        let rec = hook_report::encode(STAGE_APPLIED, 0, 0, 0, &[]);
        assert_eq!(hook_report::decode(&rec), Some(Outcome::Applied));
    }

    #[test]
    fn hook_report_cuts_long_text_and_rejects_foreign_bytes() {
        let long = vec![b'x'; hook_report::TEXT_CAP + 50];
        let rec = hook_report::encode(hook_report::STAGE_SANDBOX_INIT, 0, 0, 1, &long);
        match hook_report::decode(&rec) {
            Some(hook_report::Outcome::SandboxInit { text, .. }) => {
                assert_eq!(text.len(), hook_report::TEXT_CAP);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(hook_report::decode(&[0u8; 3]), None);
        assert_eq!(hook_report::decode(&[0u8; hook_report::REPORT_LEN]), None);
    }

    #[test]
    fn describe_names_the_failed_step() {
        use hook_report::{Outcome, describe};
        let err = std::io::Error::from_raw_os_error(1);
        let msg = describe(
            Some(&Outcome::Setrlimit {
                index: 1,
                resource: 8,
                errno: 22,
            }),
            &err,
        );
        assert!(
            msg.starts_with("setrlimit(RLIMIT_NOFILE) failed: "),
            "{msg}"
        );
        let msg = describe(
            Some(&Outcome::SandboxInit {
                errno: 1,
                text: "syntax error".into(),
            }),
            &err,
        );
        assert_eq!(msg, "sandbox_init failed: syntax error");
        let msg = describe(Some(&Outcome::Applied), &err);
        assert!(
            msg.starts_with("the sandbox is active, but the program did not start"),
            "{msg}"
        );
        let msg = describe(None, &err);
        assert!(msg.contains("reported no step"), "{msg}");
    }

    /// CI helper: write the profile for a policy with no grants to the file in
    /// `AXP_DUMP_SBPL`, so `sandbox-exec` can run the exact text. Does nothing
    /// when the variable is unset.
    #[test]
    fn dump_sbpl_profile() {
        let Some(path) = std::env::var_os("AXP_DUMP_SBPL") else {
            return;
        };
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            false,
            false,
        );
        let profile = build_sbpl_profile(&policy, None).expect("build_sbpl_profile");
        std::fs::write(path, profile).expect("write profile dump");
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
