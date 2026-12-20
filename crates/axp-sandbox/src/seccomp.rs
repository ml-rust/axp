//! Linux seccomp-bpf syscall filtering. Builds seccomp filters and compiles
//! them to BPF programs in the PARENT (where allocation is safe), then installs
//! a `pre_exec` hook that calls `apply_filter` in the CHILD after fork / before
//! exec, confining only the child (never the daemon).
//!
//! # Policy
//! Default-ALLOW with targeted DENY rules: every syscall NOT matched is allowed
//! (`mismatch_action = Allow`), and matched syscalls return `-EPERM`
//! (`match_action = Errno(EPERM)`). `-EPERM` is a graceful, debuggable,
//! Docker-style denial (NOT `KillProcess`), so a program that probes e.g.
//! `io_uring` sees a clean error and can fall back instead of being killed.
//!
//! Baseline denied surfaces (all tiers under `KernelLsm`):
//! - Cross-process inspection & `io_uring`: `ptrace`, `process_vm_readv`,
//!   `process_vm_writev`, `pidfd_getfd`, `kcmp`, `io_uring_setup`,
//!   `io_uring_enter`, `io_uring_register`.
//! - Kernel modules, kexec, & system control: `init_module`, `finit_module`,
//!   `delete_module`, `kexec_load`, `kexec_file_load`, `reboot`, `swapon`,
//!   `swapoff`, `acct`, `sethostname`, `setdomainname`, `vhangup`, `syslog`,
//!   `quotactl`, `quotactl_fd`.
//! - Kernel attack surface, namespaces, keyring, & clock: `bpf`,
//!   `perf_event_open`, `userfaultfd`, `personality`, `lookup_dcookie`,
//!   `unshare`, `setns`, `add_key`, `request_key`, `keyctl`, `settimeofday`,
//!   `clock_settime`, `adjtimex`, `clock_adjtime`.
//! - Mount & file-handle Landlock bypasses: `mount`, `umount2`, `pivot_root`,
//!   `chroot`, `open_by_handle_at`, `name_to_handle_at`, `open_tree`,
//!   `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`.
//! - Legacy `x86_64` surface & x32 ABI guard: `modify_ldt`, `iopl`, `ioperm`,
//!   `uselib`, `create_module`, `query_module`, `get_kernel_syms`, plus a
//!   prepended BPF guard denying `nr >= 0x4000_0000` (x32 ABI) with `-EPERM`.
//!
//! Policy-gated rules:
//! - `!policy.egress_proxy`: allows `socket` only for `AF_UNIX` when Landlock
//!   ABI V9 (`AccessFs::ResolveUnix`) is available, and denies `socket`
//!   unconditionally on older kernels (preventing connections to host pathname
//!   Unix sockets); allows `socketpair` only for `AF_UNIX` (and on kernels
//!   without ABI V9 denies `SOCK_DGRAM` so a connectionless pair cannot
//!   `sendto`/`connect` a host pathname datagram socket). All other families
//!   fail with `-EPERM`.
//! - `policy.egress_proxy`: allows `socket` only for `AF_INET`, `AF_INET6`,
//!   `AF_NETLINK` with `NETLINK_ROUTE` (`arg 2 == 0`), and (when Landlock ABI V9
//!   is available) `AF_UNIX`; allows `socketpair` only for `AF_UNIX` (denying
//!   `SOCK_DGRAM` on kernels without ABI V9). All other families and netlink
//!   protocols fail with `-EPERM`.
//! - Every policy: denies `clone` when `arg 0` sets any `CLONE_NEW*`
//!   namespace flag, and installs a secondary filter on `clone3` returning
//!   `-ENOSYS` so glibc falls back to `clone`, whose flags seccomp can read.
//! - `!policy.allow_proc_spawn`: denies `clone` when `(arg 0 as u32 &
//!   CLONE_THREAD) == 0` (allowing threads while blocking process forks), and
//!   denies `fork`/`vfork` on `x86_64`.
//!
//! # Safety
//! The `pre_exec` closure runs post-fork, pre-exec in the child, so it must be
//! async-signal-safe. It performs ONLY the `apply_filter` syscalls (prctl +
//! seccomp) on BPF programs fully built before the fork, and it is
//! allocation-free on every path: it borrows the already-built `main_prog` and
//! `clone3_prog` (moved into the closure) and on error returns an
//! `io::Error` built from a bare `ErrorKind` (no formatted or boxed message).
//! It holds no locks and touches no shared state.
#[cfg(target_arch = "x86_64")]
use seccompiler::sock_filter;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};
use std::collections::BTreeMap;

use crate::{SandboxError, SandboxPolicy};

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
const MAX_BPF_INSNS: usize = 4096;

// Classic BPF instruction encoding constants from `<linux/bpf_common.h>`.
#[cfg(target_arch = "x86_64")]
const BPF_LD: u16 = 0x00;
#[cfg(target_arch = "x86_64")]
const BPF_W: u16 = 0x00;
#[cfg(target_arch = "x86_64")]
const BPF_ABS: u16 = 0x20;
#[cfg(target_arch = "x86_64")]
const BPF_JMP: u16 = 0x05;
#[cfg(target_arch = "x86_64")]
const BPF_JGE: u16 = 0x30;
#[cfg(target_arch = "x86_64")]
const BPF_K: u16 = 0x00;
#[cfg(target_arch = "x86_64")]
const BPF_RET: u16 = 0x06;

/// Baseline syscalls denied unconditionally (`-EPERM`) by the seccomp filter.
//  `libc::SYS_*` are `c_long` — `i64` on 64-bit targets (where the cast is a
//  no-op) but `i32` on 32-bit, where widening to the `BTreeMap<i64, _>` key type
//  is required. The cast is therefore portability, not redundancy.
#[allow(clippy::unnecessary_cast, deprecated)]
fn denied_syscalls() -> Vec<i64> {
    let mut syscalls = vec![
        // Cross-process memory inspection and io_uring bypass surface.
        libc::SYS_ptrace as i64,
        libc::SYS_process_vm_readv as i64,
        libc::SYS_process_vm_writev as i64,
        libc::SYS_io_uring_setup as i64,
        libc::SYS_io_uring_enter as i64,
        libc::SYS_io_uring_register as i64,
        // Cross-process fd access, kernel modules, kexec, and system control.
        libc::SYS_pidfd_getfd as i64,
        libc::SYS_kcmp as i64,
        libc::SYS_init_module as i64,
        libc::SYS_finit_module as i64,
        libc::SYS_delete_module as i64,
        libc::SYS_kexec_load as i64,
        libc::SYS_reboot as i64,
        libc::SYS_swapon as i64,
        libc::SYS_swapoff as i64,
        libc::SYS_acct as i64,
        libc::SYS_sethostname as i64,
        libc::SYS_setdomainname as i64,
        libc::SYS_vhangup as i64,
        libc::SYS_syslog as i64,
        libc::SYS_quotactl as i64,
        libc::SYS_quotactl_fd as i64,
        // Kernel attack surface, namespaces, keyring, and clock manipulation.
        libc::SYS_bpf as i64,
        libc::SYS_perf_event_open as i64,
        libc::SYS_userfaultfd as i64,
        libc::SYS_personality as i64,
        libc::SYS_lookup_dcookie as i64,
        libc::SYS_unshare as i64,
        libc::SYS_setns as i64,
        libc::SYS_add_key as i64,
        libc::SYS_request_key as i64,
        libc::SYS_keyctl as i64,
        libc::SYS_settimeofday as i64,
        libc::SYS_clock_settime as i64,
        libc::SYS_adjtimex as i64,
        libc::SYS_clock_adjtime as i64,
        // Mount and file-handle Landlock bypasses.
        libc::SYS_mount as i64,
        libc::SYS_umount2 as i64,
        libc::SYS_pivot_root as i64,
        libc::SYS_chroot as i64,
        libc::SYS_open_by_handle_at as i64,
        libc::SYS_name_to_handle_at as i64,
        libc::SYS_open_tree as i64,
        libc::SYS_move_mount as i64,
        libc::SYS_fsopen as i64,
        libc::SYS_fsconfig as i64,
        libc::SYS_fsmount as i64,
        libc::SYS_fspick as i64,
        libc::SYS_mount_setattr as i64,
    ];

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    syscalls.push(libc::SYS_kexec_file_load as i64);

    #[cfg(target_arch = "x86_64")]
    syscalls.extend([
        libc::SYS_modify_ldt as i64,
        libc::SYS_iopl as i64,
        libc::SYS_ioperm as i64,
        libc::SYS_uselib as i64,
        // Linux x86_64 ABI numbers for legacy 2.4 module syscalls removed in libc 0.2.191.
        174_i64, // __NR_create_module
        178_i64, // __NR_query_module
        177_i64, // __NR_get_kernel_syms
    ]);

    syscalls
}

/// Prepend a 3-instruction `x86_64` x32 ABI syscall guard (`nr >= 0x4000_0000`
/// returns `-EPERM`) at index `0` of `prog`.
#[cfg(target_arch = "x86_64")]
#[allow(clippy::identity_op)]
fn prepend_x32_guard(prog: &mut BpfProgram) -> Result<(), SandboxError> {
    let guard = [
        sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA),
        },
    ];
    if prog.len().saturating_add(guard.len()) >= MAX_BPF_INSNS {
        return Err(SandboxError::Apply {
            reason: format!(
                "seccomp BPF program too large for x32 guard: {} + {} >= {MAX_BPF_INSNS}",
                prog.len(),
                guard.len()
            ),
        });
    }
    prog.splice(0..0, guard);
    Ok(())
}

/// `clone` flags that create a namespace. `CLONE_NEWTIME` is absent: `clone`
/// cannot set it (its bit is part of the exit-signal byte), only `clone3` and
/// `unshare` can, and both are denied.
const NAMESPACE_CLONE_FLAGS: [libc::c_int; 7] = [
    libc::CLONE_NEWNS,
    libc::CLONE_NEWCGROUP,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
];

/// Build OR-bound `clone` rules, one per namespace flag, each matching when
/// that bit is set in `arg 0`.
fn build_namespace_clone_rules() -> Result<Vec<SeccompRule>, SandboxError> {
    let mut rules = Vec::with_capacity(NAMESPACE_CLONE_FLAGS.len());
    for flag in NAMESPACE_CLONE_FLAGS {
        let bit = u64::from(flag as u32);
        let cond =
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::MaskedEq(bit), bit)
                .map_err(|e| SandboxError::Apply {
                    reason: format!("seccomp clone namespace condition failed: {e}"),
                })?;
        let rule = SeccompRule::new(vec![cond]).map_err(|e| SandboxError::Apply {
            reason: format!("seccomp clone namespace rule failed: {e}"),
        })?;
        rules.push(rule);
    }
    Ok(rules)
}

/// `NETLINK_ROUTE` protocol number from `<linux/netlink.h>`.
const NETLINK_ROUTE: libc::c_int = 0;

/// Bitmask for the base socket type in `socket(2)` / `socketpair(2)` `arg 1`
/// (`SOCK_TYPE_MASK` in `<linux/net.h>`), stripping `SOCK_NONBLOCK`/`SOCK_CLOEXEC`.
const SOCK_TYPE_MASK: u64 = 0xf;

/// Build an allowlist deny rule matching `arg 0 (Dword) != AF_UNIX`.
///
/// Used for `socket(2)` on no-network trees when Landlock ABI V9
/// (`AccessFs::ResolveUnix`) is active, and as the base rule for `socketpair(2)`.
fn build_af_unix_only_rules(syscall_label: &str) -> Result<Vec<SeccompRule>, SandboxError> {
    let cond = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Ne,
        libc::AF_UNIX as u64,
    )
    .map_err(|e| SandboxError::Apply {
        reason: format!("seccomp {syscall_label} AF_UNIX condition failed: {e}"),
    })?;
    let rule = SeccompRule::new(vec![cond]).map_err(|e| SandboxError::Apply {
        reason: format!("seccomp {syscall_label} AF_UNIX rule failed: {e}"),
    })?;
    Ok(vec![rule])
}

/// Build `socketpair(2)` allowlist deny rules.
///
/// Always denies any family other than `AF_UNIX`. When `allow_unix_dgram` is
/// `false` (kernel lacks Landlock ABI V9 `AccessFs::ResolveUnix`), also denies
/// `SOCK_DGRAM` (masked against `SOCK_TYPE_MASK` so `SOCK_CLOEXEC`/`SOCK_NONBLOCK`
/// cannot bypass it): on Linux, a `SOCK_DGRAM` `AF_UNIX` pair is connectionless
/// and could `sendto(2)`/`connect(2)` a host pathname datagram socket (such as
/// `/dev/log` or `/run/systemd/journal/socket`), whereas `SOCK_STREAM` and
/// `SOCK_SEQPACKET` pairs remain permanently connected to each other.
fn build_socketpair_rules(allow_unix_dgram: bool) -> Result<Vec<SeccompRule>, SandboxError> {
    let mut rules = build_af_unix_only_rules("socketpair")?;
    if !allow_unix_dgram {
        let dgram_cond = SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
            libc::SOCK_DGRAM as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp socketpair SOCK_DGRAM condition failed: {e}"),
        })?;
        let dgram_rule = SeccompRule::new(vec![dgram_cond]).map_err(|e| SandboxError::Apply {
            reason: format!("seccomp socketpair SOCK_DGRAM rule failed: {e}"),
        })?;
        rules.push(dgram_rule);
    }
    Ok(rules)
}

/// Build `socket(2)` allowlist deny rules for no-network trees
/// (`egress_proxy = false`).
///
/// - When `allow_unix` is `false` (kernel lacks Landlock ABI V9
///   `AccessFs::ResolveUnix`), returns an empty rule list so `socket(2)` is
///   denied unconditionally with `-EPERM`, closing host pathname Unix socket
///   access (`socketpair(AF_UNIX)` remains allowed for anonymous local IPC).
/// - When `allow_unix` is `true` (Landlock ABI V9+ enforces `ResolveUnix`),
///   allows ONLY `AF_UNIX` and denies every other address family with `-EPERM`.
fn build_no_network_socket_rules(allow_unix: bool) -> Result<Vec<SeccompRule>, SandboxError> {
    if allow_unix {
        build_af_unix_only_rules("socket")
    } else {
        Ok(vec![])
    }
}

/// Build `socket(2)` allowlist deny rules for proxied trees (`egress_proxy = true`).
///
/// Matches (returning `-EPERM`) when:
/// - `arg 0` is none of `AF_INET`, `AF_INET6`, `AF_NETLINK`, or (when
///   `allow_unix` is true) `AF_UNIX`; OR
/// - `arg 0 == AF_NETLINK` and `arg 2 != NETLINK_ROUTE`.
fn build_proxied_socket_rules(allow_unix: bool) -> Result<Vec<SeccompRule>, SandboxError> {
    let mut non_allowed_family = vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp AF_INET condition failed: {e}"),
        })?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET6 as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp AF_INET6 condition failed: {e}"),
        })?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_NETLINK as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp AF_NETLINK condition failed: {e}"),
        })?,
    ];
    if allow_unix {
        non_allowed_family.push(
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                libc::AF_UNIX as u64,
            )
            .map_err(|e| SandboxError::Apply {
                reason: format!("seccomp AF_UNIX condition failed: {e}"),
            })?,
        );
    }
    let family_rule = SeccompRule::new(non_allowed_family).map_err(|e| SandboxError::Apply {
        reason: format!("seccomp proxied socket family rule failed: {e}"),
    })?;

    let non_route_netlink = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_NETLINK as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp netlink family condition failed: {e}"),
        })?,
        SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            NETLINK_ROUTE as u64,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp netlink protocol condition failed: {e}"),
        })?,
    ])
    .map_err(|e| SandboxError::Apply {
        reason: format!("seccomp proxied netlink rule failed: {e}"),
    })?;

    Ok(vec![family_rule, non_route_netlink])
}

/// Build the primary `-EPERM` filter and the secondary `-ENOSYS` `clone3`
/// fallback filter for `policy` in the parent process.
#[allow(clippy::unnecessary_cast)]
fn build_filters(policy: &SandboxPolicy) -> Result<(BpfProgram, BpfProgram), SandboxError> {
    // Resolve the target architecture in the parent. Failure means seccompiler
    // does not know this host's arch — fail loudly.
    let target_arch: TargetArch =
        std::env::consts::ARCH
            .try_into()
            .map_err(|e| SandboxError::Apply {
                reason: format!(
                    "seccomp unsupported target arch {}: {e:?}",
                    std::env::consts::ARCH
                ),
            })?;

    // Each baseline denied syscall is an empty-rule entry: it matches
    // unconditionally and therefore receives `match_action` (Errno EPERM).
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in denied_syscalls() {
        rules.insert(syscall, vec![]);
    }

    let allow_unix = crate::linux::landlock_abi_v9_available();
    if policy.egress_proxy {
        rules.insert(
            libc::SYS_socket as i64,
            build_proxied_socket_rules(allow_unix)?,
        );
    } else {
        rules.insert(
            libc::SYS_socket as i64,
            build_no_network_socket_rules(allow_unix)?,
        );
    }
    rules.insert(
        libc::SYS_socketpair as i64,
        build_socketpair_rules(allow_unix)?,
    );

    // `unshare` and `setns` are baseline-denied, so `clone` must not create
    // namespaces either. These rules apply on every policy.
    let mut clone_rules = build_namespace_clone_rules()?;

    if !policy.allow_proc_spawn {
        // Allow thread creation (`CLONE_THREAD` set) while blocking process forks.
        let clone_cond = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
            0,
        )
        .map_err(|e| SandboxError::Apply {
            reason: format!("seccomp clone condition failed: {e}"),
        })?;
        let clone_rule = SeccompRule::new(vec![clone_cond]).map_err(|e| SandboxError::Apply {
            reason: format!("seccomp clone rule failed: {e}"),
        })?;
        clone_rules.push(clone_rule);

        #[cfg(target_arch = "x86_64")]
        {
            rules.insert(libc::SYS_fork as i64, vec![]);
            rules.insert(libc::SYS_vfork as i64, vec![]);
        }
    }

    rules.insert(libc::SYS_clone as i64, clone_rules);

    // mismatch_action (not matched) = Allow; match_action (matched) = -EPERM.
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|e| SandboxError::Apply {
        reason: format!("seccomp filter build failed: {e}"),
    })?;

    // Compile to a BPF program in the parent (allocation happens here).
    let mut main_prog: BpfProgram = filter.try_into().map_err(|e| SandboxError::Apply {
        reason: format!("seccomp BPF compile failed: {e}"),
    })?;

    #[cfg(target_arch = "x86_64")]
    prepend_x32_guard(&mut main_prog)?;

    let clone3_prog = build_clone3_enosys_prog(target_arch)?;

    Ok((main_prog, clone3_prog))
}

/// Build the secondary `-ENOSYS` `clone3` fallback filter so glibc falls back
/// to `clone`, whose flags sit in register `arg 0` where seccomp can read them.
#[allow(clippy::unnecessary_cast)]
fn build_clone3_enosys_prog(target_arch: TargetArch) -> Result<BpfProgram, SandboxError> {
    let mut clone3_rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    clone3_rules.insert(libc::SYS_clone3 as i64, vec![]);
    let clone3_filter = SeccompFilter::new(
        clone3_rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        target_arch,
    )
    .map_err(|e| SandboxError::Apply {
        reason: format!("seccomp clone3 filter build failed: {e}"),
    })?;
    clone3_filter.try_into().map_err(|e| SandboxError::Apply {
        reason: format!("seccomp clone3 BPF compile failed: {e}"),
    })
}

/// Pre-compiled seccomp-bpf filters for environment tree (§8.2) confinement.
pub struct EnvTreeSeccompFilter {
    main_prog: BpfProgram,
    clone3_prog: BpfProgram,
}

impl EnvTreeSeccompFilter {
    /// Install the seccomp filters on the calling thread.
    ///
    /// Async-signal-safe: performs zero heap allocations and is safe to call
    /// after `clone`/`fork` before `exec`.
    pub fn apply(&self) -> std::io::Result<()> {
        if apply_filter(&self.main_prog).is_err() {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        if apply_filter(&self.clone3_prog).is_err() {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        Ok(())
    }
}

/// Build the §8.2 environment tree seccomp-bpf filter in the parent process.
#[allow(clippy::unnecessary_cast)]
pub fn build_env_tree_seccomp(allow_unix: bool) -> Result<EnvTreeSeccompFilter, SandboxError> {
    let target_arch: TargetArch =
        std::env::consts::ARCH
            .try_into()
            .map_err(|e| SandboxError::Apply {
                reason: format!(
                    "seccomp unsupported target arch {}: {e:?}",
                    std::env::consts::ARCH
                ),
            })?;

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in denied_syscalls() {
        rules.insert(syscall, vec![]);
    }

    rules.insert(
        libc::SYS_socket as i64,
        build_proxied_socket_rules(allow_unix)?,
    );
    if allow_unix {
        rules.insert(libc::SYS_socketpair as i64, build_socketpair_rules(true)?);
    } else {
        rules.insert(libc::SYS_socketpair as i64, vec![]);
    }

    rules.insert(libc::SYS_clone as i64, build_namespace_clone_rules()?);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|e| SandboxError::Apply {
        reason: format!("seccomp env tree filter build failed: {e}"),
    })?;

    let mut main_prog: BpfProgram = filter.try_into().map_err(|e| SandboxError::Apply {
        reason: format!("seccomp env tree BPF compile failed: {e}"),
    })?;

    #[cfg(target_arch = "x86_64")]
    prepend_x32_guard(&mut main_prog)?;

    let clone3_prog = build_clone3_enosys_prog(target_arch)?;

    Ok(EnvTreeSeccompFilter {
        main_prog,
        clone3_prog,
    })
}

/// Build seccomp-bpf filters enforcing the baseline denylist and `policy`'s
/// network/process-spawn flags, then install them via a `pre_exec` hook.
///
/// Filters are compiled to [`BpfProgram`]s in the parent (where allocation is
/// safe); only `apply_filter` runs in the child. Returns [`SandboxError::Apply`]
/// if a filter cannot be built/compiled or the target arch is unknown.
pub(crate) fn apply(
    policy: &SandboxPolicy,
    cmd: &mut tokio::process::Command,
) -> Result<(), SandboxError> {
    let (main_prog, clone3_prog) = build_filters(policy)?;

    // SAFETY: the closure only calls `apply_filter` (prctl + seccomp) on BPF
    // programs built in the parent before fork; it borrows the pre-compiled
    // `main_prog` and `clone3_prog` (moved into the closure), holds no locks,
    // touches no shared state, and allocates nothing on any path — the error
    // arm returns an `io::Error` from a bare `ErrorKind` (no formatted
    // message), so it stays async-signal-safe even when `apply_filter` fails.
    unsafe {
        cmd.pre_exec(move || {
            if apply_filter(&main_prog).is_err() || apply_filter(&clone3_prog).is_err() {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnforcementTier;

    /// On this Linux host the filters must build and the `pre_exec` hook must
    /// install without error across every `(allow_proc_spawn, egress_proxy)` pair.
    #[test]
    fn apply_installs_filter_all_policy_combinations() {
        for allow_proc_spawn in [false, true] {
            for egress_proxy in [false, true] {
                let policy = SandboxPolicy::from_parts(
                    EnforcementTier::KernelLsm,
                    Vec::new(),
                    Vec::new(),
                    allow_proc_spawn,
                    egress_proxy,
                );
                let (main_prog, clone3_prog) =
                    build_filters(&policy).expect("filter build should succeed");
                assert!(!main_prog.is_empty(), "main BPF program must not be empty");
                assert!(
                    !clone3_prog.is_empty(),
                    "clone3 fallback filter must exist on every policy"
                );

                let mut cmd = tokio::process::Command::new("true");
                assert!(
                    apply(&policy, &mut cmd).is_ok(),
                    "seccomp filter build + hook install should succeed for \
                     allow_proc_spawn={allow_proc_spawn}, egress_proxy={egress_proxy}"
                );
            }
        }
    }

    #[test]
    fn socket_rules_build_for_both_unix_modes() {
        let with_unix = build_proxied_socket_rules(true).expect("proxied with AF_UNIX");
        assert_eq!(with_unix.len(), 2);
        let without_unix = build_proxied_socket_rules(false).expect("proxied without AF_UNIX");
        assert_eq!(without_unix.len(), 2);

        let no_net_with_unix = build_no_network_socket_rules(true).expect("no-net with AF_UNIX");
        assert_eq!(no_net_with_unix.len(), 1);
        let no_net_without_unix =
            build_no_network_socket_rules(false).expect("no-net without AF_UNIX");
        assert!(
            no_net_without_unix.is_empty(),
            "no-net without ABI V9 must deny socket(2) unconditionally"
        );

        let pair_with_dgram = build_socketpair_rules(true).expect("socketpair with dgram");
        assert_eq!(pair_with_dgram.len(), 1);
        let pair_without_dgram = build_socketpair_rules(false).expect("socketpair without dgram");
        assert_eq!(pair_without_dgram.len(), 2);
    }

    /// The baseline deny set has no duplicate syscalls and matches the expected count.
    #[test]
    fn denied_set_has_unique_syscalls() {
        let mut denied = denied_syscalls();
        #[cfg(target_arch = "x86_64")]
        assert_eq!(denied.len(), 57);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(denied.len(), 50);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        assert_eq!(denied.len(), 49);

        denied.sort_unstable();
        for pair in denied.windows(2) {
            assert_ne!(pair[0], pair[1], "duplicate syscall in deny set");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_guard_is_prepended_to_main_program() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::KernelLsm,
            Vec::new(),
            Vec::new(),
            true,
            true,
        );
        let (main_prog, _) = build_filters(&policy).expect("build_filters");
        assert!(main_prog.len() > 3, "main_prog must contain guard + filter");

        assert_eq!(main_prog[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(main_prog[0].jt, 0);
        assert_eq!(main_prog[0].jf, 0);
        assert_eq!(main_prog[0].k, 0);

        assert_eq!(main_prog[1].code, BPF_JMP | BPF_JGE | BPF_K);
        assert_eq!(main_prog[1].jt, 0);
        assert_eq!(main_prog[1].jf, 1);
        assert_eq!(main_prog[1].k, X32_SYSCALL_BIT);

        assert_eq!(main_prog[2].code, BPF_RET | BPF_K);
        assert_eq!(main_prog[2].jt, 0);
        assert_eq!(main_prog[2].jf, 0);
        assert_eq!(
            main_prog[2].k,
            libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA)
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn prepend_x32_guard_rejects_oversized_program() {
        let mut prog: BpfProgram = (0..(MAX_BPF_INSNS - 3))
            .map(|_| sock_filter {
                code: 0,
                jt: 0,
                jf: 0,
                k: 0,
            })
            .collect();
        let err = prepend_x32_guard(&mut prog).expect_err("oversized program must fail");
        assert!(matches!(err, SandboxError::Apply { .. }));
    }
}
