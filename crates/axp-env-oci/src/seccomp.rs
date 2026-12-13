//! Container seccomp profile generator for rootless Podman (RFC 0006 §8.2).
//!
//! Builds an OCI Runtime Spec `LinuxSeccomp` JSON profile matching Podman's
//! default syscall allowlist plus three hardening rules:
//! 1. `socket(AF_VSOCK, ...)` returns `EPERM` (`1`).
//! 2. `clone` and `unshare` with `CLONE_NEWUSER` (`0x1000_0000`) return `EPERM` (`1`).
//! 3. `clone3` returns `ENOSYS` (`38`) so libc falls back to `clone` where flags
//!    can be inspected by seccomp.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Linux `AF_VSOCK` address family constant (`40`).
pub const AF_VSOCK: u64 = 40;
/// Linux `CLONE_NEWUSER` flag constant (`0x1000_0000`).
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// Linux `EPERM` errno value (`1`).
pub const ERRNO_EPERM: u32 = 1;
/// Linux `ENOSYS` errno value (`38`).
pub const ERRNO_ENOSYS: u32 = 38;

/// OCI Runtime Spec seccomp profile document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompProfile {
    pub default_action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_errno_ret: Option<u32>,
    pub architectures: Vec<String>,
    pub syscalls: Vec<SeccompSyscallRule>,
}

/// Single syscall match rule in an OCI seccomp profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompSyscallRule {
    pub names: Vec<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno_ret: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<SeccompArg>,
}

/// Argument predicate inside [`SeccompSyscallRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompArg {
    pub index: u32,
    pub value: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_two: Option<u64>,
    pub op: String,
}

/// Standard Podman default allowlist syscalls plus agent/tree isolation primitives
/// (`mount`, `umount2`, `seccomp`, `close_range`, `landlock_*`), excluding
/// `socket`, `clone`, `unshare`, and `clone3` which carry targeted rules.
const DEFAULT_ALLOWLIST: &[&str] = &[
    "accept",
    "accept4",
    "access",
    "alarm",
    "arch_prctl",
    "bind",
    "brk",
    "capget",
    "capset",
    "chdir",
    "chmod",
    "chown",
    "chown32",
    "clock_getres",
    "clock_getres_time64",
    "clock_gettime",
    "clock_gettime64",
    "clock_nanosleep",
    "clock_nanosleep_time64",
    "close",
    "close_range",
    "connect",
    "copy_file_range",
    "creat",
    "dup",
    "dup2",
    "dup3",
    "epoll_create",
    "epoll_create1",
    "epoll_ctl",
    "epoll_ctl_old",
    "epoll_pwait",
    "epoll_pwait2",
    "epoll_wait",
    "epoll_wait_old",
    "eventfd",
    "eventfd2",
    "execve",
    "execveat",
    "exit",
    "exit_group",
    "faccessat",
    "faccessat2",
    "fadvise64",
    "fadvise64_64",
    "fallocate",
    "fanotify_mark",
    "fchdir",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "fchown",
    "fchown32",
    "fchownat",
    "fcntl",
    "fcntl64",
    "fdatasync",
    "fgetxattr",
    "flistxattr",
    "flock",
    "fork",
    "fremovexattr",
    "fsetxattr",
    "fstat",
    "fstat64",
    "fstatat64",
    "fstatfs",
    "fstatfs64",
    "fsync",
    "ftruncate",
    "ftruncate64",
    "futex",
    "futex_time64",
    "futex_waitv",
    "futimesat",
    "get_robust_list",
    "get_thread_area",
    "getcpu",
    "getcwd",
    "getdents",
    "getdents64",
    "getegid",
    "getegid32",
    "geteuid",
    "geteuid32",
    "getgid",
    "getgid32",
    "getgroups",
    "getgroups32",
    "getitimer",
    "getpeername",
    "getpgid",
    "getpgrp",
    "getpid",
    "getppid",
    "getpriority",
    "getrandom",
    "getresgid",
    "getresgid32",
    "getresuid",
    "getresuid32",
    "getrlimit",
    "getrusage",
    "getsid",
    "getsockname",
    "getsockopt",
    "gettid",
    "gettimeofday",
    "getuid",
    "getuid32",
    "getxattr",
    "inotify_add_watch",
    "inotify_init",
    "inotify_init1",
    "inotify_rm_watch",
    "io_cancel",
    "io_destroy",
    "io_getevents",
    "io_pgetevents",
    "io_pgetevents_time64",
    "io_setup",
    "io_submit",
    "ioctl",
    "ioprio_get",
    "ioprio_set",
    "ipc",
    "kill",
    "landlock_add_rule",
    "landlock_create_ruleset",
    "landlock_restrict_self",
    "lchown",
    "lchown32",
    "lgetxattr",
    "link",
    "linkat",
    "listen",
    "listxattr",
    "llistxattr",
    "lremovexattr",
    "lseek",
    "lsetxattr",
    "lstat",
    "lstat64",
    "madvise",
    "membarrier",
    "memfd_create",
    "mincore",
    "mkdir",
    "mkdirat",
    "mknod",
    "mknodat",
    "mlock",
    "mlock2",
    "mlockall",
    "mmap",
    "mmap2",
    "mount",
    "mprotect",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedreceive_time64",
    "mq_timedsend",
    "mq_timedsend_time64",
    "mq_unlink",
    "mremap",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "msync",
    "munlock",
    "munlockall",
    "munmap",
    "nanosleep",
    "newfstatat",
    "open",
    "openat",
    "openat2",
    "pause",
    "pidfd_open",
    "pidfd_send_signal",
    "pipe",
    "pipe2",
    "poll",
    "ppoll",
    "ppoll_time64",
    "prctl",
    "pread64",
    "preadv",
    "preadv2",
    "prlimit64",
    "pselect6",
    "pselect6_time64",
    "pwrite64",
    "pwritev",
    "pwritev2",
    "read",
    "readahead",
    "readlink",
    "readlinkat",
    "readv",
    "recv",
    "recvfrom",
    "recvmmsg",
    "recvmmsg_time64",
    "recvmsg",
    "remap_file_pages",
    "removexattr",
    "rename",
    "renameat",
    "renameat2",
    "restart_syscall",
    "rmdir",
    "rseq",
    "rt_sigaction",
    "rt_sigpending",
    "rt_sigprocmask",
    "rt_sigqueueinfo",
    "rt_sigreturn",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "rt_sigtimedwait_time64",
    "rt_tgsigqueueinfo",
    "sched_get_priority_max",
    "sched_get_priority_min",
    "sched_getaffinity",
    "sched_getattr",
    "sched_getparam",
    "sched_getscheduler",
    "sched_rr_get_interval",
    "sched_rr_get_interval_time64",
    "sched_setaffinity",
    "sched_setattr",
    "sched_setparam",
    "sched_setscheduler",
    "sched_yield",
    "seccomp",
    "select",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "semtimedop_time64",
    "send",
    "sendfile",
    "sendfile64",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "set_robust_list",
    "set_thread_area",
    "set_tid_address",
    "setfsgid",
    "setfsgid32",
    "setfsuid",
    "setfsuid32",
    "setgid",
    "setgid32",
    "setgroups",
    "setgroups32",
    "setitimer",
    "setpgid",
    "setpriority",
    "setregid",
    "setregid32",
    "setresgid",
    "setresgid32",
    "setresuid",
    "setresuid32",
    "setreuid",
    "setreuid32",
    "setrlimit",
    "setsid",
    "setsockopt",
    "setuid",
    "setuid32",
    "setxattr",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "shutdown",
    "sigaltstack",
    "signalfd",
    "signalfd4",
    "sigprocmask",
    "sigreturn",
    "socketpair",
    "splice",
    "stat",
    "stat64",
    "statfs",
    "statfs64",
    "statx",
    "symlink",
    "symlinkat",
    "sync",
    "sync_file_range",
    "syncfs",
    "sysinfo",
    "tee",
    "tgkill",
    "time",
    "timer_create",
    "timer_delete",
    "timer_getoverrun",
    "timer_gettime",
    "timer_gettime64",
    "timer_settime",
    "timer_settime64",
    "timerfd_create",
    "timerfd_gettime",
    "timerfd_gettime64",
    "timerfd_settime",
    "timerfd_settime64",
    "times",
    "tkill",
    "truncate",
    "truncate64",
    "ugetrlimit",
    "umask",
    "umount",
    "umount2",
    "uname",
    "unlink",
    "unlinkat",
    "utime",
    "utimensat",
    "utimensat_time64",
    "utimes",
    "vfork",
    "vmsplice",
    "wait4",
    "waitid",
    "waitpid",
    "write",
    "writev",
];

/// Build the container seccomp profile structure.
pub fn build_container_seccomp_profile() -> SeccompProfile {
    let syscalls = vec![
        SeccompSyscallRule {
            names: DEFAULT_ALLOWLIST.iter().map(|s| (*s).to_owned()).collect(),
            action: "SCMP_ACT_ALLOW".to_owned(),
            errno_ret: None,
            args: Vec::new(),
        },
        // Allow socket() for all address families other than AF_VSOCK.
        SeccompSyscallRule {
            names: vec!["socket".to_owned()],
            action: "SCMP_ACT_ALLOW".to_owned(),
            errno_ret: None,
            args: vec![SeccompArg {
                index: 0,
                value: AF_VSOCK,
                value_two: None,
                op: "SCMP_CMP_NE".to_owned(),
            }],
        },
        // Deny socket(AF_VSOCK, ...) with EPERM.
        SeccompSyscallRule {
            names: vec!["socket".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno_ret: Some(ERRNO_EPERM),
            args: vec![SeccompArg {
                index: 0,
                value: AF_VSOCK,
                value_two: None,
                op: "SCMP_CMP_EQ".to_owned(),
            }],
        },
        // Allow clone/unshare when CLONE_NEWUSER is not set in flags (arg 0).
        SeccompSyscallRule {
            names: vec!["clone".to_owned(), "unshare".to_owned()],
            action: "SCMP_ACT_ALLOW".to_owned(),
            errno_ret: None,
            args: vec![SeccompArg {
                index: 0,
                value: CLONE_NEWUSER,
                value_two: Some(0),
                op: "SCMP_CMP_MASKED_EQ".to_owned(),
            }],
        },
        // Deny clone/unshare with CLONE_NEWUSER -> EPERM.
        SeccompSyscallRule {
            names: vec!["clone".to_owned(), "unshare".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno_ret: Some(ERRNO_EPERM),
            args: vec![SeccompArg {
                index: 0,
                value: CLONE_NEWUSER,
                value_two: Some(CLONE_NEWUSER),
                op: "SCMP_CMP_MASKED_EQ".to_owned(),
            }],
        },
        // Return ENOSYS for clone3 so libc falls back to clone(2).
        SeccompSyscallRule {
            names: vec!["clone3".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno_ret: Some(ERRNO_ENOSYS),
            args: Vec::new(),
        },
    ];

    SeccompProfile {
        default_action: "SCMP_ACT_ERRNO".to_owned(),
        default_errno_ret: Some(ERRNO_EPERM),
        architectures: host_seccomp_architectures(),
        syscalls,
    }
}

fn host_seccomp_architectures() -> Vec<String> {
    #[cfg(target_arch = "x86_64")]
    {
        vec![
            "SCMP_ARCH_X86_64".to_owned(),
            "SCMP_ARCH_X86".to_owned(),
            "SCMP_ARCH_X32".to_owned(),
        ]
    }
    #[cfg(target_arch = "aarch64")]
    {
        vec!["SCMP_ARCH_AARCH64".to_owned(), "SCMP_ARCH_ARM".to_owned()]
    }
    #[cfg(target_arch = "riscv64")]
    {
        vec!["SCMP_ARCH_RISCV64".to_owned()]
    }
    #[cfg(target_arch = "s390x")]
    {
        vec!["SCMP_ARCH_S390X".to_owned(), "SCMP_ARCH_S390".to_owned()]
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        vec!["SCMP_ARCH_PPC64LE".to_owned()]
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "s390x",
        all(target_arch = "powerpc64", target_endian = "little"),
    )))]
    {
        Vec::new()
    }
}

/// Serialize the container seccomp profile to formatted JSON.
pub fn container_seccomp_profile_json() -> Result<String, serde_json::Error> {
    let profile = build_container_seccomp_profile();
    serde_json::to_string_pretty(&profile)
}

/// Write the container seccomp profile JSON to `path`.
pub fn write_seccomp_profile(path: &Path) -> io::Result<()> {
    let json = container_seccomp_profile_json()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    std::fs::write(path, json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_seccomp_json_parses_and_contains_required_rules() {
        let json = container_seccomp_profile_json().expect("serialize seccomp json");
        let parsed: SeccompProfile = serde_json::from_str(&json).expect("parse seccomp json");

        assert_eq!(parsed.default_action, "SCMP_ACT_ERRNO");
        assert_eq!(parsed.default_errno_ret, Some(ERRNO_EPERM));

        // 1. socket(AF_VSOCK) -> EPERM (and non-AF_VSOCK allowed).
        let vsock_deny = parsed
            .syscalls
            .iter()
            .find(|r| {
                r.names.iter().any(|n| n == "socket")
                    && r.action == "SCMP_ACT_ERRNO"
                    && r.errno_ret == Some(ERRNO_EPERM)
                    && r.args
                        .iter()
                        .any(|a| a.index == 0 && a.value == AF_VSOCK && a.op == "SCMP_CMP_EQ")
            })
            .expect("missing socket(AF_VSOCK) EPERM rule");
        assert_eq!(vsock_deny.names, vec!["socket"]);

        let socket_allow = parsed
            .syscalls
            .iter()
            .find(|r| {
                r.names.iter().any(|n| n == "socket")
                    && r.action == "SCMP_ACT_ALLOW"
                    && r.args
                        .iter()
                        .any(|a| a.index == 0 && a.value == AF_VSOCK && a.op == "SCMP_CMP_NE")
            })
            .expect("missing socket(!AF_VSOCK) allow rule");
        assert_eq!(socket_allow.names, vec!["socket"]);

        // 2. clone & unshare with CLONE_NEWUSER -> EPERM.
        let newuser_deny = parsed
            .syscalls
            .iter()
            .find(|r| {
                r.names.iter().any(|n| n == "clone")
                    && r.names.iter().any(|n| n == "unshare")
                    && r.action == "SCMP_ACT_ERRNO"
                    && r.errno_ret == Some(ERRNO_EPERM)
                    && r.args.iter().any(|a| {
                        a.index == 0
                            && a.value == CLONE_NEWUSER
                            && a.value_two == Some(CLONE_NEWUSER)
                            && a.op == "SCMP_CMP_MASKED_EQ"
                    })
            })
            .expect("missing clone/unshare CLONE_NEWUSER EPERM rule");
        assert!(newuser_deny.names.contains(&"clone".to_owned()));
        assert!(newuser_deny.names.contains(&"unshare".to_owned()));

        // 3. clone3 -> ENOSYS.
        let clone3_deny = parsed
            .syscalls
            .iter()
            .find(|r| {
                r.names.iter().any(|n| n == "clone3")
                    && r.action == "SCMP_ACT_ERRNO"
                    && r.errno_ret == Some(ERRNO_ENOSYS)
            })
            .expect("missing clone3 ENOSYS rule");
        assert!(clone3_deny.args.is_empty());

        // Agent and tree primitives present in default allowlist.
        let allow_rule = parsed
            .syscalls
            .iter()
            .find(|r| r.action == "SCMP_ACT_ALLOW" && r.args.is_empty())
            .expect("missing default allowlist");
        for needed in [
            "mount",
            "umount2",
            "seccomp",
            "close_range",
            "landlock_create_ruleset",
            "landlock_add_rule",
            "landlock_restrict_self",
        ] {
            assert!(
                allow_rule.names.iter().any(|n| n == needed),
                "missing required syscall {needed} in allowlist"
            );
        }
        assert!(!allow_rule.names.iter().any(|n| n == "clone3"));
        assert!(!allow_rule.names.iter().any(|n| n == "socket"));
        assert!(!allow_rule.names.iter().any(|n| n == "clone"));
        assert!(!allow_rule.names.iter().any(|n| n == "unshare"));
    }

    #[test]
    fn write_seccomp_profile_writes_valid_json_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("seccomp.json");
        write_seccomp_profile(&path).expect("write seccomp");
        let contents = std::fs::read_to_string(&path).expect("read seccomp");
        let parsed: serde_json::Value = serde_json::from_str(&contents).expect("valid json");
        assert_eq!(parsed["defaultAction"], "SCMP_ACT_ERRNO");
    }
}
