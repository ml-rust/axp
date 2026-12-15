//! AXP sandbox backends across host platforms.
//!
//! - Linux (`KernelLsm`): enforces [`SandboxPolicy`] via Landlock confinement,
//!   resource limits, and a seccomp-bpf filter on the child process.
//! - macOS (`ProcessToken`): enforces [`SandboxPolicy`] via Seatbelt
//!   (`sandbox_init`) and resource limits on the child process; [`build_sbpl_profile`]
//!   is exposed on all platforms for testing and inspection.
//! - Windows (`ProcessToken`): translates [`SandboxPolicy`] into
//!   [`WindowsSandboxPlan`] and provides AppContainer profiles, private
//!   desktops, Job Objects, and `CreateProcessW` attribute-list launches
//!   (`axp_sandbox::windows`).
//!
//! # `unsafe` policy
//! This crate is the only crate in the workspace permitted to use `unsafe`.
//! `unsafe` is confined to:
//! - `async_fd` (Unix): registers an owned descriptor with the tokio reactor.
//! - `linux`, `seccomp`, and `macos` `pre_exec` hooks: run `setrlimit`,
//!   Landlock `restrict_self`, seccomp `apply_filter`, or Seatbelt
//!   `sandbox_init` / `sandbox_free_error` on pre-fork state without locks or
//!   Rust allocations.
//! - `egress_linux`: creates an `AF_UNIX` `SOCK_SEQPACKET` socketpair and
//!   receives the child's listening socket via `SCM_RIGHTS` (`recvmsg`) in the
//!   parent; its `pre_exec` hook runs `unshare(CLONE_NEWUSER | CLONE_NEWNET)`,
//!   writes `/proc/self/{setgroups,gid_map,uid_map}`, configures `lo` via
//!   `SIOCGIFFLAGS`/`SIOCSIFFLAGS`, binds `127.0.0.1:3128`, sends the fd via
//!   `sendmsg`, and drops all capabilities (`PR_SET_SECUREBITS`,
//!   `PR_CAP_AMBIENT_CLEAR_ALL`, `PR_CAPBSET_DROP`, `SYS_capset`).
//! - `linux` and `macos` parent setup: calls `libc::fstat` on an open
//!   `O_PATH` descriptor (Linux) and `libc::getrlimit` to clamp child limits.
//! - `probe`: installs a `.init_array` / `mod_init_funcs` constructor entrypoint
//!   for `probe_egress` that runs raw `libc` syscalls only when
//!   `AXP_SANDBOX_EGRESS_PROBE` is set.
//! - `fds` `pre_exec` hook: marks descriptors above 2 close-on-exec with
//!   `close_range(2)` (Linux) or `fcntl(2)`, and reads `RLIMIT_NOFILE` in the
//!   parent with `libc::getrlimit`.
//! - `process::kill_process_group`: calls `libc::kill` on a validated negative
//!   `pid_t` (`<= -2`).
//! - `pty` (Unix): allocates a PTY pair (`libc::openpty`), configures
//!   descriptor flags (`libc::fcntl`), performs non-blocking master I/O
//!   (`libc::read`, `libc::write`), resizes the PTY (`TIOCSWINSZ`), signals the
//!   child process group (`libc::kill` on `-pgid <= -2`), and installs a
//!   `pre_exec` hook calling `libc::setsid` and `TIOCSCTTY`.
//! - `windows::{profile, acl, journal, job, process, conpty, probe}` (Windows):
//!   wraps Win32 AppContainer profile creation/deletion, private desktop DACLs,
//!   reparse-safe tree deletion, handle-relative ACL tree walks with
//!   `SetKernelObjectSecurity`, CRC-32 ACL journal + overlapped `LockFileEx`
//!   coordination + startup sweep, Job Object + IOCP limit monitoring,
//!   `CreateProcessW` with `STARTUPINFOEXW` proc-thread attribute lists and
//!   async stdio pipes, ConPTY + out-of-sandbox signal helper, and RFC 0007 §8
//!   startup self-checks.
pub use axp_proto::EnforcementTier;

#[cfg(unix)]
mod async_fd;
#[cfg(target_os = "linux")]
mod egress_linux;
mod error;
#[cfg(unix)]
mod fds;
pub mod keeper_link_os;
pub mod keeper_os;
#[cfg(target_os = "linux")]
mod linux;
pub mod macos;
mod orphan;
mod policy;
mod probe;
mod process;
#[cfg(unix)]
pub mod pty;
#[cfg(target_os = "linux")]
mod seccomp;
pub mod share;
pub mod windows;

#[cfg(unix)]
pub use async_fd::OwnedAsyncFd;
#[cfg(target_os = "linux")]
pub use egress_linux::LINUX_PROXY_PORT;
pub use error::{Result, SandboxError};
pub use keeper_link_os::keeper_pipe_name;
#[cfg(unix)]
pub use keeper_link_os::{
    bind_keeper_unix_listener, close_extra_fds_except, connect_keeper_unix_stream,
    current_unix_process_identity, is_unix_process_alive, live_exe_paths_for_pids, recv_fds_unix,
    send_fds_unix, stop_unix_process_by_identity, verify_unix_peer_same_uid,
};
#[cfg(windows)]
pub use keeper_link_os::{
    connect_keeper_named_pipe, connect_keeper_named_pipe_with_timeout,
    connect_keeper_pipe_client_async, create_keeper_named_pipe_server,
    create_keeper_pipe_server_async, keeper_named_pipe_exists, read_named_pipe_until,
    stop_windows_process_by_identity, verify_named_pipe_peer,
};
pub use keeper_os::{
    configure_keeper_process, install_pdeathsig_hook, teardown_keeper_descendants,
};
#[cfg(target_os = "linux")]
pub use linux::{
    ResolveUnixRuleset, ResolveUnixSupport, build_resolve_unix_ruleset, landlock_abi_v9_available,
};
#[cfg(target_os = "macos")]
pub use macos::bind_dual_stack_loopback;
pub use macos::{MACOS_MACH_LOOKUP_ALLOWLIST, build_sbpl_profile};
pub use orphan::{
    ProcessGroupIdentity, SpawnLog, kill_orphaned_process_group, process_group_identity,
    process_group_leader_runs, read_spawn_log,
};
pub use policy::{EgressHandoff, ResourceLimits, SandboxPolicy, raise_nofile_soft_limit};
pub use probe::{SandboxCapabilities, landlock_available, probe_capabilities, probe_egress};
pub use process::kill_process_group;
#[cfg(unix)]
pub use pty::{PtyExitStatus, PtyHandle, PtyIo};
#[cfg(target_os = "linux")]
pub use seccomp::{EnvTreeSeccompFilter, build_env_tree_seccomp};
pub use share::{ShareIdentity, ShareResolveError, resolve_share_dir};
#[cfg(target_os = "windows")]
pub use windows::{
    AclJournal, FileLockGuard, RestoredSessionProfile, SweepReport, WindowsAppContainerLaunch,
    WindowsAppContainerProfile, WindowsChild, WindowsCommandSpec, WindowsJobObject,
    WindowsPipeReader, WindowsPipeWriter, WindowsProfileHandle, WindowsPtyHandle, WindowsPtyIo,
    acquire_journal_lock, acquire_volume_lock, apply_grant_set, init_windows_sandbox,
    init_windows_sandbox_restoring, init_windows_sandbox_with_report, is_peer_in_job,
    remove_profile_acls, rollback_grant_set, run_checker_helper_main, run_signal_helper_main,
    spawn_windows_process,
};
pub use windows::{
    AppliedGrantSet, CHECKER_HANDSHAKE_TIMEOUT, CHECKER_HELPER_ARG, CheckerSuiteInput,
    CheckerSuiteOutput, DEFAULT_CONPTY_SHUTDOWN_GRACE, FileIdentity, GrantAccess,
    GrantJournalRecord, GrantPartialCounts, GrantSpec, GrantState, InternalHelperMode,
    JournalEntry, JournalReplay, ObjectJournalRecord, PinnedGrantRoot, ProfileJournalRecord,
    ProfileState, ReservedPathsConfig, SIGNAL_HELPER_ARG, SIGNAL_HELPER_QUIT_CMD,
    SignalHelperCommand, SweepAction, WindowsAppContainerMode, WindowsAppContainerSpec,
    WindowsGrantCause, WindowsJobExit, WindowsJobLimits, WindowsProbeMode, WindowsProbeReport,
    WindowsProfileId, WindowsPtySpawnSpec, WindowsSandboxError, WindowsSandboxPlan,
    WindowsTerminalSignalAction, check_keeper_breakaway_allowed, classify_terminal_signal,
    parse_helper_mode_from_args, parse_signal_helper_line, run_helper_if_requested,
    select_windows_probe_mode, windows_probe_mode,
};
