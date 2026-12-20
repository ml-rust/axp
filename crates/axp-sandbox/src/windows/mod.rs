//! Windows `process-token` sandbox backend (RFC 0007).
//!
//! Pure-Rust policy planning, profile ID generation/validation, Job Object
//! limit translation, path-syntax checks, command-line quoting, and environment
//! block construction compile and are unit-tested on all host platforms.
//! Win32 FFI implementations live behind `#[cfg(target_os = "windows")]`.

pub mod acl;
pub mod conpty;
pub mod job;
pub mod journal;
mod log;
pub mod probe;
pub mod process;
pub mod profile;
mod types;
#[cfg(target_os = "windows")]
pub(crate) mod win_util;

pub use acl::{
    AppliedGrantSet, FileIdentity, GRANT_BATCH_SIZE, GrantAccess, GrantSpec, PinnedGrantRoot,
    ReservedPathsConfig, is_reserved_identity_overlap,
};
#[cfg(target_os = "windows")]
pub use acl::{
    WindowsProfileHandle, apply_grant_set, remove_profile_acls, reopen_and_pin_root,
    rollback_grant_set,
};
pub use conpty::{
    DEFAULT_CONPTY_SHUTDOWN_GRACE, SIGNAL_HELPER_ARG, SIGNAL_HELPER_QUIT_CMD, SignalHelperCommand,
    WindowsPtySpawnSpec, WindowsTerminalSignalAction, classify_terminal_signal,
    parse_signal_helper_line,
};
#[cfg(target_os = "windows")]
pub use conpty::{WindowsPtyHandle, WindowsPtyIo, run_signal_helper_main};
pub use job::{WindowsJobExit, WindowsJobLimits, check_keeper_breakaway_allowed};
#[cfg(target_os = "windows")]
pub use job::{WindowsJobObject, is_peer_in_job};
#[cfg(target_os = "windows")]
pub use journal::{
    AclJournal, FileLockGuard, RestoredSessionProfile, SweepReport, acquire_journal_lock,
    acquire_volume_lock,
};
pub use journal::{
    GrantJournalRecord, GrantState, JournalEntry, JournalReplay, ObjectJournalRecord,
    ProfileJournalRecord, ProfileState, SweepAction, classify_profile_for_sweep,
    decode_journal_line, encode_journal_line, replay_journal_bytes,
};
pub use log::{log_line, set_log_sink};
pub use probe::{
    CHECKER_HANDSHAKE_TIMEOUT, CHECKER_HELPER_ARG, CheckerSuiteInput, CheckerSuiteOutput,
    InternalHelperMode, WindowsProbeReport, parse_helper_mode_from_args, run_helper_if_requested,
    select_windows_probe_mode, windows_probe_mode,
};
#[cfg(target_os = "windows")]
pub use probe::{
    init_windows_sandbox, init_windows_sandbox_restoring, init_windows_sandbox_with_report,
    run_checker_helper_main,
};
pub use process::WindowsAppContainerSpec;
#[cfg(target_os = "windows")]
pub use process::{
    WindowsAppContainerLaunch, WindowsChild, WindowsCommandSpec, WindowsPipeReader,
    WindowsPipeWriter, build_windows_argv_line, build_windows_env_block, build_windows_system_path,
    format_cmd_command_line, spawn_windows_process, windows_system_root,
};
#[cfg(target_os = "windows")]
pub use profile::WindowsAppContainerProfile;
pub use profile::{WindowsProfileId, sweep_stale_helper_exes};
#[cfg(target_os = "windows")]
pub(crate) use types::enforce;
pub use types::{
    GrantPartialCounts, WindowsAppContainerMode, WindowsGrantCause, WindowsProbeMode,
    WindowsSandboxError, WindowsSandboxPlan, validate_grant_path_syntax,
};
#[cfg(target_os = "windows")]
pub use win_util::file_object_id;
