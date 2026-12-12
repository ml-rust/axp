//! AXP sandbox backends across host platforms.
//!
//! - Linux (`KernelLsm`): enforces [`SandboxPolicy`] via Landlock confinement,
//!   resource limits, and a seccomp-bpf filter on the child process.
//! - macOS (`ProcessToken`): enforces [`SandboxPolicy`] via Seatbelt
//!   (`sandbox_init`) and resource limits on the child process; [`build_sbpl_profile`]
//!   is exposed on all platforms for testing and inspection.
//! - Windows (`ProcessToken`): translates [`SandboxPolicy`] into
//!   [`WindowsSandboxPlan`] and fails closed until an AppContainer + Job Object
//!   process-creation wrapper is wired.
//!
//! # `unsafe` policy
//! This crate is the only crate in the workspace permitted to use `unsafe`.
//! `unsafe` is confined to:
//! - `linux`, `seccomp`, and `macos` `pre_exec` hooks: run `setrlimit`,
//!   Landlock `restrict_self`, seccomp `apply_filter`, or Seatbelt
//!   `sandbox_init` / `sandbox_free_error` on pre-fork state without locks or
//!   Rust allocations.
//! - `linux` and `macos` parent setup: calls `libc::fstat` on an open
//!   `O_PATH` descriptor (Linux) and `libc::getrlimit` to clamp child limits.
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
pub use axp_proto::EnforcementTier;

mod error;
#[cfg(unix)]
mod fds;
#[cfg(target_os = "linux")]
mod linux;
pub mod macos;
mod policy;
mod probe;
mod process;
#[cfg(unix)]
pub mod pty;
#[cfg(target_os = "linux")]
mod seccomp;
pub mod windows;

pub use error::{Result, SandboxError};
pub use macos::build_sbpl_profile;
pub use policy::{ResourceLimits, SandboxPolicy};
pub use probe::{SandboxCapabilities, landlock_available, probe_capabilities};
pub use process::kill_process_group;
#[cfg(unix)]
pub use pty::{PtyExitStatus, PtyHandle, PtyIo};
pub use windows::{WindowsJobLimits, WindowsSandboxPlan};
