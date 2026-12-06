//! AXP sandbox backends. The Linux backend enforces a [`SandboxPolicy`] via
//! Landlock filesystem confinement plus a seccomp-bpf syscall filter applied to
//! a child process; other platforms are no-ops or refusals.
//!
//! # `unsafe` policy
//! This is the ONE crate in the project permitted to use `unsafe`. `unsafe` is
//! confined to:
//! - two `pre_exec` post-fork hooks (`linux` for Landlock `restrict_self` and
//!   `seccomp` for the seccomp-bpf filter), which run only syscalls on pre-fork
//!   state, hold no locks, and allocate nothing;
//! - `process::kill_process_group`, which calls `libc::kill` on a validated
//!   negative `pid_t` (`<= -2`).
pub use axp_proto::EnforcementTier;

mod error;
#[cfg(target_os = "linux")]
mod linux;
mod policy;
mod probe;
mod process;
#[cfg(target_os = "linux")]
mod seccomp;

pub use error::{Result, SandboxError};
pub use policy::SandboxPolicy;
pub use probe::landlock_available;
pub use process::kill_process_group;
