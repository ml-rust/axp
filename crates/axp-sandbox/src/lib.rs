//! AXP sandbox backends. The Linux backend enforces [`SandboxPolicy`] via
//! Landlock confinement, resource limits, and a seccomp-bpf filter on a child
//! process. Other platforms are no-ops or refusals.
//!
//! # `unsafe` policy
//! This crate is the only crate in the workspace permitted to use `unsafe`.
//! `unsafe` is confined to:
//! - `linux` and `seccomp` `pre_exec` hooks: run `setrlimit`, Landlock
//!   `restrict_self`, and seccomp `apply_filter` on pre-fork state without locks
//!   or allocations.
//! - `linux` parent setup: calls `libc::fstat` on an open `O_PATH` descriptor
//!   and `libc::getrlimit` to clamp child limits.
//! - `process::kill_process_group`: calls `libc::kill` on a validated negative
//!   `pid_t` (`<= -2`).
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
pub use policy::{ResourceLimits, SandboxPolicy};
pub use probe::landlock_available;
pub use process::kill_process_group;
