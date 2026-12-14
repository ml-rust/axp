//! Rootless Podman OCI execution environment provider (RFC 0006 §8.2).
//!
//! Only Linux is supported in `0.1`: on non-Linux platforms [`OciEnvironmentProvider::probe`]
//! returns unavailable and `create`/`existing`/`adopt` return
//! [`axp_core::Error::EnvironmentBackendUnavailable`].

#[cfg(target_os = "linux")]
pub mod control;
pub mod podman;
pub mod provider;
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod sys_linux;

#[cfg(target_os = "linux")]
pub use control::TreeReattachOptions;
#[cfg(target_os = "linux")]
pub use provider::AdoptedOciEnvironment;
pub use provider::{
    OciEnvironmentHandle, OciEnvironmentProcess, OciEnvironmentProvider, OciProviderConfig,
};
