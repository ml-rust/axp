//! macOS Virtualization.framework (`vz`) execution environment provider (RFC 0008).

#![deny(unsafe_code)]

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod sys_macos;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod vm_macos;

#[forbid(unsafe_code)]
pub mod provider;

pub use provider::{
    VzEnvironmentProvider, VzProviderConfig, build_vz_kernel_cmdline, parse_template_user,
    share_tag_for_index, vol_pin_path, vz_allowed_virtio_devices,
};
