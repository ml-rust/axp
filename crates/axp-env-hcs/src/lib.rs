//! Windows Host Compute Service (HCS) VM execution environment provider for AXP
//! (RFC 0008 §§2, 4, 5, 6, 8, 9, 10, 13, 14).
//!
//! All `unsafe` Win32/HCS/Winsock FFI code is strictly confined to `hcs_ffi`, `hvsock`,
//! and `shares_win` on Windows targets.

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod config;

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub mod hcs_ffi;

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub mod hvsock;

#[forbid(unsafe_code)]
pub mod provider;

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub mod shares_win;

pub use config::{
    HCS_PLAN9_FLAG_READ_ONLY, HcsComputeSystemConfig, HcsPlan9ShareConfig, MIB,
    build_hcs_compute_system_id, build_hcs_compute_system_json, build_hcs_kernel_cmdline,
    build_hvsock_bind_security_descriptor, crc32c, create_dynamic_vhdx, format_guid,
    generate_console_pipe_name, hcs_owner_for_host, hvsock_service_guid, parse_guid,
};
pub use provider::{
    DEFAULT_MAX_GRANT_WALK_OBJECTS, HCS_MEMORY_OVERHEAD_BYTES, HCS_MIN_MEMORY_BYTES,
    HcsEnvironmentProvider, HcsProviderConfig, parse_template_user, validate_hcs_template,
};
