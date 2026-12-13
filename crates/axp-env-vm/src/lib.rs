//! Shared host-side VM environment infrastructure for `vz` and `hcs` providers (RFC 0008 §§3–11).

#![deny(unsafe_code)]

#[allow(unsafe_code)]
pub mod sys;

#[forbid(unsafe_code)]
pub mod console;
#[forbid(unsafe_code)]
pub mod control;
#[forbid(unsafe_code)]
pub mod initramfs;
#[forbid(unsafe_code)]
pub mod shares;
#[forbid(unsafe_code)]
pub mod state;
#[forbid(unsafe_code)]
pub mod store;
#[forbid(unsafe_code)]
mod unicode_nfd;
#[forbid(unsafe_code)]
pub mod validation;
