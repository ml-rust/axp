//! First-party async HTTP client for the AXP JSON-RPC API.
//!
//! The client is intentionally small: it validates a server base URL, sends
//! typed JSON-RPC requests using `axp-proto` payloads, and parses `job.attach`
//! SSE streams into log frames.

mod client;
mod error;
mod rpc;

pub use client::{AttachJobOptions, AttachedJob, AttachedJobEvents, Client};
pub use error::{Error, Result, RpcError};
