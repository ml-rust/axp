//! First-party async HTTP client for the AXP JSON-RPC API.
//!
//! The client is intentionally small: it validates a server base URL, sends
//! typed JSON-RPC requests using `axp-proto` payloads, and parses `job.attach`
//! SSE streams into log frames.

mod channel;
mod client;
mod error;
mod local;
mod rpc;
mod sha256;

pub use channel::{
    ChannelConnection, ChannelFrame, ChannelHello, UpFrameSettlement, settle_unacked_up_frames,
    settle_up_seq,
};
pub use client::{AttachJobOptions, AttachedJob, AttachedJobEvents, Client, StateSubscription};
pub use error::{Error, Result, RpcError};
pub use local::{LocalConnection, default_local_run_dir, discover_local, discover_local_in};
