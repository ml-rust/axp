//! Durable host state (RFC 0002 §5).
//!
//! A runtime with a [`DurableStore`] keeps live sessions, job records, job
//! logs, structured job events and idempotency entries across a restart:
//!
//! - **Sessions** are written when they open. A session that starts to close
//!   is marked closing first, so it never returns. Its jobs and channels stay
//!   stored until their processes were killed, then the session goes.
//! - **Jobs** are admitted before they start: the job record and its
//!   idempotency entry commit in one transaction, so a key never starts work
//!   twice.
//! - **Logs and events** go to one file each per job. A job whose event file
//!   holds a `terminal` frame keeps that status. Any other job ends as
//!   `interrupted` at restart and never runs again.
//! - **Tokens** are kept only as SHA-256 digests.
//! - **Channels** are stored when they open. A channel opened under an
//!   idempotency key is stored before it starts. A restart reports every
//!   channel that was open as closed with reason `interrupted`.
//! - **Ids** of sessions, jobs, channels and leases are reserved in the store
//!   before they are issued, so a restart never issues one again.
//! - **Processes** of jobs and terminals record their own process group on
//!   Unix, after `fork` and before `exec`. The next start kills every
//!   recorded group that a crash left running.
//!
//! Attach tickets and lease holders are not kept. A restart ends them.

mod events;
mod records;
mod store;

pub(crate) use events::JobEventFile;
pub use records::{ChannelRecord, IdempotencyRecord, JobRecord, KeeperRef, SessionRecord};
pub(crate) use records::{from_millis, to_millis};
pub(crate) use store::IdKind;
pub use store::{DurableStore, StoredState};

/// Run blocking store I/O, such as a commit that waits for the disk.
///
/// On a multi-thread Tokio runtime, the worker hands its other tasks to the
/// rest of the pool first, so a slow disk never stalls them. Elsewhere,
/// including a current-thread runtime, `f` runs inline.
pub(crate) fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Write one line to the host's standard error, prefixed for durable state.
pub(crate) fn log_line(msg: &str) {
    eprintln!("[axp-durable] {msg}");
}
