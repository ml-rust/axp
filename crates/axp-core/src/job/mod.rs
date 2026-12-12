//! Runtime job model: status, log buffering, and the in-memory job store.

mod engine;
mod log;
mod status;
mod store;

pub use engine::{
    DEFAULT_IN_PROCESS_CONCURRENCY, DEFAULT_JOB_TIMEOUT, DEFAULT_MAX_RETAINED_JOBS_PER_SESSION,
    JobEngine, JobEventStream, JobLogStream,
};
#[cfg(unix)]
pub(crate) use engine::{build_sandbox_policy, sanitize_env};
pub use log::{
    AppendLogEvent, DEFAULT_LOG_BYTE_CAP, FileJobReplayLog, JobReplayLog, LogBuffer, LogEvent,
    LogStream, Seq,
};
pub use status::JobStatus;
pub(crate) use store::resolve_cwd_with_opacity;
pub use store::{Job, JobStore, resolve_cwd};
