//! Runtime job model: status, log buffering, and the in-memory job store.

mod approval;
mod engine;
mod env_jobs;
mod keeper_jobs;
#[cfg(unix)]
mod keeper_link;
pub(crate) mod log;
mod status;
mod store;
#[cfg(windows)]
mod windows_profile;
#[cfg(windows)]
pub(crate) use windows_profile::{
    DevNoneTmp, FsKey, SessionSandboxes, SharedProfile, create_profile, hand_profile_to_keeper,
    held_sandbox, remove_keeper_profile, require_windows_tier,
};

pub use approval::DEFAULT_APPROVAL_TIMEOUT;
#[cfg(any(unix, windows))]
pub(crate) use engine::build_sandbox_policy;
#[cfg(windows)]
pub(crate) use engine::map_windows_sandbox_error;
#[cfg(unix)]
pub(crate) use engine::sanitize_env;
pub use engine::{
    DEFAULT_IN_PROCESS_CONCURRENCY, DEFAULT_JOB_TIMEOUT, DEFAULT_MAX_RETAINED_JOBS_PER_SESSION,
    JobEngine, JobEventStream, JobLogStream, MAX_CAPABILITY_NAME_BYTES, MAX_WIRE_CAPABILITY_BYTES,
};
pub(crate) use log::ReleasedJobLog;
pub use log::{
    AppendLogEvent, DEFAULT_LOG_BYTE_CAP, FileJobReplayLog, JobReplayLog, LogBuffer, LogEvent,
    LogStream, Seq,
};
pub use status::JobStatus;
pub(crate) use store::structured_log_frame;
pub use store::{Job, JobStore, resolve_cwd};
pub(crate) use store::{ReleasedJob, resolve_cwd_with_opacity};
