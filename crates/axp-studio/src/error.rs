//! Error type shared by every `axp-studio` module.

/// Result alias for `axp-studio` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Error returned by the studio activity, LLM, meta-tool, harness, and server APIs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The embedded AXP runtime rejected the operation.
    #[error("AXP runtime error: {0}")]
    Axp(#[from] axp_core::Error),
    /// A caller-supplied value is malformed or not allowed.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// An artifact is missing or the requested byte range is out of bounds.
    #[error("artifact not found or invalid byte range: {0}")]
    ArtifactNotFound(String),
    /// A filesystem read, write, or rename failed.
    #[error("filesystem error: {0}")]
    Filesystem(String),
    /// A persisted session has an incompatible format and was moved aside.
    #[error("incompatible session archive `{path}`: {reason} (moved to `{quarantined_to}`)")]
    IncompatibleSession {
        /// Original archive path.
        path: String,
        /// Path the archive was renamed to.
        quarantined_to: String,
        /// Why the archive was rejected.
        reason: String,
    },
    /// A loopback server could not bind or stopped with an error.
    #[error("server error: {0}")]
    Server(String),
    /// The operation stopped because the caller set the cancel flag.
    #[error("operation cancelled")]
    Cancelled,
    /// The LLM endpoint, its transport, or the agent loop failed.
    #[error("LLM error: {0}")]
    Llm(String),
}

impl Error {
    /// Converts this error into an [`axp_core::Error`] for use inside capability handlers.
    #[must_use]
    pub fn into_axp_error(self) -> axp_core::Error {
        match self {
            Self::Axp(err) => err,
            Self::Cancelled => axp_core::Error::JobCancelled,
            Self::InvalidInput(reason) => axp_core::Error::InvalidParams { reason },
            other => axp_core::Error::ExecutionFailed {
                reason: other.to_string(),
            },
        }
    }
}
