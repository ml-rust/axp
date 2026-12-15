//! Execution environments module (RFC 0006): provider traits, templates & policy,
//! share pinning, state provider, and lifecycle registry.

pub mod config;
mod guest;
#[cfg(unix)]
pub(crate) mod kept_tree;
mod lifecycle;
pub mod provider;
mod reconcile;
pub mod registry;
pub mod shares;
pub mod state;
#[cfg(test)]
mod tests;

pub use config::{
    DEFAULT_ENVIRONMENT_CPUS, DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE,
    DEFAULT_ENVIRONMENT_CREATE_TIMEOUT_MS, DEFAULT_ENVIRONMENT_MEMORY_BYTES,
    DEFAULT_ENVIRONMENT_PIDS, DEFAULT_ENVIRONMENT_USER, DEFAULT_ENVIRONMENT_WORKDIR,
    DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL, DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL,
    DEFAULT_MAX_ENVIRONMENTS, DEFAULT_MAX_ENVIRONMENTS_CREATING,
    DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION, EnvironmentConfigFile, EnvironmentPolicy,
    EnvironmentTemplateConfig, HostEnvironmentConfig, VM_MEMORY_OVERHEAD_BYTES,
    check_reserved_path_by_identity, validate_create_grants, validate_environment_share_path,
};
#[cfg(unix)]
pub use provider::KeptTree;
pub use provider::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ExitStatus,
    ImagePullPolicy, InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, RootfsMode,
    ShareSpec, ShareVerification, TerminalSize, TreeReattachSpec,
};
pub use registry::{
    BoundEnvironmentInfo, EnvironmentBindingSnapshot, EnvironmentChannelsHook,
    EnvironmentHostLogHook, EnvironmentJobStopMode, EnvironmentJobsHook, EnvironmentRegistry,
    compute_config_hash, resolve_environment_cwd,
};
pub use shares::{
    PinnedShares, ResolvedEnvGrant, check_grants_cover_environment, resolve_and_pin_shares,
    resolve_and_pin_shares_with_policy,
};
pub use state::{
    ENVIRONMENT_STATE_URI_PREFIX, EnvironmentStateProvider, environment_uri, parse_environment_uri,
};
