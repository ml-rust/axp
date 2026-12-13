//! Provider contract for execution environments (RFC 0006 §8.1).

use std::path::PathBuf;
use std::pin::Pin;

use axp_proto::{Capability, EnforcementTier, SessionId};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{EnvironmentFailureCause, Result};

/// Boxed `Send` future returned by async environment provider methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Root filesystem writability mode for an environment template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootfsMode {
    /// Root filesystem is writable inside the environment (host files remain isolated).
    #[default]
    Writable,
    /// Root filesystem is mounted read-only (with provider-managed writable scratch dirs).
    ReadOnly,
}

/// Image pull policy for an environment template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImagePullPolicy {
    /// Image must already be present locally at probe time.
    #[default]
    Never,
    /// Pull the image when missing locally.
    Missing,
}

/// Resolved environment template configuration passed to an [`EnvironmentProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentTemplate {
    /// Template name token.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Provider id (e.g. `"oci"`).
    pub provider: String,
    /// Provider-specific image reference.
    pub image: String,
    /// Whether non-digest-pinned images are allowed (`oci` only).
    pub allow_mutable_image: bool,
    /// Image pull policy.
    pub pull: ImagePullPolicy,
    /// Process tree UID:GID inside the environment.
    pub user: String,
    /// Default working directory inside the environment.
    pub workdir: PathBuf,
    /// Root filesystem mode.
    pub rootfs: RootfsMode,
    /// CPU limit.
    pub cpus: u32,
    /// Memory limit in bytes.
    pub memory_bytes: u64,
    /// Process/PID limit.
    pub pids: u32,
    /// Optional root filesystem disk limit in bytes.
    pub disk_bytes: Option<u64>,
    /// Maximum capabilities permitted by the template.
    pub max_capabilities: Vec<Capability>,
    /// Creation timeout in milliseconds.
    pub create_timeout_ms: u64,
}

/// Result of probing an environment template's engine, image, and limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// Whether the template passed probing and is ready for use.
    pub available: bool,
    /// Enforcement tier provided by this template.
    pub tier: EnforcementTier,
    /// Environment-level `env.*` guarantees the provider offers for this template.
    pub guarantees: Vec<String>,
    /// Execution targets (`"command"`, `"terminal"`) that run inside environments of this template.
    pub runs_inside: Vec<String>,
    /// Human-readable reason when `available == false`.
    pub reason: Option<String>,
    /// Whether host-managed environments from this template survive runtime restart.
    pub survives_restart: bool,
    /// Whether host directory shares are supported for this template.
    pub shares_supported: bool,
}

impl ProbeReport {
    /// Construct a passing [`ProbeReport`].
    pub fn ok(tier: EnforcementTier, guarantees: Vec<String>, runs_inside: Vec<String>) -> Self {
        Self {
            available: true,
            tier,
            guarantees,
            runs_inside,
            reason: None,
            survives_restart: true,
            shares_supported: true,
        }
    }

    /// Construct a failing [`ProbeReport`].
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            tier: EnforcementTier::Container,
            guarantees: Vec::new(),
            runs_inside: Vec::new(),
            reason: Some(reason.into()),
            survives_restart: false,
            shares_supported: false,
        }
    }

    /// Set whether host-managed environments from this template survive runtime restart.
    #[must_use]
    pub fn with_survives_restart(mut self, survives_restart: bool) -> Self {
        self.survives_restart = survives_restart;
        self
    }

    /// Set whether host directory shares are supported for this template.
    #[must_use]
    pub fn with_shares_supported(mut self, shares_supported: bool) -> Self {
        self.shares_supported = shares_supported;
        self
    }
}

/// Host directory shared into an environment with its pinned identity token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareSpec {
    /// Canonical/symlink-free host directory path.
    pub host_path: PathBuf,
    /// Mount path inside the environment (`/workspace` for server-chosen workspaces, else `host_path`).
    pub container_path: PathBuf,
    /// Whether the share is mounted read-write (`true`) or read-only (`false`).
    pub writable: bool,
    /// Opaque directory identity token captured at `environment.create` (e.g. `"<dev>:<ino>"`).
    pub identity_token: String,
}

/// Specification handed to [`EnvironmentProvider::create`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentSpec {
    /// Host identifier stamped on provider labels.
    pub host_id: String,
    /// Environment identifier (`env_...` or host-managed id).
    pub environment_id: String,
    /// Monotonic generation counter.
    pub generation: u64,
    /// Template configuration.
    pub template: EnvironmentTemplate,
    /// Deterministic SHA-256 hash of template + resolved grants.
    pub config_hash: String,
    /// Whether this environment is host-managed.
    pub host_managed: bool,
    /// Owning session id for session-created environments.
    pub owner_session_id: Option<SessionId>,
    /// Host shares to expose inside the environment.
    pub shares: Vec<ShareSpec>,
    /// Whether the environment has any `net.connect` grants.
    pub has_network: bool,
    /// Host path to the runtime's shared Unix egress socket when `has_network == true`.
    pub egress_socket_path: Option<PathBuf>,
}

/// Persistent metadata for an existing environment discovered after restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentRecord {
    /// Environment identifier.
    pub environment_id: String,
    /// Generation counter recorded by the provider.
    pub generation: u64,
    /// Template name recorded by the provider.
    pub template: String,
    /// Config hash recorded by the provider.
    pub config_hash: String,
    /// Whether this environment is host-managed.
    pub host_managed: bool,
    /// Owning session id, if session-created.
    pub owner_session_id: Option<SessionId>,
    /// Fresh egress proxy socket path prepared by the registry before `adopt`.
    pub egress_socket_path: Option<PathBuf>,
}

/// Provider confirmation of a single mounted share's identity during instance validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareVerification {
    /// Host path of the share.
    pub host_path: PathBuf,
    /// Container mount path of the share.
    pub container_path: PathBuf,
    /// Whether the provider verified the identity token at the mount point.
    pub verified: bool,
}

/// Result of instance validation returned by an [`EnvironmentHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstanceValidation {
    /// Environment-level `env.*` guarantees that passed validation for this instance.
    pub guarantees: Vec<String>,
    /// Names of validation checks executed on this instance.
    pub checks_run: Vec<String>,
    /// Per-share identity verification outcomes.
    pub shares_verified: Vec<ShareVerification>,
}

/// Reason an environment handle was lost asynchronously while running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentLoss {
    /// Machine-readable cause.
    pub cause: EnvironmentFailureCause,
    /// Optional validation check name when `cause == EnvironmentFailureCause::ValidationFailed`.
    pub check: Option<String>,
    /// Human-readable loss description.
    pub message: String,
}

/// Terminal window dimensions for PTY process trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    /// Terminal width in columns.
    pub cols: u16,
    /// Terminal height in rows.
    pub rows: u16,
}

/// Execution specification for starting one isolated process tree inside an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentExec {
    /// Command program and arguments (`argv[0]` is program).
    pub argv: Vec<String>,
    /// Environment variables for the tree's first process.
    pub env: Vec<(String, String)>,
    /// Working directory inside the environment.
    pub cwd: PathBuf,
    /// Allocate a PTY (`true`) or pipes (`false`).
    pub tty: bool,
    /// Initial terminal dimensions when `tty == true`.
    pub terminal_size: Option<TerminalSize>,
    /// Whether a writable stdin stream should be attached when `tty == false`.
    pub stdin: bool,
    /// Per-tree proxy password when the environment has network access.
    pub proxy_password: Option<String>,
}

/// Output stream(s) attached to a running [`EnvironmentProcess`].
pub enum ProcessOutput {
    /// Separate stdout and stderr streams for non-TTY jobs.
    Pipes {
        /// Process standard output stream.
        stdout: Pin<Box<dyn AsyncRead + Send>>,
        /// Process standard error stream.
        stderr: Pin<Box<dyn AsyncRead + Send>>,
    },
    /// Combined PTY master stream for terminal channels.
    Terminal(Pin<Box<dyn AsyncRead + Send>>),
}

/// Portable signal delivered to a process tree's foreground process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessSignal {
    /// SIGINT.
    Interrupt,
    /// SIGTERM.
    Terminate,
    /// SIGHUP.
    Hangup,
    /// SIGQUIT.
    Quit,
    /// SIGKILL.
    Kill,
}

/// Exit status reported when a process tree's initial process exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitStatus {
    /// Exit code if the process exited normally.
    pub code: Option<i32>,
    /// Signal name if the process was terminated by a signal.
    pub signal: Option<String>,
}

/// Backend provider managing isolated execution environments (RFC 0006 §8.1).
pub trait EnvironmentProvider: Send + Sync + 'static {
    /// Provider id used by templates, for example `"oci"`.
    fn id(&self) -> &str;

    /// Template probe (§6). The runtime caches the result.
    fn probe<'a>(&'a self, template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport>;

    /// Create and start an environment, then run instance validation.
    /// No client process runs in it before this returns `Ok`.
    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>>;

    /// After a restart: this host's environments that still exist.
    fn existing<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>>;

    /// Take exclusive control of an existing environment and run instance validation again.
    fn adopt<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>>;

    /// Remove an environment discovered on restart without running full adoption/validation.
    ///
    /// Default implementation falls back to `adopt` + `remove`.
    fn remove_unadopted<'a>(&'a self, record: &'a EnvironmentRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let handle = self.adopt(record).await?;
            handle.remove().await
        })
    }

    /// Whether host-managed environments created by this provider survive runtime
    /// restart and can be adopted.
    fn survives_restart(&self) -> bool {
        true
    }

    /// Per-environment host memory overhead in bytes counted against
    /// `max_environment_memory_bytes_total` (256 MiB for VM providers).
    fn memory_overhead_bytes(&self) -> u64 {
        0
    }
}

/// Handle to a running, validated environment instance.
pub trait EnvironmentHandle: Send + Sync + 'static {
    /// Instance validation result: checks run and guarantees that hold.
    fn validation(&self) -> &InstanceValidation;

    /// Start one process tree inside the environment.
    fn spawn(&self, spec: EnvironmentExec) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>>;

    /// Resolves when the provider loses the environment.
    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss>;

    /// Stop every process and delete the environment. Idempotent.
    fn remove(&self) -> BoxFuture<'_, Result<()>>;
}

/// Handle to a single running process tree inside an environment.
pub trait EnvironmentProcess: Send + 'static {
    /// Input stream. `None` when the job has no stdin.
    fn input(&mut self) -> Option<Pin<Box<dyn AsyncWrite + Send>>>;

    /// Separate stdout and stderr streams, or one terminal stream.
    fn output(&mut self) -> ProcessOutput;

    /// Resize the terminal PTY (no-op or error for non-TTY jobs).
    fn resize(&self, size: TerminalSize) -> BoxFuture<'_, Result<()>>;

    /// Deliver a portable signal to the tree's first process group.
    fn signal(&self, signal: ProcessSignal) -> BoxFuture<'_, Result<()>>;

    /// Kill every process of the tree (§5). Idempotent.
    fn kill_tree(&self) -> BoxFuture<'_, Result<()>>;

    /// Wait for the tree's first process to exit.
    fn wait(&mut self) -> BoxFuture<'_, Result<ExitStatus>>;
}
