//! Provider contract for execution environments (RFC 0006 §8.1).

use std::collections::HashSet;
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
#[derive(Clone)]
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
    /// In-process egress proxy handle for VM providers using vsock/Hyper-V sockets.
    pub egress_proxy: Option<std::sync::Arc<crate::egress::EgressProxyHandle>>,
}

impl std::fmt::Debug for EnvironmentSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentSpec")
            .field("host_id", &self.host_id)
            .field("environment_id", &self.environment_id)
            .field("generation", &self.generation)
            .field("template", &self.template)
            .field("config_hash", &self.config_hash)
            .field("host_managed", &self.host_managed)
            .field("owner_session_id", &self.owner_session_id)
            .field("shares", &self.shares)
            .field("has_network", &self.has_network)
            .field("egress_socket_path", &self.egress_socket_path)
            .field("egress_proxy", &self.egress_proxy.as_ref().map(|_| ".."))
            .finish()
    }
}

impl PartialEq for EnvironmentSpec {
    fn eq(&self, other: &Self) -> bool {
        self.host_id == other.host_id
            && self.environment_id == other.environment_id
            && self.generation == other.generation
            && self.template == other.template
            && self.config_hash == other.config_hash
            && self.host_managed == other.host_managed
            && self.owner_session_id == other.owner_session_id
            && self.shares == other.shares
            && self.has_network == other.has_network
            && self.egress_socket_path == other.egress_socket_path
            && match (&self.egress_proxy, &other.egress_proxy) {
                (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for EnvironmentSpec {}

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

/// RFC 0009 reattach metadata passed to `EnvironmentHandle::spawn_kept`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeReattachSpec {
    /// Reattach window in seconds.
    pub reattach_window_secs: Option<u64>,
    /// Session absolute expiry timestamp (Unix milliseconds).
    pub session_expires_at_ms: Option<u64>,
    /// Session idle deadline timestamp (Unix milliseconds).
    pub session_idle_deadline_ms: Option<u64>,
    /// Job timeout in milliseconds.
    pub job_timeout_ms: Option<u64>,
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
    /// The stop deadline that ended the tree, when the provider enforced one:
    /// `interrupted`, `timed_out` or `session_expired` (RFC 0009 §13).
    pub reason: Option<String>,
}

/// A started tree that outlives the runtime's control connection, with the raw
/// stream descriptors its keeper takes over (RFC 0009 §11).
#[cfg(unix)]
#[derive(Debug)]
pub struct KeptTree {
    /// Provider-assigned tree identifier.
    pub tree_id: String,
    /// The PTY master of a terminal tree, or stdout and stderr in that order.
    pub streams: Vec<std::os::fd::OwnedFd>,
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

    /// Take exclusive control of an existing environment while keeping reattachable
    /// trees whose IDs appear in `restored_tree_ids`.
    ///
    /// Default implementation delegates to [`Self::adopt`].
    fn adopt_with_restored_trees<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
        _restored_tree_ids: &'a HashSet<String>,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        self.adopt(record)
    }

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

    /// Whether this provider routes guest egress through an in-process
    /// [`EgressProxyHandle`](crate::egress::EgressProxyHandle) (e.g. via vsock
    /// or Hyper-V sockets) instead of a host Unix domain socket.
    fn uses_in_process_egress(&self) -> bool {
        false
    }

    /// Synchronously validate resolved shares before spawning async creation.
    fn validate_shares(&self, _shares: &[ShareSpec]) -> Result<()> {
        Ok(())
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

    /// Authoritative generation assigned by the provider, if it differs from
    /// the registry's initial generation.
    fn generation(&self) -> Option<u64> {
        None
    }

    /// Return `true` when this environment handle retains marked trees across control loss.
    fn supports_reattach_trees(&self) -> bool {
        false
    }

    /// Start one process tree that the provider keeps across control loss, and
    /// return its raw stream descriptors (RFC 0009 §11).
    #[cfg(unix)]
    fn spawn_kept(
        &self,
        _spec: EnvironmentExec,
        _reattach: TreeReattachSpec,
    ) -> BoxFuture<'_, Result<KeptTree>> {
        Box::pin(async { Err(crate::Error::NotImplemented("spawn_kept")) })
    }

    /// Deliver a portable signal to the first process group of kept tree `tree_id`.
    fn signal_kept_tree(
        &self,
        _tree_id: String,
        _signal: ProcessSignal,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(crate::Error::NotImplemented("signal_kept_tree")) })
    }

    /// Replace the session stop deadlines of kept tree `tree_id`.
    fn update_kept_tree_deadlines(
        &self,
        _tree_id: String,
        _session_expires_at_ms: Option<u64>,
        _session_idle_deadline_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(crate::Error::NotImplemented("update_kept_tree_deadlines")) })
    }

    /// Wait for kept tree `tree_id` to exit. Each exit is returned once.
    fn wait_kept_tree_exit(&self, _tree_id: String) -> BoxFuture<'_, Result<ExitStatus>> {
        Box::pin(async { Err(crate::Error::NotImplemented("wait_kept_tree_exit")) })
    }

    /// Kill kept tree `tree_id`.
    fn kill_kept_tree(&self, _tree_id: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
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
