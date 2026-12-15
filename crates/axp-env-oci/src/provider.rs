//! `oci` environment provider implementation (RFC 0006 §8.2).
//!
//! Uses rootless Podman 4.3+ on Linux. On non-Linux targets, `probe()` reports
//! unavailable and lifecycle operations return [`Error::EnvironmentBackendUnavailable`].

use std::collections::HashSet;
use std::path::PathBuf;

#[cfg(not(target_os = "linux"))]
use axp_core::Error;
use axp_core::Result;
use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ExitStatus,
    InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, TerminalSize,
};
#[cfg(unix)]
use axp_core::environment::{KeptTree, TreeReattachSpec};

/// Configuration for [`OciEnvironmentProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciProviderConfig {
    /// Path or binary name for the Podman CLI (default: `"podman"`).
    pub podman_bin: PathBuf,
    /// Path to the static `axp-env-agent` Linux binary mounted at `/axp/bin/axp-env-agent`.
    pub agent_binary: PathBuf,
    /// Root directory for provider state (`state/` `0700`) and mount dirs (`m/`).
    pub state_root: PathBuf,
}

impl Default for OciProviderConfig {
    fn default() -> Self {
        let agent_binary = std::env::var_os("AXP_ENV_AGENT_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|dir| dir.join("axp-env-agent")))
                    .unwrap_or_else(|| PathBuf::from("axp-env-agent"))
            });

        let state_root = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("axp-env-oci");

        Self {
            podman_bin: PathBuf::from("podman"),
            agent_binary,
            state_root,
        }
    }
}

/// Rootless Podman [`EnvironmentProvider`] (`id() == "oci"`).
#[derive(Debug, Clone)]
pub struct OciEnvironmentProvider {
    config: OciProviderConfig,
}

impl OciEnvironmentProvider {
    /// Construct a provider with the given configuration.
    pub fn new(config: OciProviderConfig) -> Self {
        Self { config }
    }

    /// Construct a provider with [`OciProviderConfig::default`].
    pub fn with_defaults() -> Self {
        Self::new(OciProviderConfig::default())
    }

    /// Return the provider configuration.
    pub fn config(&self) -> &OciProviderConfig {
        &self.config
    }

    /// Adopt an existing environment while preserving kept reattach trees whose IDs appear
    /// in `restored_tree_ids`, killing and acknowledging all other kept trees.
    #[cfg(target_os = "linux")]
    pub async fn adopt_with_restored_trees(
        &self,
        record: &EnvironmentRecord,
        restored_tree_ids: &HashSet<String>,
    ) -> Result<AdoptedOciEnvironment> {
        linux_impl::adopt(&self.config, record, restored_tree_ids).await
    }
}

/// Result of adopting an existing OCI environment with RFC 0009 kept-tree reconciliation.
#[cfg(target_os = "linux")]
pub struct AdoptedOciEnvironment {
    /// Adopted environment handle.
    pub handle: OciEnvironmentHandle,
    /// Kept trees (running or unacknowledged exit) retained on the agent whose IDs were restored.
    pub kept_trees: Vec<axp_env_agent::protocol::KeptTreeInfo>,
}

impl Default for OciEnvironmentProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl EnvironmentProvider for OciEnvironmentProvider {
    fn id(&self) -> &str {
        "oci"
    }

    fn probe<'a>(&'a self, template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(linux_impl::probe(&self.config, template))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = template;
            Box::pin(async { ProbeReport::unavailable("oci provider requires Linux") })
        }
    }

    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(linux_impl::create(&self.config, spec))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = spec;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn existing<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(linux_impl::existing(&self.config, host_id))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = host_id;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn adopt<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(async move {
                let adopted = linux_impl::adopt(&self.config, record, &HashSet::new()).await?;
                Ok(Box::new(adopted.handle) as Box<dyn EnvironmentHandle>)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = record;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn adopt_with_restored_trees<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
        restored_tree_ids: &'a HashSet<String>,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(async move {
                let adopted = linux_impl::adopt(&self.config, record, restored_tree_ids).await?;
                Ok(Box::new(adopted.handle) as Box<dyn EnvironmentHandle>)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (record, restored_tree_ids);
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn remove_unadopted<'a>(&'a self, record: &'a EnvironmentRecord) -> BoxFuture<'a, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(linux_impl::remove_unadopted(&self.config, record))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = record;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }
}

/// Handle to a running, validated OCI container environment.
pub struct OciEnvironmentHandle {
    #[cfg(target_os = "linux")]
    inner: linux_impl::LinuxHandle,
    #[cfg(not(target_os = "linux"))]
    validation: InstanceValidation,
}

impl OciEnvironmentHandle {
    /// Return the negotiated agent control protocol version (`1` or `2`).
    pub fn agent_protocol_version(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.inner.control.agent_protocol_version()
        }
        #[cfg(not(target_os = "linux"))]
        {
            1
        }
    }

    /// Return `true` when the connected agent speaks control protocol `2` or newer.
    pub fn supports_reattach_trees(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.inner.control.supports_reattach_trees()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Update stop deadlines on a running marked tree inside the container.
    pub async fn update_tree_deadlines(
        &self,
        tree_id: String,
        session_expires_at_ms: Option<u64>,
        session_idle_deadline_ms: Option<u64>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .control
                .update_tree_deadlines(tree_id, session_expires_at_ms, session_idle_deadline_ms)
                .await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (tree_id, session_expires_at_ms, session_idle_deadline_ms);
            Err(Error::EnvironmentBackendUnavailable {
                reason: "oci provider requires Linux".to_owned(),
                cause: None,
            })
        }
    }

    /// List kept reattachable trees and unacknowledged exit records from the agent.
    #[cfg(target_os = "linux")]
    pub async fn list_kept_trees(&self) -> Result<Vec<axp_env_agent::protocol::KeptTreeInfo>> {
        self.inner.control.list_kept_trees().await
    }

    /// Acknowledge a retained exit record for `tree_id`.
    pub async fn ack_tree_exit(&self, tree_id: String) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.inner.control.ack_tree_exit(tree_id).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tree_id;
            Err(Error::EnvironmentBackendUnavailable {
                reason: "oci provider requires Linux".to_owned(),
                cause: None,
            })
        }
    }
}

impl EnvironmentHandle for OciEnvironmentHandle {
    fn validation(&self) -> &InstanceValidation {
        #[cfg(target_os = "linux")]
        {
            &self.inner.validation
        }
        #[cfg(not(target_os = "linux"))]
        {
            &self.validation
        }
    }

    fn spawn(&self, spec: EnvironmentExec) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.spawn(spec))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = spec;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.lost())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Box::pin(std::future::pending())
        }
    }

    fn remove(&self) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.remove())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Box::pin(async { Ok(()) })
        }
    }

    fn supports_reattach_trees(&self) -> bool {
        self.supports_reattach_trees()
    }

    #[cfg(unix)]
    fn spawn_kept(
        &self,
        spec: EnvironmentExec,
        reattach: TreeReattachSpec,
    ) -> BoxFuture<'_, Result<KeptTree>> {
        #[cfg(target_os = "linux")]
        {
            let opts = crate::control::TreeReattachOptions {
                reattach: true,
                window_secs: reattach.reattach_window_secs,
                session_expires_at_ms: reattach.session_expires_at_ms,
                session_idle_deadline_ms: reattach.session_idle_deadline_ms,
                job_timeout_ms: reattach.job_timeout_ms,
            };
            Box::pin(self.inner.spawn_kept(spec, opts))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (spec, reattach);
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn signal_kept_tree(
        &self,
        tree_id: String,
        signal: ProcessSignal,
    ) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(
                self.inner
                    .control
                    .signal(tree_id, linux_impl::agent_signal(signal)),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (tree_id, signal);
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn update_kept_tree_deadlines(
        &self,
        tree_id: String,
        session_expires_at_ms: Option<u64>,
        session_idle_deadline_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.update_tree_deadlines(
            tree_id,
            session_expires_at_ms,
            session_idle_deadline_ms,
        ))
    }

    fn wait_kept_tree_exit(&self, tree_id: String) -> BoxFuture<'_, Result<ExitStatus>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.wait_kept_tree_exit(tree_id))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tree_id;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn kill_kept_tree(&self, tree_id: String) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.kill_kept_tree(tree_id))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tree_id;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }
}

/// Handle to one isolated process tree inside an OCI container environment.
pub struct OciEnvironmentProcess {
    #[cfg(target_os = "linux")]
    inner: linux_impl::LinuxProcess,
    #[cfg(not(target_os = "linux"))]
    _unused: (),
}

impl EnvironmentProcess for OciEnvironmentProcess {
    fn input(&mut self) -> Option<std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.stdin.take()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn output(&mut self) -> ProcessOutput {
        #[cfg(target_os = "linux")]
        {
            self.inner.take_output()
        }
        #[cfg(not(target_os = "linux"))]
        {
            ProcessOutput::Terminal(Box::pin(tokio::io::empty()))
        }
    }

    fn resize(&self, size: TerminalSize) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.resize(size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = size;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn signal(&self, signal: ProcessSignal) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.signal(signal)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = signal;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn kill_tree(&self) -> BoxFuture<'_, Result<()>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.kill_tree()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Box::pin(async { Ok(()) })
        }
    }

    fn wait(&mut self) -> BoxFuture<'_, Result<ExitStatus>> {
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.inner.wait())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
                    cause: None,
                })
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::HashSet;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axp_core::environment::{
        BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
        EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ExitStatus, ImagePullPolicy,
        InstanceValidation, KeptTree, ProbeReport, ProcessOutput, ProcessSignal, ShareSpec,
        TerminalSize,
    };
    use axp_core::{EnvironmentFailureCause, Error, Result};
    use axp_env_agent::protocol::{
        AgentSignal, ShareCheckSpec, ValidationReport, hex_decode_32, hex_encode,
    };
    use axp_proto::{EnforcementTier, SessionId};
    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::process::Command;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    use crate::control::{
        ControlHandle, KeyProvisionMode, TreeExitOutcome, TreeReattachOptions, WatchConfig,
        validate_shares_observation,
    };

    use super::AdoptedOciEnvironment;
    use crate::podman::{
        PodmanInfo, PodmanRunParams, PodmanVersion, build_inspect_pid_args, build_ps_args,
        build_rm_force_args, build_run_args, container_name_for, parse_image_inspect,
        parse_inspect_pid, parse_ps_json, parse_template_user, validate_image_inspect,
        validate_image_reference,
    };
    use crate::seccomp::write_seccomp_profile;
    use crate::sys_linux::{
        self, AsyncFdReader, AsyncFdWriter, DirLock, host_pid_ns_inode, set_mode, try_lock_dir,
        wrap_async_fd,
    };

    use super::{OciEnvironmentHandle, OciEnvironmentProcess, OciProviderConfig};

    const ADOPT_RECONNECT_TIMEOUT: Duration = Duration::from_secs(30);
    const INITIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct PersistedShare {
        host_path: PathBuf,
        container_path: PathBuf,
        writable: bool,
        identity_token: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct PersistedRecord {
        host_id: String,
        environment_id: String,
        generation: u64,
        template: String,
        config_hash: String,
        host_managed: bool,
        owner_session_id: Option<String>,
        uid: u32,
        gid: u32,
        shares: Vec<PersistedShare>,
        has_network: bool,
        egress_socket_path: Option<PathBuf>,
        container_name: String,
        axp_dir: PathBuf,
    }

    struct TempShareSocketGuard {
        host_sock_path: PathBuf,
        _listener: std::os::unix::net::UnixListener,
    }

    impl Drop for TempShareSocketGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.host_sock_path);
        }
    }

    struct TempMarkerGuard {
        path: PathBuf,
    }

    impl Drop for TempMarkerGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    struct CreateCleanupGuard {
        podman_bin: PathBuf,
        container_name: String,
        axp_dir: PathBuf,
        state_dir: PathBuf,
        control: Option<Arc<ControlHandle>>,
        egress_abort: Option<tokio::task::AbortHandle>,
        armed: bool,
    }

    impl CreateCleanupGuard {
        fn disarm(&mut self) {
            self.armed = false;
            self.control = None;
            self.egress_abort = None;
        }
    }

    impl Drop for CreateCleanupGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            if let Some(ctrl) = self.control.take() {
                ctrl.shutdown();
            }
            if let Some(abort) = self.egress_abort.take() {
                abort.abort();
            }
            let podman_bin = self.podman_bin.clone();
            let container_name = self.container_name.clone();
            let axp_dir = self.axp_dir.clone();
            let state_dir = self.state_dir.clone();
            let _ = std::thread::Builder::new()
                .name("axp-oci-create-cleanup".to_owned())
                .spawn(move || {
                    let _ = std::process::Command::new(&podman_bin)
                        .args(build_rm_force_args(&container_name))
                        .status();
                    let _ = std::fs::remove_dir_all(&axp_dir);
                    let _ = std::fs::remove_dir_all(&state_dir);
                });
        }
    }

    pub(super) struct LinuxHandle {
        pub(super) validation: InstanceValidation,
        podman_bin: PathBuf,
        container_name: String,
        state_dir: PathBuf,
        axp_dir: PathBuf,
        uid: u32,
        gid: u32,
        has_shares: bool,
        pub(super) control: Arc<ControlHandle>,
        egress_task: Mutex<Option<JoinHandle<()>>>,
        dir_lock: Mutex<Option<DirLock>>,
        tree_seq: AtomicU64,
        removed: AtomicBool,
    }

    impl LinuxHandle {
        pub(super) async fn spawn(
            &self,
            exec: EnvironmentExec,
        ) -> Result<Box<dyn EnvironmentProcess>> {
            let tty = exec.tty;
            let has_stdin = exec.stdin;
            let (tree_id, mut fds, exit_rx) = self
                .start_tree(exec, TreeReattachOptions::default())
                .await?;
            let (stdin, output): (Option<Pin<Box<dyn AsyncWrite + Send>>>, ProcessOutput) = if tty {
                if fds.len() != 1 {
                    return Err(Error::ExecutionFailed {
                        reason: format!("expected 1 PTY master fd, got {}", fds.len()),
                    });
                }
                let master_fd = fds.remove(0);
                let async_master =
                    wrap_async_fd(master_fd).map_err(|e| Error::ExecutionFailed {
                        reason: format!("failed to wrap PTY master fd: {e}"),
                    })?;
                let writer: Pin<Box<dyn AsyncWrite + Send>> =
                    Box::pin(AsyncFdWriter::new(Arc::clone(&async_master), false));
                let reader: Pin<Box<dyn AsyncRead + Send>> =
                    Box::pin(AsyncFdReader::new(async_master, true));
                (Some(writer), ProcessOutput::Terminal(reader))
            } else {
                if fds.len() < 2 {
                    return Err(Error::ExecutionFailed {
                        reason: format!("expected at least 2 pipe fds, got {}", fds.len()),
                    });
                }
                let stdout_fd = fds.remove(0);
                let stderr_fd = fds.remove(0);
                let stdin_fd = if has_stdin { Some(fds.remove(0)) } else { None };

                let stdout_async =
                    wrap_async_fd(stdout_fd).map_err(|e| Error::ExecutionFailed {
                        reason: format!("failed to wrap stdout fd: {e}"),
                    })?;
                let stderr_async =
                    wrap_async_fd(stderr_fd).map_err(|e| Error::ExecutionFailed {
                        reason: format!("failed to wrap stderr fd: {e}"),
                    })?;
                let stdin_writer = match stdin_fd {
                    Some(fd) => {
                        let async_in = wrap_async_fd(fd).map_err(|e| Error::ExecutionFailed {
                            reason: format!("failed to wrap stdin fd: {e}"),
                        })?;
                        Some(Box::pin(AsyncFdWriter::new(async_in, true))
                            as Pin<Box<dyn AsyncWrite + Send>>)
                    }
                    None => None,
                };
                let stdout_reader: Pin<Box<dyn AsyncRead + Send>> =
                    Box::pin(AsyncFdReader::new(stdout_async, false));
                let stderr_reader: Pin<Box<dyn AsyncRead + Send>> =
                    Box::pin(AsyncFdReader::new(stderr_async, false));
                (
                    stdin_writer,
                    ProcessOutput::Pipes {
                        stdout: stdout_reader,
                        stderr: stderr_reader,
                    },
                )
            };

            Ok(Box::new(OciEnvironmentProcess {
                inner: LinuxProcess {
                    tree_id,
                    tty,
                    stdin,
                    output: Some(output),
                    exit_rx,
                    control: Arc::clone(&self.control),
                },
            }))
        }

        /// Start a tree the agent keeps across control loss, for a keeper to
        /// take over its streams (RFC 0009 §11).
        pub(super) async fn spawn_kept(
            &self,
            exec: EnvironmentExec,
            reattach: TreeReattachOptions,
        ) -> Result<KeptTree> {
            let tty = exec.tty;
            let (tree_id, streams, exit_rx) = self.start_tree(exec, reattach).await?;
            let expected = if tty { 1 } else { 2 };
            if streams.len() != expected {
                let _ = self.control.kill_tree(tree_id).await;
                return Err(Error::ExecutionFailed {
                    reason: format!(
                        "expected {expected} stream fds for a kept tree, got {}",
                        streams.len()
                    ),
                });
            }
            self.control.watch_kept_tree(tree_id.clone(), exit_rx);
            Ok(KeptTree { tree_id, streams })
        }

        async fn start_tree(
            &self,
            exec: EnvironmentExec,
            reattach: TreeReattachOptions,
        ) -> Result<StartedTree> {
            if self.removed.load(Ordering::Acquire) {
                return Err(Error::ExecutionFailed {
                    reason: "environment has been removed".to_owned(),
                });
            }
            let tree_id = format!(
                "t-{}-{}",
                self.tree_seq.fetch_add(1, Ordering::Relaxed),
                random_hex_4()
            );
            let term_size = exec.terminal_size.map(|s| (s.cols, s.rows));
            let (_init_pid, fds, exit_rx) = self
                .control
                .spawn_tree_with_reattach(
                    tree_id.clone(),
                    exec.argv,
                    exec.env,
                    exec.cwd.to_string_lossy().into_owned(),
                    exec.tty,
                    term_size,
                    exec.stdin,
                    self.uid,
                    self.gid,
                    self.has_shares,
                    reattach,
                )
                .await?;

            Ok((tree_id, fds, exit_rx))
        }

        pub(super) async fn lost(&self) -> EnvironmentLoss {
            let mut rx = self.control.subscribe_loss();
            if let Some(loss) = rx.borrow().clone() {
                return loss;
            }
            let _ = rx.wait_for(|v| v.is_some()).await;
            rx.borrow().clone().unwrap_or(EnvironmentLoss {
                cause: EnvironmentFailureCause::Lost,
                check: None,
                message: "environment control lost".to_owned(),
            })
        }

        pub(super) async fn wait_kept_tree_exit(&self, tree_id: String) -> Result<ExitStatus> {
            match self.control.wait_kept_tree_exit(&tree_id).await? {
                TreeExitOutcome::Exited(status) => Ok(status),
                TreeExitOutcome::Lost(reason) => Err(Error::ResourceUnavailable { reason }),
            }
        }

        pub(super) async fn kill_kept_tree(&self, tree_id: String) -> Result<()> {
            self.control.kill_tree(tree_id).await
        }

        pub(super) async fn remove(&self) -> Result<()> {
            if self.removed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            let _ = self.control.kill_all_trees().await;
            self.control.shutdown();
            if let Some(task) = self
                .egress_task
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                task.abort();
            }
            let _ = run_podman(&self.podman_bin, &build_rm_force_args(&self.container_name)).await;
            let _ = std::fs::remove_dir_all(&self.axp_dir);
            let _ = std::fs::remove_dir_all(&self.state_dir);
            let _ = self
                .dir_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            Ok(())
        }
    }

    impl Drop for LinuxHandle {
        fn drop(&mut self) {
            self.control.shutdown();
            if let Some(task) = self
                .egress_task
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                task.abort();
            }
        }
    }

    /// A started tree: its id, its raw stream descriptors and its exit watcher.
    type StartedTree = (
        String,
        Vec<std::os::fd::OwnedFd>,
        watch::Receiver<Option<TreeExitOutcome>>,
    );

    pub(super) fn agent_signal(signal: ProcessSignal) -> AgentSignal {
        match signal {
            ProcessSignal::Interrupt => AgentSignal::Interrupt,
            ProcessSignal::Terminate => AgentSignal::Terminate,
            ProcessSignal::Hangup => AgentSignal::Hangup,
            ProcessSignal::Quit => AgentSignal::Quit,
            ProcessSignal::Kill => AgentSignal::Kill,
        }
    }

    pub(super) struct LinuxProcess {
        tree_id: String,
        tty: bool,
        pub(super) stdin: Option<Pin<Box<dyn AsyncWrite + Send>>>,
        output: Option<ProcessOutput>,
        exit_rx: watch::Receiver<Option<TreeExitOutcome>>,
        control: Arc<ControlHandle>,
    }

    impl LinuxProcess {
        pub(super) fn take_output(&mut self) -> ProcessOutput {
            if let Some(out) = self.output.take() {
                out
            } else if self.tty {
                ProcessOutput::Terminal(Box::pin(tokio::io::empty()))
            } else {
                ProcessOutput::Pipes {
                    stdout: Box::pin(tokio::io::empty()),
                    stderr: Box::pin(tokio::io::empty()),
                }
            }
        }

        pub(super) fn resize(&self, size: TerminalSize) -> BoxFuture<'static, Result<()>> {
            if !self.tty {
                return Box::pin(async { Ok(()) });
            }
            let control = Arc::clone(&self.control);
            let tree_id = self.tree_id.clone();
            Box::pin(async move { control.resize(tree_id, size.cols, size.rows).await })
        }

        pub(super) fn signal(&self, signal: ProcessSignal) -> BoxFuture<'static, Result<()>> {
            let mapped = agent_signal(signal);
            let control = Arc::clone(&self.control);
            let tree_id = self.tree_id.clone();
            Box::pin(async move { control.signal(tree_id, mapped).await })
        }

        pub(super) fn kill_tree(&self) -> BoxFuture<'static, Result<()>> {
            if self.exit_rx.borrow().is_some() {
                return Box::pin(async { Ok(()) });
            }
            let control = Arc::clone(&self.control);
            let tree_id = self.tree_id.clone();
            Box::pin(async move { control.kill_tree(tree_id).await })
        }

        pub(super) async fn wait(&mut self) -> Result<ExitStatus> {
            if let Some(outcome) = self.exit_rx.borrow().clone() {
                return match outcome {
                    TreeExitOutcome::Exited(status) => Ok(status),
                    TreeExitOutcome::Lost(reason) => Err(Error::ResourceUnavailable { reason }),
                };
            }
            let _ = self.exit_rx.wait_for(|v| v.is_some()).await;
            match self.exit_rx.borrow().clone() {
                Some(TreeExitOutcome::Exited(status)) => Ok(status),
                Some(TreeExitOutcome::Lost(reason)) => Err(Error::ResourceUnavailable { reason }),
                None => Err(Error::ResourceUnavailable {
                    reason: "process wait channel closed unexpectedly".to_owned(),
                }),
            }
        }
    }

    pub(super) async fn probe(
        config: &OciProviderConfig,
        template: &EnvironmentTemplate,
    ) -> ProbeReport {
        if !config.agent_binary.is_file() {
            return ProbeReport::unavailable(format!(
                "axp-env-agent binary not found at `{}`",
                config.agent_binary.display()
            ));
        }
        if let Err(reason) = super::check_agent_binary_static(&config.agent_binary) {
            return ProbeReport::unavailable(reason);
        }
        if let Err(reason) = parse_template_user(&template.user) {
            return ProbeReport::unavailable(reason);
        }
        if let Err(reason) = validate_image_reference(&template.image, template.allow_mutable_image)
        {
            return ProbeReport::unavailable(reason);
        }

        let ver_out = match run_podman(&config.podman_bin, &["--version".to_owned()]).await {
            Ok(out) => out,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        let version = match PodmanVersion::parse(&ver_out) {
            Ok(v) => v,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        if !version.is_supported() {
            return ProbeReport::unavailable(format!(
                "podman >= 4.3 required, found {}.{}.{}",
                version.major, version.minor, version.patch
            ));
        }

        let info_out = match run_podman(
            &config.podman_bin,
            &["info".to_owned(), "--format".to_owned(), "json".to_owned()],
        )
        .await
        {
            Ok(out) => out,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        let info = match PodmanInfo::parse(&info_out) {
            Ok(i) => i,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        if let Err(reason) = info.validate_for_template(template) {
            return ProbeReport::unavailable(reason);
        }

        let exists = run_podman(
            &config.podman_bin,
            &[
                "image".to_owned(),
                "exists".to_owned(),
                template.image.clone(),
            ],
        )
        .await
        .is_ok();

        if !exists {
            match template.pull {
                ImagePullPolicy::Never => {
                    return ProbeReport::unavailable(format!(
                        "image `{}` not present locally and pull policy is `never`",
                        template.image
                    ));
                }
                ImagePullPolicy::Missing => {
                    if let Err(reason) = run_podman(
                        &config.podman_bin,
                        &["pull".to_owned(), template.image.clone()],
                    )
                    .await
                    {
                        return ProbeReport::unavailable(format!(
                            "failed to pull image `{}`: {reason}",
                            template.image
                        ));
                    }
                }
            }
        }

        let inspect_out = match run_podman(
            &config.podman_bin,
            &[
                "image".to_owned(),
                "inspect".to_owned(),
                "--format".to_owned(),
                "json".to_owned(),
                template.image.clone(),
            ],
        )
        .await
        {
            Ok(out) => out,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        let inspect = match parse_image_inspect(&inspect_out) {
            Ok(i) => i,
            Err(reason) => return ProbeReport::unavailable(reason),
        };
        if let Err(reason) =
            validate_image_inspect(&inspect, &template.image, template.allow_mutable_image)
        {
            return ProbeReport::unavailable(reason);
        }

        ProbeReport::ok(
            EnforcementTier::Container,
            vec![
                "env.process_isolation".to_owned(),
                "env.host_fs_scope".to_owned(),
                "env.host_ipc_none".to_owned(),
                "env.network_none".to_owned(),
            ],
            vec!["command".to_owned(), "terminal".to_owned()],
        )
    }

    pub(super) async fn create(
        config: &OciProviderConfig,
        mut spec: EnvironmentSpec,
    ) -> Result<Box<dyn EnvironmentHandle>> {
        if !config.agent_binary.is_file() {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "axp-env-agent binary not found at `{}`",
                    config.agent_binary.display()
                ),
                cause: None,
            });
        }
        if let Err(reason) = super::check_agent_binary_static(&config.agent_binary) {
            return Err(Error::EnvironmentBackendUnavailable {
                reason,
                cause: None,
            });
        }
        let (uid, gid) = parse_template_user(&spec.template.user)
            .map_err(|reason| Error::ExecutionFailed { reason })?;

        if spec.host_managed {
            let prev_gen =
                read_persisted_generation(&config.state_root, &spec.environment_id).unwrap_or(0);
            let next_gen = spec.generation.max(prev_gen.saturating_add(1));
            spec.generation = next_gen;
            write_persisted_generation(&config.state_root, &spec.environment_id, next_gen)
                .map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed to persist host-managed generation: {e}"),
                })?;
        }

        let (state_dir, axp_dir) =
            prepare_dirs(&config.state_root, &spec.environment_id).map_err(|e| {
                Error::ExecutionFailed {
                    reason: format!("failed to prepare state directories: {e}"),
                }
            })?;

        let container_name = container_name_for(&spec.environment_id, spec.generation);
        let mut cleanup_guard = CreateCleanupGuard {
            podman_bin: config.podman_bin.clone(),
            container_name: container_name.clone(),
            axp_dir: axp_dir.clone(),
            state_dir: state_dir.clone(),
            control: None,
            egress_abort: None,
            armed: true,
        };

        let lock = try_lock_dir(&state_dir.join("lock")).map_err(|e| Error::ExecutionFailed {
            reason: e.to_string(),
        })?;

        // Populate /axp mount directory (binary + sockets only).
        let axp_bin_dir = axp_dir.join("bin");
        std::fs::create_dir_all(&axp_bin_dir).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to create axp bin dir: {e}"),
        })?;
        set_mode(&axp_bin_dir, 0o755).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to chmod axp bin dir: {e}"),
        })?;
        let dst_agent = axp_bin_dir.join("axp-env-agent");
        std::fs::copy(&config.agent_binary, &dst_agent).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to stage axp-env-agent binary: {e}"),
        })?;
        set_mode(&dst_agent, 0o755).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to chmod staged axp-env-agent: {e}"),
        })?;

        let seccomp_path = state_dir.join("seccomp.json");
        write_seccomp_profile(&seccomp_path).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to write seccomp profile: {e}"),
        })?;
        set_mode(&seccomp_path, 0o600).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to chmod seccomp profile: {e}"),
        })?;

        let persisted = PersistedRecord {
            host_id: spec.host_id.clone(),
            environment_id: spec.environment_id.clone(),
            generation: spec.generation,
            template: spec.template.name.clone(),
            config_hash: spec.config_hash.clone(),
            host_managed: spec.host_managed,
            owner_session_id: spec.owner_session_id.as_ref().map(|s| s.0.clone()),
            uid,
            gid,
            shares: spec
                .shares
                .iter()
                .map(|s| PersistedShare {
                    host_path: s.host_path.clone(),
                    container_path: s.container_path.clone(),
                    writable: s.writable,
                    identity_token: s.identity_token.clone(),
                })
                .collect(),
            has_network: spec.has_network,
            egress_socket_path: spec.egress_socket_path.clone(),
            container_name: container_name.clone(),
            axp_dir: axp_dir.clone(),
        };
        write_persisted_record(&state_dir.join("record.json"), &persisted).map_err(|e| {
            Error::ExecutionFailed {
                reason: format!("failed to persist environment record: {e}"),
            }
        })?;

        let (pid1_tx, pid1_rx) = watch::channel(None);
        let control = ControlHandle::bind(
            axp_dir.join("control.sock"),
            spec.environment_id.clone(),
            spec.generation,
            spec.shares.clone(),
            KeyProvisionMode::Initial {
                expected_pid1: pid1_rx,
                key_file_path: Some(state_dir.join("agent.key")),
            },
            WatchConfig::default(),
        )
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to bind control.sock: {e}"),
        })?;

        cleanup_guard.control = Some(Arc::clone(&control));

        let egress_task = if spec.has_network
            && let Some(egress_target) = &spec.egress_socket_path
        {
            Some(
                spawn_egress_relay(&axp_dir.join("egress.sock"), egress_target.clone()).map_err(
                    |e| Error::ExecutionFailed {
                        reason: format!("failed to bind egress.sock relay: {e}"),
                    },
                )?,
            )
        } else {
            None
        };
        cleanup_guard.egress_abort = egress_task.as_ref().map(JoinHandle::abort_handle);

        let run_args = build_run_args(&PodmanRunParams {
            container_name: &container_name,
            spec: &spec,
            axp_dir: &axp_dir,
            seccomp_profile: &seccomp_path,
        })
        .map_err(|reason| Error::ExecutionFailed { reason })?;

        if let Err(reason) = run_podman(&config.podman_bin, &run_args).await {
            cleanup_guard.disarm();
            cleanup_failed_create(
                &config.podman_bin,
                &container_name,
                &control,
                egress_task,
                &axp_dir,
                &state_dir,
            )
            .await;
            return Err(Error::ExecutionFailed { reason });
        }

        let pid1 = match inspect_container_pid(&config.podman_bin, &container_name).await {
            Ok(pid) => pid,
            Err(reason) => {
                cleanup_guard.disarm();
                cleanup_failed_create(
                    &config.podman_bin,
                    &container_name,
                    &control,
                    egress_task,
                    &axp_dir,
                    &state_dir,
                )
                .await;
                return Err(Error::ExecutionFailed { reason });
            }
        };
        let _ = pid1_tx.send(Some(pid1));

        if let Err(err) = control.wait_authenticated(INITIAL_CONNECT_TIMEOUT).await {
            cleanup_guard.disarm();
            cleanup_failed_create(
                &config.podman_bin,
                &container_name,
                &control,
                egress_task,
                &axp_dir,
                &state_dir,
            )
            .await;
            return Err(err);
        }

        let validation =
            match run_instance_validation(&control, &spec.shares, spec.has_network, uid, gid).await
            {
                Ok(v) => v,
                Err(err) => {
                    cleanup_guard.disarm();
                    cleanup_failed_create(
                        &config.podman_bin,
                        &container_name,
                        &control,
                        egress_task,
                        &axp_dir,
                        &state_dir,
                    )
                    .await;
                    return Err(err);
                }
            };

        control.start_watchers();
        cleanup_guard.disarm();

        Ok(Box::new(OciEnvironmentHandle {
            inner: LinuxHandle {
                validation,
                podman_bin: config.podman_bin.clone(),
                container_name,
                state_dir,
                axp_dir,
                uid,
                gid,
                has_shares: !spec.shares.is_empty(),
                control,
                egress_task: Mutex::new(egress_task),
                dir_lock: Mutex::new(Some(lock)),
                tree_seq: AtomicU64::new(1),
                removed: AtomicBool::new(false),
            },
        }))
    }

    pub(super) async fn existing(
        config: &OciProviderConfig,
        host_id: &str,
    ) -> Result<Vec<EnvironmentRecord>> {
        let ps_out = match run_podman(&config.podman_bin, &build_ps_args(host_id)).await {
            Ok(out) => out,
            Err(reason) => {
                return Err(Error::EnvironmentBackendUnavailable {
                    reason,
                    cause: None,
                });
            }
        };
        let containers =
            parse_ps_json(&ps_out).map_err(|reason| Error::ExecutionFailed { reason })?;

        let state_base = config.state_root.join("state");
        let mut records = Vec::new();
        for ctr in containers {
            let Some(env_id) = ctr.labels.get("axp.environment_id") else {
                continue;
            };
            let state_dir = state_base.join(sanitize_dir_component(env_id));
            let record_path = state_dir.join("record.json");
            let Ok(persisted) = read_persisted_record(&record_path) else {
                continue;
            };
            if persisted.host_id != host_id || persisted.environment_id != *env_id {
                continue;
            }
            let generation = ctr
                .labels
                .get("axp.generation")
                .and_then(|g| g.parse::<u64>().ok())
                .unwrap_or(persisted.generation);
            let config_hash = ctr
                .labels
                .get("axp.config_hash")
                .cloned()
                .unwrap_or(persisted.config_hash);
            records.push(EnvironmentRecord {
                environment_id: persisted.environment_id,
                generation,
                template: persisted.template,
                config_hash,
                host_managed: persisted.host_managed,
                owner_session_id: persisted.owner_session_id.map(SessionId),
                egress_socket_path: None,
            });
        }
        Ok(records)
    }

    pub(super) async fn adopt(
        config: &OciProviderConfig,
        record: &EnvironmentRecord,
        restored_tree_ids: &HashSet<String>,
    ) -> Result<AdoptedOciEnvironment> {
        let state_base = config.state_root.join("state");
        let state_dir = state_base.join(sanitize_dir_component(&record.environment_id));
        if !state_dir.is_dir() {
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "missing state directory for environment `{}`",
                    record.environment_id
                ),
            });
        }

        // Step 1: Take exclusive state-directory lock (if held, leave container untouched).
        let lock = try_lock_dir(&state_dir.join("lock")).map_err(|e| Error::ExecutionFailed {
            reason: e.to_string(),
        })?;

        let fallback_axp_dir = config
            .state_root
            .join("m")
            .join(short_hash_hex(&record.environment_id));
        let persisted = match read_persisted_record(&state_dir.join("record.json")) {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&fallback_axp_dir);
                let _ = std::fs::remove_dir_all(&state_dir);
                return Err(Error::ExecutionFailed {
                    reason: format!("failed to read persisted record: {e}"),
                });
            }
        };

        if persisted.environment_id != record.environment_id
            || persisted.generation != record.generation
            || persisted.config_hash != record.config_hash
        {
            let _ = run_podman(
                &config.podman_bin,
                &build_rm_force_args(&persisted.container_name),
            )
            .await;
            let _ = std::fs::remove_dir_all(&persisted.axp_dir);
            let _ = std::fs::remove_dir_all(&state_dir);
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "persisted record mismatch for environment `{}`",
                    record.environment_id
                ),
            });
        }

        let key_hex = match std::fs::read_to_string(state_dir.join("agent.key")) {
            Ok(k) => k,
            Err(e) => {
                let _ = run_podman(
                    &config.podman_bin,
                    &build_rm_force_args(&persisted.container_name),
                )
                .await;
                let _ = std::fs::remove_dir_all(&persisted.axp_dir);
                let _ = std::fs::remove_dir_all(&state_dir);
                return Err(Error::ExecutionFailed {
                    reason: format!("failed to read agent key: {e}"),
                });
            }
        };
        let key = match hex_decode_32(key_hex.trim()) {
            Ok(k) => k,
            Err(e) => {
                let _ = run_podman(
                    &config.podman_bin,
                    &build_rm_force_args(&persisted.container_name),
                )
                .await;
                let _ = std::fs::remove_dir_all(&persisted.axp_dir);
                let _ = std::fs::remove_dir_all(&state_dir);
                return Err(Error::ExecutionFailed {
                    reason: format!("invalid persisted agent key: {e}"),
                });
            }
        };

        // Ensure container is actually running.
        let pid1 = match inspect_container_pid(&config.podman_bin, &persisted.container_name).await
        {
            Ok(pid) => pid,
            Err(reason) => {
                let _ = run_podman(
                    &config.podman_bin,
                    &build_rm_force_args(&persisted.container_name),
                )
                .await;
                let _ = std::fs::remove_dir_all(&persisted.axp_dir);
                let _ = std::fs::remove_dir_all(&state_dir);
                return Err(Error::ExecutionFailed {
                    reason: format!("container not running during adopt: {reason}"),
                });
            }
        };

        let shares: Vec<ShareSpec> = persisted
            .shares
            .iter()
            .map(|s| ShareSpec {
                host_path: s.host_path.clone(),
                container_path: s.container_path.clone(),
                writable: s.writable,
                identity_token: s.identity_token.clone(),
            })
            .collect();

        // Step 2: Listen on control.sock with persisted key and await HMAC reconnect up to 30s.
        let control = match ControlHandle::bind(
            persisted.axp_dir.join("control.sock"),
            persisted.environment_id.clone(),
            persisted.generation,
            shares.clone(),
            KeyProvisionMode::ReconnectOnly { key },
            WatchConfig::default(),
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = run_podman(
                    &config.podman_bin,
                    &build_rm_force_args(&persisted.container_name),
                )
                .await;
                let _ = std::fs::remove_dir_all(&persisted.axp_dir);
                let _ = std::fs::remove_dir_all(&state_dir);
                return Err(Error::ExecutionFailed {
                    reason: format!("failed to bind control.sock for adopt: {e}"),
                });
            }
        };
        control.set_container_pid1(pid1);

        // Step 5 (relay ready for after adoption): bind egress.sock relay if network enabled.
        let egress_target = record
            .egress_socket_path
            .clone()
            .or_else(|| persisted.egress_socket_path.clone());
        let egress_task = if persisted.has_network
            && let Some(egress_target) = egress_target
        {
            match spawn_egress_relay(&persisted.axp_dir.join("egress.sock"), egress_target) {
                Ok(t) => Some(t),
                Err(e) => {
                    cleanup_failed_create(
                        &config.podman_bin,
                        &persisted.container_name,
                        &control,
                        None,
                        &persisted.axp_dir,
                        &state_dir,
                    )
                    .await;
                    return Err(Error::ExecutionFailed {
                        reason: format!("failed to bind egress.sock during adopt: {e}"),
                    });
                }
            }
        } else {
            None
        };

        if let Err(err) = control.wait_authenticated(ADOPT_RECONNECT_TIMEOUT).await {
            cleanup_failed_create(
                &config.podman_bin,
                &persisted.container_name,
                &control,
                egress_task,
                &persisted.axp_dir,
                &state_dir,
            )
            .await;
            return Err(err);
        }

        // Step 3: Reconcile kept trees on protocol 2+ or kill all trees on protocol 1.
        let kept_trees = match control.reconcile_kept_trees(restored_tree_ids).await {
            Ok(trees) => trees,
            Err(err) => {
                cleanup_failed_create(
                    &config.podman_bin,
                    &persisted.container_name,
                    &control,
                    egress_task,
                    &persisted.axp_dir,
                    &state_dir,
                )
                .await;
                return Err(err);
            }
        };

        // Step 4: Run instance validation again.
        let validation = match run_instance_validation(
            &control,
            &shares,
            persisted.has_network,
            persisted.uid,
            persisted.gid,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                cleanup_failed_create(
                    &config.podman_bin,
                    &persisted.container_name,
                    &control,
                    egress_task,
                    &persisted.axp_dir,
                    &state_dir,
                )
                .await;
                return Err(err);
            }
        };

        control.start_watchers();

        Ok(AdoptedOciEnvironment {
            handle: OciEnvironmentHandle {
                inner: LinuxHandle {
                    validation,
                    podman_bin: config.podman_bin.clone(),
                    container_name: persisted.container_name,
                    state_dir,
                    axp_dir: persisted.axp_dir,
                    uid: persisted.uid,
                    gid: persisted.gid,
                    has_shares: !shares.is_empty(),
                    control,
                    egress_task: Mutex::new(egress_task),
                    dir_lock: Mutex::new(Some(lock)),
                    tree_seq: AtomicU64::new(1),
                    removed: AtomicBool::new(false),
                },
            },
            kept_trees,
        })
    }

    pub(super) async fn remove_unadopted(
        config: &OciProviderConfig,
        record: &EnvironmentRecord,
    ) -> Result<()> {
        let state_dir = config
            .state_root
            .join("state")
            .join(sanitize_dir_component(&record.environment_id));
        let fallback_axp_dir = config
            .state_root
            .join("m")
            .join(short_hash_hex(&record.environment_id));

        if state_dir.is_dir() {
            let _lock =
                try_lock_dir(&state_dir.join("lock")).map_err(|e| Error::ExecutionFailed {
                    reason: e.to_string(),
                })?;
            let (container_name, axp_dir) =
                match read_persisted_record(&state_dir.join("record.json")) {
                    Ok(p) => (p.container_name, p.axp_dir),
                    Err(_) => (
                        container_name_for(&record.environment_id, record.generation),
                        fallback_axp_dir,
                    ),
                };
            let _ = run_podman(&config.podman_bin, &build_rm_force_args(&container_name)).await;
            let _ = std::fs::remove_dir_all(&axp_dir);
            let _ = std::fs::remove_dir_all(&state_dir);
        } else {
            let container_name = container_name_for(&record.environment_id, record.generation);
            let _ = run_podman(&config.podman_bin, &build_rm_force_args(&container_name)).await;
            let _ = std::fs::remove_dir_all(&fallback_axp_dir);
        }
        Ok(())
    }

    async fn run_instance_validation(
        control: &ControlHandle,
        shares: &[ShareSpec],
        has_network: bool,
        uid: u32,
        gid: u32,
    ) -> Result<InstanceValidation> {
        let marker_file_path =
            std::env::temp_dir().join(format!("axp-env-marker-{}", random_hex_8()));
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&marker_file_path)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!(
                    "failed to create host marker file `{}`: {e}",
                    marker_file_path.display()
                ),
            })?;
        let marker_path = marker_file_path.to_string_lossy().into_owned();
        let marker_guard = TempMarkerGuard {
            path: marker_file_path,
        };

        let mut temp_share_sock = None;
        for target_share in shares
            .iter()
            .filter(|s| s.writable)
            .chain(shares.iter().filter(|s| !s.writable))
        {
            let sock_name = format!(".axp-check-{}.sock", random_hex_4());
            let host_sock = target_share.host_path.join(&sock_name);
            let _ = std::fs::remove_file(&host_sock);
            match std::os::unix::net::UnixListener::bind(&host_sock) {
                Ok(listener) => {
                    let _ = set_mode(&host_sock, 0o666);
                    let container_sock = target_share
                        .container_path
                        .join(&sock_name)
                        .to_string_lossy()
                        .into_owned();
                    temp_share_sock = Some((
                        TempShareSocketGuard {
                            host_sock_path: host_sock,
                            _listener: listener,
                        },
                        container_sock,
                    ));
                    break;
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EROFS)) => {
                    continue;
                }
                Err(e) => {
                    return Err(Error::EnvironmentValidationFailed {
                        check: "tree_unix_socket".to_owned(),
                        reason: format!(
                            "failed to bind validation share socket `{}`: {e}",
                            host_sock.display()
                        ),
                    });
                }
            }
        }

        let share_socket_path = temp_share_sock.as_ref().map(|(_, c)| c.clone());
        let had_share_socket = share_socket_path.is_some();
        let share_checks: Vec<ShareCheckSpec> = shares
            .iter()
            .map(|s| ShareCheckSpec {
                container_path: s.container_path.to_string_lossy().into_owned(),
                writable: s.writable,
                expected_identity: Some(s.identity_token.clone()),
            })
            .collect();

        let report = control
            .validate(
                share_checks,
                marker_path,
                share_socket_path,
                has_network,
                uid,
                gid,
            )
            .await?;

        drop(temp_share_sock);
        drop(marker_guard);

        verify_validation_report(shares, has_network, had_share_socket, &report)
    }

    fn verify_validation_report(
        shares: &[ShareSpec],
        has_network: bool,
        had_share_socket: bool,
        report: &ValidationReport,
    ) -> Result<InstanceValidation> {
        if let Some(failed) = &report.failed_check {
            return Err(Error::EnvironmentValidationFailed {
                check: failed.clone(),
                reason: format!("instance validation failed at check `{failed}`"),
            });
        }

        let shares_verified = validate_shares_observation(shares, &report.shares)
            .map_err(|(check, reason)| Error::EnvironmentValidationFailed { check, reason })?;

        // Check 3: network isolation (lo only + ENETUNREACH).
        if !report.lo_only || report.connect_errno != Some(libc::ENETUNREACH) {
            return Err(Error::EnvironmentValidationFailed {
                check: "network_none".to_owned(),
                reason: format!(
                    "instance validation check `network_none` failed (lo_only={}, connect_errno={:?})",
                    report.lo_only, report.connect_errno
                ),
            });
        }

        // Check 4: PID 1 & distinct PID namespace from runtime.
        let host_pid_ns = host_pid_ns_inode();
        let ns_distinct = match (&report.pid_ns_inode, &host_pid_ns) {
            (Some(ctr_ns), Some(host_ns)) => ctr_ns != host_ns,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !report.pid1_ok || !ns_distinct {
            return Err(Error::EnvironmentValidationFailed {
                check: "pid_namespace".to_owned(),
                reason: "instance validation check `pid_namespace` failed".to_owned(),
            });
        }

        // Check 5: host marker absent.
        if !report.marker_absent {
            return Err(Error::EnvironmentValidationFailed {
                check: "host_marker_absent".to_owned(),
                reason: "instance validation check `host_marker_absent` failed".to_owned(),
            });
        }

        // Check 6: tree capabilities, no_new_privs, PID ns, masked /proc.
        if !report.tree_caps_zero
            || !report.tree_no_new_privs
            || !report.tree_pid_ns_isolated
            || !report.tree_proc_masked
        {
            return Err(Error::EnvironmentValidationFailed {
                check: "tree_isolation".to_owned(),
                reason: "instance validation check `tree_isolation` failed".to_owned(),
            });
        }

        // Check 7: tree seccomp rules.
        if !report.tree_seccomp_enforced {
            return Err(Error::EnvironmentValidationFailed {
                check: "tree_seccomp".to_owned(),
                reason: "instance validation check `tree_seccomp` failed".to_owned(),
            });
        }

        // Check 8: tree Unix socket blocked against share socket when a writable share socket was bound.
        if had_share_socket && !report.tree_unix_socket_blocked {
            return Err(Error::EnvironmentValidationFailed {
                check: "tree_unix_socket".to_owned(),
                reason: "instance validation check `tree_unix_socket` failed".to_owned(),
            });
        }

        // Check 9: killing tree init kills setsid daemon.
        if !report.tree_daemon_killed {
            return Err(Error::EnvironmentValidationFailed {
                check: "tree_daemon_kill".to_owned(),
                reason: "instance validation check `tree_daemon_kill` failed".to_owned(),
            });
        }

        // Check 10: clean stdio-only descriptors.
        if !report.tree_fds_clean {
            return Err(Error::EnvironmentValidationFailed {
                check: "tree_fds_clean".to_owned(),
                reason: "instance validation check `tree_fds_clean` failed".to_owned(),
            });
        }

        let mut guarantees = vec![
            "env.process_isolation".to_owned(),
            "env.host_fs_scope".to_owned(),
            "env.host_ipc_none".to_owned(),
        ];
        if !has_network {
            guarantees.push("env.network_none".to_owned());
        }

        let checks_run = vec![
            "share_identity".to_owned(),
            "share_flags".to_owned(),
            "network_none".to_owned(),
            "pid_namespace".to_owned(),
            "host_marker_absent".to_owned(),
            "tree_isolation".to_owned(),
            "tree_seccomp".to_owned(),
            "tree_unix_socket".to_owned(),
            "tree_daemon_kill".to_owned(),
            "tree_fds_clean".to_owned(),
        ];

        Ok(InstanceValidation {
            guarantees,
            checks_run,
            shares_verified,
        })
    }

    fn spawn_egress_relay(
        listen_sock: &Path,
        target_sock: PathBuf,
    ) -> std::io::Result<JoinHandle<()>> {
        let _ = std::fs::remove_file(listen_sock);
        let std_listener = std::os::unix::net::UnixListener::bind(listen_sock)?;
        set_mode(listen_sock, 0o666)?;
        sys_linux::set_nonblocking(std_listener.as_raw_fd())?;
        let listener = tokio::net::UnixListener::from_std(std_listener)?;

        Ok(tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                while tasks.try_join_next().is_some() {}
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((mut inbound, _)) = res else {
                            break;
                        };
                        let target = target_sock.clone();
                        tasks.spawn(async move {
                            if let Ok(mut outbound) = tokio::net::UnixStream::connect(&target).await {
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                        });
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            tasks.abort_all();
        }))
    }

    async fn run_podman(podman_bin: &Path, args: &[String]) -> std::result::Result<String, String> {
        let output = Command::new(podman_bin)
            .args(args)
            .output()
            .await
            .map_err(|e| format!("failed to execute `{}`: {e}", podman_bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(format!(
                "`{} {}` failed ({}): {detail}",
                podman_bin.display(),
                args.join(" "),
                output.status
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn inspect_container_pid(
        podman_bin: &Path,
        container_name: &str,
    ) -> std::result::Result<u32, String> {
        let out = run_podman(podman_bin, &build_inspect_pid_args(container_name)).await?;
        parse_inspect_pid(&out)
    }

    async fn cleanup_failed_create(
        podman_bin: &Path,
        container_name: &str,
        control: &ControlHandle,
        egress_task: Option<JoinHandle<()>>,
        axp_dir: &Path,
        state_dir: &Path,
    ) {
        control.shutdown();
        if let Some(task) = egress_task {
            task.abort();
        }
        let _ = run_podman(podman_bin, &build_rm_force_args(container_name)).await;
        let _ = std::fs::remove_dir_all(axp_dir);
        let _ = std::fs::remove_dir_all(state_dir);
    }

    fn prepare_dirs(
        state_root: &Path,
        environment_id: &str,
    ) -> std::io::Result<(PathBuf, PathBuf)> {
        std::fs::create_dir_all(state_root)?;
        // Root must be traversable (`0711`) so subordinate UIDs can reach `m/` without listing.
        set_mode(state_root, 0o711)?;

        let state_base = state_root.join("state");
        std::fs::create_dir_all(&state_base)?;
        set_mode(&state_base, 0o700)?;

        let state_dir = state_base.join(sanitize_dir_component(environment_id));
        std::fs::create_dir_all(&state_dir)?;
        set_mode(&state_dir, 0o700)?;

        let mount_base = state_root.join("m");
        std::fs::create_dir_all(&mount_base)?;
        set_mode(&mount_base, 0o711)?;

        let axp_dir = mount_base.join(short_hash_hex(environment_id));
        std::fs::create_dir_all(&axp_dir)?;
        set_mode(&axp_dir, 0o755)?;

        Ok((state_dir, axp_dir))
    }

    fn sanitize_dir_component(id: &str) -> String {
        let cleaned: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            format!("env_{}", short_hash_hex(id))
        } else {
            cleaned
        }
    }

    fn short_hash_hex(input: &str) -> String {
        // 64-bit FNV-1a gives a fixed 16-char directory component so `sun_path` stays compact.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in input.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        format!("{hash:016x}")
    }

    fn random_hex_4() -> String {
        let mut buf = [0u8; 4];
        let _ = getrandom::getrandom(&mut buf);
        hex_encode(&buf)
    }

    fn random_hex_8() -> String {
        let mut buf = [0u8; 8];
        let _ = getrandom::getrandom(&mut buf);
        hex_encode(&buf)
    }

    fn write_persisted_record(path: &Path, record: &PersistedRecord) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()
    }

    fn read_persisted_record(path: &Path) -> std::io::Result<PersistedRecord> {
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    fn generation_file_path(state_root: &Path, environment_id: &str) -> PathBuf {
        state_root
            .join("generations")
            .join(sanitize_dir_component(environment_id))
    }

    fn read_persisted_generation(state_root: &Path, environment_id: &str) -> Option<u64> {
        let raw = std::fs::read_to_string(generation_file_path(state_root, environment_id)).ok()?;
        raw.trim().parse::<u64>().ok()
    }

    fn write_persisted_generation(
        state_root: &Path,
        environment_id: &str,
        generation: u64,
    ) -> std::io::Result<()> {
        let path = generation_file_path(state_root, environment_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            set_mode(parent, 0o700)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(generation.to_string().as_bytes())?;
        file.sync_all()
    }
}

/// Verify `agent_binary` is a statically linked Linux ELF (no `PT_INTERP` program header).
pub fn check_agent_binary_static(path: &std::path::Path) -> std::result::Result<(), String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| {
        format!(
            "failed to open axp-env-agent binary `{}`: {e}",
            path.display()
        )
    })?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "failed to read axp-env-agent binary `{}`: {e}",
                    path.display()
                ));
            }
        }
    }
    validate_static_linux_elf(&buf[..total])
}

/// Parse an ELF header + program headers from `bytes` (up to 64 KiB) and reject
/// non-Linux ELFs or any binary with a `PT_INTERP` (3) program header.
pub fn validate_static_linux_elf(bytes: &[u8]) -> std::result::Result<(), String> {
    const PT_INTERP: u32 = 3;
    const EI_CLASS: usize = 4;
    const EI_DATA: usize = 5;
    const EI_OSABI: usize = 7;
    const ELFCLASS32: u8 = 1;
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const ELFDATA2MSB: u8 = 2;
    const ELFOSABI_NONE: u8 = 0;
    const ELFOSABI_LINUX: u8 = 3;

    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return Err("agent binary is not a valid ELF executable".to_owned());
    }
    let osabi = bytes[EI_OSABI];
    if osabi != ELFOSABI_NONE && osabi != ELFOSABI_LINUX {
        return Err(format!(
            "agent binary is not a Linux ELF (EI_OSABI={osabi})"
        ));
    }
    let le = match bytes[EI_DATA] {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        other => {
            return Err(format!(
                "agent binary has unsupported ELF endianness ({other})"
            ));
        }
    };
    let read_u16 = |off: usize| -> u16 {
        let b = [bytes[off], bytes[off + 1]];
        if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let read_u32 = |off: usize| -> u32 {
        let b = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let read_u64 = |off: usize| -> u64 {
        let b = [
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ];
        if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    let (phoff, phentsize, phnum) = match bytes[EI_CLASS] {
        ELFCLASS64 => {
            if bytes.len() < 64 {
                return Err("agent binary ELF64 header is truncated".to_owned());
            }
            (
                usize::try_from(read_u64(32)).map_err(|_| "ELF64 e_phoff overflow".to_owned())?,
                usize::from(read_u16(54)),
                usize::from(read_u16(56)),
            )
        }
        ELFCLASS32 => (
            usize::try_from(read_u32(28)).map_err(|_| "ELF32 e_phoff overflow".to_owned())?,
            usize::from(read_u16(42)),
            usize::from(read_u16(44)),
        ),
        other => {
            return Err(format!("agent binary has unsupported ELF class ({other})"));
        }
    };

    if phnum == 0 || phentsize < 4 {
        return Err("agent binary has no valid ELF program headers".to_owned());
    }
    let table_end = phoff
        .checked_add(phnum.saturating_mul(phentsize))
        .ok_or_else(|| "agent binary ELF program header table overflows".to_owned())?;
    if table_end > bytes.len() {
        return Err("agent binary ELF program headers extend past 64 KiB header window".to_owned());
    }

    for idx in 0..phnum {
        let off = phoff + idx * phentsize;
        if read_u32(off) == PT_INTERP {
            return Err("agent binary must be statically linked (found PT_INTERP)".to_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_elf64(osabi: u8, ph_types: &[u32]) -> Vec<u8> {
        let phoff = 64usize;
        let phentsize = 56usize;
        let mut buf = vec![0u8; phoff + ph_types.len() * phentsize];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[7] = osabi;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&(phentsize as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&(ph_types.len() as u16).to_le_bytes());
        for (idx, p_type) in ph_types.iter().enumerate() {
            let off = phoff + idx * phentsize;
            buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        }
        buf
    }

    #[test]
    fn default_config_uses_podman_and_env_overrides() {
        let cfg = OciProviderConfig::default();
        assert_eq!(cfg.podman_bin, PathBuf::from("podman"));
        assert!(cfg.state_root.ends_with("axp-env-oci"));
    }

    #[test]
    fn provider_id_is_oci() {
        let provider = OciEnvironmentProvider::default();
        assert_eq!(provider.id(), "oci");
    }

    #[test]
    fn static_vs_dynamic_elf_detection() {
        // Static ELF64 (PT_LOAD = 1, PT_GNU_STACK = 0x6474e551) -> ok.
        let static_elf = make_elf64(0, &[1, 0x6474_e551]);
        assert!(validate_static_linux_elf(&static_elf).is_ok());

        // Dynamic ELF64 (PT_PHDR = 6, PT_INTERP = 3, PT_LOAD = 1) -> rejected.
        let dynamic_elf = make_elf64(3, &[6, 3, 1]);
        let err = validate_static_linux_elf(&dynamic_elf).expect_err("PT_INTERP must fail");
        assert_eq!(
            err,
            "agent binary must be statically linked (found PT_INTERP)"
        );

        // Non-Linux OSABI (e.g. FreeBSD = 9) -> rejected.
        let freebsd_elf = make_elf64(9, &[1]);
        assert!(validate_static_linux_elf(&freebsd_elf).is_err());

        // Non-ELF -> rejected.
        assert!(validate_static_linux_elf(b"#!/bin/sh\necho hi\n").is_err());
    }
}
