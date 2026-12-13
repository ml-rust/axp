//! `oci` environment provider implementation (RFC 0006 §8.2).
//!
//! Uses rootless Podman 4.3+ on Linux. On non-Linux targets, `probe()` reports
//! unavailable and lifecycle operations return [`Error::EnvironmentBackendUnavailable`].

use std::path::PathBuf;

#[cfg(not(target_os = "linux"))]
use axp_core::Error;
use axp_core::Result;
use axp_core::environment::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ExitStatus,
    InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, TerminalSize,
};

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
            Box::pin(linux_impl::adopt(&self.config, record))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = record;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "oci provider requires Linux".to_owned(),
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
                })
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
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
        InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, ShareSpec, TerminalSize,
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
        ControlHandle, KeyProvisionMode, WatchConfig, validate_shares_observation,
    };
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

    pub(super) struct LinuxHandle {
        pub(super) validation: InstanceValidation,
        podman_bin: PathBuf,
        container_name: String,
        state_dir: PathBuf,
        axp_dir: PathBuf,
        uid: u32,
        gid: u32,
        has_shares: bool,
        control: Arc<ControlHandle>,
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
            let (_init_pid, mut fds, exit_rx) = self
                .control
                .spawn_tree(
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
                )
                .await?;

            let (stdin, output): (Option<Pin<Box<dyn AsyncWrite + Send>>>, ProcessOutput) = if exec
                .tty
            {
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
                let stdin_fd = if exec.stdin {
                    Some(fds.remove(0))
                } else {
                    None
                };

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
                    tty: exec.tty,
                    stdin,
                    output: Some(output),
                    exit_rx,
                    control: Arc::clone(&self.control),
                },
            }))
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

    pub(super) struct LinuxProcess {
        tree_id: String,
        tty: bool,
        pub(super) stdin: Option<Pin<Box<dyn AsyncWrite + Send>>>,
        output: Option<ProcessOutput>,
        exit_rx: watch::Receiver<Option<ExitStatus>>,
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
            let mapped = match signal {
                ProcessSignal::Interrupt => AgentSignal::Interrupt,
                ProcessSignal::Terminate => AgentSignal::Terminate,
                ProcessSignal::Hangup => AgentSignal::Hangup,
                ProcessSignal::Quit => AgentSignal::Quit,
                ProcessSignal::Kill => AgentSignal::Kill,
            };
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
            if let Some(status) = self.exit_rx.borrow().clone() {
                return Ok(status);
            }
            let _ = self.exit_rx.wait_for(|v| v.is_some()).await;
            Ok(self.exit_rx.borrow().clone().unwrap_or(ExitStatus {
                code: None,
                signal: Some("SIGKILL".to_owned()),
            }))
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
        spec: EnvironmentSpec,
    ) -> Result<Box<dyn EnvironmentHandle>> {
        if !config.agent_binary.is_file() {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "axp-env-agent binary not found at `{}`",
                    config.agent_binary.display()
                ),
            });
        }
        let (uid, gid) = parse_template_user(&spec.template.user)
            .map_err(|reason| Error::ExecutionFailed { reason })?;

        let (state_dir, axp_dir) =
            prepare_dirs(&config.state_root, &spec.environment_id).map_err(|e| {
                Error::ExecutionFailed {
                    reason: format!("failed to prepare state directories: {e}"),
                }
            })?;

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

        let container_name = container_name_for(&spec.environment_id, spec.generation);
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

        let run_args = build_run_args(&PodmanRunParams {
            container_name: &container_name,
            spec: &spec,
            axp_dir: &axp_dir,
            seccomp_profile: &seccomp_path,
        })
        .map_err(|reason| Error::ExecutionFailed { reason })?;

        if let Err(reason) = run_podman(&config.podman_bin, &run_args).await {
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
            Err(reason) => return Err(Error::EnvironmentBackendUnavailable { reason }),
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
            });
        }
        Ok(records)
    }

    pub(super) async fn adopt(
        config: &OciProviderConfig,
        record: &EnvironmentRecord,
    ) -> Result<Box<dyn EnvironmentHandle>> {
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

        let persisted = match read_persisted_record(&state_dir.join("record.json")) {
            Ok(p) => p,
            Err(e) => {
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
                return Err(Error::ExecutionFailed {
                    reason: format!("invalid persisted agent key: {e}"),
                });
            }
        };

        // Ensure container is actually running.
        if let Err(reason) =
            inspect_container_pid(&config.podman_bin, &persisted.container_name).await
        {
            let _ = run_podman(
                &config.podman_bin,
                &build_rm_force_args(&persisted.container_name),
            )
            .await;
            return Err(Error::ExecutionFailed {
                reason: format!("container not running during adopt: {reason}"),
            });
        }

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
                return Err(Error::ExecutionFailed {
                    reason: format!("failed to bind control.sock for adopt: {e}"),
                });
            }
        };

        // Step 5 (relay ready for after adoption): bind egress.sock relay if network enabled.
        let egress_task = if persisted.has_network
            && let Some(egress_target) = &persisted.egress_socket_path
        {
            match spawn_egress_relay(
                &persisted.axp_dir.join("egress.sock"),
                egress_target.clone(),
            ) {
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

        // Step 3: Kill any remaining trees from before restart.
        if let Err(err) = control.kill_all_trees().await {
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

        Ok(Box::new(OciEnvironmentHandle {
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
        }))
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

        let temp_share_sock = if shares.is_empty() {
            None
        } else {
            let target_share = shares.iter().find(|s| s.writable).unwrap_or(&shares[0]);
            let sock_name = format!(".axp-check-{}.sock", random_hex_4());
            let host_sock = target_share.host_path.join(&sock_name);
            let _ = std::fs::remove_file(&host_sock);
            let listener = std::os::unix::net::UnixListener::bind(&host_sock).map_err(|e| {
                Error::ExecutionFailed {
                    reason: format!(
                        "failed to bind validation share socket `{}`: {e}",
                        host_sock.display()
                    ),
                }
            })?;
            let _ = set_mode(&host_sock, 0o666);
            let container_sock = target_share
                .container_path
                .join(&sock_name)
                .to_string_lossy()
                .into_owned();
            Some((
                TempShareSocketGuard {
                    host_sock_path: host_sock,
                    _listener: listener,
                },
                container_sock,
            ))
        };

        let share_socket_path = temp_share_sock.as_ref().map(|(_, c)| c.clone());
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

        verify_validation_report(shares, has_network, &report)
    }

    fn verify_validation_report(
        shares: &[ShareSpec],
        has_network: bool,
        report: &ValidationReport,
    ) -> Result<InstanceValidation> {
        if let Some(failed) = &report.failed_check {
            return Err(Error::ExecutionFailed {
                reason: format!("instance validation failed at check `{failed}`"),
            });
        }

        let shares_verified =
            validate_shares_observation(shares, &report.shares).map_err(|(chk, msg)| {
                Error::ExecutionFailed {
                    reason: format!("instance validation check `{chk}` failed: {msg}"),
                }
            })?;

        // Check 3: network isolation (lo only + ENETUNREACH).
        if !report.lo_only || report.connect_errno != Some(libc::ENETUNREACH) {
            return Err(Error::ExecutionFailed {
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
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `pid_namespace` failed".to_owned(),
            });
        }

        // Check 5: host marker absent.
        if !report.marker_absent {
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `host_marker_absent` failed".to_owned(),
            });
        }

        // Check 6: tree capabilities, no_new_privs, PID ns, masked /proc.
        if !report.tree_caps_zero
            || !report.tree_no_new_privs
            || !report.tree_pid_ns_isolated
            || !report.tree_proc_masked
        {
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `tree_isolation` failed".to_owned(),
            });
        }

        // Check 7: tree seccomp rules.
        if !report.tree_seccomp_enforced {
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `tree_seccomp` failed".to_owned(),
            });
        }

        // Check 8: tree Unix socket blocked against share socket when shares exist.
        if !shares.is_empty() && !report.tree_unix_socket_blocked {
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `tree_unix_socket` failed".to_owned(),
            });
        }

        // Check 9: killing tree init kills setsid daemon.
        if !report.tree_daemon_killed {
            return Err(Error::ExecutionFailed {
                reason: "instance validation check `tree_daemon_kill` failed".to_owned(),
            });
        }

        // Check 10: clean stdio-only descriptors.
        if !report.tree_fds_clean {
            return Err(Error::ExecutionFailed {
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
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    break;
                };
                let target = target_sock.clone();
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::UnixStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
