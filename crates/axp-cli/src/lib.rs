//! `axp-cli` — command-line interface for the AXP runtime.
//!
//! All logic lives here; `main.rs` is a one-liner that delegates to [`run`].

mod client_cmd;
mod demo;
mod env_cmd;
mod mcp_config;
use clap::Parser;

/// AXP — Agent Execution Protocol runtime.
#[derive(Debug, Parser)]
#[command(name = "axp", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Top-level subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Run the AXP runtime as an HTTP (JSON-RPC + SSE) server.
    Serve(Box<ServeArgs>),
    /// Connect to a local or remote AXP server and persist the active session profile.
    Connect(Box<client_cmd::ConnectArgs>),
    /// List authorized capabilities on the active AXP session.
    Index(client_cmd::IndexArgs),
    /// Show the signature and schema for one capability on the active AXP session.
    Describe(client_cmd::DescribeArgs),
    /// Run a capability on the active AXP session (waits inline or streams SSE).
    Run(client_cmd::RunArgs),
    /// Respond to a pending approval prompt for a paused job.
    Respond(client_cmd::RespondArgs),
    /// Download artifacts from the active AXP session.
    Artifact {
        #[command(subcommand)]
        command: client_cmd::ArtifactCommand,
    },
    /// Close the active AXP session and remove the saved local profile.
    Disconnect(client_cmd::DisconnectArgs),
    /// Manage VM rootfs images and guest-kit bundles.
    Env {
        #[command(subcommand)]
        command: env_cmd::EnvCommand,
    },
    /// Manage durable host state and keeper process trees.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
    /// Run demos against an existing AXP runtime.
    Demo(demo::DemoArgs),
}

/// Subcommands for `axp state`.
#[derive(Debug, clap::Subcommand)]
pub enum StateCommand {
    /// Stop every kept process tree under a state directory while no server runs.
    Stop {
        /// Durable host state directory.
        #[arg(long = "state-dir", value_name = "PATH")]
        state_dir: std::path::PathBuf,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Arguments for the `serve` subcommand.
#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// TCP address to bind the server to (requires bootstrap token and `--workspace-root`).
    #[arg(long)]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub addr: Option<std::net::SocketAddr>,

    /// Unix domain socket path to bind the server to (default on Unix: `<run_dir>/axp.sock`).
    #[cfg(unix)]
    #[arg(long, value_name = "PATH", conflicts_with = "addr")]
    pub socket: Option<std::path::PathBuf>,

    /// Allow binding to a non-loopback IP address.
    #[arg(long = "allow-non-loopback")]
    pub allow_non_loopback: bool,

    /// Allow sessions to request the `dev-none` (unsandboxed) enforcement tier.
    #[arg(long = "allow-dev-none")]
    pub allow_dev_none: bool,

    /// [preview] Allow sessions to submit `code` jobs.
    #[arg(long = "allow-code-jobs")]
    pub allow_code_jobs: bool,

    /// Minimum protocol version accepted during session negotiation (e.g. `0.2.0` or `1.0.0`).
    #[arg(
        long = "min-protocol-version",
        value_name = "VERSION",
        default_value = axp_proto::PROTOCOL_VERSION_0_2
    )]
    pub min_protocol_version: String,

    /// Restrict session workspaces to this root directory (repeatable).
    #[arg(long = "workspace-root", value_name = "PATH")]
    pub workspace_roots: Vec<std::path::PathBuf>,

    /// Path to a file containing the bootstrap bearer token for `session.open`.
    #[arg(long = "bootstrap-token-file", value_name = "PATH")]
    pub bootstrap_token_file: Option<std::path::PathBuf>,

    /// Additional allowed HTTP `Host` header value (repeatable).
    #[arg(long = "allow-host", value_name = "HOST")]
    pub allow_hosts: Vec<String>,

    /// HTTP mount prefix for all AXP routes (e.g. `/axp`).
    #[arg(long = "base-path", value_name = "PATH", default_value = "/")]
    pub base_path: String,

    /// Optional public display title emitted by L0 endpoint discovery.
    #[arg(long = "title", value_name = "TEXT")]
    pub title: Option<String>,

    /// Optional public single-line summary emitted by L0 endpoint discovery.
    #[arg(long = "summary", value_name = "TEXT")]
    pub summary: Option<String>,

    /// Default per-session workspace root for sessions omitting `workspace` (enables remote turn-1 and MCP auto-sessions).
    #[arg(long = "default-workspace", value_name = "PATH")]
    pub default_workspace: Option<std::path::PathBuf>,

    /// Default sandbox tier for sessions omitting `sandbox_tier` (`kernel-lsm`, `container`, `process-token`, `dev-none`).
    #[arg(long = "default-sandbox-tier", value_name = "TIER")]
    pub default_sandbox_tier: Option<String>,

    /// Default capability granted to sessions omitting `capabilities` (repeatable).
    #[arg(long = "default-capability", value_name = "CAP")]
    pub default_capabilities: Vec<String>,

    /// Most a session may hold (repeatable). A `session.open` that asks for a grant no listed
    /// capability covers fails. `$workspace` stands for the session's workspace.
    #[arg(long = "max-capability", value_name = "CAP")]
    pub max_capabilities: Vec<String>,

    /// Resource limit for every sandboxed job and terminal, as `KEY=VALUE` (repeatable).
    /// Keys: `cpu` (seconds), `nofile`, `fsize`, `core`, `data` (bytes, with an optional
    /// `K`/`M`/`G`/`T` suffix). `none` sets no limit. Each is clamped to the server's own
    /// hard limit. Example: `--job-limit fsize=2G --job-limit data=none`.
    #[arg(long = "job-limit", value_name = "KEY=VALUE")]
    pub job_limits: Vec<String>,

    /// Capabilities whose matching jobs require approval before running (repeatable).
    /// Example: `--approve proc.spawn` or `--approve tool:deploy`.
    #[arg(long = "approve", value_name = "CAP")]
    pub approve_capabilities: Vec<String>,

    /// Windows AppContainer confinement mode (`auto`, `lpac`, or `standard`).
    /// `auto` tries LPAC first and falls back to standard AppContainer; `lpac` fails closed
    /// when LPAC startup checks fail instead of falling back.
    #[arg(long = "windows-appcontainer-mode", value_name = "MODE")]
    pub windows_appcontainer_mode: Option<String>,

    /// Static MCP provider id to expose through the served runtime.
    #[arg(long = "mcp-provider")]
    pub mcp_provider: Option<String>,

    /// Static MCP tool name to expose through the served runtime.
    #[arg(long = "mcp-tool")]
    pub mcp_tool: Option<String>,

    /// Static MCP tool description to expose through the served runtime.
    #[arg(long = "mcp-desc")]
    pub mcp_desc: Option<String>,

    /// Bridge program used to call the static MCP tool.
    #[arg(long = "mcp-bridge")]
    pub mcp_bridge: Option<String>,

    /// JSON static MCP config file to expose through the served runtime.
    #[arg(long = "mcp-config")]
    pub mcp_config: Option<std::path::PathBuf>,

    /// [preview] JSON environment templates and host environments config file.
    #[arg(long = "env-config", value_name = "PATH")]
    pub env_config: Option<std::path::PathBuf>,

    /// Keep sessions, jobs, job logs and artifacts in this directory, so they
    /// survive a restart (RFC 0002 §5). Without it, a restart ends every
    /// session and job. Keep the directory outside every workspace root.
    #[arg(long = "state-dir", value_name = "PATH")]
    pub state_dir: Option<std::path::PathBuf>,

    /// Maximum time in seconds a keeper keeps its process tree alive with no
    /// server (`0` disables reattach-running; maximum `86400`).
    #[arg(
        long = "reattach-window-secs",
        value_name = "SECS",
        default_value_t = 0
    )]
    pub reattach_window_secs: u64,

    /// Maximum number of concurrent keeper processes.
    #[arg(
        long = "max-keepers",
        value_name = "N",
        default_value_t = axp_core::keeper::DEFAULT_MAX_KEEPERS
    )]
    pub max_keepers: usize,

    /// Maximum number of open sessions permitted by the runtime.
    #[arg(long = "max-sessions", value_name = "N")]
    pub max_sessions: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
struct ServeMcpTool {
    provider_id: String,
    tool_name: String,
    desc: String,
    bridge_program: String,
}

#[derive(Debug, PartialEq)]
enum ServeMcpMount {
    Tool(ServeMcpTool),
    Config(mcp_config::McpConfigMount),
}

/// Entry point called from `main.rs`.
///
/// Stays synchronous and returns an [`ExitCode`](std::process::ExitCode); the `serve` arm boots a
/// Tokio runtime internally via [`tokio::runtime::Runtime::block_on`].
pub fn run() -> std::process::ExitCode {
    let cli = Cli::parse();

    match cli.command {
        None => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        Some(Command::Serve(args)) => run_async("server error", serve(*args)),
        Some(Command::Connect(args)) => {
            run_current_thread("connect error", client_cmd::connect(*args))
        }
        Some(Command::Index(args)) => run_current_thread("index error", client_cmd::index(args)),
        Some(Command::Describe(args)) => {
            run_current_thread("describe error", client_cmd::describe(args))
        }
        Some(Command::Run(args)) => run_current_thread_with(
            "run error",
            client_cmd::run_capability(args),
            client_cmd::run_exit_code,
        ),
        Some(Command::Respond(args)) => run_current_thread_with(
            "respond error",
            client_cmd::respond_job(args),
            client_cmd::run_exit_code,
        ),
        Some(Command::Artifact { command }) => match command {
            client_cmd::ArtifactCommand::Get(args) => {
                run_current_thread("artifact error", client_cmd::artifact_get(args))
            }
        },
        Some(Command::Disconnect(args)) => {
            run_current_thread("disconnect error", client_cmd::disconnect(args))
        }
        Some(Command::Env { command }) => match env_cmd::run(command) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("env error: {e}");
                std::process::ExitCode::FAILURE
            }
        },
        Some(Command::State { command }) => match command {
            StateCommand::Stop { state_dir, json } => {
                run_current_thread("state error", async move {
                    let report = axp_core::keeper::restart::stop_state_dir(&state_dir).await?;
                    if json {
                        let payload = serde_json::json!({
                            "state_dir": state_dir.display().to_string(),
                            "stopped_keepers": report.stopped_keepers,
                            "killed_groups": report.killed_groups,
                            "finalized_jobs": report.finalized_jobs,
                            "finalized_channels": report.finalized_channels,
                        });
                        println!("{}", serde_json::to_string_pretty(&payload)?);
                    } else {
                        println!(
                            "stopped {} keeper(s), killed {} process group(s), finalized {} job(s) and {} channel(s) in {}",
                            report.stopped_keepers,
                            report.killed_groups,
                            report.finalized_jobs,
                            report.finalized_channels,
                            state_dir.display()
                        );
                    }
                    Ok(())
                })
            }
        },
        Some(Command::Demo(args)) => run_async("demo error", demo::run(args)),
    }
}

fn run_async<F, E>(err_prefix: &str, fut: F) -> std::process::ExitCode
where
    F: Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start async runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(fut) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{err_prefix}: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_current_thread<F>(err_prefix: &str, fut: F) -> std::process::ExitCode
where
    F: Future<Output = Result<(), Box<dyn std::error::Error>>>,
{
    run_current_thread_with(err_prefix, fut, |_| std::process::ExitCode::FAILURE)
}

/// Like [`run_current_thread`], with `exit_code` choosing the process exit code of an error.
fn run_current_thread_with<F>(
    err_prefix: &str,
    fut: F,
    exit_code: impl FnOnce(&(dyn std::error::Error + 'static)) -> std::process::ExitCode,
) -> std::process::ExitCode
where
    F: Future<Output = Result<(), Box<dyn std::error::Error>>>,
{
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start async runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(fut) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            if !client_cmd::is_silent_exit_error(e.as_ref()) {
                eprintln!("{err_prefix}: {e}");
            }
            if client_cmd::is_cli_usage_error(e.as_ref()) {
                std::process::ExitCode::from(2)
            } else {
                exit_code(e.as_ref())
            }
        }
    }
}

/// Boot the AXP HTTP server on `args.addr` (TCP) or a Unix domain socket and serve until terminated.
async fn serve(args: ServeArgs) -> std::io::Result<()> {
    if let Some(addr) = args.addr {
        validate_serve_addr(addr, args.allow_non_loopback)?;
        let policy = build_server_policy(&args)?;
        policy.validate_tcp_listener().map_err(invalid_input)?;
        let state = build_serve_state(args, policy)?;
        state.init_windows_sandbox_if_needed().await;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        if state.policy.base_path.is_root() {
            println!("AXP runtime listening on http://{local_addr}");
        } else {
            println!(
                "AXP runtime listening on http://{local_addr}{}",
                state.policy.base_path
            );
        }
        return axp_transport::serve_with_shutdown(listener, state, shutdown_signal()).await;
    }

    #[cfg(unix)]
    {
        if args.allow_non_loopback {
            return Err(invalid_input(
                "--allow-non-loopback is only valid with --addr",
            ));
        }
        let socket_path = match args.socket.clone() {
            Some(path) => path,
            None => axp_transport::default_local_run_dir()?.join("axp.sock"),
        };
        let policy = build_server_policy(&args)?;
        let state = build_serve_state(args, policy)?;
        println!("AXP runtime listening on unix://{}", socket_path.display());
        axp_transport::serve_unix_with_shutdown(&socket_path, state, shutdown_signal()).await
    }

    #[cfg(not(unix))]
    {
        let _ = args;
        Err(invalid_input(
            "--addr is required on this platform (with --bootstrap-token-file or AXP_BOOTSTRAP_TOKEN and --workspace-root)",
        ))
    }
}

fn build_serve_state(
    args: ServeArgs,
    mut policy: axp_transport::ServerPolicy,
) -> std::io::Result<axp_transport::AppState> {
    policy.validate_startup().map_err(invalid_input)?;
    // The directory of each config or token file is reserved: a grant that
    // covers it is refused (RFC 0007 §4, RFC 0008 §4).
    #[allow(unused_mut)]
    let mut reserved_dirs: Vec<std::path::PathBuf> = [
        args.bootstrap_token_file.as_deref(),
        args.env_config.as_deref(),
        args.mcp_config.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(|file| {
        let abs = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
        abs.parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or(abs)
    })
    .collect();
    #[cfg(feature = "env-oci")]
    reserved_dirs.push(axp_env_oci::OciProviderConfig::default().state_root);
    let vm_state_root = env_cmd::default_vm_state_root();
    policy = policy
        .with_reserved_config_dirs(reserved_dirs.clone())
        .with_reserved_state_root(Some(vm_state_root.clone()));
    axp_core::set_windows_reserved_extra_dirs(reserved_dirs);
    #[cfg_attr(
        not(any(feature = "env-vz", feature = "env-hcs")),
        allow(unused_variables)
    )]
    let vm_kit_override_sha256 = args
        .env_config
        .as_deref()
        .map(read_env_config_file)
        .transpose()?
        .and_then(|cfg| cfg.vm_kit_override_sha256);
    let state = match mcp_mount(args)? {
        Some(ServeMcpMount::Tool(mount)) => axp_transport::AppState::with_mcp_tool(
            mount.provider_id,
            mount.tool_name,
            mount.desc,
            mount.bridge_program,
        )
        .map_err(std::io::Error::other)?,
        Some(ServeMcpMount::Config(mount)) => axp_transport::AppState::with_mcp_tools(
            mount.provider_id,
            mount.bridge_program,
            mount.bridge_args,
            mount.tools,
        )
        .map_err(std::io::Error::other)?,
        None => axp_transport::AppState::new(),
    };
    let state = state.try_with_policy(policy).map_err(invalid_input)?;
    if !state.policy.environment_templates.is_empty() || !state.policy.host_environments.is_empty()
    {
        #[cfg(feature = "env-oci")]
        {
            let provider =
                axp_env_oci::OciEnvironmentProvider::new(axp_env_oci::OciProviderConfig::default());
            state
                .runtime
                .environments()
                .register_provider(std::sync::Arc::new(provider))
                .map_err(|e| invalid_input(e.to_string()))?;
        }
        #[cfg(not(feature = "env-oci"))]
        {
            if state
                .policy
                .environment_templates
                .iter()
                .any(|t| t.provider == "oci")
            {
                return Err(invalid_input(
                    "environment template uses provider `oci`, but `axp-cli` was built without the `env-oci` feature",
                ));
            }
        }
        #[cfg(feature = "env-vz")]
        {
            let egress_policy = state.policy.egress_policy();
            let egress_runtime_state = axp_core::egress::EgressRuntimeState::new(&egress_policy);
            let provider = axp_env_vz::VzEnvironmentProvider::new(axp_env_vz::VzProviderConfig {
                state_root: vm_state_root.clone(),
                vm_kit_override_sha256: vm_kit_override_sha256.clone(),
                egress_policy,
                egress_runtime_state,
                host_id: "local".to_owned(),
            });
            state
                .runtime
                .environments()
                .register_provider(std::sync::Arc::new(provider))
                .map_err(|e| invalid_input(e.to_string()))?;
        }
        #[cfg(not(feature = "env-vz"))]
        {
            if state
                .policy
                .environment_templates
                .iter()
                .any(|t| t.provider == "vz")
            {
                return Err(invalid_input(
                    "environment template uses provider `vz`, but `axp-cli` was built without the `env-vz` feature",
                ));
            }
        }
        #[cfg(feature = "env-hcs")]
        {
            let egress_policy = state.policy.egress_policy();
            let egress_runtime_state = axp_core::egress::EgressRuntimeState::new(&egress_policy);
            let defaults = axp_env_hcs::HcsProviderConfig::default();
            let provider =
                axp_env_hcs::HcsEnvironmentProvider::new(axp_env_hcs::HcsProviderConfig {
                    state_root: vm_state_root,
                    vm_kit_override_sha256,
                    max_grant_walk_objects: defaults.max_grant_walk_objects,
                    egress_policy,
                    egress_runtime_state,
                    host_id: defaults.host_id,
                });
            state
                .runtime
                .environments()
                .register_provider(std::sync::Arc::new(provider))
                .map_err(|e| invalid_input(e.to_string()))?;
        }
        #[cfg(not(feature = "env-hcs"))]
        {
            if state
                .policy
                .environment_templates
                .iter()
                .any(|t| t.provider == "hcs")
            {
                return Err(invalid_input(
                    "environment template uses provider `hcs`, but `axp-cli` was built without the `env-hcs` feature",
                ));
            }
        }
    }
    Ok(state)
}

const BOOTSTRAP_TOKEN_ENV: &str = "AXP_BOOTSTRAP_TOKEN";

pub(crate) fn invalid_input(
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
}

fn validate_serve_addr(
    addr: std::net::SocketAddr,
    allow_non_loopback: bool,
) -> std::io::Result<()> {
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(invalid_input(format!(
            "refusing to bind non-loopback address {addr} without --allow-non-loopback"
        )));
    }
    Ok(())
}

fn build_server_policy(args: &ServeArgs) -> std::io::Result<axp_transport::ServerPolicy> {
    build_server_policy_with_env(args, std::env::var(BOOTSTRAP_TOKEN_ENV))
}

fn read_env_config_file(
    path: &std::path::Path,
) -> std::io::Result<axp_core::environment::EnvironmentConfigFile> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        invalid_input(format!(
            "failed to read --env-config `{}`: {e}",
            path.display()
        ))
    })?;
    let cfg: axp_core::environment::EnvironmentConfigFile =
        serde_json::from_str(&raw).map_err(|e| {
            invalid_input(format!(
                "failed to parse --env-config `{}`: {e}",
                path.display()
            ))
        })?;
    cfg.validate().map_err(|e| invalid_input(e.to_string()))?;
    Ok(cfg)
}

fn apply_env_config(
    mut policy: axp_transport::ServerPolicy,
    path: &std::path::Path,
) -> std::io::Result<axp_transport::ServerPolicy> {
    let cfg = read_env_config_file(path)?;
    if let Some(hash) = &cfg.vm_kit_override_sha256 {
        eprintln!(
            "WARNING: vm_kit_override_sha256 is set ({hash}); guest-kit verification is using an emergency override"
        );
    }
    policy = policy
        .with_environment_templates(cfg.environment_templates)
        .with_host_environments(cfg.host_environments);
    if let Some(v) = cfg.max_environments {
        policy = policy.with_max_environments(v);
    }
    if let Some(v) = cfg.max_environments_per_root_session {
        policy = policy.with_max_environments_per_root_session(v);
    }
    if let Some(v) = cfg.max_environments_creating {
        policy = policy.with_max_environments_creating(v);
    }
    if let Some(v) = cfg.max_environment_cpus_total {
        policy = policy.with_max_environment_cpus_total(v);
    }
    if let Some(v) = cfg.max_environment_memory_bytes_total {
        policy = policy.with_max_environment_memory_bytes_total(v);
    }
    if let Some(v) = cfg.max_environment_disk_bytes_total {
        policy = policy.with_max_environment_disk_bytes_total(Some(v));
    }
    if let Some(v) = cfg.environment_create_rate_per_minute {
        policy = policy.with_environment_create_rate_per_minute(v);
    }
    if let Some(v) = cfg.environment_allow_create {
        policy = policy.with_environment_allow_create(v);
    }
    Ok(policy)
}

fn build_server_policy_with_env(
    args: &ServeArgs,
    env_token: std::result::Result<String, std::env::VarError>,
) -> std::io::Result<axp_transport::ServerPolicy> {
    let bootstrap_token = resolve_bootstrap_token(args.bootstrap_token_file.as_deref(), env_token)?;

    if !axp_proto::validate_min_protocol_version(
        &args.min_protocol_version,
        axp_proto::MAX_V1_MINOR,
    ) {
        return Err(invalid_input(format!(
            "invalid --min-protocol-version `{}`: expected `0.2.0` or `1.x.y`",
            args.min_protocol_version
        )));
    }

    let mut policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(args.allow_dev_none)
        .with_allow_code_jobs(args.allow_code_jobs)
        .with_min_protocol_version(args.min_protocol_version.clone())
        .with_workspace_roots(&args.workspace_roots)
        .map_err(invalid_input)?
        .try_with_allowed_hosts(&args.allow_hosts)
        .map_err(invalid_input)?
        .with_base_path(&args.base_path)
        .map_err(invalid_input)?;

    if let Some(title) = &args.title {
        policy = policy.with_title(title).map_err(invalid_input)?;
    }
    if let Some(summary) = &args.summary {
        policy = policy.with_summary(summary).map_err(invalid_input)?;
    }
    if let Some(token) = bootstrap_token {
        policy = policy.with_bootstrap_token(&token).map_err(invalid_input)?;
    }
    if let Some(default_ws) = &args.default_workspace {
        policy = policy
            .with_default_workspace_per_session(default_ws)
            .map_err(invalid_input)?;
    }
    if let Some(raw_tier) = &args.default_sandbox_tier {
        let tier = client_cmd::parse_enforcement_tier(raw_tier).map_err(invalid_input)?;
        if tier == axp_proto::EnforcementTier::DevNone && !args.allow_dev_none {
            return Err(invalid_input(
                "--default-sandbox-tier dev-none requires --allow-dev-none",
            ));
        }
        policy = policy.with_default_sandbox_tier(tier);
    }
    if !args.default_capabilities.is_empty() {
        let wire: Vec<axp_proto::Capability> = args
            .default_capabilities
            .iter()
            .cloned()
            .map(axp_proto::Capability)
            .collect();
        policy = policy
            .with_default_capabilities_wire(&wire)
            .map_err(|e| invalid_input(format!("invalid --default-capability: {e}")))?;
    }
    if !args.max_capabilities.is_empty() {
        let wire: Vec<axp_proto::Capability> = args
            .max_capabilities
            .iter()
            .cloned()
            .map(axp_proto::Capability)
            .collect();
        policy = policy
            .with_max_capabilities_wire(wire)
            .map_err(|e| invalid_input(format!("invalid --max-capability: {e}")))?;
    }
    if !args.job_limits.is_empty() {
        policy = policy
            .with_job_limits_wire(&args.job_limits)
            .map_err(|e| invalid_input(format!("invalid --job-limit: {e}")))?;
    }
    if !args.approve_capabilities.is_empty() {
        let wire: Vec<axp_proto::Capability> = args
            .approve_capabilities
            .iter()
            .cloned()
            .map(axp_proto::Capability)
            .collect();
        policy = policy
            .with_approve_capabilities_wire(wire)
            .map_err(|e| invalid_input(format!("invalid --approve: {e}")))?;
    }
    if let Some(raw_mode) = &args.windows_appcontainer_mode {
        let mode = match raw_mode.trim().to_ascii_lowercase().as_str() {
            "auto" => axp_core::WindowsAppContainerMode::Auto,
            "lpac" => axp_core::WindowsAppContainerMode::LpacOnly,
            "standard" => axp_core::WindowsAppContainerMode::Standard,
            other => {
                return Err(invalid_input(format!(
                    "invalid --windows-appcontainer-mode `{other}`: expected `auto`, `lpac`, or `standard`"
                )));
            }
        };
        policy = policy.with_windows_appcontainer_mode(mode);
    }

    if let Some(env_config_path) = &args.env_config {
        policy = apply_env_config(policy, env_config_path)?;
    }
    if let Some(dir) = &args.state_dir {
        let dir = std::path::absolute(dir).map_err(|e| {
            invalid_input(format!(
                "--state-dir `{}` cannot be made absolute: {e}",
                dir.display()
            ))
        })?;
        policy = policy.with_state_dir(Some(dir));
    }
    policy = policy
        .with_reattach_window(std::time::Duration::from_secs(args.reattach_window_secs))
        .with_max_keepers(args.max_keepers);
    if let Some(max_sessions) = args.max_sessions {
        policy = policy.with_max_sessions(max_sessions);
    }

    Ok(policy)
}

fn resolve_bootstrap_token(
    token_file: Option<&std::path::Path>,
    env_token: std::result::Result<String, std::env::VarError>,
) -> std::io::Result<Option<String>> {
    match (token_file, env_token) {
        (Some(_), Ok(_)) | (Some(_), Err(std::env::VarError::NotUnicode(_))) => Err(invalid_input(
            format!("--bootstrap-token-file cannot be combined with {BOOTSTRAP_TOKEN_ENV}"),
        )),
        (Some(path), Err(std::env::VarError::NotPresent)) => {
            let raw = std::fs::read_to_string(path)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(invalid_input("bootstrap token file must not be empty"));
            }
            Ok(Some(trimmed.to_owned()))
        }
        (None, Ok(raw)) => {
            if raw.trim().is_empty() {
                return Err(invalid_input(format!(
                    "{BOOTSTRAP_TOKEN_ENV} must not be empty"
                )));
            }
            Ok(Some(raw))
        }
        (None, Err(std::env::VarError::NotUnicode(_))) => Err(invalid_input(format!(
            "{BOOTSTRAP_TOKEN_ENV} must be valid UTF-8"
        ))),
        (None, Err(std::env::VarError::NotPresent)) => Ok(None),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

fn validate_non_empty_flag(flag: &str, value: &str) -> std::io::Result<()> {
    if value.trim().is_empty() {
        return Err(invalid_input(format!("{flag} must not be empty")));
    }
    Ok(())
}

fn validate_mcp_identifier(flag: &str, value: &str) -> std::io::Result<()> {
    validate_non_empty_flag(flag, value)?;
    if value.contains(':') {
        return Err(invalid_input(format!("{flag} must not contain `:`")));
    }
    Ok(())
}

fn mcp_mount(args: ServeArgs) -> std::io::Result<Option<ServeMcpMount>> {
    let has_static_flag = args.mcp_provider.is_some()
        || args.mcp_tool.is_some()
        || args.mcp_desc.is_some()
        || args.mcp_bridge.is_some();
    if args.mcp_config.is_some() && has_static_flag {
        return Err(invalid_input(
            "--mcp-config cannot be combined with --mcp-provider, --mcp-tool, --mcp-desc, or --mcp-bridge",
        ));
    }

    if let Some(path) = args.mcp_config {
        return mcp_config::load(path).map(|mount| Some(ServeMcpMount::Config(mount)));
    }

    match (
        args.mcp_provider,
        args.mcp_tool,
        args.mcp_desc,
        args.mcp_bridge,
    ) {
        (None, None, None, None) => Ok(None),
        (Some(provider_id), Some(tool_name), Some(desc), Some(bridge_program)) => {
            validate_mcp_identifier("--mcp-provider", &provider_id)?;
            validate_mcp_identifier("--mcp-tool", &tool_name)?;
            validate_non_empty_flag("--mcp-desc", &desc)?;
            validate_non_empty_flag("--mcp-bridge", &bridge_program)?;
            Ok(Some(ServeMcpMount::Tool(ServeMcpTool {
                provider_id,
                tool_name,
                desc,
                bridge_program,
            })))
        }
        _ => Err(invalid_input(
            "--mcp-provider, --mcp-tool, --mcp-desc, and --mcp-bridge must be supplied together",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn serve_parses_addr() {
        let cli = Cli::try_parse_from(["axp", "serve", "--addr", "127.0.0.1:9000"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert_eq!(
                    args.addr.map(|a| a.to_string()).as_deref(),
                    Some("127.0.0.1:9000")
                );
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_addr_defaults_to_none() {
        let cli = Cli::try_parse_from(["axp", "serve"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert_eq!(args.addr, None);
                #[cfg(unix)]
                assert_eq!(args.socket, None);
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn serve_rejects_conflicting_addr_and_socket() {
        let err = Cli::try_parse_from([
            "axp",
            "serve",
            "--addr",
            "127.0.0.1:9000",
            "--socket",
            "/tmp/axp.sock",
        ])
        .expect_err("--addr and --socket must conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[tokio::test]
    async fn serve_tcp_rejects_missing_bootstrap_token() {
        let ws = tempfile::tempdir().expect("tempdir");
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--addr",
            "127.0.0.1:0",
            "--workspace-root",
            ws.path().to_str().expect("utf8"),
        ])
        .expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let err = serve(*args)
            .await
            .expect_err("TCP without bootstrap token must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--bootstrap-token-file"));
    }

    #[tokio::test]
    async fn serve_tcp_rejects_missing_workspace_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("boot.token");
        std::fs::write(&token_path, "secret-token\n").expect("write token");
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--addr",
            "127.0.0.1:0",
            "--bootstrap-token-file",
            token_path.to_str().expect("utf8"),
        ])
        .expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let err = serve(*args)
            .await
            .expect_err("TCP without --workspace-root must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--workspace-root"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_uds_rejects_allow_non_loopback() {
        let cli = Cli::try_parse_from(["axp", "serve", "--allow-non-loopback"]).expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let err = serve(*args)
            .await
            .expect_err("UDS with --allow-non-loopback must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--allow-non-loopback"));
    }

    #[test]
    fn serve_parses_mcp_tool_mount_flags() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--mcp-provider",
            "docs",
            "--mcp-tool",
            "search",
            "--mcp-desc",
            "Search documentation with an external MCP bridge",
            "--mcp-bridge",
            "axp-mcp-bridge",
        ])
        .expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert_eq!(args.mcp_provider.as_deref(), Some("docs"));
                assert_eq!(args.mcp_tool.as_deref(), Some("search"));
                assert_eq!(
                    args.mcp_desc.as_deref(),
                    Some("Search documentation with an external MCP bridge")
                );
                assert_eq!(args.mcp_bridge.as_deref(), Some("axp-mcp-bridge"));
                assert_eq!(args.mcp_config, None);
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_parses_mcp_config() {
        let cli = Cli::try_parse_from(["axp", "serve", "--mcp-config", "mcp.json"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert_eq!(
                    args.mcp_config.as_deref(),
                    Some(std::path::Path::new("mcp.json"))
                );
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn default_serve_has_no_mcp_tool_mount() {
        let cli = Cli::try_parse_from(["axp", "serve"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                let mount = mcp_mount(*args).expect("valid default");
                assert_eq!(mount, None);
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn partial_mcp_tool_mount_is_rejected() {
        let cli = Cli::try_parse_from(["axp", "serve", "--mcp-provider", "docs"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                let err = mcp_mount(*args).expect_err("partial MCP args must fail");
                assert!(err.to_string().contains("must be supplied together"));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn mcp_config_rejects_static_mcp_flags() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--mcp-config",
            "mcp.json",
            "--mcp-provider",
            "docs",
        ])
        .expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                let err =
                    mcp_mount(*args).expect_err("mixed MCP config and static flags must fail");
                assert!(err.to_string().contains("cannot be combined"));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn serve_rejects_non_loopback_addr_without_allow_flag() {
        let cli = Cli::try_parse_from(["axp", "serve", "--addr", "0.0.0.0:7300"]).expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let err = serve(*args)
            .await
            .expect_err("non-loopback without --allow-non-loopback must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--allow-non-loopback"));
    }

    #[test]
    fn serve_parses_policy_flags() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--allow-non-loopback",
            "--allow-dev-none",
            "--workspace-root",
            "/tmp",
            "--workspace-root",
            "/var",
            "--bootstrap-token-file",
            "token.txt",
            "--allow-host",
            "api.internal",
            "--allow-host",
            "[2001:db8::1]",
        ])
        .expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert!(args.allow_non_loopback);
                assert!(args.allow_dev_none);
                assert_eq!(args.workspace_roots.len(), 2);
                assert_eq!(
                    args.bootstrap_token_file.as_deref(),
                    Some(std::path::Path::new("token.txt"))
                );
                assert_eq!(args.allow_hosts, vec!["api.internal", "[2001:db8::1]"]);
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn bootstrap_token_loading_validates_sources_and_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("boot.token");
        std::fs::write(&token_path, "  file-secret\n").expect("write token");

        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--bootstrap-token-file",
            token_path.to_str().expect("utf8 path"),
        ])
        .expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };

        let policy = build_server_policy_with_env(&args, Err(std::env::VarError::NotPresent))
            .expect("policy from token file");
        assert!(
            policy
                .bootstrap_token
                .as_ref()
                .is_some_and(|token| token.verify("file-secret"))
        );

        let both_err = build_server_policy_with_env(&args, Ok("env-secret".to_owned()))
            .expect_err("both file and env must fail");
        assert_eq!(both_err.kind(), std::io::ErrorKind::InvalidInput);

        std::fs::write(&token_path, "   \n").expect("write empty token");
        let empty_file_err =
            build_server_policy_with_env(&args, Err(std::env::VarError::NotPresent))
                .expect_err("empty file must fail");
        assert_eq!(empty_file_err.kind(), std::io::ErrorKind::InvalidInput);

        let default_cli = Cli::try_parse_from(["axp", "serve"]).expect("parse");
        let Some(Command::Serve(default_args)) = default_cli.command else {
            panic!("expected Serve");
        };
        let empty_env_err = build_server_policy_with_env(&default_args, Ok("  ".to_owned()))
            .expect_err("empty env must fail");
        assert_eq!(empty_env_err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn reattach_flags_and_state_stop_subcommand_parse_and_wire_into_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--state-dir",
            dir.path().to_str().expect("utf8 path"),
            "--reattach-window-secs",
            "600",
            "--max-keepers",
            "64",
        ])
        .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let policy = build_server_policy_with_env(&args, Err(std::env::VarError::NotPresent))
            .expect("policy");
        assert_eq!(policy.reattach_window, std::time::Duration::from_secs(600));
        assert_eq!(policy.max_keepers, 64);

        let state_cli = Cli::try_parse_from([
            "axp",
            "state",
            "stop",
            "--state-dir",
            dir.path().to_str().expect("utf8 path"),
        ])
        .expect("parse state stop");
        assert!(matches!(
            state_cli.command,
            Some(Command::State {
                command: StateCommand::Stop { .. }
            })
        ));
    }

    #[test]
    fn static_mcp_flags_reject_empty_values_and_colons() {
        for argv in [
            [
                "axp",
                "serve",
                "--mcp-provider",
                "",
                "--mcp-tool",
                "s",
                "--mcp-desc",
                "Search docs here",
                "--mcp-bridge",
                "b",
            ],
            [
                "axp",
                "serve",
                "--mcp-provider",
                "a:b",
                "--mcp-tool",
                "s",
                "--mcp-desc",
                "Search docs here",
                "--mcp-bridge",
                "b",
            ],
            [
                "axp",
                "serve",
                "--mcp-provider",
                "docs",
                "--mcp-tool",
                "a:b",
                "--mcp-desc",
                "Search docs here",
                "--mcp-bridge",
                "b",
            ],
            [
                "axp",
                "serve",
                "--mcp-provider",
                "docs",
                "--mcp-tool",
                "s",
                "--mcp-desc",
                "   ",
                "--mcp-bridge",
                "b",
            ],
            [
                "axp",
                "serve",
                "--mcp-provider",
                "docs",
                "--mcp-tool",
                "s",
                "--mcp-desc",
                "Search docs here",
                "--mcp-bridge",
                "",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).expect("parse");
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected Serve");
            };
            let err = mcp_mount(*args).expect_err("invalid static MCP flag must fail");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn serve_parses_and_validates_discovery_and_base_path_flags() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--base-path",
            "/axp/",
            "--title",
            "Acme Runtime",
            "--summary",
            "Public AXP endpoint for agents",
        ])
        .expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let policy =
            build_server_policy_with_env(&args, Err(std::env::VarError::NotPresent)).expect("ok");
        assert_eq!(policy.base_path.rpc_path(), "/axp");
        assert_eq!(policy.title, "Acme Runtime");
        assert_eq!(policy.summary, "Public AXP endpoint for agents");

        let bad_cli = Cli::try_parse_from(["axp", "serve", "--base-path", "no-leading-slash"])
            .expect("parse");
        let Some(Command::Serve(bad_args)) = bad_cli.command else {
            panic!("expected Serve");
        };
        let err = build_server_policy_with_env(&bad_args, Err(std::env::VarError::NotPresent))
            .expect_err("missing leading slash must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn env_config_parses_json_into_server_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("env.json");
        std::fs::write(
            &cfg_path,
            r#"{
                "environment_templates": [
                    {
                        "name": "py-dev",
                        "provider": "oci",
                        "tier": "container",
                        "image": "python:3.12-slim",
                        "cpus": 2,
                        "memory_bytes": 1073741824
                    }
                ],
                "max_environments": 12,
                "environment_allow_create": false
            }"#,
        )
        .expect("write env.json");

        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--env-config",
            cfg_path.to_str().expect("utf8 path"),
        ])
        .expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected Serve");
        };
        let policy = apply_env_config(axp_transport::ServerPolicy::default(), &cfg_path)
            .expect("apply_env_config");
        assert_eq!(policy.environment_templates.len(), 1);
        assert_eq!(policy.environment_templates[0].name, "py-dev");
        assert_eq!(policy.max_environments, 12);
        assert!(!policy.environment_allow_create);
        assert!(args.env_config.is_some());
    }

    #[test]
    fn cli_parses_env_image_add_and_kit_add() {
        let cli = Cli::try_parse_from([
            "axp",
            "env",
            "image",
            "add",
            "/tmp/rootfs.img",
            "--state-root",
            "/tmp/vm-state",
            "--vhd",
        ])
        .expect("parse env image add");
        match cli.command {
            Some(Command::Env {
                command:
                    env_cmd::EnvCommand::Image {
                        command: env_cmd::EnvImageCommand::Add(args),
                    },
            }) => {
                assert_eq!(args.file, std::path::PathBuf::from("/tmp/rootfs.img"));
                assert_eq!(
                    args.state_root,
                    Some(std::path::PathBuf::from("/tmp/vm-state"))
                );
                assert!(args.vhd);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "axp",
            "env",
            "kit",
            "add",
            "/tmp/kit.tar.gz",
            "--env-config",
            "/etc/axp/env.json",
            "--state-root",
            "/tmp/vm-state",
        ])
        .expect("parse env kit add");
        match cli.command {
            Some(Command::Env {
                command:
                    env_cmd::EnvCommand::Kit {
                        command: env_cmd::EnvKitCommand::Add(args),
                    },
            }) => {
                assert_eq!(args.file, std::path::PathBuf::from("/tmp/kit.tar.gz"));
                assert_eq!(
                    args.env_config,
                    Some(std::path::PathBuf::from("/etc/axp/env.json"))
                );
                assert_eq!(
                    args.state_root,
                    Some(std::path::PathBuf::from("/tmp/vm-state"))
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn min_protocol_version_accepts_0_2_and_1_0_and_rejects_0_1() {
        for ver in ["0.2.0", "1.0.0"] {
            let cli = Cli::try_parse_from(["axp", "serve", "--min-protocol-version", ver])
                .expect("parse serve");
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected serve");
            };
            let policy = build_server_policy(&args).expect("valid min protocol version");
            assert_eq!(policy.min_protocol_version, ver);
        }

        let cli = Cli::try_parse_from(["axp", "serve", "--min-protocol-version", "0.1.0"])
            .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("0.1.0 must be rejected");
        assert!(err.to_string().contains("0.1.0"));
    }

    #[test]
    fn allow_code_jobs_defaults_false_and_wires_to_policy() {
        let cli = Cli::try_parse_from(["axp", "serve"]).expect("parse default serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        assert!(!args.allow_code_jobs);
        let policy = build_server_policy(&args).expect("default policy");
        assert!(!policy.allow_code_jobs);

        let cli = Cli::try_parse_from(["axp", "serve", "--allow-code-jobs"])
            .expect("parse serve with --allow-code-jobs");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        assert!(args.allow_code_jobs);
        let policy = build_server_policy(&args).expect("policy with allow_code_jobs");
        assert!(policy.allow_code_jobs);
    }

    #[test]
    fn default_capability_bare_tool_name_fails_naming_tool_prefix() {
        let cli = Cli::try_parse_from(["axp", "serve", "--default-capability", "bash"])
            .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("bare tool name must fail");
        let msg = err.to_string();
        assert!(msg.contains("--default-capability"));
        assert!(msg.contains("tool:<name>"));
    }

    #[test]
    fn max_capability_bare_tool_name_fails_naming_the_flag() {
        let cli =
            Cli::try_parse_from(["axp", "serve", "--max-capability", "bash"]).expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("bare tool name must fail");
        let msg = err.to_string();
        assert!(msg.contains("--max-capability"), "{msg}");
        assert!(msg.contains("tool:<name>"), "{msg}");
    }

    #[test]
    fn job_limit_reaches_the_policy_and_a_bad_one_names_the_flag() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--job-limit",
            "fsize=2G",
            "--job-limit",
            "data=none",
        ])
        .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        assert_eq!(args.job_limits, ["fsize=2G", "data=none"]);
        build_server_policy(&args).expect("valid job limits");

        let cli =
            Cli::try_parse_from(["axp", "serve", "--job-limit", "memory=1G"]).expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let msg = build_server_policy(&args)
            .expect_err("unknown key")
            .to_string();
        assert!(msg.contains("--job-limit"), "{msg}");
        assert!(msg.contains("memory=1G"), "{msg}");
    }

    #[test]
    fn approve_bare_tool_name_fails_naming_the_flag() {
        let cli =
            Cli::try_parse_from(["axp", "serve", "--approve", "deploy"]).expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("bare tool name must fail");
        let msg = err.to_string();
        assert!(msg.contains("--approve"), "{msg}");
        assert!(msg.contains("tool:<name>"), "{msg}");
    }

    #[test]
    fn approve_valid_grants_wire_to_server_policy() {
        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--approve",
            "proc.spawn",
            "--approve",
            "tool:deploy",
        ])
        .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        build_server_policy(&args).expect("valid --approve grants should succeed");
    }

    #[test]
    fn approve_unsupported_non_job_capability_fails_loudly() {
        let cli = Cli::try_parse_from(["axp", "serve", "--approve", "pty.open"]).expect("parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("pty.open must not silently fail open");
        let msg = err.to_string();
        assert!(msg.contains("--approve"), "{msg}");
        assert!(msg.contains("proc.spawn"), "{msg}");
    }

    #[test]
    fn windows_appcontainer_mode_flag_accepts_auto_lpac_standard_and_rejects_other() {
        for mode in ["auto", "lpac", "standard"] {
            let cli = Cli::try_parse_from(["axp", "serve", "--windows-appcontainer-mode", mode])
                .expect("parse serve");
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected serve");
            };
            build_server_policy(&args).expect("valid mode should succeed");
        }
        let cli = Cli::try_parse_from(["axp", "serve", "--windows-appcontainer-mode", "bogus"])
            .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let err = build_server_policy(&args).expect_err("invalid mode must fail");
        assert!(err.to_string().contains("--windows-appcontainer-mode"));
    }

    #[test]
    fn serve_help_marks_preview_flags() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let serve = cmd.find_subcommand_mut("serve").expect("serve subcommand");
        let help = serve.render_long_help().to_string();
        assert!(help.contains("--allow-code-jobs"));
        assert!(help.contains("--env-config"));
        assert!(help.contains("[preview]"));
    }

    #[test]
    fn allow_host_rejects_ports_and_empty_and_normalizes_valid() {
        for bad in ["example.com:8080", "[::1]:8080", ""] {
            let cli =
                Cli::try_parse_from(["axp", "serve", "--allow-host", bad]).expect("parse serve");
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected serve");
            };
            assert!(
                build_server_policy(&args).is_err(),
                "expected --allow-host {bad:?} to fail"
            );
        }

        let cli = Cli::try_parse_from([
            "axp",
            "serve",
            "--allow-host",
            "example.com",
            "--allow-host",
            "2001:0db8::1",
        ])
        .expect("parse serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        let policy = build_server_policy(&args).expect("valid allow-host entries");
        assert_eq!(policy.allowed_hosts, vec!["example.com", "[2001:db8::1]"]);
    }

    #[test]
    fn max_sessions_flag_defaults_none_and_wires_to_policy() {
        let cli = Cli::try_parse_from(["axp", "serve"]).expect("parse default serve");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        assert_eq!(args.max_sessions, None);
        assert_eq!(
            build_server_policy(&args).expect("policy").max_sessions,
            None
        );

        let cli = Cli::try_parse_from(["axp", "serve", "--max-sessions", "16"])
            .expect("parse serve with --max-sessions");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve");
        };
        assert_eq!(args.max_sessions, Some(16));
        assert_eq!(
            build_server_policy(&args).expect("policy").max_sessions,
            Some(16)
        );
    }
}
