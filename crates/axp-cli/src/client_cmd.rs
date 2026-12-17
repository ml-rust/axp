//! CLI client subcommands (`connect`, `index`, `describe`, `run`, `artifact`, `disconnect`).
//!
//! Persists the active session profile atomically with `0700`/`0600` permissions (never storing
//! long-lived `bootstrap_token`s on disk) and runs on a single-threaded Tokio runtime.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use axp_client::Client;
use axp_proto::{
    Capability, DescribeRequest, EnforcementTier, IndexRequest, JobAttachRequest, JobEventFrame,
    JobPayload, JobStartRequest, JobStatusProto, ResourceRef, SessionCloseRequest, SessionId,
    SessionOpenRequest,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

static PROFILE_TMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Arguments for `axp connect`.
#[derive(Debug, clap::Args)]
pub struct ConnectArgs {
    /// Remote or loopback AXP endpoint URL (e.g. `https://example.com/axp` or `unix:///path/to/axp.sock`).
    #[arg(value_name = "URL", conflicts_with = "local")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub url: Option<String>,

    /// Discover and connect to a running local AXP app from the run directory.
    #[arg(long = "local", value_name = "APP", conflicts_with = "url")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub local: Option<String>,

    /// Connect to an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    #[arg(
        long = "socket",
        value_name = "PATH",
        conflicts_with_all = ["url", "local"]
    )]
    pub socket: Option<PathBuf>,

    /// Path to a file containing the bootstrap bearer token (avoids leaking secrets in argv).
    #[arg(
        long = "token-file",
        value_name = "PATH",
        conflicts_with = "token_stdin"
    )]
    pub token_file: Option<PathBuf>,

    /// Read the bootstrap bearer token from stdin.
    #[arg(long = "token-stdin", conflicts_with = "token_file")]
    pub token_stdin: bool,

    /// Optional workspace path to request in `session.open` (omit to use server default).
    #[arg(long = "workspace", value_name = "PATH")]
    pub workspace: Option<String>,

    /// Optional sandbox tier to request (`kernel-lsm`, `container`, `process-token`, `dev-none`).
    #[arg(long = "sandbox-tier", value_name = "TIER")]
    pub sandbox_tier: Option<String>,

    /// Capability grant to request in `session.open` (repeatable; omit to use server defaults).
    #[arg(long = "capability", value_name = "CAP")]
    pub capabilities: Vec<String>,

    /// Explicit opt-in to allow cleartext `http://` for non-loopback hosts.
    #[arg(long = "allow-insecure-http")]
    pub allow_insecure_http: bool,

    /// Emit JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `axp index`.
#[derive(Debug, clap::Args)]
pub struct IndexArgs {
    /// Optional provider namespace filter.
    #[arg(long)]
    pub namespace: Option<String>,

    /// Optional case-insensitive substring query.
    #[arg(long)]
    pub query: Option<String>,

    /// Maximum entries to return.
    #[arg(long)]
    pub limit: Option<usize>,

    /// Pagination cursor from a previous `axp index` call.
    #[arg(long)]
    pub cursor: Option<String>,

    /// Emit raw JSON.
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `axp describe`.
#[derive(Debug, clap::Args)]
pub struct DescribeArgs {
    /// Capability name to inspect.
    pub name: String,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `axp run`.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Capability name to execute.
    pub capability: String,

    /// JSON object of capability parameters (default `{}`).
    #[arg(long = "params", default_value = "{}")]
    pub params: String,

    /// Initial inline wait window in milliseconds (default 10000; streams SSE if still running).
    #[arg(long = "wait-ms", default_value_t = 10_000)]
    pub wait_ms: u64,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Subcommands under `axp artifact`.
#[derive(Debug, clap::Subcommand)]
pub enum ArtifactCommand {
    /// Stream an artifact by SHA-256 ID with end-to-end digest verification.
    Get(ArtifactGetArgs),
}

/// Arguments for `axp artifact get`.
#[derive(Debug, clap::Args)]
pub struct ArtifactGetArgs {
    /// Content-addressed 64-character lowercase SHA-256 hex artifact ID.
    pub id: String,

    /// Output file path (writes atomically; refuses directories and symlinks).
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Allow overwriting an existing `-o` file or writing binary bytes to a TTY stdout.
    #[arg(long = "force")]
    pub force: bool,

    /// Emit machine-readable JSON (when `-o` is used).
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `axp disconnect`.
#[derive(Debug, clap::Args)]
pub struct DisconnectArgs {
    /// Suppress output.
    #[arg(long = "quiet")]
    pub quiet: bool,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedProfile {
    url: String,
    session_id: String,
    cap_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sandbox_tier: Option<EnforcementTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Vec<Capability>>,
}

impl std::fmt::Debug for SavedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedProfile")
            .field("url", &self.url)
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("local_app", &self.local_app)
            .field("workspace", &self.workspace)
            .field("sandbox_tier", &self.sandbox_tier)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

pub(crate) fn parse_enforcement_tier(raw: &str) -> Result<EnforcementTier, String> {
    match raw.trim() {
        "kernel-lsm" => Ok(EnforcementTier::KernelLsm),
        "container" => Ok(EnforcementTier::Container),
        "process-token" => Ok(EnforcementTier::ProcessToken),
        "dev-none" => Ok(EnforcementTier::DevNone),
        other => Err(format!(
            "unknown sandbox tier `{other}` (expected kernel-lsm, container, process-token, or dev-none)"
        )),
    }
}

pub(crate) fn default_profile_path() -> io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("AXP_CLI_STATE_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir).join("profile.json"));
    }

    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("axp").join("profile.json"));
        }
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_CLI_STATE_DIR, XDG_STATE_HOME, nor HOME is set",
                )
            })?;
        #[cfg(target_os = "macos")]
        {
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("axp")
                .join("profile.json"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("axp")
                .join("profile.json"))
        }
    }

    #[cfg(windows)]
    {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_CLI_STATE_DIR nor LOCALAPPDATA is set",
                )
            })?;
        Ok(PathBuf::from(local_app_data)
            .join("axp")
            .join("profile.json"))
    }
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to use symlinked directory {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(path)?;
            }
        }
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to write through symlink {}", target.display()),
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "profile path has no parent"))?;
    ensure_private_dir(parent)?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let nonce = PROFILE_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn save_profile(profile: &SavedProfile) -> io::Result<PathBuf> {
    let path = default_profile_path()?;
    let bytes = serde_json::to_vec_pretty(profile)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_private(&path, &bytes)?;
    Ok(path)
}

fn load_profile() -> Result<SavedProfile, Box<dyn std::error::Error>> {
    let path = default_profile_path()?;
    let raw = fs::read(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no active AXP connection; run `axp connect`, `axp connect --socket <path>`, `axp connect <url>`, or `axp connect --local <app>` first",
            )
        } else {
            e
        }
    })?;
    Ok(serde_json::from_slice(&raw)?)
}

fn check_transport_security(url: &str, allow_insecure_http: bool) -> Result<(), String> {
    if url.starts_with("unix://") {
        #[cfg(unix)]
        {
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            return Err("unix:// URLs are only supported on Unix platforms".to_owned());
        }
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        let _ = r;
        return Ok(());
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return Err("URL must use https://, http://, or unix://".to_owned());
    };
    if allow_insecure_http {
        return Ok(());
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split_once(']').map_or("", |(ipv6, _)| ipv6)
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(
            "refusing cleartext http:// for non-loopback host (use https:// or pass --allow-insecure-http)"
                .to_owned(),
        );
    }
    Ok(())
}

fn resolve_connect_token(args: &ConnectArgs) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = &args.token_file {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return Err("--token-file is empty".into());
        }
        return Ok(Some(trimmed));
    }
    if args.token_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim().to_owned();
        if trimmed.is_empty() {
            return Err("stdin token is empty".into());
        }
        return Ok(Some(trimmed));
    }
    for env_key in ["AXP_TOKEN", "AXP_BOOTSTRAP_TOKEN"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }
    }
    Ok(None)
}

/// Execute `axp connect`.
pub async fn connect(args: ConnectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let tier = args
        .sandbox_tier
        .as_deref()
        .map(parse_enforcement_tier)
        .transpose()?;
    let caps = if args.capabilities.is_empty() {
        None
    } else {
        Some(args.capabilities.iter().cloned().map(Capability).collect())
    };

    let (client, url, bootstrap_token, local_app) = if let Some(app) = &args.local {
        let conn = Client::connect_local(app)?;
        (
            conn.client,
            conn.manifest.url.clone(),
            conn.manifest.bootstrap_token,
            Some(app.clone()),
        )
    } else {
        #[cfg(unix)]
        let resolved_socket: Option<PathBuf> = if let Some(sock) = &args.socket {
            Some(sock.clone())
        } else if args.url.is_none() {
            Some(axp_client::default_local_run_dir()?.join("axp.sock"))
        } else {
            None
        };

        #[cfg(unix)]
        if let Some(sock) = resolved_socket {
            let sock_str = sock
                .to_str()
                .ok_or("Unix socket path must be valid UTF-8")?;
            let token = resolve_connect_token(&args)?;
            (
                Client::new_unix(&sock)?,
                format!("unix://{sock_str}"),
                token,
                None,
            )
        } else if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http)?;
            let token = resolve_connect_token(&args)?;
            (Client::new(url)?, url.clone(), token, None)
        } else {
            unreachable!("resolved_socket is Some when url is None")
        }

        #[cfg(not(unix))]
        if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http)?;
            let token = resolve_connect_token(&args)?;
            (Client::new(url)?, url.clone(), token, None)
        } else {
            return Err("provide either <URL> or --local <APP>".into());
        }
    };

    let discovery = client.discover().await?;
    let resources = args
        .workspace
        .as_ref()
        .map(|id| vec![ResourceRef::workspace(id.clone())]);
    let mut open_req = SessionOpenRequest::v1_0();
    if let Some(ver) = axp_client::select_protocol_version_from_discovery(&discovery) {
        open_req.protocol_version = Some(ver);
    }
    open_req.sandbox_tier = tier;
    open_req.capabilities = caps.clone();
    open_req.resources = resources;
    let session = match bootstrap_token.as_deref() {
        Some(tok) => client.open_session_with_token(&open_req, tok).await?,
        None => client.open_session(&open_req).await?,
    };

    let profile = SavedProfile {
        url: url.clone(),
        session_id: session.session_id.0.clone(),
        cap_token: session.cap_token.clone(),
        protocol_version: session.protocol_version.clone(),
        local_app,
        workspace: args.workspace,
        sandbox_tier: tier,
        capabilities: caps,
    };
    save_profile(&profile)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "url": url,
                "title": discovery.title,
                "protocol_version": discovery.protocol_version,
                "session_id": session.session_id,
                "granted_tier": session.granted_tier,
            }))?
        );
    } else {
        println!(
            "Connected to {} (AXP {}) at {} — session {} ({})",
            discovery.title,
            discovery.protocol_version,
            url,
            session.session_id.0,
            session.granted_tier.as_str()
        );
    }
    Ok(())
}

async fn try_reopen_local_profile(
    profile: &SavedProfile,
) -> Result<Option<(Client, SavedProfile)>, Box<dyn std::error::Error>> {
    let Some(app) = &profile.local_app else {
        return Ok(None);
    };
    let conn = Client::connect_local(app)?;
    let discovery = conn.client.discover().await?;
    let resources = profile
        .workspace
        .as_ref()
        .map(|id| vec![ResourceRef::workspace(id.clone())]);
    let mut open_req = SessionOpenRequest::v1_0();
    if let Some(ver) = axp_client::select_protocol_version_from_discovery(&discovery) {
        open_req.protocol_version = Some(ver);
    }
    open_req.sandbox_tier = profile.sandbox_tier;
    open_req.capabilities = profile.capabilities.clone();
    open_req.resources = resources;
    let session = match conn.manifest.bootstrap_token.as_deref() {
        Some(tok) => conn.client.open_session_with_token(&open_req, tok).await?,
        None => conn.client.open_session(&open_req).await?,
    };
    let updated = SavedProfile {
        url: conn.manifest.url,
        session_id: session.session_id.0,
        cap_token: session.cap_token,
        protocol_version: session.protocol_version,
        local_app: profile.local_app.clone(),
        workspace: profile.workspace.clone(),
        sandbox_tier: profile.sandbox_tier,
        capabilities: profile.capabilities.clone(),
    };
    save_profile(&updated)?;
    Ok(Some((conn.client, updated)))
}

fn is_unauthorized(err: &axp_client::Error) -> bool {
    matches!(
        err,
        axp_client::Error::HttpStatus(401)
            | axp_client::Error::Rpc {
                code: axp_transport::UNAUTHORIZED,
                ..
            }
    )
}

fn client_from_profile(profile: &SavedProfile) -> Result<Client, Box<dyn std::error::Error>> {
    let client = Client::new(&profile.url)?;
    if let Some(ver) = &profile.protocol_version {
        client.register_session_version(&SessionId(profile.session_id.clone()), ver);
    }
    Ok(client)
}

/// Execute `axp index`.
pub async fn index(args: IndexArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut profile = load_profile()?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req = IndexRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
        req.namespace = args.namespace.clone();
        req.query = args.query.clone();
        req.limit = args.limit;
        req.cursor = args.cursor.clone();
        req
    };

    let resp = match client.index(&make_req(&profile)).await {
        Ok(r) => r,
        Err(err) if is_unauthorized(&err) => {
            if let Some((new_client, new_profile)) = try_reopen_local_profile(&profile).await? {
                client = new_client;
                profile = new_profile;
                client.index(&make_req(&profile)).await?
            } else {
                return Err(format!(
                    "session expired or unauthorized ({err}); run `axp connect` to re-authenticate"
                )
                .into());
            }
        }
        Err(err) => return Err(err.into()),
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if resp.entries.is_empty() {
        println!("(no authorized capabilities)");
    } else {
        for entry in &resp.entries {
            println!("{}: {}", entry.name, entry.desc);
        }
        if let Some(cursor) = &resp.next_cursor {
            println!("next_cursor: {cursor}");
        }
    }
    Ok(())
}

/// Execute `axp describe`.
pub async fn describe(args: DescribeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut profile = load_profile()?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        DescribeRequest::new(
            SessionId(p.session_id.clone()),
            p.cap_token.clone(),
            args.name.clone(),
        )
    };

    let detail = match client.describe(&make_req(&profile)).await {
        Ok(d) => d,
        Err(err) if is_unauthorized(&err) => {
            if let Some((new_client, new_profile)) = try_reopen_local_profile(&profile).await? {
                client = new_client;
                profile = new_profile;
                client.describe(&make_req(&profile)).await?
            } else {
                return Err(format!(
                    "session expired or unauthorized ({err}); run `axp connect` to re-authenticate"
                )
                .into());
            }
        }
        Err(err) => return Err(err.into()),
    };

    println!("{}", serde_json::to_string_pretty(&detail)?);
    Ok(())
}

/// A job that exited with a non-zero `code`. `axp run` exits with `code` when it is 1 to 255.
#[derive(Debug)]
pub struct JobExited {
    /// Job identifier.
    pub job_id: String,
    /// Exit code the job reported.
    pub code: i32,
}

impl std::fmt::Display for JobExited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "job {} exited with code {}", self.job_id, self.code)
    }
}

impl std::error::Error for JobExited {}

impl JobExited {
    /// Process exit code for this job: its own code from 1 to 255, else `1`.
    pub fn process_exit_code(&self) -> std::process::ExitCode {
        match u8::try_from(self.code) {
            Ok(code) if code != 0 => std::process::ExitCode::from(code),
            _ => std::process::ExitCode::FAILURE,
        }
    }
}

/// Process exit code for an `axp run` error: the job's own code when it exited, else `1`.
pub fn run_exit_code(err: &(dyn std::error::Error + 'static)) -> std::process::ExitCode {
    err.downcast_ref::<JobExited>().map_or(
        std::process::ExitCode::FAILURE,
        JobExited::process_exit_code,
    )
}

/// Execute `axp run`.
pub async fn run_capability(args: RunArgs) -> Result<(), Box<dyn std::error::Error>> {
    let params_val: serde_json::Value = serde_json::from_str(&args.params)?;
    if !params_val.is_object() {
        return Err("--params must be a JSON object".into());
    }

    let mut profile = load_profile()?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        JobStartRequest::new(
            SessionId(p.session_id.clone()),
            p.cap_token.clone(),
            JobPayload::Capability {
                name: args.capability.clone(),
                params: params_val.clone(),
            },
        )
        .with_wait_ms(args.wait_ms)
    };

    let started = match client.start_job(&make_req(&profile)).await {
        Ok(r) => r,
        Err(err) if is_unauthorized(&err) => {
            if let Some((new_client, new_profile)) = try_reopen_local_profile(&profile).await? {
                client = new_client;
                profile = new_profile;
                client.start_job(&make_req(&profile)).await?
            } else {
                return Err(format!(
                    "session expired or unauthorized ({err}); run `axp connect` to re-authenticate"
                )
                .into());
            }
        }
        Err(err) => return Err(err.into()),
    };

    let mut final_status = started.status.clone();
    let mut result_value = started.result.clone();
    let mut artifacts = started.artifacts.clone();
    let mut logs = Vec::new();

    let needs_stream = final_status.is_none()
        || (result_value.is_none()
            && !matches!(final_status, Some(JobStatusProto::AwaitingApproval { .. })));
    if needs_stream {
        let mut stream = client
            .attach_job_events_stream(&JobAttachRequest::new(
                SessionId(profile.session_id.clone()),
                profile.cap_token.clone(),
                started.job_id.clone(),
            ))
            .await?;
        while let Some(frame) = stream.next_event().await? {
            match frame {
                JobEventFrame::Log { data, .. } => {
                    if let Ok(bytes) = STANDARD.decode(&data) {
                        logs.extend_from_slice(&bytes);
                    }
                }
                JobEventFrame::Result { value, .. } => {
                    result_value = Some(value);
                }
                JobEventFrame::Artifact {
                    artifact_id,
                    media_type,
                    byte_len,
                    ..
                } => {
                    if !artifacts.iter().any(|a| a.artifact_id == artifact_id) {
                        artifacts.push(axp_proto::ArtifactRef::new(
                            artifact_id,
                            media_type,
                            byte_len,
                        ));
                    }
                }
                JobEventFrame::AwaitingApproval {
                    approval_id,
                    summary,
                    ..
                } => {
                    final_status = Some(JobStatusProto::AwaitingApproval {
                        approval_id,
                        summary,
                    });
                    break;
                }
                JobEventFrame::Terminal { status, .. } => {
                    final_status = Some(status);
                    break;
                }
                _ => {}
            }
        }
    }

    if let Some(JobStatusProto::AwaitingApproval {
        approval_id,
        summary,
    }) = &final_status
    {
        return Err(format!(
            "job {} paused awaiting approval (approval_id={approval_id}): {summary}",
            started.job_id.0
        )
        .into());
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "job_id": started.job_id,
                "status": final_status,
                "result": result_value,
                "artifacts": artifacts,
                "logs": String::from_utf8_lossy(&logs),
            }))?
        );
    } else {
        if !logs.is_empty() {
            print!("{}", String::from_utf8_lossy(&logs));
        }
        if let Some(val) = &result_value {
            println!("{}", serde_json::to_string_pretty(val)?);
        }
        for art in &artifacts {
            println!(
                "artifact: {} ({}, {} bytes)",
                art.artifact_id, art.media_type, art.byte_len
            );
        }
    }

    match final_status {
        Some(JobStatusProto::Exited { code: 0 }) => Ok(()),
        Some(JobStatusProto::Exited { code }) => Err(JobExited {
            job_id: started.job_id.0.clone(),
            code,
        }
        .into()),
        Some(JobStatusProto::Failed { reason, .. }) => {
            Err(format!("job {} failed: {reason}", started.job_id.0).into())
        }
        Some(JobStatusProto::Killed) => Err(format!("job {} was killed", started.job_id.0).into()),
        Some(JobStatusProto::Interrupted) => Err(format!(
            "job {} was interrupted with unknown outcome",
            started.job_id.0
        )
        .into()),
        other => Err(format!(
            "job {} ended in unexpected state: {other:?}",
            started.job_id.0
        )
        .into()),
    }
}

/// Execute `axp artifact get`.
pub async fn artifact_get(args: ArtifactGetArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.id.len() != 64
        || !args
            .id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("artifact ID must be a 64-character lowercase SHA-256 hex digest".into());
    }

    let mut profile = load_profile()?;
    let mut client = client_from_profile(&profile)?;

    if let Some(out_path) = &args.output {
        if let Ok(meta) = fs::symlink_metadata(out_path) {
            if meta.file_type().is_symlink() {
                return Err(
                    format!("refusing to write through symlink {}", out_path.display()).into(),
                );
            }
            if meta.is_dir() {
                return Err(format!("output path {} is a directory", out_path.display()).into());
            }
            if !args.force {
                return Err(format!(
                    "output path {} already exists (pass --force to overwrite)",
                    out_path.display()
                )
                .into());
            }
        }
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = out_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid output filename")?;
        let nonce = PROFILE_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));

        let open_tmp = || -> io::Result<fs::File> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp_path)
        };

        let mut tmp_file = open_tmp()?;
        let first_res = client
            .download_artifact_to_writer(
                &SessionId(profile.session_id.clone()),
                &profile.cap_token,
                &args.id,
                &mut tmp_file,
            )
            .await;
        let dl_res = match first_res {
            Ok(ok) => Ok(ok),
            Err(err) if is_unauthorized(&err) => {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                if let Some((new_client, new_profile)) = try_reopen_local_profile(&profile).await? {
                    client = new_client;
                    profile = new_profile;
                    tmp_file = open_tmp()?;
                    client
                        .download_artifact_to_writer(
                            &SessionId(profile.session_id.clone()),
                            &profile.cap_token,
                            &args.id,
                            &mut tmp_file,
                        )
                        .await
                } else {
                    return Err(format!(
                        "session expired or unauthorized ({err}); run `axp connect` to re-authenticate"
                    )
                    .into());
                }
            }
            Err(err) => Err(err),
        };

        match dl_res {
            Ok((ct, len)) => {
                tmp_file.sync_all()?;
                drop(tmp_file);
                if let Err(err) = fs::rename(&tmp_path, out_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "id": args.id,
                            "path": out_path.display().to_string(),
                            "content_type": ct,
                            "bytes": len,
                            "sha256_verified": true,
                        }))?
                    );
                } else {
                    eprintln!(
                        "Saved {} ({ct}, {len} bytes, sha256 verified)",
                        out_path.display()
                    );
                }
                Ok(())
            }
            Err(err) => {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                Err(err.into())
            }
        }
    } else {
        if io::stdout().is_terminal() && !args.force {
            return Err(
                "refusing to write raw artifact bytes to a terminal (pass -o <PATH> or --force)"
                    .into(),
            );
        }
        let mut stdout = io::stdout().lock();
        match client
            .download_artifact_to_writer(
                &SessionId(profile.session_id.clone()),
                &profile.cap_token,
                &args.id,
                &mut stdout,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_unauthorized(&err) => {
                if let Some((new_client, new_profile)) = try_reopen_local_profile(&profile).await? {
                    client = new_client;
                    profile = new_profile;
                    client
                        .download_artifact_to_writer(
                            &SessionId(profile.session_id),
                            &profile.cap_token,
                            &args.id,
                            &mut stdout,
                        )
                        .await?;
                    Ok(())
                } else {
                    Err(format!(
                        "session expired or unauthorized ({err}); run `axp connect` to re-authenticate"
                    )
                    .into())
                }
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// Execute `axp disconnect`.
pub async fn disconnect(args: DisconnectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let path = default_profile_path()?;
    if let Ok(raw) = fs::read(&path)
        && let Ok(profile) = serde_json::from_slice::<SavedProfile>(&raw)
        && let Ok(client) = client_from_profile(&profile)
    {
        let _ = client
            .close_session(&SessionCloseRequest::new(
                SessionId(profile.session_id),
                profile.cap_token,
            ))
            .await;
    }
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if args.json && !args.quiet {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "disconnected": true,
            }))?
        );
    } else if !args.quiet {
        println!("Disconnected.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestConnectCli {
        #[command(flatten)]
        args: ConnectArgs,
    }

    #[cfg(unix)]
    #[test]
    fn connect_args_accepts_socket_unix_url_and_bare() {
        let sock = TestConnectCli::try_parse_from(["connect", "--socket", "/tmp/axp.sock"])
            .expect("--socket parses");
        assert_eq!(sock.args.socket, Some(PathBuf::from("/tmp/axp.sock")));
        assert!(sock.args.url.is_none());
        assert!(sock.args.local.is_none());

        let unix_url = TestConnectCli::try_parse_from(["connect", "unix:///tmp/axp.sock"])
            .expect("unix:// URL parses");
        assert_eq!(unix_url.args.url.as_deref(), Some("unix:///tmp/axp.sock"));
        assert!(unix_url.args.socket.is_none());

        let bare = TestConnectCli::try_parse_from(["connect"]).expect("bare connect parses");
        assert!(bare.args.socket.is_none());
        assert!(bare.args.url.is_none());
        assert!(bare.args.local.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn connect_args_rejects_socket_conflicts() {
        assert!(
            TestConnectCli::try_parse_from([
                "connect",
                "--socket",
                "/tmp/axp.sock",
                "http://127.0.0.1:8080",
            ])
            .is_err()
        );
        assert!(
            TestConnectCli::try_parse_from([
                "connect",
                "--socket",
                "/tmp/axp.sock",
                "--local",
                "myapp",
            ])
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_transport_security_allows_unix_scheme() {
        assert!(check_transport_security("unix:///tmp/axp.sock", false).is_ok());
    }

    fn same_exit(actual: std::process::ExitCode, expected: u8) -> bool {
        format!("{actual:?}") == format!("{:?}", std::process::ExitCode::from(expected))
    }

    #[test]
    fn run_exits_with_the_job_exit_code_from_1_to_255() {
        for (code, expected) in [
            (1, 1),
            (2, 2),
            (42, 42),
            (255, 255),
            (0, 1),
            (256, 1),
            (-1, 1),
        ] {
            let err: Box<dyn std::error::Error> = Box::new(JobExited {
                job_id: "j_1".to_owned(),
                code,
            });
            assert!(
                same_exit(run_exit_code(err.as_ref()), expected),
                "job code {code} must give exit code {expected}"
            );
        }
    }

    #[test]
    fn run_exits_with_1_for_errors_that_are_not_a_job_exit() {
        let err: Box<dyn std::error::Error> = "connection refused".into();
        assert!(same_exit(run_exit_code(err.as_ref()), 1));
    }
}
