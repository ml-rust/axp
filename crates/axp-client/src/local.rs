//! Cross-OS local run-directory endpoint discovery for `axp-client`.
//!
//! Reads `<run_dir>/<app>/latest.json` (falling back to the newest live `<pid>.json`),
//! skips dead PIDs, validates `protocol == "axp"`, and refuses non-loopback URLs.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use axp_proto::{LocalEndpointManifest, validate_local_app_name};

use crate::{Client, Error, Result};

/// Connected local AXP client paired with its discovered [`LocalEndpointManifest`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LocalConnection {
    /// Configured HTTP/SSE client targeting `manifest.url`.
    pub client: Client,
    /// Manifest discovered from `<run_dir>/<app>/`.
    pub manifest: LocalEndpointManifest,
}

impl LocalConnection {
    /// Create a [`LocalConnection`] from a connected [`Client`] and its discovered [`LocalEndpointManifest`].
    #[must_use]
    pub fn new(client: Client, manifest: LocalEndpointManifest) -> Self {
        Self { client, manifest }
    }
}

/// Select the highest AXP protocol version supported by both this client and
/// the endpoint described by `manifest`.
///
/// - If `manifest.supported_versions` is non-empty, picks the highest version
///   this client implements (`"1.0.0"` > `"0.2.0"`).
/// - If `manifest.supported_versions` is empty (pre-1.0 endpoint), selects
///   `"0.2.0"` only when `manifest.protocol_version == "0.2.0"`, and never
///   blindly copies `manifest.protocol_version`.
#[must_use]
pub fn select_protocol_version_from_manifest(manifest: &LocalEndpointManifest) -> Option<String> {
    crate::client::select_supported_protocol_version(
        &manifest.supported_versions,
        &manifest.protocol_version,
    )
}

/// Resolve the default per-user local AXP run directory.
///
/// Precedence:
/// 1. `AXP_RUNTIME_DIR` (when set and non-empty),
/// 2. Unix: `$XDG_RUNTIME_DIR/axp`, else macOS `$HOME/Library/Application Support/axp/run`,
///    else `$HOME/.local/state/axp/run`,
/// 3. Windows: `%LOCALAPPDATA%\axp\run`.
///
/// # Errors
///
/// Returns [`Error::LocalDiscovery`] if no suitable runtime directory environment variable is set.
pub fn default_local_run_dir() -> Result<PathBuf> {
    if let Some(override_dir) = std::env::var_os("AXP_RUNTIME_DIR")
        && !override_dir.is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }

    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("axp"));
        }
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                Error::LocalDiscovery(
                    "neither AXP_RUNTIME_DIR, XDG_RUNTIME_DIR, nor HOME is set".to_owned(),
                )
            })?;
        #[cfg(target_os = "macos")]
        {
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("axp")
                .join("run"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("axp")
                .join("run"))
        }
    }

    #[cfg(windows)]
    {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                Error::LocalDiscovery("neither AXP_RUNTIME_DIR nor LOCALAPPDATA is set".to_owned())
            })?;
        Ok(PathBuf::from(local_app_data).join("axp").join("run"))
    }
}

/// Discover the active local AXP endpoint manifest for `app` under [`default_local_run_dir`].
pub fn discover_local(app: &str) -> Result<LocalEndpointManifest> {
    let run_dir = default_local_run_dir()?;
    discover_local_in(&run_dir, app)
}

/// Discover the active local AXP endpoint manifest for `app` inside an explicit `run_dir`.
///
/// Prefers `latest.json` when its PID is alive; otherwise selects the newest live `<pid>.json`.
/// Rejects manifests with a non-`"axp"` protocol or non-loopback URL.
pub fn discover_local_in(run_dir: &Path, app: &str) -> Result<LocalEndpointManifest> {
    validate_local_app_name(app).map_err(|reason| Error::LocalDiscovery(reason.to_owned()))?;
    let app_dir = run_dir.join(app);

    let latest_path = app_dir.join("latest.json");
    if let Ok(Some(manifest)) = try_load_live_manifest(&latest_path, app) {
        return Ok(manifest);
    }

    let entries = fs::read_dir(&app_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            Error::LocalDiscovery(format!("no running local AXP instance for app `{app}`"))
        } else {
            Error::LocalDiscovery(format!(
                "failed to read local discovery directory for `{app}`: {err}"
            ))
        }
    })?;

    let mut newest: Option<LocalEndpointManifest> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "latest.json" || !name.ends_with(".json") {
            continue;
        }
        let stem = &name[..name.len() - 5];
        if stem.parse::<u32>().is_err() {
            continue;
        }
        if let Ok(Some(manifest)) = try_load_live_manifest(&path, app)
            && newest.as_ref().is_none_or(|prev| {
                (manifest.started_at_millis, manifest.pid) > (prev.started_at_millis, prev.pid)
            })
        {
            newest = Some(manifest);
        }
    }

    newest.ok_or_else(|| {
        Error::LocalDiscovery(format!("no live local AXP instance found for app `{app}`"))
    })
}

fn try_load_live_manifest(
    path: &Path,
    expected_app: &str,
) -> Result<Option<LocalEndpointManifest>> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Ok(None);
    }
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(Error::LocalDiscovery(format!(
                "failed to read manifest {}: {err}",
                path.display()
            )));
        }
    };
    let Ok(manifest) = serde_json::from_slice::<LocalEndpointManifest>(&raw) else {
        return Ok(None);
    };
    if manifest.protocol != "axp" || manifest.app != expected_app {
        return Ok(None);
    }
    if !pid_is_alive(manifest.pid) {
        return Ok(None);
    }
    validate_loopback_manifest_url(&manifest.url)?;
    Ok(Some(manifest))
}

fn validate_loopback_manifest_url(url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url).map_err(|e| Error::Url(e.to_string()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(Error::LocalDiscovery(format!(
                "unsupported local manifest URL scheme `{other}`"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::LocalDiscovery(
            "local manifest URL must not include credentials".to_owned(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(Error::LocalDiscovery(
            "local manifest URL is missing host".to_owned(),
        ));
    };
    let host_unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let is_loopback = host_unbracketed.eq_ignore_ascii_case("localhost")
        || host_unbracketed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(Error::LocalDiscovery(format!(
            "refusing non-loopback local manifest URL host `{host}`"
        )));
    }
    Ok(())
}

fn pid_is_alive(pid: u32) -> bool {
    // Reject 0 and values > i32::MAX (which would truncate to negative pid_t in `kill -0`).
    if pid == 0 || i32::try_from(pid).is_err() {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{pid}/stat");
        let Ok(stat) = fs::read_to_string(stat_path) else {
            return false;
        };
        let Some(rparen) = stat.rfind(')') else {
            return false;
        };
        let state = stat.as_bytes().get(rparen + 2).copied();
        !matches!(state, Some(b'Z' | b'X') | None)
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let Ok(out) = std::process::Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let needle = format!("\"{pid}\"");
        String::from_utf8_lossy(&out.stdout).contains(&needle)
    }
}
