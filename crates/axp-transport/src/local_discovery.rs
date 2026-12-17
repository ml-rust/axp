//! Cross-OS local run-directory endpoint discovery manifest writer and RAII guard.
//!
//! Writes `<run_dir>/<app>/<pid>.json` and `<run_dir>/<app>/latest.json` atomically
//! with `0700` directory and `0600` file permissions on Unix, prunes stale dead-PID
//! manifests, and cleans up automatically when [`LocalEndpointGuard`] is dropped.

use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{
    LocalEndpointManifest, MAX_V1_MINOR, PROTOCOL_VERSION, supported_versions_for_min,
    validate_local_app_name, validate_min_protocol_version,
};

use crate::BasePath;

static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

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
/// Returns [`io::ErrorKind::NotFound`] if no suitable user runtime directory env var is set.
pub fn default_local_run_dir() -> io::Result<PathBuf> {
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
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_RUNTIME_DIR, XDG_RUNTIME_DIR, nor HOME is set",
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
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_RUNTIME_DIR nor LOCALAPPDATA is set",
                )
            })?;
        Ok(PathBuf::from(local_app_data).join("axp").join("run"))
    }
}

/// RAII guard owning a published local discovery manifest (`<pid>.json` + `latest.json`).
///
/// Dropping the guard removes `<pid>.json` and removes `latest.json` if it still points
/// to this process's PID (leaving `latest.json` intact if a newer instance replaced it).
///
/// Note on abrupt termination: if the host exits via an unhandled signal (such as `SIGTERM`
/// in a GUI event loop or `SIGKILL`) or crashes, `Drop` does not run and `<pid>.json`
/// remains on disk. This is expected — both [`LocalEndpointGuard::publish`] and
/// `axp_client::discover_local` verify PID liveness and lazily ignore/prune dead-PID
/// manifests on the next discovery or startup.
#[derive(Debug)]
pub struct LocalEndpointGuard {
    pid_path: PathBuf,
    latest_path: PathBuf,
    manifest: LocalEndpointManifest,
}

impl LocalEndpointGuard {
    /// Publish a local endpoint manifest in [`default_local_run_dir`] for `app` listening on `addr`.
    ///
    /// `min_protocol_version` is the server's `min_protocol_version`. The manifest lists every
    /// version from it up to the newest this build serves, so a client can select a version.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for an invalid `app` name, non-loopback `addr` or
    /// invalid `min_protocol_version`, or an underlying filesystem error.
    pub fn publish(
        app: &str,
        addr: SocketAddr,
        base_path: &BasePath,
        bootstrap_token: Option<String>,
        title: Option<String>,
        min_protocol_version: &str,
    ) -> io::Result<Self> {
        let run_dir = default_local_run_dir()?;
        let url = loopback_url(addr, base_path)?;
        Self::publish_in(
            &run_dir,
            app,
            url,
            bootstrap_token,
            title,
            min_protocol_version,
        )
    }

    /// Publish a local endpoint manifest inside an explicit `run_dir` (useful for tests or
    /// embedded hosts with custom state directories).
    ///
    /// `min_protocol_version` has the same meaning as in [`LocalEndpointGuard::publish`].
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for an invalid `app` name, non-loopback `url` or
    /// invalid `min_protocol_version`, or an underlying filesystem error.
    pub fn publish_in(
        run_dir: &Path,
        app: &str,
        url: impl Into<String>,
        bootstrap_token: Option<String>,
        title: Option<String>,
        min_protocol_version: &str,
    ) -> io::Result<Self> {
        if !validate_min_protocol_version(min_protocol_version, MAX_V1_MINOR) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid min_protocol_version `{min_protocol_version}`: expected \"0.2.0\" or \"1.<m>.0\" with m <= {MAX_V1_MINOR}"
                ),
            ));
        }
        let supported_versions = supported_versions_for_min(min_protocol_version, MAX_V1_MINOR);
        validate_local_app_name(app)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
        let url = url.into();
        validate_loopback_url(&url)?;

        ensure_private_dir(run_dir)?;
        let app_dir = run_dir.join(app);
        ensure_private_dir(&app_dir)?;
        let _ = prune_stale_manifests(&app_dir);

        let pid = std::process::id();
        let started_at_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut manifest =
            LocalEndpointManifest::new("axp", PROTOCOL_VERSION, app, pid, started_at_millis, url)
                .with_supported_versions(supported_versions);
        manifest.bootstrap_token = bootstrap_token;
        manifest.title = title;
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let pid_path = app_dir.join(format!("{pid}.json"));
        let latest_path = app_dir.join("latest.json");
        atomic_write_private(&pid_path, &bytes)?;
        atomic_write_private(&latest_path, &bytes)?;

        Ok(Self {
            pid_path,
            latest_path,
            manifest,
        })
    }

    /// The published [`LocalEndpointManifest`].
    #[must_use]
    pub fn manifest(&self) -> &LocalEndpointManifest {
        &self.manifest
    }

    /// Path to this process's `<pid>.json` manifest file.
    #[must_use]
    pub fn pid_path(&self) -> &Path {
        &self.pid_path
    }

    /// Path to `<app>/latest.json`.
    #[must_use]
    pub fn latest_path(&self) -> &Path {
        &self.latest_path
    }
}

impl Drop for LocalEndpointGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pid_path);
        let is_symlink =
            fs::symlink_metadata(&self.latest_path).is_ok_and(|m| m.file_type().is_symlink());
        if !is_symlink
            && let Ok(raw) = fs::read(&self.latest_path)
            && let Ok(latest) = serde_json::from_slice::<LocalEndpointManifest>(&raw)
            && latest.pid == self.manifest.pid
        {
            let _ = fs::remove_file(&self.latest_path);
        }
    }
}

/// Remove stale `<pid>.json` manifests (and `latest.json` if its PID is no longer alive)
/// inside `app_dir`. Returns the number of removed files.
pub fn prune_stale_manifests(app_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(app_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") {
            continue;
        }
        let stem = &name[..name.len() - 5];
        if stem == "latest" {
            let is_symlink = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
            if !is_symlink
                && let Ok(raw) = fs::read(&path)
                && let Ok(manifest) = serde_json::from_slice::<LocalEndpointManifest>(&raw)
                && !pid_is_alive(manifest.pid)
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        } else if let Ok(pid) = stem.parse::<u32>()
            && !pid_is_alive(pid)
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn loopback_url(addr: SocketAddr, base_path: &BasePath) -> io::Result<String> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local endpoint manifest requires a loopback socket address",
        ));
    }
    let host = match addr.ip() {
        std::net::IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    };
    Ok(format!("http://{host}{}", base_path.rpc_path()))
}

fn validate_loopback_url(url: &str) -> io::Result<()> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "local endpoint URL must use http:// or https://",
            )
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('\\')
        || authority.chars().any(char::is_whitespace)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local endpoint URL authority is empty or contains forbidden characters",
        ));
    }
    let check_port = |port_str: &str| -> io::Result<()> {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed port in local endpoint URL",
            ));
        }
        port_str.parse::<u16>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "out-of-range port in local endpoint URL",
            )
        })?;
        Ok(())
    };
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, suffix)) = after_open.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed IPv6 host in local endpoint URL",
            ));
        };
        if let Some(port) = suffix.strip_prefix(':') {
            check_port(port)?;
        } else if !suffix.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected suffix after IPv6 literal in local endpoint URL",
            ));
        }
        ipv6
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unbracketed IPv6 literal in local endpoint URL",
            ));
        }
        check_port(port)?;
        h
    } else {
        authority
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local endpoint manifest URL must target a loopback host",
        ));
    }
    Ok(())
}

pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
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
    let parent = target.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "manifest path has no parent")
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid manifest file name"))?;
    let nonce = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Safe, zero-`unsafe` check whether OS process `pid` is currently alive.
pub(crate) fn pid_is_alive(pid: u32) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_writes_private_manifests_prunes_dead_pids_and_drops_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app_dir = dir.path().join("acme");
        fs::create_dir_all(&app_dir).expect("mkdir");

        // Verify overflow PIDs never wrap to kill(-1, 0) on macOS/BSD.
        assert!(!pid_is_alive(u32::MAX));
        assert!(!pid_is_alive(0));

        // Plant a stale dead positive i32 PID manifest.
        let stale_pid = i32::MAX as u32;
        let stale_manifest = LocalEndpointManifest::new(
            "axp",
            PROTOCOL_VERSION,
            "acme",
            stale_pid,
            1,
            "http://127.0.0.1:1/",
        );
        let stale_path = app_dir.join(format!("{stale_pid}.json"));
        fs::write(
            &stale_path,
            serde_json::to_vec(&stale_manifest).expect("json"),
        )
        .expect("write stale");

        let guard = LocalEndpointGuard::publish_in(
            dir.path(),
            "acme",
            "http://127.0.0.1:45678/axp",
            Some("boot-tok".into()),
            Some("Acme CAD".into()),
            "0.2.0",
        )
        .expect("publish");
        assert_eq!(guard.manifest().supported_versions, ["0.2.0", "1.0.0"]);

        assert!(!stale_path.exists(), "dead-PID manifest must be pruned");
        assert!(guard.pid_path().exists());
        assert!(guard.latest_path().exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(guard.pid_path())
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = fs::metadata(&app_dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        let pid_path = guard.pid_path().to_path_buf();
        let latest_path = guard.latest_path().to_path_buf();
        drop(guard);
        assert!(!pid_path.exists(), "Drop must remove <pid>.json");
        assert!(!latest_path.exists(), "Drop must remove own latest.json");
    }

    #[test]
    fn publish_rejects_non_loopback_and_invalid_app_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            LocalEndpointGuard::publish_in(
                dir.path(),
                "../escape",
                "http://127.0.0.1:7300/",
                None,
                None,
                "1.0.0"
            )
            .is_err()
        );
        assert!(
            LocalEndpointGuard::publish_in(
                dir.path(),
                "acme",
                "http://evil.example:7300/",
                None,
                None,
                "1.0.0"
            )
            .is_err()
        );
        for bad_url in [
            "http://[::1]evil.com/",
            "http://localhost:bad/",
            "http://localhost:80?x=1",
            "http://127.0.0.1:99999/",
        ] {
            assert!(
                LocalEndpointGuard::publish_in(dir.path(), "acme", bad_url, None, None, "1.0.0")
                    .is_err(),
                "expected malformed URL {bad_url:?} to be rejected"
            );
        }
    }

    #[test]
    fn publish_writes_supported_versions_for_the_minimum_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let url = "http://127.0.0.1:45678/axp";
        let guard = LocalEndpointGuard::publish_in(dir.path(), "acme", url, None, None, "1.0.0")
            .expect("publish");
        assert_eq!(guard.manifest().supported_versions, ["1.0.0"]);
        drop(guard);

        let err = LocalEndpointGuard::publish_in(dir.path(), "acme", url, None, None, "0.1.0")
            .expect_err("an unknown minimum version must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("0.1.0"));
    }
}
