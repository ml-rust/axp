//! Process-wide Windows sandbox host config (RFC 0007).
//!
//! Jobs, terminals and the startup sweep read the same values: the host id,
//! whether the host keeps durable sessions, the grant walk cap, and the
//! reserved config and token directories. The server sets them once at start.

use std::path::PathBuf;
use std::sync::RwLock;

/// Host values that every Windows sandbox call needs.
#[derive(Debug, Clone)]
pub struct WindowsHostConfig {
    /// `ServerPolicy.host_id`. It feeds the profile name hash and the sweep's same-host rule.
    pub host_id: String,
    /// Whether the host keeps durable sessions across restarts.
    pub durable_host: bool,
    /// Cap on objects one grant set may touch.
    pub max_grant_walk_objects: usize,
    /// Directories of config and token files, reserved for grants (RFC 0007 §4).
    pub reserved_extra_dirs: Vec<PathBuf>,
}

impl Default for WindowsHostConfig {
    fn default() -> Self {
        Self {
            host_id: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "axp-host".to_owned()),
            durable_host: false,
            max_grant_walk_objects: 1_000_000,
            reserved_extra_dirs: Vec::new(),
        }
    }
}

static CONFIG: RwLock<Option<WindowsHostConfig>> = RwLock::new(None);

/// Read the current host config.
#[must_use]
pub fn windows_host_config() -> WindowsHostConfig {
    CONFIG
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .unwrap_or_default()
}

/// Modify the host config in place.
pub fn update_windows_host_config(f: impl FnOnce(&mut WindowsHostConfig)) {
    let mut guard = CONFIG.write().unwrap_or_else(|p| p.into_inner());
    let cfg = guard.get_or_insert_with(WindowsHostConfig::default);
    f(cfg);
}

/// Set the host id and the durable-host flag.
pub fn configure_windows_host(host_id: &str, durable_host: bool) {
    update_windows_host_config(|cfg| {
        cfg.host_id = host_id.to_owned();
        cfg.durable_host = durable_host;
    });
}

/// Set the directories of config and token files that grants must not cover.
pub fn set_windows_reserved_extra_dirs(dirs: Vec<PathBuf>) {
    update_windows_host_config(|cfg| cfg.reserved_extra_dirs = dirs);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_changes_the_snapshot() {
        update_windows_host_config(|cfg| cfg.max_grant_walk_objects = 7);
        assert_eq!(windows_host_config().max_grant_walk_objects, 7);
        update_windows_host_config(|cfg| cfg.max_grant_walk_objects = 1_000_000);
    }
}
