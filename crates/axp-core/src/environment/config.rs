//! Environment templates, host-managed definitions, policy defaults, and
//! share/grant validators (RFC 0006 §§2, 5, 9).

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use axp_proto::Capability;
use serde::{Deserialize, Serialize};

use crate::{Error, Result, RuntimeCapability, is_valid_environment_token};

use super::provider::{EnvironmentTemplate, ImagePullPolicy, RootfsMode};

/// Default template tree `user` (`UID:GID`).
pub const DEFAULT_ENVIRONMENT_USER: &str = "1000:1000";
/// Default template `workdir`.
pub const DEFAULT_ENVIRONMENT_WORKDIR: &str = "/";
/// Default template CPU count.
pub const DEFAULT_ENVIRONMENT_CPUS: u32 = 2;
/// Default template memory limit (4 GiB).
pub const DEFAULT_ENVIRONMENT_MEMORY_BYTES: u64 = 4_294_967_296;
/// Default template PID limit.
pub const DEFAULT_ENVIRONMENT_PIDS: u32 = 1024;
/// Default template creation timeout in milliseconds (2 minutes).
pub const DEFAULT_ENVIRONMENT_CREATE_TIMEOUT_MS: u64 = 120_000;

/// Default host-wide active session-created environment cap.
pub const DEFAULT_MAX_ENVIRONMENTS: usize = 16;
/// Default per-root-session active environment cap.
pub const DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION: usize = 4;
/// Default total CPU cap across all counted environments.
pub const DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL: u64 = 16;
/// Default total memory cap across all counted environments (32 GiB).
pub const DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL: u64 = 34_359_738_368;
/// Default per-root-session `environment.create` rate limit per minute.
pub const DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE: u32 = 10;

const RESERVED_EXACT_OR_PARENT: &[&str] = &[
    "/",
    "/axp",
    "/bin",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/proc",
    "/run",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/workspace",
];

const RESERVED_SUBTREES: &[&str] = &["/axp", "/dev", "/proc", "/sys"];

fn default_user() -> String {
    DEFAULT_ENVIRONMENT_USER.to_owned()
}

fn default_workdir() -> String {
    DEFAULT_ENVIRONMENT_WORKDIR.to_owned()
}

fn default_cpus() -> u32 {
    DEFAULT_ENVIRONMENT_CPUS
}

fn default_memory_bytes() -> u64 {
    DEFAULT_ENVIRONMENT_MEMORY_BYTES
}

fn default_pids() -> u32 {
    DEFAULT_ENVIRONMENT_PIDS
}

fn default_create_timeout_ms() -> u64 {
    DEFAULT_ENVIRONMENT_CREATE_TIMEOUT_MS
}

fn default_max_environments() -> usize {
    DEFAULT_MAX_ENVIRONMENTS
}

fn default_max_environments_per_root_session() -> usize {
    DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION
}

fn default_max_environment_cpus_total() -> u64 {
    DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL
}

fn default_max_environment_memory_bytes_total() -> u64 {
    DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL
}

fn default_environment_create_rate_per_minute() -> u32 {
    DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE
}

/// Server-configured environment template definition (RFC 0006 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentTemplateConfig {
    /// Template token name (`[a-z0-9][a-z0-9._-]{0,62}`).
    pub name: String,
    /// Human-readable description shown in `environment.list`.
    #[serde(default)]
    pub description: String,
    /// Provider identifier (e.g. `"oci"`).
    pub provider: String,
    /// Provider-specific image reference.
    pub image: String,
    /// Permit non-digest-pinned images (`oci` only).
    #[serde(default)]
    pub allow_mutable_image: bool,
    /// Image pull policy (`never` or `missing`).
    #[serde(default)]
    pub pull: ImagePullPolicy,
    /// UID and GID inside the environment (`"1000:1000"`). UID `0` is rejected.
    #[serde(default = "default_user")]
    pub user: String,
    /// Default working directory inside the environment when no workspace is mounted.
    #[serde(default = "default_workdir")]
    pub workdir: String,
    /// Root filesystem mode (`writable` or `read-only`).
    #[serde(default)]
    pub rootfs: RootfsMode,
    /// CPU count limit.
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    /// Memory limit in bytes.
    #[serde(default = "default_memory_bytes")]
    pub memory_bytes: u64,
    /// Process/PID limit.
    #[serde(default = "default_pids")]
    pub pids: u32,
    /// Optional root filesystem disk limit in bytes.
    #[serde(default)]
    pub disk_bytes: Option<u64>,
    /// Maximum capabilities ceiling for environments created from this template.
    #[serde(default)]
    pub max_capabilities: Vec<Capability>,
    /// Creation timeout in milliseconds.
    #[serde(default = "default_create_timeout_ms")]
    pub create_timeout_ms: u64,
}

impl EnvironmentTemplateConfig {
    /// Validate template fields per RFC 0006 §9.
    pub fn validate(&self) -> Result<()> {
        if !is_valid_environment_token(&self.name) {
            return Err(Error::InvalidParams {
                reason: format!("invalid environment template name `{}`", self.name),
            });
        }
        if self.provider.trim().is_empty() {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` has empty provider", self.name),
            });
        }
        if self.image.trim().is_empty() {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` has empty image", self.name),
            });
        }
        validate_uid_gid(&self.user)?;
        let wd = Path::new(&self.workdir);
        if !wd.is_absolute() || wd.components().any(|c| c == Component::ParentDir) {
            return Err(Error::EnvironmentCwdInvalid {
                cwd: self.workdir.clone(),
            });
        }
        if self.cpus == 0 {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` cpus must be > 0", self.name),
            });
        }
        if self.memory_bytes == 0 {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` memory_bytes must be > 0", self.name),
            });
        }
        if self.pids == 0 {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` pids must be > 0", self.name),
            });
        }
        if self.disk_bytes == Some(0) {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` disk_bytes must be > 0 when set", self.name),
            });
        }
        if self.create_timeout_ms == 0 {
            return Err(Error::InvalidParams {
                reason: format!("template `{}` create_timeout_ms must be > 0", self.name),
            });
        }
        for cap in &self.max_capabilities {
            let parsed = RuntimeCapability::parse(cap)?;
            match &parsed {
                RuntimeCapability::FsRead(_) | RuntimeCapability::FsWrite(_) => {}
                RuntimeCapability::NetConnect(target) => {
                    if let Some(reason) = target.strict_net_connect_error() {
                        return Err(Error::InvalidParams { reason });
                    }
                }
                _ => {
                    return Err(Error::EnvironmentGrantClass {
                        grant: cap.0.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Convert this validated config into an [`EnvironmentTemplate`].
    pub fn to_template(&self) -> EnvironmentTemplate {
        EnvironmentTemplate {
            name: self.name.clone(),
            description: self.description.clone(),
            provider: self.provider.clone(),
            image: self.image.clone(),
            allow_mutable_image: self.allow_mutable_image,
            pull: self.pull,
            user: self.user.clone(),
            workdir: PathBuf::from(&self.workdir),
            rootfs: self.rootfs,
            cpus: self.cpus,
            memory_bytes: self.memory_bytes,
            pids: self.pids,
            disk_bytes: self.disk_bytes,
            max_capabilities: self.max_capabilities.clone(),
            create_timeout_ms: self.create_timeout_ms,
        }
    }
}

fn validate_uid_gid(user: &str) -> Result<(u32, u32)> {
    let (uid_s, gid_s) = user.split_once(':').ok_or_else(|| Error::InvalidParams {
        reason: format!("environment template user `{user}` must be `<uid>:<gid>`"),
    })?;
    let uid: u32 = uid_s.parse().map_err(|_| Error::InvalidParams {
        reason: format!("invalid UID in environment template user `{user}`"),
    })?;
    let gid: u32 = gid_s.parse().map_err(|_| Error::InvalidParams {
        reason: format!("invalid GID in environment template user `{user}`"),
    })?;
    if uid == 0 {
        return Err(Error::InvalidParams {
            reason: "environment template user UID must not be 0".to_owned(),
        });
    }
    Ok((uid, gid))
}

/// Host-managed long-lived environment definition in server config (RFC 0006 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEnvironmentConfig {
    /// Stable environment identifier (valid token, must NOT start with `env_`).
    pub id: String,
    /// Template name used to create this environment.
    pub template: String,
    /// Host capabilities exposed to this environment (absolute paths and `net.connect` only).
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

impl HostEnvironmentConfig {
    /// Validate host-managed environment configuration per RFC 0006 §9.
    pub fn validate(&self) -> Result<()> {
        if !is_valid_environment_token(&self.id) || self.id.starts_with("env_") {
            return Err(Error::InvalidParams {
                reason: format!(
                    "invalid host environment id `{}`: must match token grammar and not start with `env_`",
                    self.id
                ),
            });
        }
        if !is_valid_environment_token(&self.template) {
            return Err(Error::InvalidParams {
                reason: format!(
                    "invalid template `{}` on host environment `{}`",
                    self.template, self.id
                ),
            });
        }
        let parsed = validate_create_grants(&self.capabilities)?;
        for cap in parsed {
            match cap {
                RuntimeCapability::FsRead(p) | RuntimeCapability::FsWrite(p) => {
                    validate_environment_share_path(&p)?;
                }
                RuntimeCapability::FsReadWorkspace(_) | RuntimeCapability::FsWriteWorkspace(_) => {
                    return Err(Error::EnvironmentGrantClass {
                        grant: cap.to_wire().0,
                    });
                }
                RuntimeCapability::NetConnect(_) => {}
                other => {
                    return Err(Error::EnvironmentGrantClass {
                        grant: other.to_wire().0,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Host-wide policy governing environment templates, host-managed environments,
/// and resource quotas (RFC 0006 §9 `ServerPolicy` fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentPolicy {
    /// Configured environment templates.
    #[serde(default)]
    pub environment_templates: Vec<EnvironmentTemplateConfig>,
    /// Configured host-managed environments.
    #[serde(default)]
    pub host_environments: Vec<HostEnvironmentConfig>,
    /// Maximum active (not yet provider-released) session-created environments on the host.
    #[serde(default = "default_max_environments")]
    pub max_environments: usize,
    /// Maximum active (not yet provider-released) session-created environments per root session tree.
    #[serde(default = "default_max_environments_per_root_session")]
    pub max_environments_per_root_session: usize,
    /// Maximum sum of `cpus` across all counted environments (including host-managed).
    #[serde(default = "default_max_environment_cpus_total")]
    pub max_environment_cpus_total: u64,
    /// Maximum sum of `memory_bytes` across all counted environments (including host-managed).
    #[serde(default = "default_max_environment_memory_bytes_total")]
    pub max_environment_memory_bytes_total: u64,
    /// Optional maximum sum of `disk_bytes` across all counted environments (including host-managed).
    #[serde(default)]
    pub max_environment_disk_bytes_total: Option<u64>,
    /// Accepted `environment.create` calls per minute per root session tree (token bucket).
    #[serde(default = "default_environment_create_rate_per_minute")]
    pub environment_create_rate_per_minute: u32,
}

impl Default for EnvironmentPolicy {
    fn default() -> Self {
        Self {
            environment_templates: Vec::new(),
            host_environments: Vec::new(),
            max_environments: DEFAULT_MAX_ENVIRONMENTS,
            max_environments_per_root_session: DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION,
            max_environment_cpus_total: DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL,
            max_environment_memory_bytes_total: DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL,
            max_environment_disk_bytes_total: None,
            environment_create_rate_per_minute: DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE,
        }
    }
}

impl EnvironmentPolicy {
    /// Validate templates and host environment definitions for structural consistency.
    pub fn validate(&self) -> Result<()> {
        let mut template_names = HashSet::new();
        for tpl in &self.environment_templates {
            tpl.validate()?;
            if !template_names.insert(tpl.name.as_str()) {
                return Err(Error::InvalidParams {
                    reason: format!("duplicate environment template `{}`", tpl.name),
                });
            }
        }
        let mut host_ids = HashSet::new();
        for host_env in &self.host_environments {
            host_env.validate()?;
            if !host_ids.insert(host_env.id.as_str()) {
                return Err(Error::InvalidParams {
                    reason: format!("duplicate host environment `{}`", host_env.id),
                });
            }
            if !template_names.contains(host_env.template.as_str()) {
                return Err(Error::EnvironmentTemplateUnknown {
                    template: host_env.template.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Validate that a resolved share path is not reserved by RFC 0006 §5.
///
/// Rejects exact or parent paths of `/`, `/axp`, `/bin`, `/dev`, `/etc`, `/lib`,
/// `/lib32`, `/lib64`, `/proc`, `/run`, `/sbin`, `/sys`, `/tmp`, `/usr`, `/var`,
/// `/workspace`, and any path below `/axp`, `/dev`, `/proc`, or `/sys`.
pub fn validate_environment_share_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::EnvironmentPathReserved {
            path: path.to_path_buf(),
        });
    }

    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::EnvironmentPathReserved {
                    path: path.to_path_buf(),
                });
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    if RESERVED_SUBTREES
        .iter()
        .any(|sub| normalized.starts_with(Path::new(sub)))
        || RESERVED_EXACT_OR_PARENT
            .iter()
            .any(|res| Path::new(res).starts_with(&normalized))
    {
        return Err(Error::EnvironmentPathReserved {
            path: path.to_path_buf(),
        });
    }

    Ok(())
}

/// Validate `environment.create` capability grants per RFC 0006 §2:
/// - Only `fs.read*`, `fs.write*`, and `net.connect` classes are allowed (`EnvironmentGrantClass` otherwise).
/// - Every `fs.write(p)` must be covered by an `fs.read` in the same list (`EnvironmentWriteWithoutRead`).
pub fn validate_create_grants(capabilities: &[Capability]) -> Result<Vec<RuntimeCapability>> {
    let mut parsed = Vec::with_capacity(capabilities.len());
    for wire in capabilities {
        let cap = RuntimeCapability::parse(wire)?;
        match &cap {
            RuntimeCapability::FsRead(_)
            | RuntimeCapability::FsReadWorkspace(_)
            | RuntimeCapability::FsWrite(_)
            | RuntimeCapability::FsWriteWorkspace(_) => {}
            RuntimeCapability::NetConnect(target) => {
                if let Some(reason) = target.strict_net_connect_error() {
                    return Err(Error::InvalidParams { reason });
                }
            }
            _ => {
                return Err(Error::EnvironmentGrantClass {
                    grant: wire.0.clone(),
                });
            }
        }
        parsed.push(cap);
    }

    for cap in &parsed {
        match cap {
            RuntimeCapability::FsWrite(wp) => {
                let covered = parsed.iter().any(
                    |other| matches!(other, RuntimeCapability::FsRead(rp) if wp.starts_with(rp)),
                );
                if !covered {
                    return Err(Error::EnvironmentWriteWithoutRead { path: wp.clone() });
                }
            }
            RuntimeCapability::FsWriteWorkspace(wrel) => {
                let covered = parsed.iter().any(|other| {
                    matches!(other, RuntimeCapability::FsReadWorkspace(rrel) if wrel.starts_with(rrel))
                });
                if !covered {
                    let display_path = if wrel.as_os_str().is_empty() {
                        PathBuf::from("$workspace")
                    } else {
                        PathBuf::from("$workspace").join(wrel)
                    };
                    return Err(Error::EnvironmentWriteWithoutRead { path: display_path });
                }
            }
            _ => {}
        }
    }

    Ok(parsed)
}
