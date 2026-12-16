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
/// Default host-wide concurrent `creating` environments cap (RFC 0008 §11).
pub const DEFAULT_MAX_ENVIRONMENTS_CREATING: usize = 4;
/// Host memory overhead per VM environment counted against `max_environment_memory_bytes_total` (256 MiB, RFC 0008 §11).
pub const VM_MEMORY_OVERHEAD_BYTES: u64 = 256 * 1024 * 1024;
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

fn default_max_environments_creating() -> usize {
    DEFAULT_MAX_ENVIRONMENTS_CREATING
}

const VM_MIN_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const VM_MEMORY_ALIGNMENT_BYTES: u64 = 1024 * 1024;

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Top-level `--env-config` JSON file schema (RFC 0006 §9, RFC 0008 §4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentConfigFile {
    /// Configured environment templates.
    #[serde(default)]
    pub environment_templates: Vec<EnvironmentTemplateConfig>,
    /// Configured host-managed environments.
    #[serde(default)]
    pub host_environments: Vec<HostEnvironmentConfig>,
    /// Optional override for `max_environments`.
    #[serde(default)]
    pub max_environments: Option<usize>,
    /// Optional override for `max_environments_per_root_session`.
    #[serde(default)]
    pub max_environments_per_root_session: Option<usize>,
    /// Optional override for `max_environments_creating`.
    #[serde(default)]
    pub max_environments_creating: Option<usize>,
    /// Optional override for `max_environment_cpus_total`.
    #[serde(default)]
    pub max_environment_cpus_total: Option<u64>,
    /// Optional override for `max_environment_memory_bytes_total`.
    #[serde(default)]
    pub max_environment_memory_bytes_total: Option<u64>,
    /// Optional override for `max_environment_disk_bytes_total`.
    #[serde(default)]
    pub max_environment_disk_bytes_total: Option<u64>,
    /// Optional override for `environment_create_rate_per_minute`.
    #[serde(default)]
    pub environment_create_rate_per_minute: Option<u32>,
    /// Optional override for `environment_allow_create`.
    #[serde(default)]
    pub environment_allow_create: Option<bool>,
    /// Emergency kit override SHA-256 hash (64 hex chars, RFC 0008 §3).
    #[serde(default)]
    pub vm_kit_override_sha256: Option<String>,
}

impl EnvironmentConfigFile {
    /// Validate top-level config file fields.
    pub fn validate(&self) -> Result<()> {
        if let Some(hash) = &self.vm_kit_override_sha256
            && !is_valid_sha256_hex(hash)
        {
            return Err(Error::InvalidParams {
                reason: format!(
                    "invalid vm_kit_override_sha256 `{hash}`: expected 64 hex characters"
                ),
            });
        }
        Ok(())
    }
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
#[derive(Debug, Clone, Serialize)]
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
    /// Whether `allow_mutable_image` was explicitly present in deserialized config.
    #[serde(skip)]
    pub allow_mutable_image_set: bool,
    /// Whether `pull` was explicitly present in deserialized config.
    #[serde(skip)]
    pub pull_set: bool,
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

impl PartialEq for EnvironmentTemplateConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.description == other.description
            && self.provider == other.provider
            && self.image == other.image
            && self.allow_mutable_image == other.allow_mutable_image
            && self.pull == other.pull
            && self.user == other.user
            && self.workdir == other.workdir
            && self.rootfs == other.rootfs
            && self.cpus == other.cpus
            && self.memory_bytes == other.memory_bytes
            && self.pids == other.pids
            && self.disk_bytes == other.disk_bytes
            && self.max_capabilities == other.max_capabilities
            && self.create_timeout_ms == other.create_timeout_ms
    }
}

impl Eq for EnvironmentTemplateConfig {}

impl<'de> Deserialize<'de> for EnvironmentTemplateConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Raw {
            name: String,
            #[serde(default)]
            description: String,
            provider: String,
            image: String,
            #[serde(default)]
            allow_mutable_image: Option<bool>,
            #[serde(default)]
            pull: Option<ImagePullPolicy>,
            #[serde(default = "default_user")]
            user: String,
            #[serde(default = "default_workdir")]
            workdir: String,
            #[serde(default)]
            rootfs: RootfsMode,
            #[serde(default = "default_cpus")]
            cpus: u32,
            #[serde(default = "default_memory_bytes")]
            memory_bytes: u64,
            #[serde(default = "default_pids")]
            pids: u32,
            #[serde(default)]
            disk_bytes: Option<u64>,
            #[serde(default)]
            max_capabilities: Vec<Capability>,
            #[serde(default = "default_create_timeout_ms")]
            create_timeout_ms: u64,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            name: raw.name,
            description: raw.description,
            provider: raw.provider,
            image: raw.image,
            allow_mutable_image_set: raw.allow_mutable_image.is_some(),
            allow_mutable_image: raw.allow_mutable_image.unwrap_or(false),
            pull_set: raw.pull.is_some(),
            pull: raw.pull.unwrap_or_default(),
            user: raw.user,
            workdir: raw.workdir,
            rootfs: raw.rootfs,
            cpus: raw.cpus,
            memory_bytes: raw.memory_bytes,
            pids: raw.pids,
            disk_bytes: raw.disk_bytes,
            max_capabilities: raw.max_capabilities,
            create_timeout_ms: raw.create_timeout_ms,
        })
    }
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
        if !super::guest::is_guest_directory(&self.workdir) {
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
        if self.provider == "vz" || self.provider == "hcs" {
            let valid_img = self
                .image
                .strip_prefix("sha256:")
                .is_some_and(is_valid_sha256_hex);
            if !valid_img {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "template `{}` image `{}` must be `sha256:<64 hex chars>` for provider `{}`",
                        self.name, self.image, self.provider
                    ),
                });
            }
            if self.allow_mutable_image || self.allow_mutable_image_set {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "template `{}` must not set `allow_mutable_image` for provider `{}`",
                        self.name, self.provider
                    ),
                });
            }
            if self.pull != ImagePullPolicy::default() || self.pull_set {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "template `{}` must not set `pull` for provider `{}`",
                        self.name, self.provider
                    ),
                });
            }
            let max_cpus = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1);
            if self.cpus > max_cpus {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "template `{}` cpus {} exceeds host logical CPU count {}",
                        self.name, self.cpus, max_cpus
                    ),
                });
            }
            if self.memory_bytes < VM_MIN_MEMORY_BYTES
                || !self.memory_bytes.is_multiple_of(VM_MEMORY_ALIGNMENT_BYTES)
            {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "template `{}` memory_bytes {} must be a multiple of 1 MiB and at least 512 MiB for provider `{}`",
                        self.name, self.memory_bytes, self.provider
                    ),
                });
            }
            match self.rootfs {
                RootfsMode::Writable => {
                    if self.disk_bytes.is_none_or(|d| d == 0) {
                        return Err(Error::InvalidParams {
                            reason: format!(
                                "template `{}` with `rootfs: writable` requires `disk_bytes > 0` for provider `{}`",
                                self.name, self.provider
                            ),
                        });
                    }
                }
                RootfsMode::ReadOnly => {
                    if self.disk_bytes.is_some() {
                        return Err(Error::InvalidParams {
                            reason: format!(
                                "template `{}` with `rootfs: read-only` refuses `disk_bytes` for provider `{}`",
                                self.name, self.provider
                            ),
                        });
                    }
                }
            }
        }
        for cap in &self.max_capabilities {
            let parsed = RuntimeCapability::parse_str_strict(&cap.0).map_err(|e| match e {
                Error::UnknownGrant { grant, .. } => Error::InvalidParams {
                    reason: format!(
                        "unknown capability grant `{grant}`; tool grants must use `tool:<name>` form"
                    ),
                },
                other => other,
            })?;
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
    /// Maximum environments in `creating` concurrently across the host (RFC 0008 §11).
    #[serde(default = "default_max_environments_creating")]
    pub max_environments_creating: usize,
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
    /// Runtime state root reserved against all shares (RFC 0008 §4).
    #[serde(default)]
    pub reserved_state_root: Option<PathBuf>,
    /// Config/token directories reserved against all shares (RFC 0008 §4).
    #[serde(default)]
    pub reserved_config_dirs: Vec<PathBuf>,
    /// Directory containing the running `axp` executable, reserved against `fs.write` shares (RFC 0008 §4).
    #[serde(default)]
    pub reserved_executable_dir: Option<PathBuf>,
}

impl Default for EnvironmentPolicy {
    fn default() -> Self {
        Self {
            environment_templates: Vec::new(),
            host_environments: Vec::new(),
            max_environments: DEFAULT_MAX_ENVIRONMENTS,
            max_environments_per_root_session: DEFAULT_MAX_ENVIRONMENTS_PER_ROOT_SESSION,
            max_environments_creating: DEFAULT_MAX_ENVIRONMENTS_CREATING,
            max_environment_cpus_total: DEFAULT_MAX_ENVIRONMENT_CPUS_TOTAL,
            max_environment_memory_bytes_total: DEFAULT_MAX_ENVIRONMENT_MEMORY_BYTES_TOTAL,
            max_environment_disk_bytes_total: None,
            environment_create_rate_per_minute: DEFAULT_ENVIRONMENT_CREATE_RATE_PER_MINUTE,
            reserved_state_root: None,
            reserved_config_dirs: Vec::new(),
            reserved_executable_dir: None,
        }
    }
}

impl EnvironmentPolicy {
    /// Validate templates and host environment definitions for structural consistency.
    pub fn validate(&self) -> Result<()> {
        if self.max_environments_creating == 0 {
            return Err(Error::InvalidParams {
                reason: "max_environments_creating must be > 0".to_owned(),
            });
        }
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

#[cfg(unix)]
type ObjectId = (u64, u64);
#[cfg(windows)]
type ObjectId = (u32, u64);
#[cfg(not(any(unix, windows)))]
type ObjectId = ();

fn path_object_id(path: &Path) -> Option<ObjectId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        axp_sandbox::windows::file_object_id(path).ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

fn collect_reserved_paths(
    is_write: bool,
    provider: &str,
    policy: &EnvironmentPolicy,
) -> Vec<PathBuf> {
    let mut reserved: Vec<PathBuf> = RESERVED_SUBTREES.iter().map(PathBuf::from).collect();
    if let Some(state_root) = &policy.reserved_state_root {
        reserved.push(state_root.clone());
    }
    reserved.extend(policy.reserved_config_dirs.iter().cloned());
    if is_write && let Some(exe_dir) = &policy.reserved_executable_dir {
        reserved.push(exe_dir.clone());
    }
    if provider == "vz" {
        reserved.push(PathBuf::from("/System"));
        reserved.push(PathBuf::from("/Library"));
        reserved.push(PathBuf::from("/Applications"));
    }
    if provider == "hcs" {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let prog_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let prog_files_x86 = std::env::var_os("ProgramFiles(x86)")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
        let prog_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        reserved.push(sys_root);
        reserved.push(prog_files);
        reserved.push(prog_files_x86);
        reserved.push(prog_data);
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            reserved.push(
                PathBuf::from(local_app_data)
                    .join("axp")
                    .join("acl-journal"),
            );
        }
    }
    reserved
}

/// Check `share_root` against RFC 0006 §5 + RFC 0008 §4 reserved paths by object identity
/// in both directions (share root + ancestors vs reserved path, and reserved path + ancestors
/// vs share root).
pub fn check_reserved_path_by_identity(
    share_root: &Path,
    is_write: bool,
    provider: &str,
    policy: &EnvironmentPolicy,
) -> Result<()> {
    let reserved = collect_reserved_paths(is_write, provider, policy);
    if reserved.is_empty() {
        return Ok(());
    }

    let share_ancestor_ids: Vec<ObjectId> =
        share_root.ancestors().filter_map(path_object_id).collect();
    let share_leaf_id = path_object_id(share_root);

    for res in &reserved {
        if let Some(res_id) = path_object_id(res) {
            if share_ancestor_ids.contains(&res_id) {
                return Err(Error::EnvironmentPathReserved {
                    path: share_root.to_path_buf(),
                });
            }
        } else {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let lexical_overlap = {
                let share_lower = share_root.to_string_lossy().to_ascii_lowercase();
                let res_lower = res.to_string_lossy().to_ascii_lowercase();
                let share_p = Path::new(&share_lower);
                let res_p = Path::new(&res_lower);
                share_p.starts_with(res_p) || res_p.starts_with(share_p)
            };
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let lexical_overlap = share_root.starts_with(res) || res.starts_with(share_root);
            if lexical_overlap {
                return Err(Error::EnvironmentPathReserved {
                    path: share_root.to_path_buf(),
                });
            }
        }
        if let Some(leaf_id) = share_leaf_id
            && res
                .ancestors()
                .filter_map(path_object_id)
                .any(|id| id == leaf_id)
        {
            return Err(Error::EnvironmentPathReserved {
                path: share_root.to_path_buf(),
            });
        }
    }

    Ok(())
}

/// Validate `environment.create` capability grants per RFC 0006 §2:
/// - Only `fs.read*`, `fs.write*`, and `net.connect` classes are allowed (`EnvironmentGrantClass` otherwise).
/// - Every `fs.write(p)` must be covered by an `fs.read` in the same list (`EnvironmentWriteWithoutRead`).
pub fn validate_create_grants(capabilities: &[Capability]) -> Result<Vec<RuntimeCapability>> {
    let mut parsed = Vec::with_capacity(capabilities.len());
    for wire in capabilities {
        let cap = RuntimeCapability::parse_str_strict(&wire.0).map_err(|e| match e {
            Error::UnknownGrant { grant, .. } => Error::InvalidParams {
                reason: format!(
                    "unknown capability grant `{grant}`; tool grants must use `tool:<name>` form"
                ),
            },
            other => other,
        })?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_existent_reserved_path_is_rejected_lexically() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let share_dir = tmp.path().join("workspace");
        std::fs::create_dir_all(&share_dir).expect("create share_dir");

        // Reserved path inside share_dir that does not exist on disk yet.
        let uncreated_reserved = share_dir.join("state_root");
        let policy = EnvironmentPolicy {
            reserved_state_root: Some(uncreated_reserved.clone()),
            ..EnvironmentPolicy::default()
        };
        let err = check_reserved_path_by_identity(&share_dir, false, "vz", &policy)
            .expect_err("share containing uncreated reserved path must be rejected");
        assert!(matches!(err, Error::EnvironmentPathReserved { .. }));

        // Share inside an uncreated reserved path.
        let nested_share = uncreated_reserved.join("sub");
        let err2 = check_reserved_path_by_identity(&nested_share, false, "vz", &policy)
            .expect_err("share inside uncreated reserved path must be rejected");
        assert!(matches!(err2, Error::EnvironmentPathReserved { .. }));
    }
}
