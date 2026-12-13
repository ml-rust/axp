//! Podman CLI command builders and output parsers (RFC 0006 §8.2).

use std::collections::HashMap;
use std::path::Path;

use axp_core::environment::{EnvironmentSpec, EnvironmentTemplate, ImagePullPolicy, RootfsMode};
use serde::Deserialize;

/// Minimum supported Podman major/minor version (`4.3`).
pub const MIN_PODMAN_MAJOR: u32 = 4;
pub const MIN_PODMAN_MINOR: u32 = 3;

/// Parsed Podman semantic version from `podman --version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PodmanVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl PodmanVersion {
    /// Parse `podman --version` output (e.g. `"podman version 4.3.1"` or `"5.0.0-rc1"`).
    pub fn parse(stdout: &str) -> Result<Self, String> {
        let token = stdout
            .split_whitespace()
            .rev()
            .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .ok_or_else(|| format!("unrecognized podman --version output: {stdout:?}"))?;

        let core = token.split(['-', '+']).next().unwrap_or(token);
        let mut parts = core.split('.');
        let major: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid podman major version in {token:?}"))?;
        let minor: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid podman minor version in {token:?}"))?;
        let patch: u32 = match parts.next() {
            Some(p) => p
                .parse()
                .map_err(|_| format!("invalid podman patch version in {token:?}"))?,
            None => 0,
        };
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// Return whether this version meets Podman >= 4.3.
    pub fn is_supported(&self) -> bool {
        (self.major, self.minor) >= (MIN_PODMAN_MAJOR, MIN_PODMAN_MINOR)
    }
}

/// Parsed subset of `podman info --format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodmanInfo {
    pub rootless: bool,
    pub cgroup_version: String,
    pub cgroup_controllers: Vec<String>,
    pub graph_driver: Option<String>,
    pub graph_root: Option<String>,
    pub graph_status: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPodmanInfo {
    #[serde(default)]
    host: Option<RawHostInfo>,
    #[serde(default)]
    store: Option<RawStoreInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHostInfo {
    #[serde(default)]
    security: Option<RawSecurityInfo>,
    #[serde(default)]
    cgroup_version: Option<String>,
    #[serde(default)]
    cgroup_controllers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSecurityInfo {
    #[serde(default)]
    rootless: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStoreInfo {
    #[serde(default)]
    graph_driver_name: Option<String>,
    #[serde(default)]
    graph_root: Option<String>,
    #[serde(default)]
    graph_status: HashMap<String, String>,
}

impl PodmanInfo {
    /// Parse `podman info --format json`.
    pub fn parse(json_str: &str) -> Result<Self, String> {
        let raw: RawPodmanInfo = serde_json::from_str(json_str)
            .map_err(|e| format!("failed to parse podman info JSON: {e}"))?;
        let host = raw
            .host
            .ok_or_else(|| "podman info JSON missing `host` object".to_owned())?;
        let rootless = host
            .security
            .and_then(|s| s.rootless)
            .ok_or_else(|| "podman info JSON missing `host.security.rootless`".to_owned())?;
        let cgroup_version = host
            .cgroup_version
            .ok_or_else(|| "podman info JSON missing `host.cgroupVersion`".to_owned())?;
        let (graph_driver, graph_root, graph_status) = match raw.store {
            Some(s) => (s.graph_driver_name, s.graph_root, s.graph_status),
            None => (None, None, HashMap::new()),
        };
        Ok(Self {
            rootless,
            cgroup_version,
            cgroup_controllers: host.cgroup_controllers,
            graph_driver,
            graph_root,
            graph_status,
        })
    }

    /// Verify rootless mode, cgroup v2, delegated controllers, and optional disk limit support.
    pub fn validate_for_template(&self, template: &EnvironmentTemplate) -> Result<(), String> {
        if !self.rootless {
            return Err("podman must run in rootless mode (rootful engine rejected)".to_owned());
        }
        if self.cgroup_version != "v2" {
            return Err(format!(
                "podman cgroup v2 required, found `{}`",
                self.cgroup_version
            ));
        }
        if template.cpus > 0 && !self.has_controller("cpu") {
            return Err("cgroup v2 `cpu` controller is not delegated to the AXP user".to_owned());
        }
        if template.memory_bytes > 0 && !self.has_controller("memory") {
            return Err(
                "cgroup v2 `memory` controller is not delegated to the AXP user".to_owned(),
            );
        }
        if template.pids > 0 && !self.has_controller("pids") {
            return Err("cgroup v2 `pids` controller is not delegated to the AXP user".to_owned());
        }
        if template.disk_bytes.is_some() {
            self.check_disk_quota_support()?;
        }
        Ok(())
    }

    /// Verify that the storage driver and backing filesystem support disk quotas (`disk_bytes`).
    pub fn check_disk_quota_support(&self) -> Result<(), String> {
        let driver = self.graph_driver.as_deref().unwrap_or("unknown");
        if driver == "vfs" {
            return Err(
                "template sets `disk_bytes`, which is unsupported on Podman `vfs` storage driver"
                    .to_owned(),
            );
        }
        if matches!(driver, "btrfs" | "zfs") {
            return Ok(());
        }

        let backing_fs = self
            .graph_status
            .get("Backing Filesystem")
            .map(String::as_str);
        match backing_fs {
            Some("btrfs" | "zfs") => Ok(()),
            Some("xfs") => {
                let status_has_pquota = self.graph_status.iter().any(|(k, v)| {
                    let kl = k.to_ascii_lowercase();
                    let vl = v.to_ascii_lowercase();
                    vl.contains("pquota")
                        || vl.contains("prjquota")
                        || (kl.contains("quota") && vl == "true")
                });
                if status_has_pquota || self.graph_root_has_pquota_mount() {
                    Ok(())
                } else {
                    Err(format!(
                        "template sets `disk_bytes`, which requires `xfs` mounted with `pquota` (driver `{driver}`, backing filesystem `xfs` lacks `pquota`)"
                    ))
                }
            }
            Some(other) => Err(format!(
                "template sets `disk_bytes`, which requires `xfs` (with `pquota`), `btrfs`, or `zfs` (found driver `{driver}`, backing filesystem `{other}`)"
            )),
            None => Err(format!(
                "template sets `disk_bytes`, but Podman `store.graphStatus` is missing `Backing Filesystem` (driver `{driver}`)"
            )),
        }
    }

    fn graph_root_has_pquota_mount(&self) -> bool {
        let Some(root) = self.graph_root.as_deref() else {
            return false;
        };
        let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
            return false;
        };
        let mut best_match_len = 0usize;
        let mut best_has_pquota = false;
        for line in mounts.lines() {
            let mut fields = line.split(' ');
            let Some(mount_point) = fields.nth(1) else {
                continue;
            };
            let Some(_fstype) = fields.next() else {
                continue;
            };
            let Some(opts) = fields.next() else {
                continue;
            };
            let matches_prefix = root == mount_point
                || (mount_point == "/")
                || (root.starts_with(mount_point)
                    && root.as_bytes().get(mount_point.len()) == Some(&b'/'));
            if matches_prefix && mount_point.len() >= best_match_len {
                best_match_len = mount_point.len();
                best_has_pquota = opts.split(',').any(|o| o == "pquota" || o == "prjquota");
            }
        }
        best_has_pquota
    }

    fn has_controller(&self, name: &str) -> bool {
        self.cgroup_controllers.iter().any(|c| c == name)
    }
}

/// Parsed subset of `podman image inspect --format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInspectInfo {
    pub id: String,
    pub os: String,
    pub architecture: String,
    pub digest: Option<String>,
    pub repo_digests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawImageInspect {
    #[serde(default)]
    id: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    repo_digests: Vec<String>,
}

/// Validate that `image` is pinned by `@sha256:<64 hex chars>` unless `allow_mutable` is true.
pub fn validate_image_reference(image: &str, allow_mutable: bool) -> Result<(), String> {
    if image.trim().is_empty() {
        return Err("template image reference is empty".to_owned());
    }
    if allow_mutable {
        return Ok(());
    }
    let (_, hex) = image
        .split_once("@sha256:")
        .ok_or_else(|| format!("image `{image}` must be digest-pinned (`...@sha256:<digest>`)"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "image `{image}` has invalid sha256 digest `{hex}` (expected 64 hex chars)"
        ));
    }
    Ok(())
}

/// Expected OCI architecture string for the host CPU architecture.
pub fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        "powerpc64" => "ppc64le",
        other => other,
    }
}

/// Parse `podman image inspect --format json <image>`.
pub fn parse_image_inspect(json_str: &str) -> Result<ImageInspectInfo, String> {
    let entries: Vec<RawImageInspect> = serde_json::from_str(json_str)
        .map_err(|e| format!("failed to parse podman image inspect JSON: {e}"))?;
    let first = entries
        .into_iter()
        .next()
        .ok_or_else(|| "podman image inspect returned empty array".to_owned())?;
    Ok(ImageInspectInfo {
        id: first.id,
        os: first.os,
        architecture: first.architecture,
        digest: first.digest,
        repo_digests: first.repo_digests,
    })
}

/// Check that the inspected image targets Linux and matches host architecture,
/// and if digest-pinned, matches the expected digest when metadata is available.
pub fn validate_image_inspect(
    info: &ImageInspectInfo,
    image: &str,
    allow_mutable: bool,
) -> Result<(), String> {
    if info.os != "linux" {
        return Err(format!(
            "image `{image}` targets OS `{}`, expected `linux`",
            info.os
        ));
    }
    let expected_arch = host_oci_arch();
    if info.architecture != expected_arch {
        return Err(format!(
            "image `{image}` architecture `{}` does not match host `{expected_arch}`",
            info.architecture
        ));
    }
    if !allow_mutable && let Some((_, expected_hex)) = image.split_once("@sha256:") {
        let expected_digest = format!("sha256:{expected_hex}");
        let matches_digest = info.digest.as_deref() == Some(expected_digest.as_str())
            || info
                .repo_digests
                .iter()
                .any(|rd| rd.ends_with(&expected_digest));
        if !matches_digest && (info.digest.is_some() || !info.repo_digests.is_empty()) {
            return Err(format!(
                "inspected image `{image}` does not match digest `{expected_digest}`"
            ));
        }
    }
    Ok(())
}

/// Parse `<uid>:<gid>` from a template `user` string, rejecting UID `0`.
pub fn parse_template_user(user: &str) -> Result<(u32, u32), String> {
    let (uid_s, gid_s) = user
        .split_once(':')
        .ok_or_else(|| format!("invalid user `{user}`: expected `<uid>:<gid>`"))?;
    let uid: u32 = uid_s
        .parse()
        .map_err(|_| format!("invalid UID in `{user}`"))?;
    let gid: u32 = gid_s
        .parse()
        .map_err(|_| format!("invalid GID in `{user}`"))?;
    if uid == 0 {
        return Err("template user UID 0 is forbidden".to_owned());
    }
    Ok((uid, gid))
}

/// Generate a Podman-safe container name for `(environment_id, generation)`.
pub fn container_name_for(environment_id: &str, generation: u64) -> String {
    let sanitized: String = environment_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("axp-{sanitized}-{generation}")
}

/// Parameters required to build `podman run -d` arguments.
#[derive(Debug, Clone)]
pub struct PodmanRunParams<'a> {
    pub container_name: &'a str,
    pub spec: &'a EnvironmentSpec,
    pub axp_dir: &'a Path,
    pub seccomp_profile: &'a Path,
}

/// Build the full `podman run -d ...` argument vector per RFC 0006 §8.2.
pub fn build_run_args(params: &PodmanRunParams<'_>) -> Result<Vec<String>, String> {
    let spec = params.spec;
    let tpl = &spec.template;
    let (uid, gid) = parse_template_user(&tpl.user)?;
    validate_image_reference(&tpl.image, tpl.allow_mutable_image)?;

    let mut args = Vec::with_capacity(48);
    args.push("run".to_owned());
    args.push("-d".to_owned());
    args.push("--name".to_owned());
    args.push(params.container_name.to_owned());

    // User mapping + PID-1 agent runs as container UID 0 (mapped to subordinate host UID).
    args.push(format!("--userns=keep-id:uid={uid},gid={gid}"));
    args.push("--user".to_owned());
    args.push("0:0".to_owned());
    args.push("--entrypoint".to_owned());
    args.push("/axp/bin/axp-env-agent".to_owned());

    // Network & rootfs.
    args.push("--network".to_owned());
    args.push("none".to_owned());
    if tpl.rootfs == RootfsMode::ReadOnly {
        args.push("--read-only".to_owned());
    }

    // Pull policy.
    args.push("--pull".to_owned());
    args.push(match tpl.pull {
        ImagePullPolicy::Never => "never".to_owned(),
        ImagePullPolicy::Missing => "missing".to_owned(),
    });

    // Capabilities & security options.
    args.push("--cap-drop".to_owned());
    args.push("ALL".to_owned());
    args.push("--cap-add".to_owned());
    args.push("SYS_ADMIN,SETUID,SETGID,KILL,SETPCAP".to_owned());
    args.push("--security-opt".to_owned());
    args.push("no-new-privileges".to_owned());
    args.push("--security-opt".to_owned());
    args.push("unmask=/proc/*".to_owned());
    args.push("--security-opt".to_owned());
    args.push(format!("seccomp={}", params.seccomp_profile.display()));

    // Resource limits.
    args.push("--pids-limit".to_owned());
    args.push(tpl.pids.to_string());
    args.push("--memory".to_owned());
    args.push(tpl.memory_bytes.to_string());
    args.push("--cpus".to_owned());
    args.push(tpl.cpus.to_string());
    if let Some(disk_bytes) = tpl.disk_bytes {
        args.push("--storage-opt".to_owned());
        args.push(format!("size={disk_bytes}"));
    }

    // Default workdir inside container.
    args.push("--workdir".to_owned());
    args.push(tpl.workdir.to_string_lossy().into_owned());

    // Provider directory mount (/axp:ro).
    args.push("-v".to_owned());
    args.push(format!("{}:/axp:ro", params.axp_dir.display()));

    // Non-recursive share bind mounts with nodev,nosuid[,ro].
    for share in &spec.shares {
        let src = share.host_path.to_string_lossy();
        let dst = share.container_path.to_string_lossy();
        if src.contains(',') || dst.contains(',') || src.contains('\n') || dst.contains('\n') {
            return Err(format!(
                "share path contains unsupported character (comma or newline): `{src}` -> `{dst}`"
            ));
        }
        let ro_suffix = if share.writable { "" } else { ",ro" };
        args.push("--mount".to_owned());
        args.push(format!(
            "type=bind,src={src},dst={dst},bind-nonrecursive,nodev,nosuid{ro_suffix}"
        ));
    }

    // Labels for discovery & adoption.
    args.push("--label".to_owned());
    args.push(format!("axp.host_id={}", spec.host_id));
    args.push("--label".to_owned());
    args.push(format!("axp.environment_id={}", spec.environment_id));
    args.push("--label".to_owned());
    args.push(format!("axp.generation={}", spec.generation));
    args.push("--label".to_owned());
    args.push(format!("axp.config_hash={}", spec.config_hash));
    args.push("--label".to_owned());
    args.push(format!(
        "axp.owner={}",
        if spec.host_managed { "host" } else { "session" }
    ));
    args.push("--label".to_owned());
    args.push(format!("axp.template={}", tpl.name));

    // Image + agent arguments.
    args.push(tpl.image.clone());
    args.push("--env-id".to_owned());
    args.push(spec.environment_id.clone());
    args.push("--generation".to_owned());
    args.push(spec.generation.to_string());

    Ok(args)
}

/// Build `podman inspect` args to query container PID 1 (`State.Pid`).
pub fn build_inspect_pid_args(container: &str) -> Vec<String> {
    vec![
        "inspect".to_owned(),
        "--format".to_owned(),
        "{{.State.Pid}}".to_owned(),
        container.to_owned(),
    ]
}

/// Parse `podman inspect --format {{.State.Pid}}` output.
pub fn parse_inspect_pid(stdout: &str) -> Result<u32, String> {
    let trimmed = stdout.trim();
    let pid: u32 = trimmed
        .parse()
        .map_err(|_| format!("invalid podman inspect PID output: {trimmed:?}"))?;
    if pid == 0 {
        return Err("container is not running (State.Pid == 0)".to_owned());
    }
    Ok(pid)
}

/// Build `podman rm -f` args to remove a container idempotently.
pub fn build_rm_force_args(container: &str) -> Vec<String> {
    vec!["rm".to_owned(), "-f".to_owned(), container.to_owned()]
}

/// Build `podman ps -a` args filtered by `axp.host_id`.
pub fn build_ps_args(host_id: &str) -> Vec<String> {
    vec![
        "ps".to_owned(),
        "-a".to_owned(),
        "--filter".to_owned(),
        format!("label=axp.host_id={host_id}"),
        "--format".to_owned(),
        "json".to_owned(),
    ]
}

/// Parsed container entry from `podman ps -a --format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodmanPsContainer {
    pub id: String,
    pub names: Vec<String>,
    pub state: String,
    pub labels: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawPsEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    labels: HashMap<String, String>,
}

/// Parse `podman ps -a --format json` output.
pub fn parse_ps_json(json_str: &str) -> Result<Vec<PodmanPsContainer>, String> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let raw: Vec<RawPsEntry> = serde_json::from_str(trimmed)
        .map_err(|e| format!("failed to parse podman ps JSON: {e}"))?;
    Ok(raw
        .into_iter()
        .map(|entry| PodmanPsContainer {
            id: entry.id,
            names: entry.names,
            state: entry.state,
            labels: entry.labels,
        })
        .collect())
}

/// Convenience helper for `PathBuf` conversion of `podman_bin`.
pub fn podman_program(podman_bin: &Path) -> &Path {
    podman_bin
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_core::environment::ShareSpec;
    use std::path::PathBuf;

    fn sample_template() -> EnvironmentTemplate {
        EnvironmentTemplate {
            name: "dev".to_owned(),
            description: "dev container".to_owned(),
            provider: "oci".to_owned(),
            image: "ghcr.io/example/dev@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            allow_mutable_image: false,
            pull: ImagePullPolicy::Never,
            user: "1000:1000".to_owned(),
            workdir: PathBuf::from("/workspace"),
            rootfs: RootfsMode::ReadOnly,
            cpus: 2,
            memory_bytes: 4_294_967_296,
            pids: 1024,
            disk_bytes: Some(10_737_418_240),
            max_capabilities: Vec::new(),
            create_timeout_ms: 120_000,
        }
    }

    #[test]
    fn version_parsing_enforces_minimum_4_3() {
        let v42 = PodmanVersion::parse("podman version 4.2.1\n").expect("parse 4.2.1");
        assert!(!v42.is_supported());

        let v43 = PodmanVersion::parse("podman version 4.3.0").expect("parse 4.3.0");
        assert!(v43.is_supported());

        let v50 = PodmanVersion::parse("podman version 5.0.2-rc1").expect("parse 5.0.2");
        assert!(v50.is_supported());
        assert_eq!(
            v50,
            PodmanVersion {
                major: 5,
                minor: 0,
                patch: 2
            }
        );

        assert!(PodmanVersion::parse("not a version").is_err());
    }

    #[test]
    fn rootless_info_json_parsing_rejects_rootful_and_cgroup_v1() {
        let rootless_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "io", "memory", "pids"]
            },
            "store": {
                "graphDriverName": "overlay",
                "graphStatus": { "Backing Filesystem": "btrfs" }
            }
        }"#;
        let info = PodmanInfo::parse(rootless_json).expect("parse rootless info");
        let tpl = sample_template();
        assert!(info.validate_for_template(&tpl).is_ok());

        let extfs_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": {
                "graphDriverName": "overlay",
                "graphStatus": { "Backing Filesystem": "extfs" }
            }
        }"#;
        let extfs = PodmanInfo::parse(extfs_json).expect("parse extfs info");
        assert!(extfs.validate_for_template(&tpl).is_err());

        let plain_overlay_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": { "graphDriverName": "overlay" }
        }"#;
        let plain_overlay = PodmanInfo::parse(plain_overlay_json).expect("parse plain overlay");
        assert!(plain_overlay.validate_for_template(&tpl).is_err());

        let xfs_no_pquota_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": {
                "graphDriverName": "overlay",
                "graphStatus": { "Backing Filesystem": "xfs" }
            }
        }"#;
        let xfs_no_pquota = PodmanInfo::parse(xfs_no_pquota_json).expect("parse xfs no pquota");
        assert!(xfs_no_pquota.validate_for_template(&tpl).is_err());

        let xfs_pquota_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": {
                "graphDriverName": "overlay",
                "graphStatus": {
                    "Backing Filesystem": "xfs",
                    "Mount Options": "rw,relatime,pquota"
                }
            }
        }"#;
        let xfs_pquota = PodmanInfo::parse(xfs_pquota_json).expect("parse xfs pquota");
        assert!(xfs_pquota.validate_for_template(&tpl).is_ok());

        let rootful_json = r#"{
            "host": {
                "security": { "rootless": false },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": { "graphDriverName": "overlay" }
        }"#;
        let rootful = PodmanInfo::parse(rootful_json).expect("parse rootful info");
        let err = rootful
            .validate_for_template(&tpl)
            .expect_err("rootful must fail");
        assert!(err.contains("rootless"));

        let cgroup_v1_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v1",
                "cgroupControllers": ["cpu", "memory", "pids"]
            }
        }"#;
        let v1 = PodmanInfo::parse(cgroup_v1_json).expect("parse v1 info");
        assert!(v1.validate_for_template(&tpl).is_err());

        let vfs_json = r#"{
            "host": {
                "security": { "rootless": true },
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"]
            },
            "store": { "graphDriverName": "vfs" }
        }"#;
        let vfs = PodmanInfo::parse(vfs_json).expect("parse vfs info");
        assert!(vfs.validate_for_template(&tpl).is_err());
    }

    #[test]
    fn run_args_include_all_security_flags_mounts_and_labels() {
        let spec = EnvironmentSpec {
            host_id: "host-abc".to_owned(),
            environment_id: "env_123".to_owned(),
            generation: 3,
            template: sample_template(),
            config_hash: "deadbeef".to_owned(),
            host_managed: false,
            owner_session_id: None,
            shares: vec![
                ShareSpec {
                    host_path: PathBuf::from("/srv/ro"),
                    container_path: PathBuf::from("/srv/ro"),
                    writable: false,
                    identity_token: "1:2".to_owned(),
                },
                ShareSpec {
                    host_path: PathBuf::from("/srv/rw"),
                    container_path: PathBuf::from("/workspace"),
                    writable: true,
                    identity_token: "1:3".to_owned(),
                },
            ],
            has_network: false,
            egress_socket_path: None,
            egress_proxy: None,
        };

        let args = build_run_args(&PodmanRunParams {
            container_name: "axp-env_123-3",
            spec: &spec,
            axp_dir: Path::new("/tmp/axp/mounts/env_123"),
            seccomp_profile: Path::new("/tmp/axp/state/env_123/seccomp.json"),
        })
        .expect("build run args");

        let joined = args.join(" ");
        for expected in [
            "run -d --name axp-env_123-3",
            "--userns=keep-id:uid=1000,gid=1000",
            "--user 0:0",
            "--entrypoint /axp/bin/axp-env-agent",
            "--network none",
            "--read-only",
            "--pull never",
            "--cap-drop ALL",
            "--cap-add SYS_ADMIN,SETUID,SETGID,KILL,SETPCAP",
            "--security-opt no-new-privileges",
            "--security-opt unmask=/proc/*",
            "--security-opt seccomp=/tmp/axp/state/env_123/seccomp.json",
            "--pids-limit 1024",
            "--memory 4294967296",
            "--cpus 2",
            "--storage-opt size=10737418240",
            "-v /tmp/axp/mounts/env_123:/axp:ro",
            "--mount type=bind,src=/srv/ro,dst=/srv/ro,bind-nonrecursive,nodev,nosuid,ro",
            "--mount type=bind,src=/srv/rw,dst=/workspace,bind-nonrecursive,nodev,nosuid",
            "--label axp.host_id=host-abc",
            "--label axp.environment_id=env_123",
            "--label axp.generation=3",
            "--label axp.config_hash=deadbeef",
            "--label axp.owner=session",
        ] {
            assert!(
                joined.contains(expected),
                "expected `{expected}` in `{joined}`"
            );
        }
        assert!(args.contains(&"--env-id".to_owned()));
        assert!(args.contains(&"env_123".to_owned()));
        assert!(args.contains(&"--generation".to_owned()));
        assert!(args.contains(&"3".to_owned()));
    }

    #[test]
    fn image_digest_and_ps_json_parsing() {
        assert!(validate_image_reference("ubuntu:24.04", false).is_err());
        assert!(validate_image_reference("ubuntu:24.04", true).is_ok());
        assert!(
            validate_image_reference(
                "ubuntu@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                false
            )
            .is_ok()
        );

        let ps_json = r#"[{
            "Id": "abc123",
            "Names": ["axp-host1-2"],
            "State": "running",
            "Labels": {
                "axp.host_id": "h1",
                "axp.environment_id": "host1",
                "axp.generation": "2",
                "axp.config_hash": "hash1",
                "axp.owner": "host"
            }
        }]"#;
        let containers = parse_ps_json(ps_json).expect("parse ps");
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].labels["axp.owner"], "host");
    }
}
