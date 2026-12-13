//! `vz` environment provider implementation (RFC 0008 §§2, 4, 5, 6, 8, 9, 10, 13, 14).
//!
//! Uses Apple's `Virtualization.framework` on macOS 13+. On non-macOS hosts,
//! `probe()` reports unavailable and `create()` returns
//! [`Error::EnvironmentBackendUnavailable`].

use std::path::PathBuf;

use axp_core::egress::{EgressPolicy, EgressRuntimeState};
use axp_core::environment::{
    BoxFuture, EnvironmentHandle, EnvironmentProvider, EnvironmentRecord, EnvironmentSpec,
    EnvironmentTemplate, ImagePullPolicy, ProbeReport, RootfsMode, VM_MEMORY_OVERHEAD_BYTES,
};
use axp_core::{Error, Result};
#[cfg(target_os = "macos")]
use axp_env_vm::state::{EnvOwnerRecord, SweepReport, VmStateManager};

const MIN_VM_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;

/// Configuration for [`VzEnvironmentProvider`].
#[derive(Debug, Clone)]
pub struct VzProviderConfig {
    /// Root directory for VM state (`envs/`, `store/`, `host-managed/`, `generations.json`).
    pub state_root: PathBuf,
    /// Emergency kit `SHA256SUMS` override hash (`vm_kit_override_sha256` from `--env-config`).
    pub vm_kit_override_sha256: Option<String>,
    /// Egress proxy policy used when spawning an in-process proxy for standalone creations.
    pub egress_policy: EgressPolicy,
    /// Process-wide egress runtime state shared across environments.
    pub egress_runtime_state: EgressRuntimeState,
    /// Host identifier stamped into per-environment `owner.json` state records.
    pub host_id: String,
}

impl Default for VzProviderConfig {
    fn default() -> Self {
        let state_root = std::env::var_os("AXP_VM_STATE_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if cfg!(target_os = "macos") {
                    std::env::var_os("HOME")
                        .filter(|h| !h.is_empty())
                        .map(|h| {
                            PathBuf::from(h)
                                .join("Library")
                                .join("Application Support")
                                .join("axp")
                                .join("env-vm")
                        })
                        .unwrap_or_else(|| std::env::temp_dir().join("axp-env-vm"))
                } else {
                    std::env::temp_dir().join("axp-env-vm")
                }
            });
        let egress_policy = EgressPolicy::default();
        let egress_runtime_state = EgressRuntimeState::new(&egress_policy);
        Self {
            state_root,
            vm_kit_override_sha256: None,
            egress_policy,
            egress_runtime_state,
            host_id: "local".to_owned(),
        }
    }
}

/// macOS Virtualization.framework [`EnvironmentProvider`] (`id() == "vz"`).
#[derive(Debug, Clone)]
pub struct VzEnvironmentProvider {
    config: VzProviderConfig,
}

impl VzEnvironmentProvider {
    /// Construct a `vz` provider with the given configuration.
    pub fn new(config: VzProviderConfig) -> Self {
        Self { config }
    }

    /// Construct a `vz` provider with [`VzProviderConfig::default`].
    pub fn with_defaults() -> Self {
        Self::new(VzProviderConfig::default())
    }

    /// Borrow the provider configuration.
    pub fn config(&self) -> &VzProviderConfig {
        &self.config
    }

    /// Run startup sweep of stale per-environment state directories for `config.host_id`
    /// on macOS (RFC 0008 §9).
    #[cfg(target_os = "macos")]
    pub fn sweep_stale_state(&self) -> Result<SweepReport> {
        let mgr = VmStateManager::open(&self.config.state_root)?;
        mgr.sweep_stale_dirs(&self.config.host_id, |_: &EnvOwnerRecord| Ok(()))
    }
}

impl Default for VzEnvironmentProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl EnvironmentProvider for VzEnvironmentProvider {
    fn id(&self) -> &str {
        "vz"
    }

    fn survives_restart(&self) -> bool {
        false
    }

    fn uses_in_process_egress(&self) -> bool {
        true
    }

    fn memory_overhead_bytes(&self) -> u64 {
        VM_MEMORY_OVERHEAD_BYTES
    }

    fn probe<'a>(&'a self, template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        #[cfg(target_os = "macos")]
        {
            Box::pin(macos_impl::probe(&self.config, template))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = template;
            Box::pin(async { ProbeReport::unavailable("vz provider requires macOS 13 or later") })
        }
    }

    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
        #[cfg(target_os = "macos")]
        {
            Box::pin(macos_impl::create(&self.config, spec))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = spec;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "vz provider requires macOS 13 or later".to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn existing<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
        #[cfg(target_os = "macos")]
        {
            Box::pin(macos_impl::existing(&self.config, host_id))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = host_id;
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    fn adopt<'a>(
        &'a self,
        record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        let _ = record;
        Box::pin(async {
            Err(Error::EnvironmentBackendUnavailable {
                reason: "vz provider does not support adoption (RFC 0008 §9)".to_owned(),
                cause: None,
            })
        })
    }

    fn validate_shares(&self, shares: &[axp_core::environment::ShareSpec]) -> Result<()> {
        axp_env_vm::shares::validate_vm_share_count(shares)?;
        let vm_paths: Vec<axp_env_vm::shares::VmSharePath> = shares
            .iter()
            .map(|s| axp_env_vm::shares::VmSharePath::from_unix_path(&s.host_path))
            .collect::<Result<_>>()?;
        axp_env_vm::shares::check_vm_share_overlaps(&vm_paths, true, true)?;
        #[cfg(target_os = "macos")]
        {
            for share in shares {
                let path = std::path::Path::new(&share.source);
                let _fd = macos_impl::open_no_follow_any(path).map_err(|e| {
                    Error::EnvironmentShareInvalid {
                        source: share.source.clone(),
                        cause: axp_core::EnvironmentShareInvalidCause::PathForm,
                        reason: format!("failed to open share `{}`: {e}", share.source),
                    }
                })?;
                if !macos_impl::is_apfs(path).unwrap_or(false) {
                    return Err(Error::EnvironmentShareInvalid {
                        source: share.source.clone(),
                        cause: axp_core::EnvironmentShareInvalidCause::FilesystemUnsupported,
                        reason: format!("share `{}` must be on APFS", share.source),
                    });
                }
                if macos_impl::has_mount_below(path).unwrap_or(false) {
                    return Err(Error::EnvironmentShareInvalid {
                        source: share.source.clone(),
                        cause: axp_core::EnvironmentShareInvalidCause::MountBelow,
                        reason: format!("share `{}` has a mount point below it", share.source),
                    });
                }
            }
        }
        Ok(())
    }

    fn remove_unadopted<'a>(&'a self, record: &'a EnvironmentRecord) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if self.config.state_root.exists() {
                let mgr = axp_env_vm::state::VmStateManager::open(&self.config.state_root)?;
                match mgr.try_lock_host_managed(&record.environment_id) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        return Err(Error::ExecutionFailed {
                            reason: format!(
                                "lock held by another runtime for `{}`",
                                record.environment_id
                            ),
                        });
                    }
                    Ok(lock) => drop(lock),
                    Err(_) => {}
                }
            }
            Ok(())
        })
    }
}

/// Format the macOS volfs pinned share path `/.vol/<dev>/<ino>` (RFC 0008 §8).
pub fn vol_pin_path(dev: u64, ino: u64) -> String {
    format!("/.vol/{dev}/{ino}")
}

/// Build the Linux kernel command line for `VZLinuxBootLoader` (RFC 0008 §5).
///
/// Never contains secrets or agent keys.
pub fn build_vz_kernel_cmdline(environment_id: &str, generation: u64) -> String {
    format!(
        "console=hvc0 quiet panic=-1 oops=panic axp.env_id={environment_id} axp.generation={generation}"
    )
}

/// Return the deterministic virtiofs mount tag for share index `idx` (`< 36` UTF-8 bytes).
pub fn share_tag_for_index(idx: usize) -> String {
    format!("axp-share-{idx}")
}

/// Compute the V1 allow-list of `/sys/bus/virtio/devices` entries for a `vz` VM:
/// `1` root block + `(0 or 1)` writable block + `share_count` virtiofs +
/// `1` vsock + `1` console + `1` entropy.
pub fn vz_allowed_virtio_devices(has_writable_disk: bool, share_count: usize) -> Vec<String> {
    let total = 4 + usize::from(has_writable_disk) + share_count;
    (0..total).map(|i| format!("virtio{i}")).collect()
}

/// Parse template `user` (`"<uid>:<gid>"`), rejecting UID `0` and non-numeric values.
pub fn parse_template_user(user: &str) -> std::result::Result<(u32, u32), String> {
    let Some((uid_str, gid_str)) = user.split_once(':') else {
        return Err(format!("template user `{user}` must be `<uid>:<gid>`"));
    };
    let uid: u32 = uid_str
        .parse()
        .map_err(|_| format!("invalid uid in template user `{user}`"))?;
    let gid: u32 = gid_str
        .parse()
        .map_err(|_| format!("invalid gid in template user `{user}`"))?;
    if uid == 0 {
        return Err("template user uid 0 is forbidden".to_owned());
    }
    Ok((uid, gid))
}

/// Validate `EnvironmentTemplate` fields against RFC 0008 §4 rules for `vz`.
pub fn validate_vz_template(template: &EnvironmentTemplate) -> std::result::Result<(), String> {
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    if template.cpus < 1 || template.cpus > logical_cpus {
        return Err(format!(
            "template cpus `{}` must be between 1 and host logical CPU count ({logical_cpus})",
            template.cpus
        ));
    }
    if template.memory_bytes < MIN_VM_MEMORY_BYTES || template.memory_bytes % MIB_BYTES != 0 {
        return Err(format!(
            "template memory_bytes `{}` must be a whole number of MiB and at least 512 MiB",
            template.memory_bytes
        ));
    }
    if template.allow_mutable_image {
        return Err("VM templates do not accept `allow_mutable_image`".to_owned());
    }
    if template.pull != ImagePullPolicy::Never {
        return Err("VM templates only accept `pull: never`".to_owned());
    }
    let Some(hex) = template.image.strip_prefix("sha256:") else {
        return Err(format!(
            "VM template image `{}` must be a store digest `sha256:<hex>`",
            template.image
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "VM template image `{}` has invalid sha256 digest",
            template.image
        ));
    }
    match template.rootfs {
        RootfsMode::Writable => {
            let Some(disk) = template.disk_bytes else {
                return Err("`disk_bytes` is required when `rootfs` is `writable`".to_owned());
            };
            if disk == 0 || disk % 512 != 0 {
                return Err(format!(
                    "`disk_bytes` ({disk}) must be a non-zero multiple of 512 bytes"
                ));
            }
        }
        RootfsMode::ReadOnly => {
            if template.disk_bytes.is_some() {
                return Err("`disk_bytes` is forbidden when `rootfs` is `read-only`".to_owned());
            }
        }
    }
    parse_template_user(&template.user)?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::fs::File;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use axp_core::egress::{EgressProxyHandle, SystemDnsResolver};
    use axp_core::environment::{
        EnvironmentExec, EnvironmentHandle, EnvironmentRecord, EnvironmentSpec,
        EnvironmentTemplate, ProbeReport, ProcessOutput, RootfsMode, ShareSpec,
    };
    use axp_core::{Error, Result};
    use axp_env_agent::protocol::{
        VmBootConfig, VmBusKind, VmDiskLocator, VmRootfsMode, VmShareMount, VmShareTransport,
    };
    use axp_env_vm::console::ConsoleLogger;
    use axp_env_vm::control::{
        BoxedVmStream, RemoveHook, VmControlConfig, VmControlPorts, VmControlServer, VmWatchConfig,
    };
    use axp_env_vm::initramfs;
    use axp_env_vm::shares::{
        MAX_VM_SHARES, VmSharePath, check_vm_share_overlaps, validate_vm_share_count,
    };
    use axp_env_vm::state::{EnvOwnerKind, EnvOwnerRecord, EnvStateDir, VmStateManager};
    use axp_env_vm::store::{VmStore, active_kit_sha256};
    use axp_env_vm::sys::{FileLock, clear_immutable_and_remove, set_owner_only_dir};
    use axp_env_vm::validation::{ExpectedVmShare, ShareIdentityExpectation};
    use axp_proto::{
        EnforcementTier, GUARANTEE_ENV_HOST_FS_SCOPE, GUARANTEE_ENV_HOST_IPC_NONE,
        GUARANTEE_ENV_KERNEL_ISOLATION, GUARANTEE_ENV_NETWORK_NONE,
        GUARANTEE_ENV_PROCESS_ISOLATION,
    };
    use tokio::io::AsyncReadExt;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;

    use super::{
        VzProviderConfig, build_vz_kernel_cmdline, parse_template_user, share_tag_for_index,
        validate_vz_template, vol_pin_path, vz_allowed_virtio_devices,
    };
    use crate::sys_macos::{
        AsyncFdReader, clone_from_fd, create_pipe_cloexec, create_sparse_file, has_mount_below,
        inspect_share_volume, is_apfs, open_no_follow_any, stat_dev_ino,
    };
    use crate::vm_macos::{StopCallback, VzMachineConfig, VzMachineHandle, VzShareMountSpec};

    const PROBE_BOOT_TIMEOUT: Duration = Duration::from_secs(30);
    const PROBE_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
    const SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(10);

    struct ValidatedVzShare {
        spec: ShareSpec,
        held_fd: OwnedFd,
        dev: u64,
        ino: u64,
        pinned_vol_path: String,
        tag: String,
    }

    pub(super) async fn existing(
        config: &VzProviderConfig,
        host_id: &str,
    ) -> Result<Vec<EnvironmentRecord>> {
        let mut records = Vec::new();
        if config.state_root.exists() {
            let mgr = VmStateManager::open(&config.state_root)?;
            let _ = mgr.sweep_stale_dirs(host_id, |_| Ok(()))?;
            for rec in mgr.list_locked_host_managed(host_id) {
                records.push(EnvironmentRecord {
                    environment_id: rec.environment_id,
                    generation: rec.generation,
                    template: String::new(),
                    config_hash: String::new(),
                    host_managed: true,
                    owner_session_id: None,
                    egress_socket_path: None,
                });
            }
        }
        Ok(records)
    }

    pub(super) async fn probe(
        config: &VzProviderConfig,
        template: &EnvironmentTemplate,
    ) -> ProbeReport {
        if let Err(reason) = validate_vz_template(template) {
            return ProbeReport::unavailable(reason);
        }
        if !VzMachineHandle::is_supported() {
            return ProbeReport::unavailable(
                "Apple Virtualization.framework is not supported on this host",
            );
        }

        let state_mgr = match VmStateManager::open(&config.state_root) {
            Ok(m) => m,
            Err(e) => return ProbeReport::unavailable(format!("failed to open state root: {e}")),
        };
        match is_apfs(&config.state_root) {
            Ok(true) => {}
            Ok(false) => {
                return ProbeReport::unavailable(format!(
                    "vz state root `{}` must be on APFS",
                    config.state_root.display()
                ));
            }
            Err(e) => {
                return ProbeReport::unavailable(format!(
                    "failed to inspect state root filesystem `{}`: {e}",
                    config.state_root.display()
                ));
            }
        }

        let store = match VmStore::open(&config.state_root) {
            Ok(s) => s,
            Err(e) => return ProbeReport::unavailable(format!("failed to open VM store: {e}")),
        };

        let active_hash = match active_kit_sha256(config.vm_kit_override_sha256.as_deref()) {
            Ok(h) => h,
            Err(e) => return ProbeReport::unavailable(e.to_string()),
        };
        if config.vm_kit_override_sha256.is_some() {
            eprintln!(
                "[axp-env] WARNING: vm_kit_override_sha256 is active ({active_hash}); using emergency replacement guest kit"
            );
        }

        let mut kit = match store.verify_and_open_kit(&active_hash) {
            Ok(k) => k,
            Err(e) => {
                return ProbeReport::unavailable(format!(
                    "guest kit unavailable for active hash `{active_hash}`; run `axp env kit add <file>` ({e})"
                ));
            }
        };

        let mut raw_image = match store.verify_and_open_image(&template.image, false) {
            Ok(f) => f,
            Err(e) => {
                return ProbeReport::unavailable(format!(
                    "template image `{}` unavailable in store; run `axp env image add <file>` ({e})",
                    template.image
                ));
            }
        };

        let kernel_path = store.kit_dir().join("kernel");
        let shares_supported = match run_probe_vm_checks(
            &state_mgr,
            &kernel_path,
            &mut kit.initramfs,
            &kit.manifest.proc_version,
            &mut raw_image,
            template,
        )
        .await
        {
            Ok(shares_ok) => shares_ok,
            Err(reason) => return ProbeReport::unavailable(reason),
        };

        ProbeReport::ok(
            EnforcementTier::Container,
            vz_guarantees(false),
            vec!["command".to_owned(), "terminal".to_owned()],
        )
        .with_survives_restart(false)
        .with_shares_supported(shares_supported)
    }

    struct ProbeScratchDir(PathBuf);

    impl ProbeScratchDir {
        fn create(base: &Path) -> std::io::Result<Self> {
            let canon_base = std::fs::canonicalize(base)?;
            let mut rnd = [0u8; 8];
            let _ = getrandom::getrandom(&mut rnd);
            let mut hex = String::with_capacity(16);
            for b in rnd {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
            }
            let dir = canon_base.join(format!(".probe-{hex}"));
            std::fs::create_dir_all(&dir)?;
            set_owner_only_dir(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ProbeScratchDir {
        fn drop(&mut self) {
            remove_tree_clearing_immutable(&self.0);
        }
    }

    async fn run_probe_vm_checks(
        state_mgr: &VmStateManager,
        kernel_path: &Path,
        kit_initramfs: &mut File,
        expected_proc_version: &str,
        raw_image: &mut File,
        template: &EnvironmentTemplate,
    ) -> std::result::Result<bool, String> {
        let (uid, gid) = parse_template_user(&template.user)?;
        let scratch = ProbeScratchDir::create(state_mgr.envs_dir().as_path())
            .map_err(|e| format!("failed to create probe scratch directory: {e}"))?;

        let root_clone = scratch.path().join("root.img");
        clone_from_fd(raw_image.as_raw_fd(), &root_clone)
            .map_err(|e| format!("failed to clone probe root image: {e}"))?;

        let outside_file = scratch.path().join("outside.txt");
        std::fs::write(&outside_file, b"axp-probe-outside-secret")
            .map_err(|e| format!("failed to write probe outside file: {e}"))?;

        let ro_dir = scratch.path().join("ro_share");
        std::fs::create_dir_all(&ro_dir)
            .map_err(|e| format!("failed to create probe ro_share: {e}"))?;
        std::fs::write(ro_dir.join("probe.txt"), b"axp-probe-ro-ok")
            .map_err(|e| format!("failed to write probe ro file: {e}"))?;

        let rw_dir = scratch.path().join("rw_share");
        std::fs::create_dir_all(&rw_dir)
            .map_err(|e| format!("failed to create probe rw_share: {e}"))?;
        std::os::unix::fs::symlink("../outside.txt", rw_dir.join("escape_link"))
            .map_err(|e| format!("failed to create probe escape symlink: {e}"))?;

        let mut share_dirs = vec![(ro_dir.clone(), false, "/axp-probe-ro".to_owned())];
        share_dirs.push((rw_dir.clone(), true, "/axp-probe-rw".to_owned()));
        for idx in 2..MAX_VM_SHARES {
            let extra = scratch.path().join(format!("share_{idx}"));
            std::fs::create_dir_all(&extra)
                .map_err(|e| format!("failed to create probe share {idx}: {e}"))?;
            share_dirs.push((extra, false, format!("/axp-probe-s{idx}")));
        }

        let mut vm_shares = Vec::with_capacity(MAX_VM_SHARES);
        let mut expected_shares = Vec::with_capacity(MAX_VM_SHARES);
        let mut boot_shares = Vec::with_capacity(MAX_VM_SHARES);
        let mut _held_fds = Vec::with_capacity(MAX_VM_SHARES);

        for (idx, (host_dir, writable, guest_path)) in share_dirs.iter().enumerate() {
            let (fd, st) = open_no_follow_any(host_dir)
                .map_err(|e| format!("probe O_NOFOLLOW_ANY failed: {e}"))?;
            let (dev, ino) = stat_dev_ino(&st);
            let pinned = vol_pin_path(dev, ino);
            let tag = share_tag_for_index(idx);
            vm_shares.push(VzShareMountSpec {
                pinned_vol_path: pinned,
                tag: tag.clone(),
                read_only: !writable,
            });
            expected_shares.push(ExpectedVmShare {
                host_path: host_dir.clone(),
                container_path: guest_path.clone(),
                writable: *writable,
                identity: ShareIdentityExpectation::Vz { expected_ino: ino },
            });
            boot_shares.push(VmShareMount {
                guest_path: guest_path.clone(),
                read_only: !writable,
                transport: VmShareTransport::VirtioFs { tag },
            });
            _held_fds.push(fd);
        }

        // Swap the original `ro_share` path after pinning `/.vol/<dev>/<ino>` to test §14 swap pinning.
        let ro_moved = scratch.path().join("ro_share_moved");
        std::fs::rename(&ro_dir, &ro_moved)
            .map_err(|e| format!("failed to rename probe ro_share for swap test: {e}"))?;
        std::fs::create_dir_all(&ro_dir)
            .map_err(|e| format!("failed to create decoy ro_share: {e}"))?;
        std::fs::write(ro_dir.join("probe.txt"), b"axp-probe-swapped-BAD")
            .map_err(|e| format!("failed to write decoy file: {e}"))?;
        std::fs::write(ro_dir.join("swapped.txt"), b"swapped")
            .map_err(|e| format!("failed to write swapped marker: {e}"))?;

        let share_specs: Vec<ShareSpec> = expected_shares
            .iter()
            .map(|e| ShareSpec {
                host_path: e.host_path.clone(),
                container_path: PathBuf::from(&e.container_path),
                writable: e.writable,
                identity_token: match e.identity {
                    ShareIdentityExpectation::Vz { expected_ino } => format!("0:{expected_ino}"),
                    ShareIdentityExpectation::Hcs { expected_file_ref } => {
                        format!("0:{expected_file_ref}")
                    }
                },
            })
            .collect();

        // Try booting the 16-share test VM.
        match boot_and_verify_probe_vm(
            scratch.path(),
            kernel_path,
            kit_initramfs,
            expected_proc_version,
            &root_clone,
            uid,
            gid,
            vm_shares,
            boot_shares,
            share_specs,
            expected_shares,
            &ro_moved,
            &rw_dir,
        )
        .await
        {
            Ok(shares_ok) => Ok(shares_ok),
            Err(sixteen_share_err) => {
                // Verify whether a 0-share VM boots (entitlement/hypervisor check vs share-only failure).
                boot_and_verify_probe_vm(
                    scratch.path(),
                    kernel_path,
                    kit_initramfs,
                    expected_proc_version,
                    &root_clone,
                    uid,
                    gid,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    &ro_moved,
                    &rw_dir,
                )
                .await
                .map_err(|zero_share_err| {
                    format!(
                        "Virtualization.framework test VM failed (ensure com.apple.security.virtualization entitlement is present): {zero_share_err}; 16-share error: {sixteen_share_err}"
                    )
                })?;
                Ok(false)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn boot_and_verify_probe_vm(
        scratch_dir: &Path,
        kernel_path: &Path,
        kit_initramfs: &mut File,
        expected_proc_version: &str,
        root_clone: &Path,
        uid: u32,
        gid: u32,
        vm_shares: Vec<VzShareMountSpec>,
        boot_shares: Vec<VmShareMount>,
        share_specs: Vec<ShareSpec>,
        expected_shares: Vec<ExpectedVmShare>,
        ro_moved: &Path,
        rw_dir: &Path,
    ) -> std::result::Result<bool, String> {
        let mut key = [0u8; 32];
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut key).map_err(|e| format!("entropy error: {e}"))?;
        getrandom::getrandom(&mut seed).map_err(|e| format!("entropy error: {e}"))?;

        let env_id = if vm_shares.is_empty() {
            "vz_probe_0"
        } else {
            "vz_probe_16"
        };
        let generation = 1u64;
        let boot_cfg = VmBootConfig {
            environment_id: env_id.to_owned(),
            generation,
            rootfs: VmRootfsMode::ReadOnly,
            pids: 64,
            memory_bytes: PROBE_MEMORY_BYTES,
            root_disk: VmDiskLocator::VirtioSerial("axp-root".to_owned()),
            writable_disk: None,
            shares: boot_shares,
            has_egress: false,
            bus: VmBusKind::Virtio,
        };
        let initramfs_path =
            initramfs::write_boot_initramfs(kit_initramfs, scratch_dir, &key, &seed, &boot_cfg)
                .map_err(|e| e.to_string())?;

        let (control_server, ports) = VmControlServer::start(VmControlConfig {
            environment_id: env_id.to_owned(),
            generation,
            key,
            shares: share_specs,
            share_identities: expected_shares,
            has_network: false,
            uid,
            gid,
            expected_proc_version: expected_proc_version.to_owned(),
            allowed_device_classes: vz_allowed_virtio_devices(false, vm_shares.len()),
            boot_initramfs_path: Some(initramfs_path.clone()),
            egress_proxy: None,
            watch_config: VmWatchConfig::default(),
        });

        let (console_r, console_w) =
            create_pipe_cloexec().map_err(|e| format!("console pipe failed: {e}"))?;
        let console_reader =
            AsyncFdReader::new(console_r).map_err(|e| format!("console async fd failed: {e}"))?;
        let console_logger = ConsoleLogger::spawn(scratch_dir, console_reader)
            .map_err(|e| format!("console logger failed: {e}"))?;

        let stop_cb: StopCallback = {
            let srv = Arc::clone(&control_server);
            Arc::new(move |reason| {
                srv.notify_hypervisor_stopped(reason);
            })
        };

        let has_shares = !vm_shares.is_empty();
        let vm = VzMachineHandle::start(
            VzMachineConfig {
                kernel_path: kernel_path.to_path_buf(),
                initramfs_path,
                cmdline: build_vz_kernel_cmdline(env_id, generation),
                cpus: 1,
                memory_bytes: PROBE_MEMORY_BYTES,
                root_disk_path: root_clone.to_path_buf(),
                writable_disk_path: None,
                shares: vm_shares,
                console_write_fd: console_w,
                control_tx: ports.control_tx,
                stream_tx: ports.stream_tx,
                egress_tx: None,
            },
            Some(stop_cb),
        )
        .await
        .map_err(|e| e.to_string())?;

        if let Err(e) = control_server.wait_authenticated(PROBE_BOOT_TIMEOUT).await {
            let _ = vm.force_stop().await;
            control_server.shutdown();
            console_logger.abort();
            return Err(e.to_string());
        }

        let validation = match control_server.validate_instance().await {
            Ok(v) => v,
            Err(e) => {
                let _ = vm.force_stop().await;
                control_server.shutdown();
                console_logger.abort();
                return Err(e.to_string());
            }
        };

        let vm = Arc::new(vm);
        let vm_for_hook = Arc::clone(&vm);
        let remove_hook: RemoveHook = Arc::new(move || {
            let vm_ref = Arc::clone(&vm_for_hook);
            Box::pin(async move {
                let _ = vm_ref.stop_with_grace(SHUTDOWN_GRACE_TIMEOUT).await;
                console_logger.abort();
                Ok(())
            })
        });
        let handle = control_server.into_handle(validation, Some(remove_hook));

        let shares_ok = if has_shares {
            run_probe_share_tree_checks(&handle, ro_moved, rw_dir).await
        } else {
            true
        };

        let _ = handle.remove().await;
        Ok(shares_ok)
    }

    async fn run_probe_share_tree_checks(
        handle: &dyn EnvironmentHandle,
        ro_moved: &Path,
        rw_dir: &Path,
    ) -> bool {
        let script = concat!(
            "set -e; ",
            "test \"$(cat /axp-probe-ro/probe.txt)\" = 'axp-probe-ro-ok'; ",
            "test ! -e /axp-probe-ro/swapped.txt; ",
            "if cat /axp-probe-rw/escape_link >/dev/null 2>&1; then exit 11; fi; ",
            "if touch /axp-probe-ro/write_attempt 2>/dev/null; then exit 12; fi; ",
            "echo ok > /axp-probe-rw/write_ok"
        );
        let Ok(mut proc) = handle
            .spawn(EnvironmentExec {
                argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()],
                env: Vec::new(),
                cwd: PathBuf::from("/"),
                tty: false,
                terminal_size: None,
                stdin: false,
                proxy_password: None,
            })
            .await
        else {
            return false;
        };

        if let ProcessOutput::Pipes {
            mut stdout,
            mut stderr,
        } = proc.output()
        {
            let drain_out = tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf).await;
            });
            let drain_err = tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf).await;
            });
            let _ = tokio::join!(drain_out, drain_err);
        }

        let Ok(status) = proc.wait().await else {
            return false;
        };
        status.code == Some(0)
            && !ro_moved.join("write_attempt").exists()
            && rw_dir.join("write_ok").is_file()
    }

    struct CreateCleanupGuard {
        armed: bool,
        vm: Option<Arc<VzMachineHandle>>,
        egress_relays: Vec<JoinHandle<()>>,
        control_server: Option<Arc<axp_env_vm::control::VmControlServer>>,
        held_share_fds: Vec<OwnedFd>,
        writable_disk_path: Option<PathBuf>,
        root_clone_path: Option<PathBuf>,
        boot_initramfs_path: Option<PathBuf>,
        console_logger: Option<ConsoleLogger>,
        env_dir: Option<EnvStateDir>,
        host_managed_lock: Option<FileLock>,
    }

    impl CreateCleanupGuard {
        fn new() -> Self {
            Self {
                armed: true,
                vm: None,
                egress_relays: Vec::new(),
                control_server: None,
                held_share_fds: Vec::new(),
                writable_disk_path: None,
                root_clone_path: None,
                boot_initramfs_path: None,
                console_logger: None,
                env_dir: None,
                host_managed_lock: None,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }

        /// Explicit async release in RFC 0008 §9 order:
        /// VM -> share handles -> writable disk -> root clone (`fchflags(0)`) ->
        /// per-boot initramfs -> console log -> state dir -> host-managed lock.
        async fn release_ordered(mut self) {
            self.armed = false;
            for task in self.egress_relays.drain(..) {
                task.abort();
            }
            if let Some(srv) = self.control_server.take() {
                srv.shutdown();
            }
            if let Some(vm) = self.vm.take() {
                let _ = vm.force_stop().await;
                drop(vm);
            }
            self.held_share_fds.clear();
            if let Some(p) = self.writable_disk_path.take() {
                let _ = std::fs::remove_file(p);
            }
            if let Some(p) = self.root_clone_path.take() {
                let _ = clear_immutable_and_remove(&p);
            }
            if let Some(p) = self.boot_initramfs_path.take() {
                let _ = std::fs::remove_file(p);
            }
            if let Some(logger) = self.console_logger.take() {
                let log_path = logger.log_path().to_path_buf();
                let rot_path = logger.rotated_path().to_path_buf();
                logger.abort();
                let _ = std::fs::remove_file(log_path);
                let _ = std::fs::remove_file(rot_path);
            }
            if let Some(dir) = self.env_dir.take() {
                let _ = dir.remove();
            }
            drop(self.host_managed_lock.take());
        }
    }

    impl Drop for CreateCleanupGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let vm = self.vm.take();
            let relays: Vec<JoinHandle<()>> = self.egress_relays.drain(..).collect();
            let srv = self.control_server.take();
            let fds = std::mem::take(&mut self.held_share_fds);
            let rw = self.writable_disk_path.take();
            let ro = self.root_clone_path.take();
            let initrd = self.boot_initramfs_path.take();
            let logger = self.console_logger.take();
            let dir = self.env_dir.take();
            let hmlock = self.host_managed_lock.take();

            let _ = std::thread::Builder::new()
                .name("axp-vz-create-cleanup".to_owned())
                .spawn(move || {
                    for t in relays {
                        t.abort();
                    }
                    if let Some(s) = srv {
                        s.shutdown();
                    }
                    if let Some(v) = vm {
                        v.stop_blocking(SHUTDOWN_GRACE_TIMEOUT);
                        drop(v);
                    }
                    drop(fds);
                    if let Some(p) = rw {
                        let _ = std::fs::remove_file(p);
                    }
                    if let Some(p) = ro {
                        let _ = clear_immutable_and_remove(&p);
                    }
                    if let Some(p) = initrd {
                        let _ = std::fs::remove_file(p);
                    }
                    if let Some(l) = logger {
                        let lp = l.log_path().to_path_buf();
                        let rp = l.rotated_path().to_path_buf();
                        l.abort();
                        let _ = std::fs::remove_file(lp);
                        let _ = std::fs::remove_file(rp);
                    }
                    if let Some(d) = dir {
                        let _ = d.remove();
                    }
                    drop(hmlock);
                });
        }
    }

    pub(super) async fn create(
        config: &VzProviderConfig,
        spec: EnvironmentSpec,
    ) -> Result<Box<dyn EnvironmentHandle>> {
        let mut guard = CreateCleanupGuard::new();
        match create_inner(config, spec, &mut guard).await {
            Ok(handle) => {
                guard.disarm();
                Ok(handle)
            }
            Err(err) => {
                guard.release_ordered().await;
                Err(err)
            }
        }
    }

    async fn create_inner(
        config: &VzProviderConfig,
        spec: EnvironmentSpec,
        guard: &mut CreateCleanupGuard,
    ) -> Result<Box<dyn EnvironmentHandle>> {
        validate_vz_template(&spec.template).map_err(|reason| Error::InvalidParams { reason })?;
        let (uid, gid) = parse_template_user(&spec.template.user)
            .map_err(|reason| Error::InvalidParams { reason })?;

        let validated_shares = validate_and_pin_shares(&spec.shares)?;

        let state_mgr = VmStateManager::open(&config.state_root)?;
        let apfs_ok = is_apfs(&config.state_root).map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to inspect vz state root `{}`: {e}",
                config.state_root.display()
            ),
        })?;
        if !apfs_ok {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "vz state root `{}` must be on APFS",
                    config.state_root.display()
                ),
                cause: None,
            });
        }

        let store = VmStore::open(&config.state_root)?;
        let active_hash = active_kit_sha256(config.vm_kit_override_sha256.as_deref())?;
        if config.vm_kit_override_sha256.is_some() {
            eprintln!(
                "[axp-env] WARNING: vm_kit_override_sha256 is active ({active_hash}); using emergency replacement guest kit"
            );
        }

        // Open and verify kit + raw image fresh on every creation (no caching).
        let mut kit = store.verify_and_open_kit(&active_hash)?;
        let raw_image_file = store.verify_and_open_image(&spec.template.image, false)?;
        let kernel_path = store.kit_dir().join("kernel");

        if spec.host_managed {
            guard.host_managed_lock =
                Some(state_mgr.acquire_host_managed_lock(&spec.environment_id)?);
        }

        let generation = if spec.host_managed {
            state_mgr.next_generation_at_least(&spec.environment_id, spec.generation)?
        } else {
            spec.generation.max(1)
        };

        let owner_kind = if spec.host_managed {
            EnvOwnerKind::Host
        } else {
            EnvOwnerKind::Session
        };
        let env_dir = state_mgr.create_env_dir(&EnvOwnerRecord {
            host_id: config.host_id.clone(),
            environment_id: spec.environment_id.clone(),
            generation,
            owner: owner_kind,
        })?;
        let env_dir_path = env_dir.path().to_path_buf();
        guard.env_dir = Some(env_dir);

        // Clone root image from verified open fd via fclonefileat.
        let root_clone_path = env_dir_path.join("root.img");
        clone_from_fd(raw_image_file.as_raw_fd(), &root_clone_path).map_err(|e| {
            Error::ExecutionFailed {
                reason: format!(
                    "environment_start_failed: fclonefileat `{}` failed: {e}",
                    root_clone_path.display()
                ),
            }
        })?;
        drop(raw_image_file);
        guard.root_clone_path = Some(root_clone_path.clone());

        // Create sparse writable disk if rootfs == writable.
        let writable_disk_path = if spec.template.rootfs == RootfsMode::Writable {
            let disk_bytes = spec
                .template
                .disk_bytes
                .ok_or_else(|| Error::InvalidParams {
                    reason: "writable rootfs requires disk_bytes".to_owned(),
                })?;
            let rw_path = env_dir_path.join("data.img");
            create_sparse_file(&rw_path, disk_bytes).map_err(|e| Error::ExecutionFailed {
                reason: format!(
                    "environment_start_failed: failed to create sparse disk `{}`: {e}",
                    rw_path.display()
                ),
            })?;
            guard.writable_disk_path = Some(rw_path.clone());
            Some(rw_path)
        } else {
            None
        };

        let mut vm_share_mounts = Vec::with_capacity(validated_shares.len());
        let mut vz_share_specs = Vec::with_capacity(validated_shares.len());
        let mut expected_vm_shares = Vec::with_capacity(validated_shares.len());
        let mut updated_share_specs = Vec::with_capacity(validated_shares.len());

        for s in validated_shares {
            let guest_path = s.spec.container_path.to_string_lossy().into_owned();
            let read_only = !s.spec.writable;
            vm_share_mounts.push(VmShareMount {
                guest_path: guest_path.clone(),
                read_only,
                transport: VmShareTransport::VirtioFs { tag: s.tag.clone() },
            });
            vz_share_specs.push(VzShareMountSpec {
                pinned_vol_path: s.pinned_vol_path,
                tag: s.tag,
                read_only,
            });
            expected_vm_shares.push(ExpectedVmShare {
                host_path: s.spec.host_path.clone(),
                container_path: guest_path,
                writable: s.spec.writable,
                identity: ShareIdentityExpectation::Vz {
                    expected_ino: s.ino,
                },
            });
            let mut spec_copy = s.spec;
            spec_copy.identity_token = format!("{}:{}", s.dev, s.ino);
            updated_share_specs.push(spec_copy);
            guard.held_share_fds.push(s.held_fd);
        }

        // Fresh 32-byte agent key & 32-byte entropy seed + per-boot initramfs.
        let mut key = [0u8; 32];
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut key).map_err(|_| Error::Entropy)?;
        getrandom::getrandom(&mut seed).map_err(|_| Error::Entropy)?;

        let boot_cfg = VmBootConfig {
            environment_id: spec.environment_id.clone(),
            generation,
            rootfs: match spec.template.rootfs {
                RootfsMode::Writable => VmRootfsMode::Writable,
                RootfsMode::ReadOnly => VmRootfsMode::ReadOnly,
            },
            pids: spec.template.pids,
            memory_bytes: spec.template.memory_bytes,
            root_disk: VmDiskLocator::VirtioSerial("axp-root".to_owned()),
            writable_disk: writable_disk_path
                .as_ref()
                .map(|_| VmDiskLocator::VirtioSerial("axp-data".to_owned())),
            shares: vm_share_mounts,
            has_egress: spec.egress_proxy.is_some(),
            bus: VmBusKind::Virtio,
        };

        let boot_initramfs_path = initramfs::write_boot_initramfs(
            &mut kit.initramfs,
            &env_dir_path,
            &key,
            &seed,
            &boot_cfg,
        )?;
        guard.boot_initramfs_path = Some(boot_initramfs_path.clone());

        let in_process_proxy = spec.egress_proxy.clone();
        let external_egress_sock = if spec.egress_proxy.is_none() && spec.has_network {
            spec.egress_socket_path.clone()
        } else {
            None
        };

        let (control_server, ports): (Arc<VmControlServer>, VmControlPorts) =
            VmControlServer::start(VmControlConfig {
                environment_id: spec.environment_id.clone(),
                generation,
                key,
                shares: updated_share_specs,
                share_identities: expected_vm_shares,
                has_network: spec.has_network,
                uid,
                gid,
                expected_proc_version: kit.manifest.proc_version.clone(),
                allowed_device_classes: vz_allowed_virtio_devices(
                    writable_disk_path.is_some(),
                    vz_share_specs.len(),
                ),
                boot_initramfs_path: Some(boot_initramfs_path.clone()),
                egress_proxy: in_process_proxy,
                watch_config: VmWatchConfig::default(),
            });
        guard.control_server = Some(Arc::clone(&control_server));

        let egress_tx = if let Some(sock_path) = external_egress_sock {
            let (tx, mut rx) = mpsc::channel::<BoxedVmStream>(128);
            let relay_task = tokio::spawn(async move {
                while let Some(mut vsock_stream) = rx.recv().await {
                    let sock = sock_path.clone();
                    tokio::spawn(async move {
                        if let Ok(mut unix_stream) = tokio::net::UnixStream::connect(&sock).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut vsock_stream, &mut unix_stream)
                                    .await;
                        }
                    });
                }
            });
            guard.egress_relays.push(relay_task);
            Some(tx)
        } else {
            ports.egress_tx.clone()
        };

        // Start console pipe logger.
        let (console_r, console_w) = create_pipe_cloexec().map_err(|e| Error::ExecutionFailed {
            reason: format!("environment_start_failed: console pipe failed: {e}"),
        })?;
        let console_reader = AsyncFdReader::new(console_r).map_err(|e| Error::ExecutionFailed {
            reason: format!("environment_start_failed: console async fd failed: {e}"),
        })?;
        let console_logger = ConsoleLogger::spawn(&env_dir_path, console_reader).map_err(|e| {
            Error::ExecutionFailed {
                reason: format!("environment_start_failed: console logger failed: {e}"),
            }
        })?;
        guard.console_logger = Some(console_logger);

        let stop_cb: StopCallback = {
            let srv = Arc::clone(&control_server);
            Arc::new(move |reason| {
                srv.notify_hypervisor_stopped(reason);
            })
        };

        let vm = Arc::new(
            VzMachineHandle::start(
                VzMachineConfig {
                    kernel_path,
                    initramfs_path: boot_initramfs_path.clone(),
                    cmdline: build_vz_kernel_cmdline(&spec.environment_id, generation),
                    cpus: spec.template.cpus,
                    memory_bytes: spec.template.memory_bytes,
                    root_disk_path: root_clone_path.clone(),
                    writable_disk_path: writable_disk_path.clone(),
                    shares: vz_share_specs,
                    console_write_fd: console_w,
                    control_tx: ports.control_tx,
                    stream_tx: ports.stream_tx,
                    egress_tx,
                },
                Some(stop_cb),
            )
            .await?,
        );
        guard.vm = Some(Arc::clone(&vm));

        let auth_timeout = Duration::from_millis(spec.template.create_timeout_ms.max(10_000));
        control_server.wait_authenticated(auth_timeout).await?;

        // First authenticated connection triggers removal of per-boot initramfs in VmControlServer;
        // ensure it is removed here too before instance validation.
        initramfs::remove_with_retry(boot_initramfs_path);
        guard.boot_initramfs_path = None;

        let validation = control_server.validate_instance().await?;

        let vm_for_remove = Arc::clone(&vm);
        let relays = std::mem::take(&mut guard.egress_relays);
        let held_fds = std::mem::take(&mut guard.held_share_fds);
        let logger = guard.console_logger.take();
        let env_dir_owned = guard.env_dir.take();
        let hm_lock = guard.host_managed_lock.take();

        // Clear root/writable tracking on guard so disarm leaves them owned by remove hook.
        guard.vm = None;
        guard.control_server = None;
        guard.root_clone_path = None;
        guard.writable_disk_path = None;

        let remove_state =
            std::sync::Mutex::new(Some((relays, held_fds, logger, env_dir_owned, hm_lock)));

        let remove_hook: RemoveHook = Arc::new(move || {
            let vm_ref = Arc::clone(&vm_for_remove);
            let taken = remove_state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            Box::pin(async move {
                let _ = vm_ref.stop_with_grace(SHUTDOWN_GRACE_TIMEOUT).await;
                if let Some((relays, fds, logger, dir, hmlock)) = taken {
                    for task in relays {
                        task.abort();
                    }
                    drop(fds);
                    if let Some(l) = logger {
                        l.abort();
                    }
                    if let Some(d) = dir {
                        d.remove()?;
                    }
                    drop(hmlock);
                }
                Ok(())
            })
        });

        Ok(Box::new(
            control_server.into_handle(validation, Some(remove_hook)),
        ))
    }

    fn validate_and_pin_shares(shares: &[ShareSpec]) -> Result<Vec<ValidatedVzShare>> {
        validate_vm_share_count(shares)?;

        let mut validated = Vec::with_capacity(shares.len());
        let mut overlap_paths = Vec::with_capacity(shares.len());
        let mut any_case_insensitive = false;
        let mut any_apfs = false;

        for (idx, share) in shares.iter().enumerate() {
            let (fd, st) = open_no_follow_any(&share.host_path).map_err(|err| {
                let cause = match err.raw_os_error() {
                    Some(libc::ELOOP) => "symlink".to_owned(),
                    Some(libc::ENOENT) => "missing".to_owned(),
                    Some(libc::ENOTDIR) => "not_directory".to_owned(),
                    _ => err.to_string(),
                };
                Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause,
                }
            })?;

            let vol = inspect_share_volume(fd.as_raw_fd()).map_err(|err| {
                Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: err.to_string(),
                }
            })?;
            if !vol.supported {
                return Err(Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: "filesystem_unsupported".to_owned(),
                });
            }

            let (dev, ino) = stat_dev_ino(&st);
            let mount_below =
                has_mount_below(dev, ino).map_err(|err| Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: err.to_string(),
                })?;
            if mount_below {
                return Err(Error::EnvironmentShareInvalid {
                    path: share.host_path.clone(),
                    cause: "mount_below".to_owned(),
                });
            }

            any_case_insensitive |= !vol.case_sensitive;
            any_apfs |= vol.is_apfs;
            overlap_paths.push(VmSharePath::from_unix_path(&share.host_path)?);
            validated.push(ValidatedVzShare {
                spec: share.clone(),
                held_fd: fd,
                dev,
                ino,
                pinned_vol_path: vol_pin_path(dev, ino),
                tag: share_tag_for_index(idx),
            });
        }

        check_vm_share_overlaps(&overlap_paths, any_case_insensitive, any_apfs)?;
        Ok(validated)
    }

    fn vz_guarantees(has_network: bool) -> Vec<String> {
        let mut g = vec![
            GUARANTEE_ENV_PROCESS_ISOLATION.to_owned(),
            GUARANTEE_ENV_HOST_FS_SCOPE.to_owned(),
            GUARANTEE_ENV_HOST_IPC_NONE.to_owned(),
            GUARANTEE_ENV_KERNEL_ISOLATION.to_owned(),
        ];
        if !has_network {
            g.push(GUARANTEE_ENV_NETWORK_NONE.to_owned());
        }
        g
    }

    fn remove_tree_clearing_immutable(dir: &Path) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    remove_tree_clearing_immutable(&p);
                } else {
                    let _ = clear_immutable_and_remove(&p);
                }
            }
        }
        let _ = std::fs::remove_dir(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_core::environment::{EnvironmentTemplate, ImagePullPolicy, RootfsMode};
    use axp_proto::SessionId;

    fn sample_template() -> EnvironmentTemplate {
        EnvironmentTemplate {
            name: "dev".to_owned(),
            description: "vz dev".to_owned(),
            provider: "vz".to_owned(),
            image: format!("sha256:{}", "a".repeat(64)),
            allow_mutable_image: false,
            pull: ImagePullPolicy::Never,
            user: "1000:1000".to_owned(),
            workdir: PathBuf::from("/"),
            rootfs: RootfsMode::Writable,
            cpus: 1,
            memory_bytes: 512 * 1024 * 1024,
            pids: 256,
            disk_bytes: Some(1024 * 1024 * 1024),
            max_capabilities: Vec::new(),
            create_timeout_ms: 30_000,
        }
    }

    #[tokio::test]
    async fn provider_metadata_and_adopt_contract() {
        let cfg = VzProviderConfig {
            state_root: PathBuf::from("/tmp/axp-vz-unit-test"),
            vm_kit_override_sha256: Some("b".repeat(64)),
            ..VzProviderConfig::default()
        };
        assert_eq!(cfg.host_id, "local");
        assert_eq!(
            cfg.vm_kit_override_sha256.as_deref(),
            Some("b".repeat(64).as_str())
        );

        let provider = VzEnvironmentProvider::new(cfg);
        assert_eq!(provider.id(), "vz");
        assert!(!provider.survives_restart());
        assert_eq!(provider.memory_overhead_bytes(), 256 * 1024 * 1024);

        let record = EnvironmentRecord {
            environment_id: "env_1".to_owned(),
            generation: 1,
            template: "dev".to_owned(),
            config_hash: "c".repeat(64),
            host_managed: true,
            owner_session_id: Some(SessionId("sess_1".to_owned())),
            egress_socket_path: None,
        };
        let err = provider
            .adopt(&record)
            .await
            .err()
            .expect("adopt must fail");
        assert!(matches!(err, Error::EnvironmentBackendUnavailable { .. }));

        let existing = provider.existing("other_host").await.unwrap();
        assert!(existing.is_empty());

        #[cfg(not(target_os = "macos"))]
        {
            let probe = provider.probe(&sample_template()).await;
            assert!(!probe.available);
            assert!(probe.reason.as_deref().unwrap_or("").contains("macOS"));
        }
    }

    #[test]
    fn kernel_cmdline_builder_contains_required_flags_and_no_secrets() {
        let cmdline = build_vz_kernel_cmdline("env_abc", 7);
        assert!(cmdline.contains("console=hvc0 quiet panic=-1 oops=panic"));
        assert!(cmdline.contains("env_abc"));
        assert!(cmdline.contains("7"));
        assert!(!cmdline.contains("key"));
        assert!(!cmdline.contains("seed"));
        assert!(!cmdline.contains("password"));
    }

    #[test]
    fn vol_pin_path_and_virtio_allow_list_formatting() {
        assert_eq!(
            vol_pin_path(16777234, 987654321),
            "/.vol/16777234/987654321"
        );
        assert_eq!(share_tag_for_index(0), "axp-share-0");
        assert!(share_tag_for_index(15).len() < 36);

        // Read-only rootfs, 0 shares -> root blk + vsock + console + entropy = 4 devices.
        assert_eq!(
            vz_allowed_virtio_devices(false, 0),
            vec!["virtio0", "virtio1", "virtio2", "virtio3"]
        );
        // Writable rootfs, 2 shares -> root + writable + 2 shares + vsock + console + entropy = 7.
        assert_eq!(
            vz_allowed_virtio_devices(true, 2),
            vec![
                "virtio0", "virtio1", "virtio2", "virtio3", "virtio4", "virtio5", "virtio6"
            ]
        );
    }

    #[test]
    fn template_validation_enforces_vm_rules() {
        let tpl = sample_template();
        assert!(validate_vz_template(&tpl).is_ok());

        let mut bad_mem = tpl.clone();
        bad_mem.memory_bytes = 256 * 1024 * 1024;
        assert!(validate_vz_template(&bad_mem).is_err());

        let mut bad_ro_disk = tpl.clone();
        bad_ro_disk.rootfs = RootfsMode::ReadOnly;
        assert!(validate_vz_template(&bad_ro_disk).is_err());

        let mut bad_uid = tpl;
        bad_uid.user = "0:0".to_owned();
        assert!(validate_vz_template(&bad_uid).is_err());
    }
}
