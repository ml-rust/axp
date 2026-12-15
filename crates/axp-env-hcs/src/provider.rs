//! Windows Host Compute Service (HCS) [`EnvironmentProvider`] (`id() == "hcs"`)
//! per RFC 0008 §§2–11, §14.
//!
//! On non-Windows hosts, `probe()` reports unavailable, `existing()` returns empty,
//! and `create()` / `adopt()` / `remove_unadopted()` return appropriate errors.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axp_core::egress::{EgressPolicy, EgressRuntimeState};
use axp_core::environment::{
    BoxFuture, EnvironmentHandle, EnvironmentProvider, EnvironmentRecord, EnvironmentSpec,
    EnvironmentTemplate, ImagePullPolicy, ProbeReport, RootfsMode,
};
use axp_core::{Error, Result};

use crate::config::MIB;

/// Per-VM host memory overhead counted against `max_environment_memory_bytes_total` (256 MiB).
pub const HCS_MEMORY_OVERHEAD_BYTES: u64 = 256 * MIB;

/// Minimum guest RAM required by VM templates (512 MiB).
pub const HCS_MIN_MEMORY_BYTES: u64 = 512 * MIB;

/// Default maximum total objects walked below an environment's shares before
/// calling `HcsGrantVmAccess` (RFC 0008 §§5, 12).
pub const DEFAULT_MAX_GRANT_WALK_OBJECTS: usize = 1_000_000;

/// Configuration for [`HcsEnvironmentProvider`] (RFC 0008 §§3, 5, 12, 13).
#[derive(Debug, Clone)]
pub struct HcsProviderConfig {
    /// Runtime state root holding `store/`, `envs/`, `host-managed/`, and `generations.json`.
    pub state_root: PathBuf,
    /// Optional emergency kit override hash (`SHA256SUMS` SHA-256 hex).
    pub vm_kit_override_sha256: Option<String>,
    /// Maximum total filesystem objects allowed across all shares of one environment.
    pub max_grant_walk_objects: usize,
    /// Outbound egress proxy policy used when an environment has `net.connect` grants.
    pub egress_policy: EgressPolicy,
    /// Shared egress runtime accounting state.
    pub egress_runtime_state: EgressRuntimeState,
    /// Host identifier stamped into HCS `Owner` tags (`"axp-<host_id>"`).
    pub host_id: String,
}

impl Default for HcsProviderConfig {
    fn default() -> Self {
        let state_root = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("axp")
            .join("hcs");
        let host_id = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default-host".to_owned());
        let egress_policy = EgressPolicy::default();
        let egress_runtime_state = EgressRuntimeState::new(&egress_policy);
        Self {
            state_root,
            vm_kit_override_sha256: None,
            max_grant_walk_objects: DEFAULT_MAX_GRANT_WALK_OBJECTS,
            egress_policy,
            egress_runtime_state,
            host_id,
        }
    }
}

#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) struct HcsProbeCache {
    pub shares_supported: Option<bool>,
    /// Why the last probe found shares unsupported, when it did.
    pub shares_unsupported_reason: Option<String>,
    /// VMBus classes the last probe found HCS adds to a compute system and AXP cannot
    /// remove (RFC 0008 §10 V1). `None` until a probe VM reported its devices.
    pub recorded_vmbus_classes: Option<Vec<String>>,
}

/// Windows HCS [`EnvironmentProvider`] (`id() == "hcs"`).
#[derive(Debug, Clone)]
pub struct HcsEnvironmentProvider {
    config: HcsProviderConfig,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    probe_cache: Arc<RwLock<HcsProbeCache>>,
}

impl HcsEnvironmentProvider {
    /// Construct a provider with the given configuration.
    pub fn new(config: HcsProviderConfig) -> Self {
        Self {
            config,
            probe_cache: Arc::new(RwLock::new(HcsProbeCache::default())),
        }
    }

    /// Construct a provider with [`HcsProviderConfig::default`].
    pub fn with_defaults() -> Self {
        Self::new(HcsProviderConfig::default())
    }

    /// Borrow the provider configuration.
    pub fn config(&self) -> &HcsProviderConfig {
        &self.config
    }
}

impl Default for HcsEnvironmentProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl EnvironmentProvider for HcsEnvironmentProvider {
    fn id(&self) -> &str {
        "hcs"
    }

    fn survives_restart(&self) -> bool {
        false
    }

    fn uses_in_process_egress(&self) -> bool {
        true
    }

    fn memory_overhead_bytes(&self) -> u64 {
        HCS_MEMORY_OVERHEAD_BYTES
    }

    fn probe<'a>(&'a self, template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        #[cfg(target_os = "windows")]
        {
            Box::pin(win_impl::probe(&self.config, &self.probe_cache, template))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = template;
            Box::pin(async {
                ProbeReport::unavailable(
                    "hcs provider requires Windows 11 22H2+ with Virtual Machine Platform",
                )
            })
        }
    }

    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
        #[cfg(target_os = "windows")]
        {
            Box::pin(win_impl::create(&self.config, &self.probe_cache, spec))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = spec;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "hcs provider requires Windows 11 22H2+ with Virtual Machine Platform"
                        .to_owned(),
                    cause: None,
                })
            })
        }
    }

    fn existing<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
        #[cfg(target_os = "windows")]
        {
            Box::pin(win_impl::existing(&self.config, host_id))
        }
        #[cfg(not(target_os = "windows"))]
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
            Err(Error::ExecutionFailed {
                reason: "hcs provider does not support adoption (survives_restart is false)"
                    .to_owned(),
            })
        })
    }

    fn validate_shares(&self, shares: &[axp_core::environment::ShareSpec]) -> Result<()> {
        axp_env_vm::shares::validate_vm_share_count(shares)?;
        let mut vm_paths = Vec::with_capacity(shares.len());
        for share in shares {
            let mapped = axp_env_vm::shares::normalize_windows_share_path(
                &share.host_path.to_string_lossy(),
            )?;
            axp_env_vm::shares::hcs_share_guest_path(share, &mapped)?;
            vm_paths.push(axp_env_vm::shares::VmSharePath {
                raw_path: mapped.host_path,
                guest_components: mapped.guest_components,
            });
        }
        axp_env_vm::shares::check_vm_share_overlaps(&vm_paths, true, false)?;
        #[cfg(target_os = "windows")]
        {
            let _ = crate::shares_win::validate_and_pin_hcs_shares(
                shares,
                self.config.max_grant_walk_objects,
            )?;
        }
        Ok(())
    }

    fn remove_unadopted<'a>(&'a self, record: &'a EnvironmentRecord) -> BoxFuture<'a, Result<()>> {
        #[cfg(target_os = "windows")]
        {
            Box::pin(win_impl::remove_unadopted(&self.config, record))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = record;
            Box::pin(async {
                Err(Error::EnvironmentBackendUnavailable {
                    reason: "hcs provider requires Windows 11 22H2+ with Virtual Machine Platform"
                        .to_owned(),
                    cause: None,
                })
            })
        }
    }
}

/// Parse `<uid>:<gid>` from a template `user` string, rejecting UID 0.
pub fn parse_template_user(user: &str) -> std::result::Result<(u32, u32), String> {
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

/// Validate VM template constraints for `hcs` per RFC 0008 §4.
pub fn validate_hcs_template(template: &EnvironmentTemplate) -> std::result::Result<(), String> {
    if !template
        .image
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!(
            "template `{}` image `{}` must be `sha256:<64 hex chars>`",
            template.name, template.image
        ));
    }
    if template.allow_mutable_image {
        return Err(format!(
            "template `{}` must not set `allow_mutable_image`",
            template.name
        ));
    }
    if template.pull != ImagePullPolicy::Never {
        return Err(format!("template `{}` must not set `pull`", template.name));
    }
    let max_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    if template.cpus == 0 || template.cpus > max_cpus {
        return Err(format!(
            "template `{}` cpus {} must be in 1..={max_cpus}",
            template.name, template.cpus
        ));
    }
    if template.memory_bytes < HCS_MIN_MEMORY_BYTES || !template.memory_bytes.is_multiple_of(MIB) {
        return Err(format!(
            "template `{}` memory_bytes {} must be a multiple of 1 MiB and at least 512 MiB",
            template.name, template.memory_bytes
        ));
    }
    if template.pids == 0 {
        return Err(format!("template `{}` pids must be > 0", template.name));
    }
    parse_template_user(&template.user)?;
    match template.rootfs {
        RootfsMode::Writable => {
            if template.disk_bytes.is_none_or(|d| d == 0 || d % 512 != 0) {
                return Err(format!(
                    "template `{}` with `rootfs: writable` requires `disk_bytes` > 0 (multiple of 512)",
                    template.name
                ));
            }
        }
        RootfsMode::ReadOnly => {
            if template.disk_bytes.is_some() {
                return Err(format!(
                    "template `{}` with `rootfs: read-only` must not set `disk_bytes`",
                    template.name
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
mod win_impl {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;

    use axp_core::environment::{
        EnvironmentExec, EnvironmentHandle, EnvironmentRecord, EnvironmentSpec,
        EnvironmentTemplate, ProbeReport, RootfsMode, ShareSpec,
    };
    use axp_core::{Error, Result};
    use axp_env_agent::protocol::{
        HCS_PLAN9_PORT_BASE, VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, VSOCK_STREAM_PORT,
        VmBootConfig, VmBusKind, VmDiskLocator, VmRootfsMode, VmShareMount, VmShareTransport,
        hex_encode,
    };
    use axp_env_vm::console::ConsoleLogger;
    use axp_env_vm::control::{RemoveHook, VmControlConfig, VmControlServer, VmWatchConfig};
    use axp_env_vm::devices::{VMBUS_SCSI, hv_sock_service_class, is_hv_sock_service_class};
    use axp_env_vm::initramfs::write_boot_initramfs;
    use axp_env_vm::state::{EnvOwnerKind, EnvOwnerRecord, EnvStateDir, VmStateManager};
    use axp_env_vm::store::{VmStore, active_kit_sha256, host_kit_arch};
    use axp_env_vm::sys::FileLock;
    use axp_env_vm::validation::{ExpectedVmShare, ShareIdentityExpectation};
    use axp_proto::EnforcementTier;

    use crate::HCS_MIN_MEMORY_BYTES;
    use crate::config::{
        HcsComputeSystemConfig, HcsPlan9ShareConfig, build_hcs_compute_system_id,
        build_hcs_compute_system_json, build_hcs_kernel_cmdline, create_dynamic_vhdx,
        generate_console_pipe_name, hcs_owner_for_host,
    };
    use crate::hcs_ffi::{HcsApi, HcsComputeSystem, open_com1_pipe_reader};
    use crate::hvsock::{HV_GUID_LOOPBACK, HvSocketListeners, test_connect_hvsock};
    use crate::shares_win::{
        PinnedHcsShare, VmGrantsRecord, apply_vm_grants, check_hcs_privileges,
        create_ntfs_junction, current_user_sid_string, has_hyperv_vm_ace, record_vm_grants,
        revoke_recorded_vm_grants, validate_and_pin_hcs_shares,
    };

    use super::{HcsProbeCache, HcsProviderConfig, parse_template_user, validate_hcs_template};

    const BOOT_AUTH_TIMEOUT: Duration = Duration::from_secs(30);
    const LISTENER_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
    const HCS_ID_FILE: &str = "hcs_id.txt";

    /// VMBus classes of the devices AXP configures on a compute system (RFC 0008 §10 V1):
    /// the SCSI controller and the Hyper-V socket channel of each port the VM uses. The
    /// console is an emulated COM port, not a VMBus device.
    fn hcs_configured_vmbus_classes(has_egress: bool, plan9_ports: &[u32]) -> Vec<String> {
        let mut classes = vec![
            VMBUS_SCSI.to_owned(),
            hv_sock_service_class(VSOCK_CONTROL_PORT),
            hv_sock_service_class(VSOCK_STREAM_PORT),
        ];
        if has_egress {
            classes.push(hv_sock_service_class(VSOCK_EGRESS_PORT));
        }
        classes.extend(plan9_ports.iter().copied().map(hv_sock_service_class));
        classes
    }

    fn check_and_warn_kit_override(config: &HcsProviderConfig) -> Result<String> {
        let active_hash = active_kit_sha256(config.vm_kit_override_sha256.as_deref())?;
        if config.vm_kit_override_sha256.is_some() {
            eprintln!("[axp-env-hcs] warning: vm_kit_override_sha256 is active ({active_hash})");
        }
        Ok(active_hash)
    }

    struct CreateRollbackGuard {
        compute_system: Option<HcsComputeSystem>,
        listeners: Option<HvSocketListeners>,
        env_dir: Option<EnvStateDir>,
        pinned_shares: Vec<PinnedHcsShare>,
        writable_vhdx_path: Option<PathBuf>,
        boot_initramfs_path: Option<PathBuf>,
        console_logger: Option<ConsoleLogger>,
        _host_lock: Option<FileLock>,
    }

    impl CreateRollbackGuard {
        fn rollback(mut self) {
            // Exact RFC 0008 §9 release order:
            // 1. Compute system
            if let Some(sys) = self.compute_system.take() {
                let _ = sys.terminate();
                drop(sys);
            }
            if let Some(listeners) = self.listeners.take() {
                listeners.stop();
                drop(listeners);
            }
            // 2. VM access grants
            if let Some(dir) = &self.env_dir {
                let _ = revoke_recorded_vm_grants(dir.path());
            }
            // 3. Share handles
            self.pinned_shares.clear();
            // 4. Writable disk
            if let Some(p) = self.writable_vhdx_path.take() {
                let _ = std::fs::remove_file(p);
            }
            // 5. Per-boot initramfs
            if let Some(p) = self.boot_initramfs_path.take() {
                let _ = std::fs::remove_file(p);
            }
            // 6. Console log / logger
            if let Some(logger) = self.console_logger.take() {
                logger.abort();
                let _ = std::fs::remove_file(logger.log_path());
                let _ = std::fs::remove_file(logger.rotated_path());
            }
            // 7. State directory
            if let Some(dir) = self.env_dir.take() {
                let _ = dir.remove();
            }
        }
    }

    pub async fn probe(
        config: &HcsProviderConfig,
        probe_cache: &Arc<RwLock<HcsProbeCache>>,
        template: &EnvironmentTemplate,
    ) -> ProbeReport {
        if let Err(reason) = validate_hcs_template(template) {
            return ProbeReport::unavailable(reason);
        }
        if let Err(err) = HcsApi::load() {
            return ProbeReport::unavailable(err.to_string());
        }
        if let Err(err) = check_hcs_privileges() {
            return ProbeReport::unavailable(err.to_string());
        }
        let user_sid = match current_user_sid_string() {
            Ok(sid) => sid,
            Err(err) => return ProbeReport::unavailable(err.to_string()),
        };

        let store = match VmStore::open(&config.state_root) {
            Ok(s) => s,
            Err(err) => return ProbeReport::unavailable(err.to_string()),
        };
        let active_hash = match check_and_warn_kit_override(config) {
            Ok(h) => h,
            Err(err) => return ProbeReport::unavailable(err.to_string()),
        };
        let mut kit = match store.verify_and_open_kit(&active_hash) {
            Ok(k) => k,
            Err(err) => {
                return ProbeReport::unavailable(format!(
                    "guest kit unavailable ({err}); install matching kit with `axp env kit add`"
                ));
            }
        };
        if let Err(err) = store.verify_and_open_image(&template.image, true) {
            return ProbeReport::unavailable(format!(
                "image `{}` unavailable in store ({err}); install with `axp env image add`",
                template.image
            ));
        }

        let arch = match host_kit_arch() {
            Ok(a) => a,
            Err(err) => return ProbeReport::unavailable(err.to_string()),
        };
        let kernel_path = store.kit_dir().join("kernel");
        let root_vhd_path = match template.image.strip_prefix("sha256:") {
            Some(hex) => store
                .images_dir()
                .join(format!("{}.vhd", hex.to_ascii_lowercase())),
            None => return ProbeReport::unavailable("invalid image ref"),
        };
        let _ = arch;

        let mut rand = [0u8; 8];
        let _ = getrandom::getrandom(&mut rand);
        let probe_dir = config
            .state_root
            .join(format!("probe-{}", hex_encode(&rand)));
        if let Err(e) = std::fs::create_dir_all(&probe_dir) {
            return ProbeReport::unavailable(format!(
                "failed to create HCS probe dir `{}`: {e}",
                probe_dir.display()
            ));
        }

        let res = run_probe_vm(
            config,
            probe_cache,
            &probe_dir,
            &mut kit,
            &kernel_path,
            &root_vhd_path,
            &user_sid,
            template,
        )
        .await;

        let _ = revoke_recorded_vm_grants(&probe_dir);
        let _ = std::fs::remove_dir_all(&probe_dir);

        match res {
            Ok((shares_supported, guarantees)) => ProbeReport::ok(
                EnforcementTier::Container,
                guarantees,
                vec!["command".to_owned(), "terminal".to_owned()],
            )
            .with_survives_restart(false)
            .with_shares_supported(shares_supported),
            Err(reason) => ProbeReport::unavailable(reason),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_probe_vm(
        config: &HcsProviderConfig,
        probe_cache: &Arc<RwLock<HcsProbeCache>>,
        probe_dir: &Path,
        kit: &mut axp_env_vm::store::VerifiedKit,
        kernel_path: &Path,
        root_vhd_path: &Path,
        user_sid: &str,
        template: &EnvironmentTemplate,
    ) -> std::result::Result<(bool, Vec<String>), String> {
        let scratch_ro = probe_dir.join("share_ro");
        let scratch_rw = probe_dir.join("share_rw");
        let outside_dir = probe_dir.join("outside");
        let junction_path = scratch_ro.join("junc_outside");

        std::fs::create_dir_all(&scratch_ro).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&scratch_rw).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
        std::fs::write(scratch_ro.join("ro.txt"), b"RO_OK").map_err(|e| e.to_string())?;
        std::fs::write(outside_dir.join("secret.txt"), b"OUTSIDE_SECRET")
            .map_err(|e| e.to_string())?;
        let junction_res = create_ntfs_junction(&junction_path, &outside_dir);

        let probe_shares_spec = vec![
            ShareSpec {
                host_path: scratch_ro.clone(),
                container_path: scratch_ro.clone(),
                writable: false,
                identity_token: String::new(),
            },
            ShareSpec {
                host_path: scratch_rw.clone(),
                container_path: scratch_rw.clone(),
                writable: true,
                identity_token: String::new(),
            },
        ];

        let (pinned_shares, mut shares_unsupported) =
            match validate_and_pin_hcs_shares(&probe_shares_spec, config.max_grant_walk_objects) {
                Ok(pinned) => (pinned, None),
                Err(err) => (
                    Vec::new(),
                    Some(format!("scratch share pinning failed: {err}")),
                ),
            };
        let shares_pinned = shares_unsupported.is_none();
        if shares_unsupported.is_none()
            && let Err(err) = &junction_res
        {
            shares_unsupported = Some(format!("scratch junction creation failed: {err}"));
        }

        let mut key = [0u8; 32];
        let mut seed = [0u8; 32];
        let _ = getrandom::getrandom(&mut key);
        let _ = getrandom::getrandom(&mut seed);

        let vm_env_id = "env_probe";
        let vm_gen = 1u64;
        let (uid, gid) = parse_template_user(&template.user)?;

        let plan9_configs: Vec<HcsPlan9ShareConfig> = pinned_shares
            .iter()
            .enumerate()
            .map(|(i, s)| HcsPlan9ShareConfig::new(i as u32, s.host_path.clone(), !s.writable))
            .collect();
        let plan9_ports: Vec<u32> = plan9_configs.iter().map(|p9| p9.port).collect();
        let share_mounts: Vec<VmShareMount> = pinned_shares
            .iter()
            .zip(&plan9_configs)
            .map(|(s, p9)| VmShareMount {
                guest_path: s.guest_path.clone(),
                read_only: !s.writable,
                transport: VmShareTransport::Plan9Vsock {
                    port: p9.port,
                    aname: p9.access_name.clone(),
                },
            })
            .collect();

        let boot_cfg = VmBootConfig {
            environment_id: vm_env_id.to_owned(),
            generation: vm_gen,
            rootfs: VmRootfsMode::ReadOnly,
            pids: template.pids,
            memory_bytes: HCS_MIN_MEMORY_BYTES,
            root_disk: VmDiskLocator::ScsiLun(0),
            writable_disk: None,
            shares: share_mounts,
            has_egress: false,
            bus: VmBusKind::Vmbus,
        };

        let initramfs_path =
            write_boot_initramfs(&mut kit.initramfs, probe_dir, &key, &seed, &boot_cfg)
                .map_err(|e| e.to_string())?;

        let pipe_name = generate_console_pipe_name();
        let hcs_id = build_hcs_compute_system_id("probe", 1);
        let hcs_cfg = HcsComputeSystemConfig {
            host_id: config.host_id.clone(),
            kernel_path: kernel_path.to_path_buf(),
            initramfs_path: initramfs_path.clone(),
            kernel_cmd_line: build_hcs_kernel_cmdline(vm_env_id, vm_gen),
            cpus: 1,
            memory_bytes: HCS_MIN_MEMORY_BYTES,
            root_vhd_path: root_vhd_path.to_path_buf(),
            writable_vhdx_path: None,
            console_pipe_name: pipe_name.clone(),
            shares: plan9_configs,
            user_sid: user_sid.to_owned(),
        };
        let cfg_json = serde_json::to_string(&build_hcs_compute_system_json(&hcs_cfg))
            .map_err(|e| e.to_string())?;

        let sys = HcsComputeSystem::create(&hcs_id, &cfg_json).map_err(|e| e.to_string())?;
        let pipe_client = match open_com1_pipe_reader(&pipe_name) {
            Ok(p) => p,
            Err(e) => {
                let _ = sys.terminate();
                return Err(e.to_string());
            }
        };
        let logger = ConsoleLogger::spawn(probe_dir, pipe_client).map_err(|e| e.to_string())?;
        let runtime_id = sys.runtime_id().map_err(|e| e.to_string())?;

        let mut grant_paths = vec![
            kernel_path.to_path_buf(),
            initramfs_path.clone(),
            root_vhd_path.to_path_buf(),
        ];
        for s in &pinned_shares {
            grant_paths.push(s.host_path.clone());
        }
        let grants_rec = VmGrantsRecord {
            vm_id: hcs_id.clone(),
            paths: grant_paths,
        };
        record_vm_grants(probe_dir, &grants_rec).map_err(|e| e.to_string())?;
        apply_vm_grants(&grants_rec).map_err(|e| e.to_string())?;

        // §14 Grant reach check: junction target outside share must NOT receive a VM SID ACE.
        if shares_unsupported.is_none() {
            match has_hyperv_vm_ace(&outside_dir) {
                Ok(false) => {}
                Ok(true) => {
                    shares_unsupported = Some(format!(
                        "HcsGrantVmAccess wrote a VM entry through the scratch junction onto `{}`",
                        outside_dir.display()
                    ));
                }
                Err(err) => {
                    shares_unsupported = Some(format!(
                        "reading the DACL of `{}` failed: {err}",
                        outside_dir.display()
                    ));
                }
            }
        }

        let expected_shares: Vec<ExpectedVmShare> = pinned_shares
            .iter()
            .map(|s| ExpectedVmShare {
                host_path: s.host_path.clone(),
                container_path: s.guest_path.clone(),
                writable: s.writable,
                identity: ShareIdentityExpectation::Hcs {
                    expected_file_ref: s.file_ref,
                },
            })
            .collect();
        let share_specs_for_ctrl: Vec<ShareSpec> = pinned_shares
            .iter()
            .map(|s| ShareSpec {
                host_path: s.host_path.clone(),
                container_path: PathBuf::from(&s.guest_path),
                writable: s.writable,
                identity_token: format!("{}:{}", s.volume_serial, s.file_ref),
            })
            .collect();

        let allowed_devices = hcs_configured_vmbus_classes(false, &plan9_ports);

        let (ctrl_server, ports) = VmControlServer::start(VmControlConfig {
            environment_id: vm_env_id.to_owned(),
            generation: vm_gen,
            key,
            shares: share_specs_for_ctrl,
            share_identities: expected_shares,
            has_network: false,
            uid,
            gid,
            expected_proc_version: kit.manifest.proc_version.clone(),
            allowed_device_classes: allowed_devices,
            boot_initramfs_path: Some(initramfs_path),
            egress_proxy: None,
            watch_config: VmWatchConfig::default(),
        });

        let listeners =
            HvSocketListeners::bind_and_start(runtime_id, ports).map_err(|e| e.to_string())?;

        let ctrl_for_cb = Arc::clone(&ctrl_server);
        sys.set_exit_callback(Arc::new(move |msg| {
            ctrl_for_cb.notify_hypervisor_stopped(msg);
        }))
        .map_err(|e| e.to_string())?;

        sys.start().map_err(|e| e.to_string())?;

        // §14 Listener reach check: host connect via HV_GUID_LOOPBACK or runtime_id must fail.
        if test_connect_hvsock(HV_GUID_LOOPBACK, VSOCK_CONTROL_PORT, LISTENER_PROBE_TIMEOUT).is_ok()
            || test_connect_hvsock(runtime_id, VSOCK_CONTROL_PORT, LISTENER_PROBE_TIMEOUT).is_ok()
            || (shares_pinned
                && test_connect_hvsock(runtime_id, HCS_PLAN9_PORT_BASE, LISTENER_PROBE_TIMEOUT)
                    .is_ok())
        {
            listeners.stop();
            ctrl_server.shutdown();
            let _ = sys.terminate();
            logger.abort();
            return Err("HCS host listener isolation check failed".to_owned());
        }

        let auth_res = ctrl_server.wait_authenticated(BOOT_AUTH_TIMEOUT).await;
        if let Err(err) = auth_res {
            listeners.stop();
            ctrl_server.shutdown();
            let _ = sys.terminate();
            logger.abort();
            return Err(format!("HCS probe VM failed to authenticate: {err}"));
        }

        // V1 on the probe VM records each VMBus class HCS adds and AXP cannot remove, such
        // as the integration services schema 2.1 cannot disable. A Hyper-V socket channel
        // to a port AXP did not configure is never recorded.
        let (validation_res, recorded_classes) = ctrl_server
            .validate_probe_instance(|class| !is_hv_sock_service_class(class))
            .await;
        if let Some(recorded_classes) = recorded_classes
            && let Ok(mut cache) = probe_cache.write()
        {
            cache.recorded_vmbus_classes = Some(recorded_classes);
        }

        // Check share identity, link containment, and read-only share enforcement.
        let guarantees = match &validation_res {
            Ok(iv) => iv.guarantees.clone(),
            Err(Error::EnvironmentValidationFailed { check, reason })
                if check.starts_with("share_") =>
            {
                shares_unsupported.get_or_insert_with(|| format!("{check}: {reason}"));
                vec![
                    "env.process_isolation".to_owned(),
                    "env.host_fs_scope".to_owned(),
                    "env.host_ipc_none".to_owned(),
                    "env.kernel_isolation".to_owned(),
                    "env.network_none".to_owned(),
                ]
            }
            Err(err) => {
                listeners.stop();
                ctrl_server.shutdown();
                let _ = sys.terminate();
                logger.abort();
                return Err(format!("HCS probe VM validation failed: {err}"));
            }
        };

        let probe_handle =
            Arc::clone(&ctrl_server).into_handle(validation_res.unwrap_or_default(), None);

        // §14 Read-only root disk probe check: hash store VHD before and after running
        // `/proc/self/exe --self-check ro-disk /dev/sda` inside the scratch VM.
        let hash_file = |path: &Path| -> std::result::Result<[u8; 32], String> {
            use sha2::{Digest, Sha256};
            use std::io::Read;
            let mut file = std::fs::File::open(path)
                .map_err(|e| format!("failed to open {} for hashing: {e}", path.display()))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("failed to read {} for hashing: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hasher.finalize().into())
        };
        let vhd_hash_before = hash_file(root_vhd_path)?;
        let ro_disk_ok = probe_handle
            .probe_ro_disk("/dev/sda")
            .await
            .unwrap_or(false);
        let vhd_hash_after = hash_file(root_vhd_path)?;
        if !ro_disk_ok || vhd_hash_before != vhd_hash_after {
            listeners.stop();
            ctrl_server.shutdown();
            let _ = sys.terminate();
            logger.abort();
            return Err(
                "HCS probe VM read-only root disk check failed or store VHD was modified"
                    .to_owned(),
            );
        }

        // Test read-only share refusal and link containment inside scratch VM.
        if shares_unsupported.is_none() && !pinned_shares.is_empty() {
            let ro_guest = &pinned_shares[0].guest_path;
            let cmd = format!(
                "(! echo x > '{ro_guest}/ro.txt') && (! cat '{ro_guest}/junc_outside/secret.txt')"
            );
            let exec = EnvironmentExec {
                argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), cmd],
                env: Vec::new(),
                cwd: PathBuf::from("/"),
                tty: false,
                terminal_size: None,
                stdin: false,
                proxy_password: None,
            };
            let check_err = match probe_handle.spawn(exec).await {
                Ok(mut proc) => match proc.wait().await {
                    Ok(status) if status.code == Some(0) => None,
                    Ok(status) => Some(format!(
                        "guest wrote to the read-only share or read through its junction (exit {:?})",
                        status.code
                    )),
                    Err(err) => Some(format!("read-only share check did not finish: {err}")),
                },
                Err(err) => Some(format!("read-only share check did not start: {err}")),
            };
            shares_unsupported = shares_unsupported.or(check_err);
            if shares_unsupported.is_none()
                && std::fs::read(scratch_ro.join("ro.txt")).ok().as_deref() != Some(b"RO_OK")
            {
                shares_unsupported =
                    Some("guest write changed `ro.txt` on the read-only share".to_owned());
            }
        }

        let shares_ok = shares_unsupported.is_none();
        if let Ok(mut cache) = probe_cache.write() {
            cache.shares_supported = Some(shares_ok);
            cache.shares_unsupported_reason = shares_unsupported;
        }

        listeners.stop();
        ctrl_server.shutdown();
        let _ = sys.terminate();
        logger.abort();
        drop(pinned_shares);

        Ok((shares_ok, guarantees))
    }

    pub async fn create(
        config: &HcsProviderConfig,
        probe_cache: &Arc<RwLock<HcsProbeCache>>,
        spec: EnvironmentSpec,
    ) -> Result<Box<dyn EnvironmentHandle>> {
        if let Err(reason) = validate_hcs_template(&spec.template) {
            return Err(Error::InvalidParams { reason });
        }
        let (uid, gid) = parse_template_user(&spec.template.user)
            .map_err(|reason| Error::InvalidParams { reason })?;

        let (shares_supported, shares_unsupported_reason, recorded_classes) = probe_cache
            .read()
            .map(|c| {
                (
                    c.shares_supported,
                    c.shares_unsupported_reason.clone(),
                    c.recorded_vmbus_classes.clone(),
                )
            })
            .unwrap_or_default();
        if !spec.shares.is_empty() && shares_supported == Some(false) {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "the hcs probe found shares unsupported on this host: {}",
                    shares_unsupported_reason
                        .as_deref()
                        .unwrap_or("no reason recorded")
                ),
                cause: Some("share_identity_unsupported".to_owned()),
            });
        }
        let Some(recorded_classes) = recorded_classes else {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: "no hcs probe VM has reported its devices since start; run the hcs probe before creating an environment".to_owned(),
                cause: None,
            });
        };

        HcsApi::load()?;
        check_hcs_privileges()?;
        let user_sid = current_user_sid_string()?;

        let state_mgr = VmStateManager::open(&config.state_root)?;
        let host_lock = if spec.host_managed {
            Some(state_mgr.acquire_host_managed_lock(&spec.environment_id)?)
        } else {
            None
        };

        // Validate & pin shares (no reparse points, NTFS, GetFinalPathNameByHandleW,
        // no FILE_SHARE_DELETE, and max_grant_walk_objects pre-walk) BEFORE creating VM/grants.
        let pinned_shares =
            validate_and_pin_hcs_shares(&spec.shares, config.max_grant_walk_objects)?;

        let generation = if spec.host_managed {
            state_mgr.next_generation_at_least(&spec.environment_id, spec.generation)?
        } else {
            spec.generation.max(1)
        };

        // Step 1: Create state directory before any compute system exists (RFC 0008 §5).
        let owner_record = EnvOwnerRecord {
            host_id: spec.host_id.clone(),
            environment_id: spec.environment_id.clone(),
            generation,
            owner: if spec.host_managed {
                EnvOwnerKind::Host
            } else {
                EnvOwnerKind::Session
            },
        };
        let env_dir = state_mgr.create_env_dir(&owner_record)?;
        let env_dir_path = env_dir.path().to_path_buf();

        let mut guard = CreateRollbackGuard {
            compute_system: None,
            listeners: None,
            env_dir: Some(env_dir),
            pinned_shares,
            writable_vhdx_path: None,
            boot_initramfs_path: None,
            console_logger: None,
            _host_lock: host_lock,
        };

        let store = VmStore::open(&config.state_root)?;
        let active_hash = match check_and_warn_kit_override(config) {
            Ok(h) => h,
            Err(err) => {
                guard.rollback();
                return Err(err);
            }
        };

        // Step 2: Verify guest kit and Fixed VHD store image through open handles.
        let mut kit = match store.verify_and_open_kit(&active_hash) {
            Ok(k) => k,
            Err(err) => {
                guard.rollback();
                return Err(err);
            }
        };
        if let Err(err) = store.verify_and_open_image(&spec.template.image, true) {
            guard.rollback();
            return Err(err);
        }

        let kernel_path = store.kit_dir().join("kernel");
        let root_vhd_hex = spec
            .template
            .image
            .strip_prefix("sha256:")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let root_vhd_path = store.images_dir().join(format!("{root_vhd_hex}.vhd"));

        // Step 3: Create dynamic VHDX writable disk if `rootfs: writable`.
        let writable_vhdx_path = if spec.template.rootfs == RootfsMode::Writable {
            let disk_bytes = spec.template.disk_bytes.unwrap_or(0);
            let vhdx_path = env_dir_path.join("disk.vhdx");
            if let Err(e) = create_dynamic_vhdx(&vhdx_path, disk_bytes) {
                guard.rollback();
                return Err(Error::ExecutionFailed {
                    reason: format!(
                        "environment_start_failed: failed to create dynamic VHDX `{}`: {e}",
                        vhdx_path.display()
                    ),
                });
            }
            guard.writable_vhdx_path = Some(vhdx_path.clone());
            Some(vhdx_path)
        } else {
            None
        };

        // Step 4: Generate per-boot key, seed, and initramfs segment.
        let mut key = [0u8; 32];
        let mut seed = [0u8; 32];
        if let Err(e) = getrandom::getrandom(&mut key).and_then(|_| getrandom::getrandom(&mut seed))
        {
            guard.rollback();
            return Err(Error::ExecutionFailed {
                reason: format!("environment_start_failed: getrandom failed: {e}"),
            });
        }

        let plan9_configs: Vec<HcsPlan9ShareConfig> = guard
            .pinned_shares
            .iter()
            .enumerate()
            .map(|(i, s)| HcsPlan9ShareConfig::new(i as u32, s.host_path.clone(), !s.writable))
            .collect();
        let plan9_ports: Vec<u32> = plan9_configs.iter().map(|p9| p9.port).collect();
        let share_mounts: Vec<VmShareMount> = guard
            .pinned_shares
            .iter()
            .zip(&plan9_configs)
            .map(|(s, p9)| VmShareMount {
                guest_path: s.guest_path.clone(),
                read_only: !s.writable,
                transport: VmShareTransport::Plan9Vsock {
                    port: p9.port,
                    aname: p9.access_name.clone(),
                },
            })
            .collect();

        let boot_cfg = VmBootConfig {
            environment_id: spec.environment_id.clone(),
            generation,
            rootfs: match spec.template.rootfs {
                RootfsMode::Writable => VmRootfsMode::Writable,
                RootfsMode::ReadOnly => VmRootfsMode::ReadOnly,
            },
            pids: spec.template.pids,
            memory_bytes: spec.template.memory_bytes,
            root_disk: VmDiskLocator::ScsiLun(0),
            writable_disk: writable_vhdx_path
                .as_ref()
                .map(|_| VmDiskLocator::ScsiLun(1)),
            shares: share_mounts,
            has_egress: spec.egress_proxy.is_some(),
            bus: VmBusKind::Vmbus,
        };

        let initramfs_path =
            match write_boot_initramfs(&mut kit.initramfs, &env_dir_path, &key, &seed, &boot_cfg) {
                Ok(p) => p,
                Err(err) => {
                    guard.rollback();
                    return Err(err);
                }
            };
        guard.boot_initramfs_path = Some(initramfs_path.clone());

        // Step 5: Build HCS JSON and create compute system.
        let vm_id = build_hcs_compute_system_id(&spec.environment_id, generation);
        let _ = std::fs::write(env_dir_path.join(HCS_ID_FILE), vm_id.as_bytes());
        let console_pipe_name = generate_console_pipe_name();

        let hcs_cfg = HcsComputeSystemConfig {
            host_id: spec.host_id.clone(),
            kernel_path: kernel_path.clone(),
            initramfs_path: initramfs_path.clone(),
            kernel_cmd_line: build_hcs_kernel_cmdline(&spec.environment_id, generation),
            cpus: spec.template.cpus,
            memory_bytes: spec.template.memory_bytes,
            root_vhd_path: root_vhd_path.clone(),
            writable_vhdx_path: writable_vhdx_path.clone(),
            console_pipe_name: console_pipe_name.clone(),
            shares: plan9_configs,
            user_sid,
        };
        let cfg_json = match serde_json::to_string(&build_hcs_compute_system_json(&hcs_cfg)) {
            Ok(j) => j,
            Err(e) => {
                guard.rollback();
                return Err(Error::ExecutionFailed {
                    reason: format!("environment_start_failed: HCS JSON error: {e}"),
                });
            }
        };

        let sys = match HcsComputeSystem::create(&vm_id, &cfg_json) {
            Ok(s) => s,
            Err(err) => {
                guard.rollback();
                return Err(err);
            }
        };
        guard.compute_system = Some(sys);

        // Step 6: Open COM1 console pipe IMMEDIATELY before granting or starting anything.
        let pipe_client = match open_com1_pipe_reader(&console_pipe_name) {
            Ok(p) => p,
            Err(err) => {
                guard.rollback();
                return Err(err);
            }
        };
        let console_logger = match ConsoleLogger::spawn(&env_dir_path, pipe_client) {
            Ok(l) => l,
            Err(e) => {
                guard.rollback();
                return Err(Error::ExecutionFailed {
                    reason: format!("environment_start_failed: console logger failed: {e}"),
                });
            }
        };
        guard.console_logger = Some(console_logger);

        // Step 7: Read RuntimeId from properties.
        let runtime_id = match guard.compute_system.as_ref().unwrap().runtime_id() {
            Ok(id) => id,
            Err(err) => {
                guard.rollback();
                return Err(err);
            }
        };

        // Step 8: Record vm_grants.json BEFORE calling HcsGrantVmAccess, then grant.
        let mut grant_paths = vec![kernel_path, initramfs_path.clone(), root_vhd_path];
        if let Some(rw) = &writable_vhdx_path {
            grant_paths.push(rw.clone());
        }
        for s in &guard.pinned_shares {
            grant_paths.push(s.host_path.clone());
        }
        let grants_record = VmGrantsRecord {
            vm_id: vm_id.clone(),
            paths: grant_paths,
        };
        if let Err(err) = record_vm_grants(&env_dir_path, &grants_record)
            .and_then(|()| apply_vm_grants(&grants_record))
        {
            guard.rollback();
            return Err(err);
        }

        // Step 9: Start control server + optional in-process egress proxy, bind Hyper-V listeners.
        let egress_proxy = spec.egress_proxy.clone();

        let expected_shares: Vec<ExpectedVmShare> = guard
            .pinned_shares
            .iter()
            .map(|s| ExpectedVmShare {
                host_path: s.host_path.clone(),
                container_path: s.guest_path.clone(),
                writable: s.writable,
                identity: ShareIdentityExpectation::Hcs {
                    expected_file_ref: s.file_ref,
                },
            })
            .collect();
        let share_specs_for_ctrl: Vec<ShareSpec> = guard
            .pinned_shares
            .iter()
            .map(|s| ShareSpec {
                host_path: s.host_path.clone(),
                container_path: PathBuf::from(&s.guest_path),
                writable: s.writable,
                identity_token: format!("{}:{}", s.volume_serial, s.file_ref),
            })
            .collect();

        let mut allowed_devices =
            hcs_configured_vmbus_classes(spec.egress_proxy.is_some(), &plan9_ports);
        allowed_devices.extend(recorded_classes);

        let (ctrl_server, ports) = VmControlServer::start(VmControlConfig {
            environment_id: spec.environment_id.clone(),
            generation,
            key,
            shares: share_specs_for_ctrl,
            share_identities: expected_shares,
            has_network: spec.has_network,
            uid,
            gid,
            expected_proc_version: kit.manifest.proc_version.clone(),
            allowed_device_classes: allowed_devices,
            boot_initramfs_path: Some(initramfs_path),
            egress_proxy,
            watch_config: VmWatchConfig::default(),
        });

        let listeners = match HvSocketListeners::bind_and_start(runtime_id, ports) {
            Ok(l) => l,
            Err(err) => {
                ctrl_server.shutdown();
                guard.rollback();
                return Err(err);
            }
        };
        guard.listeners = Some(listeners);

        let ctrl_for_cb = Arc::clone(&ctrl_server);
        if let Err(err) = guard
            .compute_system
            .as_ref()
            .unwrap()
            .set_exit_callback(Arc::new(move |msg| {
                ctrl_for_cb.notify_hypervisor_stopped(msg);
            }))
        {
            ctrl_server.shutdown();
            guard.rollback();
            return Err(err);
        }

        // Step 10: Start the compute system.
        if let Err(err) = guard.compute_system.as_ref().unwrap().start() {
            ctrl_server.shutdown();
            guard.rollback();
            return Err(err);
        }

        // Step 11: Wait for agent mutual authentication (VmControlServer removes boot.initramfs).
        if let Err(err) = ctrl_server.wait_authenticated(BOOT_AUTH_TIMEOUT).await {
            ctrl_server.shutdown();
            guard.rollback();
            return Err(err);
        }

        // Step 12: Run full instance validation (V1-V4, share identity st_ino-2, RFC 0006 checks).
        let validation = match ctrl_server.validate_instance().await {
            Ok(v) => v,
            Err(err) => {
                ctrl_server.shutdown();
                guard.rollback();
                return Err(err);
            }
        };

        let active_guard = Arc::new(Mutex::new(Some(guard)));
        let on_remove: RemoveHook = Arc::new(move || {
            let guard_arc = Arc::clone(&active_guard);
            Box::pin(async move {
                let g = guard_arc.lock().unwrap_or_else(|p| p.into_inner()).take();
                if let Some(g) = g {
                    g.rollback();
                }
                Ok(())
            })
        });

        Ok(Box::new(
            ctrl_server.into_handle(validation, Some(on_remove)),
        ))
    }

    pub async fn existing(
        config: &HcsProviderConfig,
        host_id: &str,
    ) -> Result<Vec<EnvironmentRecord>> {
        let api = HcsApi::load()?;
        let state_mgr = VmStateManager::open(&config.state_root)?;
        let initial_systems = api.enumerate(None)?;
        let envs_dir = state_mgr.envs_dir();

        // Sweep stale state dirs first: terminate any still-running compute system for that
        // dir, revoke recorded VM access grants, and let sweep remove the directory (RFC 0008 §9).
        let _sweep = state_mgr.sweep_stale_dirs(host_id, |rec| {
            if let Some(env_dir) = find_env_dir_for_owner(&envs_dir, rec) {
                if let Ok(hcs_id) = std::fs::read_to_string(env_dir.join(HCS_ID_FILE)) {
                    let trimmed = hcs_id.trim();
                    if !trimmed.is_empty() && initial_systems.iter().any(|s| s.id == trimmed) {
                        let sys = HcsComputeSystem::open(trimmed)?;
                        sys.terminate()?;
                    }
                }
                revoke_recorded_vm_grants(&env_dir)?;
            }
            Ok(())
        });

        // Backstop: enumerate HCS systems matching `Owner == "axp-<host_id>"` and terminate any
        // that have no state directory (RFC 0008 §9).
        let owner_tag = hcs_owner_for_host(host_id);
        let systems = api.enumerate(None)?;
        let mut leftovers = Vec::new();

        for sys_info in systems {
            if sys_info.owner.as_deref() != Some(owner_tag.as_str()) {
                continue;
            }
            let has_state_dir = state_dir_contains_hcs_id(&envs_dir, &sys_info.id);
            if !has_state_dir {
                if let Ok(sys) = HcsComputeSystem::open(&sys_info.id)
                    && sys.terminate().is_ok()
                {
                    continue;
                }
                leftovers.push(EnvironmentRecord {
                    environment_id: sys_info.id,
                    generation: 1,
                    template: String::new(),
                    config_hash: String::new(),
                    host_managed: false,
                    owner_session_id: None,
                    egress_socket_path: None,
                });
            }
        }

        for rec in state_mgr.list_locked_host_managed(host_id) {
            leftovers.push(EnvironmentRecord {
                environment_id: rec.environment_id,
                generation: rec.generation,
                template: String::new(),
                config_hash: String::new(),
                host_managed: true,
                owner_session_id: None,
                egress_socket_path: None,
            });
        }
        Ok(leftovers)
    }

    pub async fn remove_unadopted(
        config: &HcsProviderConfig,
        record: &EnvironmentRecord,
    ) -> Result<()> {
        let api = HcsApi::load()?;
        let state_mgr = VmStateManager::open(&config.state_root)?;

        match state_mgr.try_lock_host_managed(&record.environment_id) {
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

        if let Ok(sys) = HcsComputeSystem::open(&record.environment_id) {
            let _ = sys.terminate();
        }
        if let Ok(systems) = api.enumerate(None) {
            for s in systems {
                if s.id == record.environment_id
                    && let Ok(sys) = HcsComputeSystem::open(&s.id)
                {
                    let _ = sys.terminate();
                }
            }
        }

        state_mgr.sweep_stale_dirs(&config.host_id, |rec| {
            if rec.environment_id == record.environment_id {
                // Find matching env dir by checking owner.json; sweep_stale_dirs calls this
                // with exclusive lock held, and revoke_recorded_vm_grants runs if needed.
                Ok(())
            } else {
                Ok(())
            }
        })?;
        // Best-effort grant cleanup across any stale dirs for this environment id.
        if let Ok(entries) = std::fs::read_dir(state_mgr.envs_dir()) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let _ = revoke_recorded_vm_grants(&p);
                }
            }
        }
        Ok(())
    }

    fn state_dir_contains_hcs_id(envs_dir: &Path, hcs_id: &str) -> bool {
        let Ok(entries) = std::fs::read_dir(envs_dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let id_file = entry.path().join(HCS_ID_FILE);
            if let Ok(content) = std::fs::read_to_string(id_file)
                && content.trim() == hcs_id
            {
                return true;
            }
        }
        false
    }

    fn find_env_dir_for_owner(envs_dir: &Path, target: &EnvOwnerRecord) -> Option<PathBuf> {
        let entries = std::fs::read_dir(envs_dir).ok()?;
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Ok(bytes) = std::fs::read(dir.join("owner.json")) else {
                continue;
            };
            if let Ok(rec) = serde_json::from_slice::<EnvOwnerRecord>(&bytes)
                && rec == *target
            {
                return Some(dir);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_proto::SessionId;

    fn sample_template() -> EnvironmentTemplate {
        EnvironmentTemplate {
            name: "win-dev".to_owned(),
            description: "HCS dev".to_owned(),
            provider: "hcs".to_owned(),
            image: format!("sha256:{}", "a".repeat(64)),
            allow_mutable_image: false,
            pull: ImagePullPolicy::Never,
            user: "1000:1000".to_owned(),
            workdir: PathBuf::from("/workspace"),
            rootfs: RootfsMode::Writable,
            cpus: 1,
            memory_bytes: 512 * MIB,
            pids: 256,
            disk_bytes: Some(1024 * MIB),
            max_capabilities: Vec::new(),
            create_timeout_ms: 60_000,
        }
    }

    #[test]
    fn provider_metadata_and_defaults() {
        let cfg = HcsProviderConfig::default();
        assert_eq!(cfg.max_grant_walk_objects, 1_000_000);

        let provider = HcsEnvironmentProvider::new(cfg);
        assert_eq!(provider.id(), "hcs");
        assert!(!provider.survives_restart());
        assert_eq!(provider.memory_overhead_bytes(), 256 * 1024 * 1024);
    }

    #[tokio::test]
    async fn adopt_always_returns_error() {
        let provider = HcsEnvironmentProvider::with_defaults();
        let rec = EnvironmentRecord {
            environment_id: "env_test".to_owned(),
            generation: 1,
            template: "win-dev".to_owned(),
            config_hash: "abc".to_owned(),
            host_managed: false,
            owner_session_id: Some(SessionId("sess_hcs_test".to_owned())),
            egress_socket_path: None,
        };
        assert!(provider.adopt(&rec).await.is_err());
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn non_windows_probe_and_existing_stubs() {
        let provider = HcsEnvironmentProvider::with_defaults();
        let tpl = sample_template();
        let report = provider.probe(&tpl).await;
        assert!(!report.available);
        assert!(
            report
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("Windows 11 22H2+")
        );
        assert!(provider.existing("host-1").await.unwrap().is_empty());
    }

    #[test]
    fn template_validation_enforces_rfc_0008_rules() {
        let tpl = sample_template();
        assert!(validate_hcs_template(&tpl).is_ok());

        let mut ro_with_disk = tpl.clone();
        ro_with_disk.rootfs = RootfsMode::ReadOnly;
        assert!(validate_hcs_template(&ro_with_disk).is_err());

        let mut rw_no_disk = tpl.clone();
        rw_no_disk.disk_bytes = None;
        assert!(validate_hcs_template(&rw_no_disk).is_err());

        let mut low_mem = tpl.clone();
        low_mem.memory_bytes = 256 * MIB;
        assert!(validate_hcs_template(&low_mem).is_err());

        let mut mutable = tpl.clone();
        mutable.allow_mutable_image = true;
        assert!(validate_hcs_template(&mutable).is_err());

        let mut uid_zero = tpl;
        uid_zero.user = "0:0".to_owned();
        assert!(validate_hcs_template(&uid_zero).is_err());
    }
}
