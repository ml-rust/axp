//! VM instance validation (V1–V4, VM share identity, and RFC 0006 checks 2, 3, 6–10)
//! per RFC 0008 §§8, 10.

use std::path::PathBuf;

use axp_core::environment::{InstanceValidation, ShareVerification};
use axp_env_agent::protocol::{ObservedShare, ValidationReport};

/// Linux `ENETUNREACH` errno reported by the guest agent in check 3.
pub const LINUX_ENETUNREACH_ERRNO: i32 = 101;

/// Exact `/dev` entry allow-list inside a VM process tree (RFC 0008 §7).
pub const ALLOWED_VM_TREE_DEV_NODES: &[&str] = &[
    "null", "zero", "full", "random", "urandom", "tty", "pts", "ptmx", "fd", "stdin", "stdout",
    "stderr", "shm",
];

/// Expected host-side share identity for a VM mount (RFC 0008 §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareIdentityExpectation {
    /// `vz` (virtiofs): guest `st_ino` equals host `expected_ino`.
    Vz { expected_ino: u64 },
    /// `hcs` (Plan 9 over vsock): Linux 9p reports `st_ino = qid.path + 2`,
    /// so `guest_ino.checked_sub(2) == Some(expected_file_ref)`.
    Hcs { expected_file_ref: u64 },
}

/// Expected mounted share specification for VM validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedVmShare {
    pub host_path: PathBuf,
    pub container_path: String,
    pub writable: bool,
    pub identity: ShareIdentityExpectation,
}

/// Host expectations verified against an agent's [`ValidationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmValidationExpectations {
    /// Expected `/proc/version` string from `KitManifest::proc_version`.
    pub expected_proc_version: String,
    /// Allow-list of hypervisor bus devices (`V1`).
    pub allowed_device_classes: Vec<String>,
    /// Expected shares and platform-specific identity rules.
    pub shares: Vec<ExpectedVmShare>,
    /// Whether the environment has `net.connect` grants (`env.network_none` omitted when true).
    pub has_network: bool,
    /// Whether a writable share socket was prepared for RFC 0006 check 8.
    pub had_share_socket: bool,
    /// Expected Linux `ENETUNREACH` errno (101).
    pub expected_enetunreach_errno: i32,
}

impl VmValidationExpectations {
    /// Construct expectations using the standard Linux guest `ENETUNREACH` errno (`101`).
    pub fn new(
        expected_proc_version: impl Into<String>,
        allowed_device_classes: Vec<String>,
        shares: Vec<ExpectedVmShare>,
        has_network: bool,
        had_share_socket: bool,
    ) -> Self {
        Self {
            expected_proc_version: expected_proc_version.into(),
            allowed_device_classes,
            shares,
            has_network,
            had_share_socket,
            expected_enetunreach_errno: LINUX_ENETUNREACH_ERRNO,
        }
    }
}

/// Validate a VM guest [`ValidationReport`] against `expected` (RFC 0008 §§8, 10).
///
/// Checks:
/// - **V1**: reported bus devices are a subset of `expected.allowed_device_classes`.
/// - **V2**: `/proc/version` matches kit manifest `proc_version`, and `proc_modules_present == Some(false)`.
/// - **V3**: `agent_is_pid1 == Some(true)` (and `pid1_ok`).
/// - **V4**: `tree_dev_entries` is a subset of RFC 0008 §7 allowed nodes,
///   `tree_sys_empty == Some(true)`, and `tree_proc_cmdline_empty == Some(true)`.
/// - **Share identity**: `vz` (`ino == expected_ino`), `hcs` (`ino.checked_sub(2) == Some(expected_file_ref)`).
/// - **RFC 0006 checks 2, 3, 6–10**: share flags/submounts, `lo` + `ENETUNREACH`,
///   tree caps/no_new_privs/pid-ns/proc-masked, seccomp, Unix socket block, daemon kill, clean fds.
pub fn validate_vm_instance(
    report: &ValidationReport,
    expected: &VmValidationExpectations,
) -> std::result::Result<(), String> {
    validate_vm_instance_detailed(report, expected)
        .map(|_| ())
        .map_err(|(check, msg)| format!("{check}: {msg}"))
}

/// Run full VM instance validation and return `(InstanceValidation)` or `(check_name, reason)`.
pub fn validate_vm_instance_detailed(
    report: &ValidationReport,
    expected: &VmValidationExpectations,
) -> std::result::Result<InstanceValidation, (String, String)> {
    if let Some(failed) = &report.failed_check {
        return Err((
            failed.clone(),
            format!("agent reported failed validation check `{failed}`"),
        ));
    }

    // V1: device allow-list check.
    let devices = report.devices.as_ref().ok_or_else(|| {
        (
            "V1".to_owned(),
            "missing VM device list in validation report".to_owned(),
        )
    })?;
    for dev in devices {
        if !expected.allowed_device_classes.iter().any(|c| c == dev) {
            return Err((
                "V1".to_owned(),
                format!("unexpected VM device `{dev}` not in allowed classes"),
            ));
        }
    }

    // V2: kernel version and absent /proc/modules.
    let reported_ver = report.kernel_version.as_deref().map(str::trim);
    if reported_ver != Some(expected.expected_proc_version.trim()) {
        return Err((
            "V2".to_owned(),
            format!(
                "kernel /proc/version `{}` does not match kit manifest `{}`",
                reported_ver.unwrap_or("<missing>"),
                expected.expected_proc_version
            ),
        ));
    }
    if report.proc_modules_present != Some(false) {
        return Err((
            "V2".to_owned(),
            format!(
                "/proc/modules must be absent (got {:?})",
                report.proc_modules_present
            ),
        ));
    }

    // V3: agent is PID 1.
    if report.agent_is_pid1 != Some(true) || !report.pid1_ok {
        return Err((
            "V3".to_owned(),
            format!(
                "agent must be PID 1 (agent_is_pid1={:?}, pid1_ok={})",
                report.agent_is_pid1, report.pid1_ok
            ),
        ));
    }

    // V4: tree /dev allow-list, empty /sys, empty /proc/cmdline.
    let dev_entries = report.tree_dev_entries.as_ref().ok_or_else(|| {
        (
            "V4".to_owned(),
            "missing tree /dev entry list in validation report".to_owned(),
        )
    })?;
    for raw_entry in dev_entries {
        let entry = raw_entry.strip_prefix("/dev/").unwrap_or(raw_entry);
        if !ALLOWED_VM_TREE_DEV_NODES.contains(&entry) {
            return Err((
                "V4".to_owned(),
                format!("forbidden entry `{raw_entry}` in tree /dev"),
            ));
        }
    }
    if report.tree_sys_empty != Some(true) {
        return Err((
            "V4".to_owned(),
            format!(
                "tree /sys must be empty/unmounted (got {:?})",
                report.tree_sys_empty
            ),
        ));
    }
    if report.tree_proc_cmdline_empty != Some(true) {
        return Err((
            "V4".to_owned(),
            format!(
                "tree /proc/cmdline must be empty/masked (got {:?})",
                report.tree_proc_cmdline_empty
            ),
        ));
    }

    // Share identity + RFC 0006 Check 2 (flags, no unexpected submounts).
    let shares_verified = validate_vm_shares_observation(&expected.shares, &report.shares)?;

    // RFC 0006 Check 3: lo only, unreachable test address fails with ENETUNREACH.
    if !report.lo_only || report.connect_errno != Some(expected.expected_enetunreach_errno) {
        return Err((
            "network_none".to_owned(),
            format!(
                "network isolation check failed (lo_only={}, connect_errno={:?}, expected={})",
                report.lo_only, report.connect_errno, expected.expected_enetunreach_errno
            ),
        ));
    }

    // RFC 0006 Check 6: tree capabilities, no_new_privs, PID ns, masked /proc.
    if !report.tree_caps_zero
        || !report.tree_no_new_privs
        || !report.tree_pid_ns_isolated
        || !report.tree_proc_masked
    {
        return Err((
            "tree_isolation".to_owned(),
            "tree isolation check (caps/no_new_privs/pid_ns/proc_masked) failed".to_owned(),
        ));
    }

    // RFC 0006 Check 7: tree seccomp filter enforced.
    if !report.tree_seccomp_enforced {
        return Err((
            "tree_seccomp".to_owned(),
            "tree seccomp enforcement check failed".to_owned(),
        ));
    }

    // RFC 0006 Check 8: tree Unix socket blocked against host share socket.
    if expected.had_share_socket && !report.tree_unix_socket_blocked {
        return Err((
            "tree_unix_socket".to_owned(),
            "tree Unix socket containment check failed".to_owned(),
        ));
    }

    // RFC 0006 Check 9: killing tree init kills setsid daemon.
    if !report.tree_daemon_killed {
        return Err((
            "tree_daemon_kill".to_owned(),
            "tree daemon cleanup check failed".to_owned(),
        ));
    }

    // RFC 0006 Check 10: clean stdio-only file descriptors.
    if !report.tree_fds_clean {
        return Err((
            "tree_fds_clean".to_owned(),
            "tree clean descriptor check failed".to_owned(),
        ));
    }

    let mut guarantees = vec![
        "env.process_isolation".to_owned(),
        "env.host_fs_scope".to_owned(),
        "env.host_ipc_none".to_owned(),
        "env.kernel_isolation".to_owned(),
    ];
    if !expected.has_network {
        guarantees.push("env.network_none".to_owned());
    }

    let checks_run = vec![
        "V1".to_owned(),
        "V2".to_owned(),
        "V3".to_owned(),
        "V4".to_owned(),
        "share_identity".to_owned(),
        "share_flags".to_owned(),
        "network_none".to_owned(),
        "tree_isolation".to_owned(),
        "tree_seccomp".to_owned(),
        "tree_unix_socket".to_owned(),
        "tree_daemon_kill".to_owned(),
        "tree_fds_clean".to_owned(),
    ];

    Ok(InstanceValidation {
        guarantees,
        checks_run,
        shares_verified,
    })
}

/// Validate observed VM share mounts against `expected` (RFC 0008 §8 identity + RFC 0006 check 2).
pub fn validate_vm_shares_observation(
    expected: &[ExpectedVmShare],
    observed: &[ObservedShare],
) -> std::result::Result<Vec<ShareVerification>, (String, String)> {
    let mut verified = Vec::with_capacity(expected.len());
    for exp in expected {
        let Some(obs) = observed
            .iter()
            .find(|o| o.container_path == exp.container_path)
        else {
            return Err((
                "share_mount".to_owned(),
                format!("missing share observation for `{}`", exp.container_path),
            ));
        };

        if !obs.exists || !obs.mount_found {
            return Err((
                "share_mount".to_owned(),
                format!("share `{}` is missing or not mounted", exp.container_path),
            ));
        }

        let guest_ino = obs.ino.ok_or_else(|| {
            (
                "share_identity".to_owned(),
                format!("missing guest inode for share `{}`", exp.container_path),
            )
        })?;

        let identity_ok = match exp.identity {
            ShareIdentityExpectation::Vz { expected_ino } => guest_ino == expected_ino,
            ShareIdentityExpectation::Hcs { expected_file_ref } => {
                guest_ino.checked_sub(2) == Some(expected_file_ref)
            }
        };
        if !identity_ok {
            return Err((
                "share_identity".to_owned(),
                format!(
                    "share `{}` identity mismatch (guest_ino={guest_ino}, expected={:?})",
                    exp.container_path, exp.identity
                ),
            ));
        }

        if (!exp.writable && !obs.read_only) || !obs.nodev || !obs.nosuid {
            return Err((
                "share_flags".to_owned(),
                format!(
                    "share `{}` mount flags invalid (writable={}, ro={}, nodev={}, nosuid={})",
                    exp.container_path, exp.writable, obs.read_only, obs.nodev, obs.nosuid
                ),
            ));
        }
        if !obs.unexpected_submounts.is_empty() {
            return Err((
                "share_submount".to_owned(),
                format!(
                    "share `{}` has unexpected submounts: {:?}",
                    exp.container_path, obs.unexpected_submounts
                ),
            ));
        }

        verified.push(ShareVerification {
            host_path: exp.host_path.clone(),
            container_path: PathBuf::from(&exp.container_path),
            verified: true,
        });
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_report(shares: Vec<ObservedShare>) -> ValidationReport {
        ValidationReport {
            pid1_ok: true,
            pid_ns_inode: None,
            shares,
            lo_only: true,
            connect_errno: Some(LINUX_ENETUNREACH_ERRNO),
            marker_absent: true,
            tree_caps_zero: true,
            tree_no_new_privs: true,
            tree_pid_ns_isolated: true,
            tree_proc_masked: true,
            tree_seccomp_enforced: true,
            tree_unix_socket_blocked: true,
            tree_daemon_killed: true,
            tree_fds_clean: true,
            landlock_active: true,
            failed_check: None,
            devices: Some(vec!["virtio0".to_owned(), "virtio1".to_owned()]),
            kernel_version: Some("Linux version 7.1.0-axp".to_owned()),
            proc_modules_present: Some(false),
            agent_is_pid1: Some(true),
            tree_dev_entries: Some(
                ALLOWED_VM_TREE_DEV_NODES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            tree_sys_empty: Some(true),
            tree_proc_cmdline_empty: Some(true),
        }
    }

    fn obs_share(path: &str, ino: u64, read_only: bool) -> ObservedShare {
        ObservedShare {
            container_path: path.to_owned(),
            exists: true,
            dev: Some(10),
            ino: Some(ino),
            identity_token: Some(format!("10:{ino}")),
            read_only,
            nodev: true,
            nosuid: true,
            unexpected_submounts: Vec::new(),
            mount_found: true,
        }
    }

    #[test]
    fn valid_vz_and_hcs_reports_pass_and_grant_kernel_isolation() {
        let exp_vz = VmValidationExpectations::new(
            "Linux version 7.1.0-axp",
            vec![
                "virtio0".to_owned(),
                "virtio1".to_owned(),
                "virtio2".to_owned(),
            ],
            vec![ExpectedVmShare {
                host_path: PathBuf::from("/tmp/work"),
                container_path: "/workspace".to_owned(),
                writable: false,
                identity: ShareIdentityExpectation::Vz { expected_ino: 42 },
            }],
            false,
            true,
        );
        let rep_vz = valid_report(vec![obs_share("/workspace", 42, true)]);
        let iv = validate_vm_instance_detailed(&rep_vz, &exp_vz).unwrap();
        assert!(iv.guarantees.contains(&"env.kernel_isolation".to_owned()));
        assert!(iv.guarantees.contains(&"env.network_none".to_owned()));

        let exp_hcs = VmValidationExpectations::new(
            "Linux version 7.1.0-axp",
            vec!["virtio0".to_owned(), "virtio1".to_owned()],
            vec![ExpectedVmShare {
                host_path: PathBuf::from(r"C:\work"),
                container_path: "/c/work".to_owned(),
                writable: true,
                identity: ShareIdentityExpectation::Hcs {
                    expected_file_ref: 1000,
                },
            }],
            true,
            false,
        );
        // Linux 9p reports st_ino = qid.path + 2
        let rep_hcs = valid_report(vec![obs_share("/c/work", 1002, false)]);
        let iv_hcs = validate_vm_instance_detailed(&rep_hcs, &exp_hcs).unwrap();
        assert!(!iv_hcs.guarantees.contains(&"env.network_none".to_owned()));
    }

    #[test]
    fn rejects_v1_v2_v3_v4_share_identity_and_rfc0006_failures() {
        let base_exp = VmValidationExpectations::new(
            "Linux version 7.1.0-axp",
            vec!["virtio0".to_owned(), "virtio1".to_owned()],
            vec![ExpectedVmShare {
                host_path: PathBuf::from("/tmp/work"),
                container_path: "/workspace".to_owned(),
                writable: false,
                identity: ShareIdentityExpectation::Hcs {
                    expected_file_ref: 500,
                },
            }],
            false,
            true,
        );

        // V1: unexpected device
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.devices.as_mut().unwrap().push("virtio-net0".to_owned());
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V1:")
        );

        // V2: wrong kernel version & /proc/modules present
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.kernel_version = Some("Linux version 6.1.0".to_owned());
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V2:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.proc_modules_present = Some(true);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V2:")
        );

        // V3: agent not PID 1
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.agent_is_pid1 = Some(false);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V3:")
        );

        // V4: extra /dev node, non-empty /sys, non-empty /proc/cmdline
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_dev_entries
            .as_mut()
            .unwrap()
            .push("vsock".to_owned());
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V4:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_sys_empty = Some(false);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V4:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_proc_cmdline_empty = Some(false);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("V4:")
        );

        // Share identity mismatch (501 - 2 = 499 != 500)
        let r = valid_report(vec![obs_share("/workspace", 501, true)]);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("share_identity:")
        );

        // Check 2: read-only share mounted writable or submount present
        let r = valid_report(vec![obs_share("/workspace", 502, false)]);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("share_flags:")
        );

        let mut s_sub = obs_share("/workspace", 502, true);
        s_sub.unexpected_submounts.push("/workspace/mnt".to_owned());
        let r = valid_report(vec![s_sub]);
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("share_submount:")
        );

        // Check 3: network_none
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.lo_only = false;
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("network_none:")
        );

        // Checks 6-10
        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_seccomp_enforced = false;
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("tree_seccomp:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_unix_socket_blocked = false;
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("tree_unix_socket:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_daemon_killed = false;
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("tree_daemon_kill:")
        );

        let mut r = valid_report(vec![obs_share("/workspace", 502, true)]);
        r.tree_fds_clean = false;
        assert!(
            validate_vm_instance(&r, &base_exp)
                .unwrap_err()
                .starts_with("tree_fds_clean:")
        );
    }
}
