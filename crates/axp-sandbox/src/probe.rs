//! Sandbox capability detection across host platforms.
//!
//! Pure-query probes (no `unsafe`) that inspect which [`EnforcementTier`]
//! implementations are available on the running host so callers can fail
//! loudly up front instead of silently downgrading.

use crate::EnforcementTier;

/// Host capability summary for each [`EnforcementTier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilities {
    /// Host operating system identifier (`std::env::consts::OS`).
    pub platform: &'static str,
    /// Whether `EnforcementTier::KernelLsm` is supported (Linux Landlock + seccomp).
    pub kernel_lsm: bool,
    /// Whether `EnforcementTier::Container` is supported.
    pub container: bool,
    /// Whether `EnforcementTier::ProcessToken` is supported (macOS Seatbelt).
    pub process_token: bool,
    /// Whether `EnforcementTier::DevNone` is supported (always `true`).
    pub dev_none: bool,
    /// Human-readable summary of host sandbox availability.
    pub details: &'static str,
}

impl SandboxCapabilities {
    /// Returns `true` if `tier` is supported by this host's sandbox backends.
    pub fn supports(&self, tier: EnforcementTier) -> bool {
        match tier {
            EnforcementTier::KernelLsm => self.kernel_lsm,
            EnforcementTier::Container => self.container,
            EnforcementTier::ProcessToken => self.process_token,
            EnforcementTier::DevNone => self.dev_none,
        }
    }
}

/// Probe which sandbox enforcement tiers are available on the current host.
pub fn probe_capabilities() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        let kernel_lsm = landlock_available();
        let details = if kernel_lsm {
            "Linux Landlock ABI V1+ and seccomp-bpf available for kernel-lsm; container and process-token are unsupported"
        } else {
            "Linux Landlock ABI V1 unavailable; kernel-lsm, container, and process-token are unsupported"
        };
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm,
            container: false,
            process_token: false,
            dev_none: true,
            details,
        }
    }
    #[cfg(target_os = "macos")]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token: true,
            dev_none: true,
            details: "macOS Seatbelt (sandbox_init) available for process-token; kernel-lsm and container are unsupported",
        }
    }
    #[cfg(target_os = "windows")]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token: false,
            dev_none: true,
            details: "Windows process-token is fail-closed until AppContainer + Job Object process-creation wrapper is wired; kernel-lsm and container are unsupported",
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            kernel_lsm: false,
            container: false,
            process_token: false,
            dev_none: true,
            details: "no enforced sandbox tiers available on this platform; only dev-none is supported",
        }
    }
}

/// Returns true if the running kernel supports the Landlock ABI floor AXP
/// requires for `KernelLsm` enforcement. Always false on non-Linux.
#[cfg(target_os = "linux")]
pub fn landlock_available() -> bool {
    static LANDLOCK_AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LANDLOCK_AVAILABLE.get_or_init(|| {
        use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};

        // Probe by building a ruleset at the required ABI floor (V1) under
        // `HardRequirement`: on a kernel that lacks Landlock the `create` syscall
        // fails, so a successful `create()` is a clean "supported at the floor"
        // signal. We deliberately do NOT call `restrict_self()` — creating the
        // ruleset fd asks the kernel whether the floor is supported without confining
        // this process.
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))
            .and_then(|r| r.create())
            .is_ok()
    })
}

/// Returns true if the running kernel supports the Landlock ABI floor AXP
/// requires for `KernelLsm` enforcement. Always false on non-Linux.
#[cfg(not(target_os = "linux"))]
pub fn landlock_available() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_available_returns_a_bool_without_panicking() {
        // The value is environment-dependent: on non-Linux it must be false; on
        // Linux it depends on the kernel/config, so we only assert it returns.
        let supported = landlock_available();
        #[cfg(not(target_os = "linux"))]
        assert!(!supported);
        #[cfg(target_os = "linux")]
        let _ = supported;
    }

    #[test]
    fn probe_capabilities_supports_matches_fields_on_current_os() {
        let caps = probe_capabilities();
        assert_eq!(caps.platform, std::env::consts::OS);
        assert!(!caps.details.is_empty());
        assert!(caps.dev_none);
        assert_eq!(caps.supports(EnforcementTier::KernelLsm), caps.kernel_lsm);
        assert_eq!(caps.supports(EnforcementTier::Container), caps.container);
        assert_eq!(
            caps.supports(EnforcementTier::ProcessToken),
            caps.process_token
        );
        assert_eq!(caps.supports(EnforcementTier::DevNone), caps.dev_none);

        #[cfg(target_os = "linux")]
        {
            assert_eq!(caps.kernel_lsm, landlock_available());
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
        #[cfg(target_os = "macos")]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(caps.process_token);
        }
        #[cfg(target_os = "windows")]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            assert!(!caps.kernel_lsm);
            assert!(!caps.container);
            assert!(!caps.process_token);
        }
    }
}
