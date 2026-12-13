//! Protocol version and supported feature identifiers for the AXP wire format.

/// The current AXP protocol version string.
pub const PROTOCOL_VERSION: &str = "0.2.0";

/// The AXP v0.1 protocol version string.
pub const PROTOCOL_VERSION_0_1: &str = "0.1.0";

/// All AXP protocol versions supported by this crate.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["0.1.0", "0.2.0"];

/// Supported v0.1 protocol feature identifiers advertised during `session.open`.
pub const SUPPORTED_FEATURES: &[&str] = &[
    "structured-frames",
    "artifacts",
    "approvals",
    "delegation",
    "state",
    "discovery",
    "state-subscribe",
    "wait-ms",
];

/// Core profile identifier (v0.2+).
pub const PROFILE_CORE: &str = "axp.core";

/// Execution profile identifier (v0.2+).
pub const PROFILE_EXECUTION: &str = "axp.execution";

/// State profile identifier (v0.2+).
pub const PROFILE_STATE: &str = "axp.state";

/// Artifact profile identifier (v0.2+).
pub const PROFILE_ARTIFACT: &str = "axp.artifact";

/// Channel profile identifier (v0.1+).
pub const PROFILE_CHANNEL: &str = "axp.channel";

/// Terminal profile identifier (v0.1+).
pub const PROFILE_TERMINAL: &str = "axp.terminal";

/// Control-lease profile identifier (v0.1+).
pub const PROFILE_LEASE: &str = "axp.lease";

/// Environment profile identifier (v0.1+).
pub const PROFILE_ENVIRONMENT: &str = "axp.environment";

/// Returns the negotiated profile version string for a known profile identifier.
pub fn profile_version(profile: &str) -> Option<&'static str> {
    match profile {
        PROFILE_CORE | PROFILE_EXECUTION | PROFILE_STATE | PROFILE_ARTIFACT => Some("0.2"),
        PROFILE_CHANNEL | PROFILE_TERMINAL | PROFILE_LEASE | PROFILE_ENVIRONMENT => Some("0.1"),
        _ => None,
    }
}

/// Supported v0.2 profile identifiers.
pub const SUPPORTED_PROFILES: &[&str] = &[
    PROFILE_CORE,
    PROFILE_EXECUTION,
    PROFILE_STATE,
    PROFILE_ARTIFACT,
    PROFILE_CHANNEL,
    PROFILE_TERMINAL,
    PROFILE_LEASE,
    PROFILE_ENVIRONMENT,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_is_v0_2_0() {
        assert_eq!(PROTOCOL_VERSION, "0.2.0");
        assert_eq!(PROTOCOL_VERSION_0_1, "0.1.0");
        assert_eq!(SUPPORTED_PROTOCOL_VERSIONS, &["0.1.0", "0.2.0"]);
    }

    #[test]
    fn supported_profiles_contains_v0_2_set() {
        assert_eq!(
            SUPPORTED_PROFILES,
            &[
                "axp.core",
                "axp.execution",
                "axp.state",
                "axp.artifact",
                "axp.channel",
                "axp.terminal",
                "axp.lease",
                "axp.environment",
            ]
        );
    }

    #[test]
    fn supported_features_contains_v0_1_set() {
        assert_eq!(
            SUPPORTED_FEATURES,
            &[
                "structured-frames",
                "artifacts",
                "approvals",
                "delegation",
                "state",
                "discovery",
                "state-subscribe",
                "wait-ms",
            ]
        );
    }

    #[test]
    fn profile_version_maps_known_profiles() {
        assert_eq!(profile_version(PROFILE_CORE), Some("0.2"));
        assert_eq!(profile_version(PROFILE_EXECUTION), Some("0.2"));
        assert_eq!(profile_version(PROFILE_STATE), Some("0.2"));
        assert_eq!(profile_version(PROFILE_ARTIFACT), Some("0.2"));
        assert_eq!(profile_version(PROFILE_CHANNEL), Some("0.1"));
        assert_eq!(profile_version(PROFILE_TERMINAL), Some("0.1"));
        assert_eq!(profile_version(PROFILE_LEASE), Some("0.1"));
        assert_eq!(profile_version(PROFILE_ENVIRONMENT), Some("0.1"));
        assert_eq!(profile_version("axp.unknown"), None);
    }
}
