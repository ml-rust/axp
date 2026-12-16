//! Protocol version and supported feature identifiers for the AXP wire format.

/// The current AXP protocol version string.
pub const PROTOCOL_VERSION: &str = "1.0.0";

/// The AXP v0.1 protocol version string.
pub const PROTOCOL_VERSION_0_1: &str = "0.1.0";

/// The AXP v0.2 protocol version string.
pub const PROTOCOL_VERSION_0_2: &str = "0.2.0";

/// The AXP v1.0 protocol version string.
pub const PROTOCOL_VERSION_1_0: &str = "1.0.0";

/// Highest v1.x minor protocol version supported by this crate.
pub const MAX_V1_MINOR: u32 = 0;

/// Maximum safe integer representable without precision loss in JSON/IEEE-754 (`2^53 - 1`).
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

/// All AXP protocol versions supported by this crate.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["0.2.0", "1.0.0"];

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

/// Code-execution profile identifier (preview).
pub const PROFILE_CODE: &str = "axp.code";

/// Stable v1.0 profile identifiers.
pub const STABLE_PROFILES: &[&str] = &[
    PROFILE_CORE,
    PROFILE_EXECUTION,
    PROFILE_STATE,
    PROFILE_ARTIFACT,
];

/// Preview profile identifiers.
pub const PREVIEW_PROFILES: &[&str] = &[
    PROFILE_CODE,
    PROFILE_CHANNEL,
    PROFILE_TERMINAL,
    PROFILE_LEASE,
    PROFILE_ENVIRONMENT,
];

/// Returns `true` if `profile` is a stable AXP profile.
pub fn is_stable_profile(profile: &str) -> bool {
    STABLE_PROFILES.contains(&profile)
}

/// Returns `true` if `profile` is a preview AXP profile.
pub fn is_preview_profile(profile: &str) -> bool {
    PREVIEW_PROFILES.contains(&profile)
}

/// Returns `true` if `profile` is a vendor extension profile (`x-*`).
pub fn is_vendor_profile(profile: &str) -> bool {
    profile.starts_with("x-")
}

/// Parses a strict `1.<minor>.0` version string with ASCII digits and no leading zeros.
pub fn parse_v1_minor(version: &str) -> Option<u32> {
    let rest = version.strip_prefix("1.")?;
    let minor_str = rest.strip_suffix(".0")?;
    if minor_str.is_empty() || !minor_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if minor_str.len() > 1 && minor_str.starts_with('0') {
        return None;
    }
    minor_str.parse::<u32>().ok()
}

/// Returns `true` if `version` is a valid `1.<minor>.0` protocol version.
pub fn is_v1_version(version: &str) -> bool {
    parse_v1_minor(version).is_some()
}

/// Validates a `min_protocol_version` configuration value.
///
/// Accepts `"0.2.0"` or a valid `1.<m>.0` with `m <= max_v1_minor`. Rejects `"0.1.0"` and
/// any other version string.
pub fn validate_min_protocol_version(version: &str, max_v1_minor: u32) -> bool {
    if version == PROTOCOL_VERSION_0_2 {
        return true;
    }
    matches!(parse_v1_minor(version), Some(m) if m <= max_v1_minor)
}

/// Returns the supported protocol versions in ascending order for a given `min_version`
/// and `max_v1_minor`.
pub fn supported_versions_for_min(min_version: &str, max_v1_minor: u32) -> Vec<String> {
    let mut versions = Vec::new();
    let start_minor = if min_version == PROTOCOL_VERSION_0_2 {
        versions.push(PROTOCOL_VERSION_0_2.to_owned());
        0
    } else if let Some(m) = parse_v1_minor(min_version) {
        m
    } else {
        return versions;
    };
    for m in start_minor..=max_v1_minor {
        versions.push(format!("1.{m}.0"));
    }
    versions
}

/// Negotiates a protocol version per RFC 0010 §1.
///
/// - `"0.1.0"` is always rejected (`None`).
/// - `"0.2.0"` is accepted iff `min_version == "0.2.0"`.
/// - `"1.<m>.0"` negotiates to `1.<min(m, max_v1_minor)>.0` iff `min(m, max_v1_minor) >= min_v1_minor`
///   (where `min_v1_minor` is `0` when `min_version == "0.2.0"`).
pub fn negotiate_protocol_version(
    requested: &str,
    min_version: &str,
    max_v1_minor: u32,
) -> Option<String> {
    if requested == PROTOCOL_VERSION_0_1 {
        return None;
    }
    if requested == PROTOCOL_VERSION_0_2 {
        return (min_version == PROTOCOL_VERSION_0_2).then(|| PROTOCOL_VERSION_0_2.to_owned());
    }
    let req_minor = parse_v1_minor(requested)?;
    let min_v1_minor = if min_version == PROTOCOL_VERSION_0_2 {
        0
    } else {
        parse_v1_minor(min_version)?
    };
    let negotiated = req_minor.min(max_v1_minor);
    if negotiated >= min_v1_minor {
        Some(format!("1.{negotiated}.0"))
    } else {
        None
    }
}

/// Returns the negotiated profile version for `profile` under `protocol_version`.
pub fn profile_version_for_protocol(profile: &str, protocol_version: &str) -> Option<String> {
    if let Some(m) = parse_v1_minor(protocol_version) {
        if is_stable_profile(profile) {
            return Some(format!("1.{m}"));
        }
        if is_preview_profile(profile) {
            return Some("0.1".to_owned());
        }
        return None;
    }
    if protocol_version == PROTOCOL_VERSION_0_2 {
        if is_stable_profile(profile) {
            return Some("0.2".to_owned());
        }
        if is_preview_profile(profile) && profile != PROFILE_CODE {
            return Some("0.1".to_owned());
        }
        return None;
    }
    None
}

/// Returns `true` if any requested profile version matches `1.<minor>` with ASCII digits
/// and no leading zeros.
pub fn matches_stable_profile_request(requested_versions: &[String]) -> bool {
    requested_versions.iter().any(|v| {
        let Some(minor_str) = v.strip_prefix("1.") else {
            return false;
        };
        if minor_str.is_empty() || !minor_str.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        !(minor_str.len() > 1 && minor_str.starts_with('0'))
    })
}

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
    fn protocol_version_is_v1_0_0() {
        assert_eq!(PROTOCOL_VERSION, "1.0.0");
        assert_eq!(PROTOCOL_VERSION_0_1, "0.1.0");
        assert_eq!(PROTOCOL_VERSION_0_2, "0.2.0");
        assert_eq!(PROTOCOL_VERSION_1_0, "1.0.0");
        assert_eq!(SUPPORTED_PROTOCOL_VERSIONS, &["0.2.0", "1.0.0"]);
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

    #[test]
    fn profile_classification_helpers() {
        for p in STABLE_PROFILES {
            assert!(is_stable_profile(p));
            assert!(!is_preview_profile(p));
            assert!(!is_vendor_profile(p));
        }
        for p in PREVIEW_PROFILES {
            assert!(is_preview_profile(p));
            assert!(!is_stable_profile(p));
            assert!(!is_vendor_profile(p));
        }
        assert!(is_vendor_profile("x-acme.custom"));
        assert!(!is_vendor_profile("axp.core"));
    }

    #[test]
    fn parse_v1_minor_strictness() {
        assert_eq!(parse_v1_minor("1.0.0"), Some(0));
        assert_eq!(parse_v1_minor("1.2.0"), Some(2));
        assert_eq!(parse_v1_minor("1.12.0"), Some(12));
        assert_eq!(parse_v1_minor("1.01.0"), None);
        assert_eq!(parse_v1_minor("1.0.1"), None);
        assert_eq!(parse_v1_minor("1..0"), None);
        assert_eq!(parse_v1_minor("1.+1.0"), None);
        assert_eq!(parse_v1_minor("0.2.0"), None);
        assert_eq!(parse_v1_minor("2.0.0"), None);
        assert!(is_v1_version("1.0.0"));
        assert!(!is_v1_version("0.2.0"));
    }

    #[test]
    fn validate_and_supported_versions() {
        assert!(validate_min_protocol_version("0.2.0", 0));
        assert!(validate_min_protocol_version("1.0.0", 0));
        assert!(!validate_min_protocol_version("0.1.0", 0));
        assert!(!validate_min_protocol_version("1.1.0", 0));
        assert!(validate_min_protocol_version("1.1.0", 1));

        assert_eq!(
            supported_versions_for_min("0.2.0", 0),
            vec!["0.2.0", "1.0.0"]
        );
        assert_eq!(supported_versions_for_min("1.0.0", 0), vec!["1.0.0"]);
        assert_eq!(
            supported_versions_for_min("0.2.0", 2),
            vec!["0.2.0", "1.0.0", "1.1.0", "1.2.0"]
        );
    }

    #[test]
    fn negotiate_protocol_version_rfc_0010() {
        assert_eq!(negotiate_protocol_version("0.1.0", "0.2.0", 0), None);
        assert_eq!(
            negotiate_protocol_version("0.2.0", "0.2.0", 0),
            Some("0.2.0".into())
        );
        assert_eq!(negotiate_protocol_version("0.2.0", "1.0.0", 0), None);
        assert_eq!(
            negotiate_protocol_version("1.0.0", "0.2.0", 0),
            Some("1.0.0".into())
        );
        assert_eq!(
            negotiate_protocol_version("1.5.0", "1.0.0", 2),
            Some("1.2.0".into())
        );
        assert_eq!(negotiate_protocol_version("1.0.0", "1.1.0", 2), None);
    }

    #[test]
    fn profile_version_for_protocol_maps_correctly() {
        assert_eq!(
            profile_version_for_protocol(PROFILE_CORE, "1.0.0"),
            Some("1.0".into())
        );
        assert_eq!(
            profile_version_for_protocol(PROFILE_CODE, "1.0.0"),
            Some("0.1".into())
        );
        assert_eq!(
            profile_version_for_protocol(PROFILE_CORE, "0.2.0"),
            Some("0.2".into())
        );
        assert_eq!(
            profile_version_for_protocol(PROFILE_CHANNEL, "0.2.0"),
            Some("0.1".into())
        );
        assert_eq!(profile_version_for_protocol(PROFILE_CODE, "0.2.0"), None);
        assert_eq!(profile_version_for_protocol("x-custom", "1.0.0"), None);
    }

    #[test]
    fn matches_stable_profile_request_checks_1_x() {
        assert!(matches_stable_profile_request(&["1.0".into()]));
        assert!(matches_stable_profile_request(&[
            "0.2".into(),
            "1.2".into()
        ]));
        assert!(!matches_stable_profile_request(&["0.2".into()]));
        assert!(!matches_stable_profile_request(&["1.01".into()]));
        assert!(!matches_stable_profile_request(&["1.0.0".into()]));
    }
}
