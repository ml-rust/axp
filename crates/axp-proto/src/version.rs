//! Protocol version and supported feature identifiers for the AXP wire format.

/// The current AXP protocol version string.
pub const PROTOCOL_VERSION: &str = "0.1.0";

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_is_v0_1_0() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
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
}
