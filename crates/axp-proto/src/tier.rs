//! Sandbox enforcement tier.
use serde::{Deserialize, Deserializer, Serialize};

/// The sandbox enforcement guarantee a session runs under.
///
/// A session declares its tier so a client KNOWS the guarantee it is getting and can
/// refuse to run sensitive work under a weaker tier; the host cannot silently downgrade it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementTier {
    /// Kernel-enforced isolation via an LSM (Linux Landlock/seccomp).
    KernelLsm,
    /// Container/namespace isolation.
    Container,
    /// OS process-token / restricted-token isolation (macOS Seatbelt, Windows AppContainer).
    ProcessToken,
    /// No enforcement — development only.
    DevNone,
    /// Unrecognized enforcement tier from a newer protocol version.
    #[serde(other)]
    Unknown,
}

impl EnforcementTier {
    /// The name of the tier on the wire. An unknown tier of a newer server gives `unknown`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelLsm => "kernel-lsm",
            Self::Container => "container",
            Self::ProcessToken => "process-token",
            Self::DevNone => "dev-none",
            Self::Unknown => "unknown",
        }
    }
}

/// The tiers a request can name. It has no catch-all, so serde refuses an unknown
/// value with the message that lists every accepted one.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RequestTier {
    KernelLsm,
    Container,
    ProcessToken,
    DevNone,
}

impl From<RequestTier> for EnforcementTier {
    fn from(tier: RequestTier) -> Self {
        match tier {
            RequestTier::KernelLsm => Self::KernelLsm,
            RequestTier::Container => Self::Container,
            RequestTier::ProcessToken => Self::ProcessToken,
            RequestTier::DevNone => Self::DevNone,
        }
    }
}

/// Reads an optional tier in a request and refuses a value that AXP does not define.
///
/// Responses keep the tolerant `EnforcementTier` so a client survives a newer server.
/// A request has no such need: a misspelled tier must fail, never open a session.
pub(crate) fn deserialize_request_tier<'de, D>(
    deserializer: D,
) -> Result<Option<EnforcementTier>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<RequestTier>::deserialize(deserializer)?.map(EnforcementTier::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_lsm_serializes_to_kebab_case() {
        let json = serde_json::to_string(&EnforcementTier::KernelLsm).unwrap();
        assert_eq!(json, r#""kernel-lsm""#);
    }

    #[test]
    fn container_serializes_to_kebab_case() {
        let json = serde_json::to_string(&EnforcementTier::Container).unwrap();
        assert_eq!(json, r#""container""#);
    }

    #[test]
    fn process_token_serializes_to_kebab_case() {
        let json = serde_json::to_string(&EnforcementTier::ProcessToken).unwrap();
        assert_eq!(json, r#""process-token""#);
    }

    #[test]
    fn dev_none_serializes_to_kebab_case() {
        let json = serde_json::to_string(&EnforcementTier::DevNone).unwrap();
        assert_eq!(json, r#""dev-none""#);
    }

    #[test]
    fn all_variants_round_trip() {
        let variants = [
            EnforcementTier::KernelLsm,
            EnforcementTier::Container,
            EnforcementTier::ProcessToken,
            EnforcementTier::DevNone,
        ];
        for variant in variants {
            let json = serde_json::to_string(&variant).unwrap();
            let decoded: EnforcementTier = serde_json::from_str(&json).unwrap();
            assert_eq!(variant, decoded);
        }
    }

    #[test]
    fn unknown_tier_deserializes_to_unknown() {
        let decoded: EnforcementTier = serde_json::from_str(r#""hypervisor-v2""#).unwrap();
        assert_eq!(decoded, EnforcementTier::Unknown);
    }

    #[test]
    fn as_str_is_the_name_on_the_wire() {
        for tier in [
            EnforcementTier::KernelLsm,
            EnforcementTier::Container,
            EnforcementTier::ProcessToken,
            EnforcementTier::DevNone,
        ] {
            assert_eq!(serde_json::to_value(tier).unwrap(), tier.as_str());
        }
    }

    #[test]
    fn request_tier_refuses_unknown_value_with_the_variant_list() {
        #[derive(Debug, Deserialize)]
        struct Probe {
            #[serde(default, deserialize_with = "deserialize_request_tier")]
            tier: Option<EnforcementTier>,
        }
        let err = serde_json::from_str::<Probe>(r#"{"tier":"kernel-lms"}"#)
            .expect_err("unknown tier must fail")
            .to_string();
        assert!(
            err.contains(
                "unknown variant `kernel-lms`, expected one of `kernel-lsm`, `container`, `process-token`, `dev-none`"
            ),
            "{err}"
        );
        let ok: Probe = serde_json::from_str(r#"{"tier":"container"}"#).unwrap();
        assert_eq!(ok.tier, Some(EnforcementTier::Container));
        let none: Probe = serde_json::from_str(r#"{"tier":null}"#).unwrap();
        assert_eq!(none.tier, None);
        let missing: Probe = serde_json::from_str("{}").unwrap();
        assert_eq!(missing.tier, None);
    }
}
