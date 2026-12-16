//! Opaque protocol identifiers.
use serde::{Deserialize, Serialize};

/// Opaque session identifier (e.g. "s_91"). Treat the inner string as opaque — do not parse it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SessionId(pub String);

impl SessionId {
    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque job identifier (e.g. "j_5"). Treat the inner string as opaque.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct JobId(pub String);

impl JobId {
    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque channel identifier (e.g. "ch_1"). Treat the inner string as opaque.
#[cfg(feature = "preview")]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ChannelId(pub String);

#[cfg(feature = "preview")]
impl ChannelId {
    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "preview")]
impl std::fmt::Display for ChannelId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque control-lease identifier (e.g. "l_1"). Treat the inner string as opaque.
#[cfg(feature = "preview")]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct LeaseId(pub String);

#[cfg(feature = "preview")]
impl LeaseId {
    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "preview")]
impl std::fmt::Display for LeaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque environment identifier (e.g. "env_1"). Treat the inner string as opaque.
#[cfg(feature = "preview")]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct EnvironmentId(pub String);

#[cfg(feature = "preview")]
impl EnvironmentId {
    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "preview")]
impl std::fmt::Display for EnvironmentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_serializes_as_bare_string() {
        let id = SessionId("s_91".into());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, r#""s_91""#);
    }

    #[test]
    fn session_id_round_trips() {
        let id = SessionId("s_91".into());
        let json = serde_json::to_string(&id).unwrap();
        let id2: SessionId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, id2);
    }

    #[test]
    fn job_id_serializes_as_bare_string() {
        let id = JobId("j_5".into());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, r#""j_5""#);
    }

    #[test]
    fn job_id_round_trips() {
        let id = JobId("j_5".into());
        let json = serde_json::to_string(&id).unwrap();
        let id2: JobId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, id2);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn channel_id_serializes_as_bare_string() {
        let id = ChannelId("ch_1".into());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, r#""ch_1""#);
    }

    #[cfg(feature = "preview")]
    #[test]
    fn channel_id_round_trips() {
        let id = ChannelId("ch_1".into());
        let json = serde_json::to_string(&id).unwrap();
        let id2: ChannelId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, id2);
    }
}
