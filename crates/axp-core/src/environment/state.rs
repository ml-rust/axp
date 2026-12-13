//! Host state entries (`state://environment/<id>`) and per-session visibility filtering
//! for execution environments (RFC 0006 §10).

use std::sync::Weak;

use axp_proto::{SessionId, StateEntry, StateSummary};

use crate::StateProvider;

/// URI prefix for all environment host state entries (RFC 0006 §10).
pub const ENVIRONMENT_STATE_URI_PREFIX: &str = "state://environment/";

/// Content type used for serialized `EnvironmentReport` state entries.
pub(crate) const ENVIRONMENT_STATE_CONTENT_TYPE: &str = "application/json";

/// Build the host state URI `state://environment/<environment_id>`.
#[must_use]
pub fn environment_uri(environment_id: &str) -> String {
    format!("{ENVIRONMENT_STATE_URI_PREFIX}{environment_id}")
}

/// Extract `<environment_id>` from `state://environment/<environment_id>`.
///
/// Returns `None` if `uri` does not start with [`ENVIRONMENT_STATE_URI_PREFIX`]
/// or contains an empty or nested path segment.
#[must_use]
pub fn parse_environment_uri(uri: &str) -> Option<&str> {
    let rest = uri.strip_prefix(ENVIRONMENT_STATE_URI_PREFIX)?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    Some(rest)
}

pub(crate) trait EnvironmentStateSource: Send + Sync {
    fn list_state_summaries(&self, prefix: Option<&str>) -> Vec<StateSummary>;
    fn read_state_entry(&self, environment_id: &str) -> Option<StateEntry>;
    fn can_observe_env(&self, session_id: &SessionId, environment_id: &str) -> bool;
}

/// Lazy [`StateProvider`] serving `state://environment/<environment_id>` entries
/// from an [`EnvironmentRegistry`](super::registry::EnvironmentRegistry).
pub struct EnvironmentStateProvider {
    source: Weak<dyn EnvironmentStateSource>,
}

impl std::fmt::Debug for EnvironmentStateProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentStateProvider").finish()
    }
}

impl EnvironmentStateProvider {
    pub(crate) fn new(source: Weak<dyn EnvironmentStateSource>) -> Self {
        Self { source }
    }

    /// Returns `true` if `session_id` is authorized to observe the environment
    /// referenced by `uri` (`state://environment/<id>`).
    pub fn can_observe(&self, session_id: &SessionId, uri: &str) -> bool {
        let Some(env_id) = parse_environment_uri(uri) else {
            return false;
        };
        self.source
            .upgrade()
            .is_some_and(|src| src.can_observe_env(session_id, env_id))
    }
}

impl StateProvider for EnvironmentStateProvider {
    fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let Some(src) = self.source.upgrade() else {
            return Vec::new();
        };
        src.list_state_summaries(prefix)
    }

    fn read(&self, uri: &str) -> Option<StateEntry> {
        let env_id = parse_environment_uri(uri)?;
        let src = self.source.upgrade()?;
        src.read_state_entry(env_id)
    }
}
