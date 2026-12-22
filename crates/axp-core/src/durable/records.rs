//! What a durable host writes for each session and job (RFC 0002 §5).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_proto::{
    ChannelCloseReason, ChannelId, ChannelOpenResponse, EnforcementTier, JobId, JobPayload,
    NegotiatedProfile, ResourceRef, SessionId,
};
use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch, saturating at both ends.
pub(crate) fn to_millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The time `ms` milliseconds after the Unix epoch.
pub(crate) fn from_millis(ms: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .unwrap_or(UNIX_EPOCH)
}

/// A live session as a durable host stores it.
///
/// The record holds the token's SHA-256 digest, never the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    /// The session id.
    pub id: SessionId,
    /// The parent session, for a delegated session.
    pub parent_session_id: Option<SessionId>,
    /// SHA-256 digest of the capability token, as 64 lowercase hex characters.
    pub token_digest: String,
    /// The canonical workspace root, if the session has a workspace.
    pub workspace: Option<PathBuf>,
    /// The granted sandbox tier.
    pub tier: EnforcementTier,
    /// The granted capabilities in wire form.
    pub capabilities: Vec<String>,
    /// Whether the session may invoke in-process providers.
    pub allow_in_process_providers: bool,
    /// The negotiated protocol version.
    pub protocol_version: String,
    /// The negotiated profiles.
    pub negotiated_profiles: BTreeMap<String, NegotiatedProfile>,
    /// The bound resources.
    pub resources: Vec<ResourceRef>,
    /// Whether workspace paths stay opaque on the wire.
    pub opaque_workspace: bool,
    /// The current workspace revision.
    pub current_revision: Option<String>,
    /// When the session was created, in Unix milliseconds.
    pub created_at_ms: u64,
    /// The wall-clock expiry, in Unix milliseconds.
    pub expires_at_ms: Option<u64>,
    /// The sliding idle timeout, in milliseconds.
    pub idle_timeout_ms: Option<u64>,
    /// The latest authenticated activity the host wrote, in Unix milliseconds.
    /// The host writes it at most once per eighth of the idle timeout, so the
    /// stored value is never later than the real last activity.
    pub last_activity_ms: u64,
    /// The per-session cap on egress audit events.
    pub max_egress_audit_events: usize,
    /// The bound environment `(environment_id, generation)`.
    pub bound_environment: Option<(String, u64)>,
    /// A directory the host created for this session alone.
    pub ephemeral_workspace: Option<PathBuf>,
    /// Set when the session began to close. Its jobs and channels stay
    /// stored until their processes end, so a restart after a crash in the
    /// middle of a close still finds and kills them. A restart treats the
    /// session as ended.
    #[serde(default)]
    pub ended: bool,
    /// Whether this session's audit log has evicted older entries at its cap.
    #[serde(default)]
    pub audit_truncated: bool,
    /// Next monotonic audit sequence number to assign for this session.
    #[serde(default)]
    pub next_audit_seq: u64,
    /// Bounded top-level `x-*` extension fields retained from `session.open`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Keeper metadata stored on a reattachable job or channel record (RFC 0009 §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperRef {
    /// Keeper owner identifier (`j_N` or `c_N`).
    pub owner: String,
    /// Keeper directory (`<state_dir>/keepers/<owner>`).
    pub dir: PathBuf,
    /// Lowercase hex SHA-256 digest of the 32-byte keeper key.
    pub key_sha256: String,
    /// Windows named pipe path (`\\.\pipe\axp-keeper-<random>`), when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipe_name: Option<String>,
    /// Name of the tree's own Windows AppContainer profile, when the tree
    /// does not use its session's profile. The runtime removes it after the
    /// keeper ends (RFC 0009 §14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_profile: Option<String>,
}

/// A job as a durable host admits it, written before the job starts.
///
/// The job's status is not part of the record. It comes from the job's event
/// file: a job whose file holds a `terminal` frame ended with that status, and
/// any other job ends as `interrupted` at restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    /// The job id.
    pub id: JobId,
    /// The owning session.
    pub session_id: SessionId,
    /// What the job runs.
    pub payload: JobPayload,
    /// The resolved working directory.
    pub cwd: PathBuf,
    /// When the job was admitted, in Unix milliseconds.
    pub created_at_ms: u64,
    /// The bound environment `(environment_id, generation)`.
    pub environment_binding: Option<(String, u64)>,
    /// The `(idempotency_key, request_fingerprint)` the job was admitted under.
    pub idempotency: Option<(String, String)>,
    /// Set when retention released the job's output: the log's next
    /// sequence number at release. The event file then holds only the
    /// job's outcome frames, and the log file is gone.
    #[serde(default)]
    pub released_log_seq: Option<u64>,
    /// Reattachable keeper reference when supervised by a keeper (RFC 0009 §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeper: Option<KeeperRef>,
    /// Provider-assigned kept tree identifier for reattachable environment jobs (RFC 0009 §11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_tree_id: Option<String>,
    /// The `net.connect` targets the job was admitted with. A job can hold
    /// fewer than its session. Absent on a job without its own egress proxy,
    /// and on a record that release `0.10.0` wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_grants: Option<Vec<String>>,
}

/// One stored `(session_id, idempotency_key)` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    /// The job admitted under the key.
    pub job_id: JobId,
    /// The canonical fingerprint of the admitting request.
    pub fingerprint: String,
}

/// A channel as a durable host stores it, written when the channel opens and
/// again when it closes (RFC 0003 host restart).
///
/// A channel never runs across a restart. A record without a close reason
/// belongs to a channel that was open when the host stopped: it restores as
/// `closed` with `close_reason: "interrupted"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelRecord {
    /// The owning session.
    pub owner_session_id: SessionId,
    /// The `channel.open` response as the host returned it.
    pub open: ChannelOpenResponse,
    /// The resource the channel was opened on.
    pub resource: Option<ResourceRef>,
    /// The bound environment `(environment_id, generation)`.
    pub environment_binding: Option<(String, u64)>,
    /// The `(idempotency_key, request_fingerprint)` the channel opened under.
    pub idempotency: Option<(String, String)>,
    /// Why the channel closed, once it closed.
    pub close_reason: Option<ChannelCloseReason>,
    /// The close detail, once the channel closed.
    pub detail: Option<serde_json::Value>,
    /// The next downstream `seq` at close.
    pub down_seq: u64,
    /// The next upstream `seq` at close.
    pub up_seq: u64,
    /// Reattachable keeper reference when supervised by a keeper (RFC 0009 §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeper: Option<KeeperRef>,
    /// Provider-assigned kept tree identifier of a reattachable terminal in an
    /// environment (RFC 0009 §11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_tree_id: Option<String>,
}

impl ChannelRecord {
    /// The channel id.
    #[must_use]
    pub fn id(&self) -> &ChannelId {
        &self.open.channel_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeper_ref_is_backward_compatible_with_0_9_0_job_and_channel_records() {
        let job = JobRecord {
            id: JobId("j_1".to_owned()),
            session_id: SessionId("s_1".to_owned()),
            payload: JobPayload::Command {
                command: "true".to_owned(),
            },
            cwd: PathBuf::from("/tmp"),
            created_at_ms: 1,
            environment_binding: None,
            idempotency: None,
            released_log_seq: None,
            keeper: None,
            env_tree_id: None,
            net_grants: None,
        };
        let json_without_keeper = serde_json::to_string(&job).expect("serialize job");
        assert!(!json_without_keeper.contains("\"keeper\""));
        let decoded_job: JobRecord =
            serde_json::from_str(&json_without_keeper).expect("deserialize job");
        assert!(decoded_job.keeper.is_none());

        let mut with_keeper = decoded_job;
        with_keeper.keeper = Some(KeeperRef {
            owner: "j_1".to_owned(),
            dir: PathBuf::from("/var/lib/axp/keepers/j_1"),
            key_sha256: "a".repeat(64),
            pipe_name: None,
            windows_profile: None,
        });
        let json_with_keeper = serde_json::to_string(&with_keeper).expect("serialize keeper job");
        let decoded_with_keeper: JobRecord =
            serde_json::from_str(&json_with_keeper).expect("deserialize keeper job");
        assert_eq!(decoded_with_keeper.keeper, with_keeper.keeper);
    }
}
