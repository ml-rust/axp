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
}

impl ChannelRecord {
    /// The channel id.
    #[must_use]
    pub fn id(&self) -> &ChannelId {
        &self.open.channel_id
    }
}
