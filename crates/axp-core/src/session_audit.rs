//! Session audit log types, capping, truncation markers, and durable append.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axp_proto::{
    ApprovalDecision, ChannelCloseReason, ChannelId, ChannelRole, JobId, JobStatusProto, SessionId,
};
use serde::{Deserialize, Serialize};

use crate::durable::{RecoveredAuditLog, SessionAuditFile};

/// Default maximum number of audit events retained per session.
pub const DEFAULT_MAX_AUDIT_EVENTS: usize = 10_000;

/// Default maximum number of egress audit events recorded per session (RFC 0005 §9).
pub const DEFAULT_MAX_EGRESS_AUDIT_EVENTS: usize = 1024;

/// Maximum byte length of any single variable-length string field in an audit event.
pub const MAX_AUDIT_FIELD_BYTES: usize = 512;

/// Default approximate in-memory byte budget for audit events retained per session (2 MiB).
pub const DEFAULT_MAX_AUDIT_BYTES: usize = 2 * 1024 * 1024;

mod system_time_millis {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(t: &SystemTime, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let ms = t
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        serializer.serialize_u64(ms)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<SystemTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ms = u64::deserialize(deserializer)?;
        Ok(UNIX_EPOCH
            .checked_add(Duration::from_millis(ms))
            .unwrap_or(UNIX_EPOCH))
    }
}

/// A single immutable audit-log entry associated with a [`crate::session::Session`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Per-session 1-based monotonic sequence number.
    #[serde(default)]
    pub seq: u64,
    /// Wall-clock time when the event was recorded.
    #[serde(with = "system_time_millis")]
    pub timestamp: SystemTime,
    /// The kind of event.
    pub kind: AuditEventKind,
}

/// The kind of audit event recorded against a session.
///
/// Marked `#[non_exhaustive]` so new event kinds can be added in future
/// versions without breaking existing `match` expressions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AuditEventKind {
    /// The session was opened (capabilities granted, workspace locked in).
    SessionOpened,
    /// The session was closed (capabilities revoked).
    SessionClosed,
    /// A durable host restored the session after a restart (RFC 0002 §5).
    SessionRestored,
    /// Earlier audit entries were evicted because the per-session cap was reached.
    AuditTruncated,
    /// A Windows AppContainer ACL grant walk skipped some non-regular entries.
    GrantAclPartial {
        /// The grant string that was partially applied.
        grant: String,
        /// Number of hard-linked files skipped during the walk.
        skipped_hard_links: u64,
        /// Number of reparse points (symlinks/junctions) skipped during the walk.
        skipped_reparse_points: u64,
        /// Number of entries successfully labelled with the AppContainer ACL.
        labelled: u64,
    },
    /// A job was started in this session.
    JobStarted {
        /// The id of the job that started.
        job_id: JobId,
    },
    /// A `job.start` was refused because the session's grants do not cover it.
    JobDenied {
        /// The grant the job needed.
        required: String,
    },
    /// A job in this session reached a terminal state.
    JobFinished {
        /// The id of the job that finished.
        job_id: JobId,
        /// The terminal status the job reached.
        status: JobStatusProto,
    },
    /// A job in this session paused and requested approval.
    ApprovalRequested {
        /// The id of the job requesting approval.
        job_id: JobId,
        /// The identifier of the pending approval prompt.
        approval_id: String,
        /// Short summary of the pending action.
        summary: String,
    },
    /// An approval prompt in this session received a response.
    ApprovalResponded {
        /// The id of the job that received the response.
        job_id: JobId,
        /// The identifier of the resolved approval prompt.
        approval_id: String,
        /// Decision recorded (`approve` or `reject`).
        decision: ApprovalDecision,
    },
    /// A channel was opened in this session.
    ChannelOpened {
        /// The id of the channel that opened.
        channel_id: ChannelId,
        /// The channel kind (e.g. `"terminal"`).
        kind: String,
    },
    /// A session attached to a channel.
    ChannelAttached {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The attachment role (`observe` or `control`).
        role: ChannelRole,
        /// The session that attached to the channel.
        attaching_session_id: SessionId,
    },
    /// A session detached from a channel.
    ChannelDetached {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The attachment role (`observe` or `control`).
        role: ChannelRole,
        /// The session that detached from the channel.
        attaching_session_id: SessionId,
    },
    /// A channel was closed.
    ChannelClosed {
        /// The id of the channel that closed.
        channel_id: ChannelId,
        /// The reason the channel closed.
        close_reason: ChannelCloseReason,
    },
    /// A control lease was acquired on a channel.
    LeaseAcquired {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the acquired lease.
        lease_id: axp_proto::LeaseId,
        /// Acquisition mode, if acquired explicitly.
        mode: Option<axp_proto::LeaseMode>,
        /// How the lease was established.
        origin: axp_proto::LeaseOrigin,
        /// Optional actor kind of the lease holder.
        actor: Option<axp_proto::LeaseActor>,
    },
    /// A control lease was requested on a channel.
    LeaseRequested {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the pending lease.
        lease_id: axp_proto::LeaseId,
        /// Optional actor kind of the requester.
        actor: Option<axp_proto::LeaseActor>,
    },
    /// A control lease was taken over by another session.
    LeaseTaken {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the new lease.
        lease_id: axp_proto::LeaseId,
        /// The session that took control.
        taker_session_id: SessionId,
        /// The session that previously held control.
        previous_holder_session_id: SessionId,
        /// Optional actor kind of the taker.
        actor: Option<axp_proto::LeaseActor>,
    },
    /// A control lease was passed between sessions.
    LeasePassed {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The session passing control.
        from_session_id: SessionId,
        /// The session receiving control.
        to_session_id: SessionId,
        /// Why control was passed.
        reason: axp_proto::LeasePassReason,
    },
    /// A control lease ended.
    LeaseEnded {
        /// The id of the channel.
        channel_id: ChannelId,
        /// The id of the ended lease.
        lease_id: axp_proto::LeaseId,
        /// Why the lease ended.
        end_reason: axp_proto::LeaseEndReason,
    },
    /// An outbound network egress attempt was denied by policy.
    EgressDenied {
        /// The id of the job that attempted egress, if any.
        job_id: Option<JobId>,
        /// The id of the channel that attempted egress, if any.
        channel_id: Option<ChannelId>,
        /// Target hostname or IP literal.
        host: String,
        /// Target TCP port.
        port: u16,
        /// Machine-readable denial reason.
        reason: String,
    },
    /// Aggregated outbound network egress summary emitted on session close or flush.
    EgressSummary {
        /// The id of the job associated with this summary, if any.
        job_id: Option<JobId>,
        /// The id of the channel associated with this summary, if any.
        channel_id: Option<ChannelId>,
        /// Per-destination traffic and decision counters.
        destinations: Vec<axp_proto::EgressDestinationSummary>,
        /// Whether destination entries were truncated due to per-summary limits.
        truncated: bool,
    },
    /// Per-session egress audit cap was reached; subsequent egress audit events were dropped.
    EgressAuditTruncated,
    /// An environment was created.
    EnvironmentCreated {
        /// The id of the created environment.
        environment_id: String,
        /// The environment generation.
        generation: u64,
        /// The template used to create the environment.
        template: String,
    },
    /// An environment failed.
    EnvironmentFailed {
        /// The id of the environment that failed.
        environment_id: String,
        /// The environment generation.
        generation: u64,
        /// Machine-readable failure cause.
        cause: String,
    },
    /// An environment was removed.
    EnvironmentRemoved {
        /// The id of the removed environment.
        environment_id: String,
        /// The environment generation.
        generation: u64,
        /// Why the environment was removed.
        reason: axp_proto::EnvironmentRemoveReason,
        /// The session that removed the environment, if any.
        by_session_id: Option<axp_proto::SessionId>,
    },
    /// An environment operation was denied by policy.
    EnvironmentDenied {
        /// The denied environment operation.
        operation: axp_proto::EnvironmentOperation,
        /// The template name, if applicable.
        template: Option<String>,
        /// The environment id, if applicable.
        environment_id: Option<String>,
        /// Human-readable denial reason.
        reason: String,
    },
}

#[derive(Debug)]
pub(crate) struct AuditMeta {
    pub(crate) max_audit_events: usize,
    pub(crate) max_audit_bytes: usize,
    pub(crate) approx_bytes: usize,
    pub(crate) max_egress_audit_events: usize,
    pub(crate) egress_audit_count: usize,
    pub(crate) egress_audit_truncated: bool,
    pub(crate) audit_truncated: bool,
    pub(crate) next_seq: u64,
}

impl Default for AuditMeta {
    fn default() -> Self {
        Self {
            max_audit_events: DEFAULT_MAX_AUDIT_EVENTS,
            max_audit_bytes: DEFAULT_MAX_AUDIT_BYTES,
            approx_bytes: 0,
            max_egress_audit_events: DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
            egress_audit_count: 0,
            egress_audit_truncated: false,
            audit_truncated: false,
            next_seq: 1,
        }
    }
}

/// Bounded per-session audit log with monotonic sequence numbers, truncation
/// tracking, and optional durable append-only persistence.
#[derive(Debug)]
pub(crate) struct SessionAuditLog {
    events: Mutex<VecDeque<AuditEvent>>,
    meta: Mutex<AuditMeta>,
    file: Mutex<Option<Arc<Mutex<SessionAuditFile>>>>,
}

impl Default for SessionAuditLog {
    fn default() -> Self {
        Self {
            events: Mutex::new(VecDeque::new()),
            meta: Mutex::new(AuditMeta::default()),
            file: Mutex::new(None),
        }
    }
}

fn is_egress_audit_kind(kind: &AuditEventKind) -> bool {
    matches!(
        kind,
        AuditEventKind::EgressDenied { .. }
            | AuditEventKind::EgressSummary { .. }
            | AuditEventKind::EgressAuditTruncated
    )
}

/// Truncate `s` in place on a valid UTF-8 char boundary so its byte length is
/// at most `max_bytes`, appending `"…"` when truncation occurs and `max_bytes >= 3`.
fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    const ELLIPSIS: &str = "…";
    if max_bytes < ELLIPSIS.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        return;
    }
    let mut end = max_bytes - ELLIPSIS.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str(ELLIPSIS);
}

/// Short-circuiting approximate JSON byte counter for `serde_json::Value`.
fn json_value_bytes_bounded(value: &serde_json::Value, limit: usize) -> usize {
    let mut total = 0usize;
    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        let add = match node {
            serde_json::Value::Null => 4,
            serde_json::Value::Bool(true) => 4,
            serde_json::Value::Bool(false) => 5,
            serde_json::Value::Number(_) => 24,
            serde_json::Value::String(s) => s.len().saturating_add(2),
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
                items.len().saturating_add(2)
            }
            serde_json::Value::Object(map) => {
                let mut overhead = 2usize;
                for (k, v) in map {
                    overhead = overhead.saturating_add(k.len()).saturating_add(4);
                    stack.push(v);
                }
                overhead
            }
        };
        total = total.saturating_add(add);
        if total > limit {
            return total;
        }
    }
    total
}

/// Truncate all variable-length string fields in `kind` to [`MAX_AUDIT_FIELD_BYTES`].
fn sanitize_audit_kind(kind: &mut AuditEventKind) {
    match kind {
        AuditEventKind::GrantAclPartial { grant, .. } => {
            truncate_utf8(grant, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::JobDenied { required } => {
            truncate_utf8(required, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::JobFinished { status, .. } => match status {
            JobStatusProto::Failed { reason, detail } => {
                truncate_utf8(reason, MAX_AUDIT_FIELD_BYTES);
                if let Some(d) = detail {
                    if let Some(field_path) = &mut d.field_path {
                        truncate_utf8(field_path, MAX_AUDIT_FIELD_BYTES);
                    }
                    if let Some(details) = &d.details
                        && json_value_bytes_bounded(details, MAX_AUDIT_FIELD_BYTES)
                            > MAX_AUDIT_FIELD_BYTES
                    {
                        d.details = None;
                    }
                }
            }
            JobStatusProto::AwaitingApproval {
                approval_id,
                summary,
            } => {
                truncate_utf8(approval_id, MAX_AUDIT_FIELD_BYTES);
                truncate_utf8(summary, MAX_AUDIT_FIELD_BYTES);
            }
            _ => {}
        },
        AuditEventKind::ApprovalRequested {
            approval_id,
            summary,
            ..
        } => {
            truncate_utf8(approval_id, MAX_AUDIT_FIELD_BYTES);
            truncate_utf8(summary, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::ApprovalResponded { approval_id, .. } => {
            truncate_utf8(approval_id, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::ChannelOpened { kind, .. } => {
            truncate_utf8(kind, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::EgressDenied { host, reason, .. } => {
            truncate_utf8(host, MAX_AUDIT_FIELD_BYTES);
            truncate_utf8(reason, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::EgressSummary { destinations, .. } => {
            for dest in destinations {
                truncate_utf8(&mut dest.host, MAX_AUDIT_FIELD_BYTES);
            }
        }
        AuditEventKind::EnvironmentCreated {
            environment_id,
            template,
            ..
        } => {
            truncate_utf8(environment_id, MAX_AUDIT_FIELD_BYTES);
            truncate_utf8(template, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::EnvironmentFailed {
            environment_id,
            cause,
            ..
        } => {
            truncate_utf8(environment_id, MAX_AUDIT_FIELD_BYTES);
            truncate_utf8(cause, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::EnvironmentRemoved { environment_id, .. } => {
            truncate_utf8(environment_id, MAX_AUDIT_FIELD_BYTES);
        }
        AuditEventKind::EnvironmentDenied {
            template,
            environment_id,
            reason,
            ..
        } => {
            if let Some(t) = template {
                truncate_utf8(t, MAX_AUDIT_FIELD_BYTES);
            }
            if let Some(id) = environment_id {
                truncate_utf8(id, MAX_AUDIT_FIELD_BYTES);
            }
            truncate_utf8(reason, MAX_AUDIT_FIELD_BYTES);
        }
        _ => {}
    }
}

fn approx_kind_bytes(kind: &AuditEventKind) -> usize {
    match kind {
        AuditEventKind::GrantAclPartial { grant, .. } => grant.len(),
        AuditEventKind::JobDenied { required } => required.len(),
        AuditEventKind::JobFinished { status, .. } => match status {
            JobStatusProto::Failed { reason, detail } => {
                let mut total = reason.len();
                if let Some(d) = detail {
                    if let Some(fp) = &d.field_path {
                        total = total.saturating_add(fp.len());
                    }
                    if let Some(details) = &d.details {
                        total = total.saturating_add(json_value_bytes_bounded(
                            details,
                            MAX_AUDIT_FIELD_BYTES,
                        ));
                    }
                }
                total
            }
            JobStatusProto::AwaitingApproval {
                approval_id,
                summary,
            } => approval_id.len().saturating_add(summary.len()),
            _ => 0,
        },
        AuditEventKind::ApprovalRequested {
            approval_id,
            summary,
            ..
        } => approval_id.len().saturating_add(summary.len()),
        AuditEventKind::ApprovalResponded { approval_id, .. } => approval_id.len(),
        AuditEventKind::ChannelOpened { kind, .. } => kind.len(),
        AuditEventKind::EgressDenied { host, reason, .. } => {
            host.len().saturating_add(reason.len())
        }
        AuditEventKind::EgressSummary { destinations, .. } => {
            destinations.iter().fold(0usize, |acc, d| {
                acc.saturating_add(std::mem::size_of::<axp_proto::EgressDestinationSummary>())
                    .saturating_add(d.host.len())
            })
        }
        AuditEventKind::EnvironmentCreated {
            environment_id,
            template,
            ..
        } => environment_id.len().saturating_add(template.len()),
        AuditEventKind::EnvironmentFailed {
            environment_id,
            cause,
            ..
        } => environment_id.len().saturating_add(cause.len()),
        AuditEventKind::EnvironmentRemoved { environment_id, .. } => environment_id.len(),
        AuditEventKind::EnvironmentDenied {
            template,
            environment_id,
            reason,
            ..
        } => template
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(environment_id.as_ref().map_or(0, String::len))
            .saturating_add(reason.len()),
        _ => 0,
    }
}

fn approx_event_bytes(ev: &AuditEvent) -> usize {
    std::mem::size_of::<AuditEvent>().saturating_add(approx_kind_bytes(&ev.kind))
}

impl SessionAuditLog {
    pub(crate) fn set_max_audit_events(&self, max: usize) {
        let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        meta.max_audit_events = max;
        let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        while events.len() > meta.max_audit_events {
            if let Some(ev) = events.pop_front() {
                meta.approx_bytes = meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
            }
            meta.audit_truncated = true;
        }
    }

    pub(crate) fn set_max_audit_bytes(&self, max: usize) {
        let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        meta.max_audit_bytes = max;
        let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        while meta.approx_bytes > meta.max_audit_bytes {
            let Some(ev) = events.pop_front() else {
                break;
            };
            meta.approx_bytes = meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
            meta.audit_truncated = true;
        }
    }

    pub(crate) fn set_max_egress_audit_events(&self, max: usize) {
        self.meta
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .max_egress_audit_events = max;
    }

    pub(crate) fn max_egress_audit_events(&self) -> usize {
        self.meta
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .max_egress_audit_events
    }

    pub(crate) fn is_truncated(&self) -> bool {
        self.meta
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .audit_truncated
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.meta.lock().unwrap_or_else(|p| p.into_inner()).next_seq
    }

    /// Atomically snapshot a cursor-filtered page of audit events along with
    /// `(truncated, has_more)` under a single consistent `meta` → `events` lock
    /// acquisition, eliminating TOCTOU races between truncation and event reads.
    pub(crate) fn snapshot(
        &self,
        after_seq: Option<u64>,
        limit: Option<usize>,
    ) -> (Vec<AuditEvent>, bool, bool) {
        let meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        let events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        let truncated = meta.audit_truncated;
        let filtered = events
            .iter()
            .filter(|ev| after_seq.is_none_or(|cursor| ev.seq > cursor));
        match limit {
            Some(lim) => {
                let mut page = Vec::with_capacity(lim.min(events.len()));
                let mut has_more = false;
                for ev in filtered {
                    if page.len() < lim {
                        page.push(ev.clone());
                    } else {
                        has_more = true;
                        break;
                    }
                }
                (page, truncated, has_more)
            }
            None => (filtered.cloned().collect(), truncated, false),
        }
    }

    /// Attach a durable append-only audit file to this session. Any events
    /// already recorded in memory (such as `SessionOpened` during `open`) are
    /// flushed into the newly attached file first.
    pub(crate) fn attach_durable_file(&self, file: SessionAuditFile, flush_existing: bool) {
        let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        let events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        let file = Arc::new(Mutex::new(file));
        if flush_existing {
            let mut guard = file.lock().unwrap_or_else(|p| p.into_inner());
            for event in events.iter() {
                if let Err(err) = guard.append(event) {
                    crate::durable::log_line(&format!("cannot persist session audit event: {err}"));
                    break;
                }
            }
        }
        *self.file.lock().unwrap_or_else(|p| p.into_inner()) = Some(file);
        // Ensure next_seq is always ahead of any in-memory event.
        if let Some(last) = events.back() {
            meta.next_seq = meta.next_seq.max(last.seq.saturating_add(1));
        }
    }

    /// Restore bounded events and metadata loaded from a durable session's
    /// audit file and record.
    pub(crate) fn restore_from_durable(
        &self,
        recovered: RecoveredAuditLog,
        persisted_next_seq: u64,
        persisted_truncated: bool,
        file: SessionAuditFile,
    ) {
        let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        events.clear();
        meta.approx_bytes = 0;

        let mut saw_audit_truncated = persisted_truncated || recovered.truncated;
        if meta.max_audit_events == 0 || meta.max_audit_bytes == 0 {
            if !recovered.events.is_empty() {
                saw_audit_truncated = true;
            }
        } else {
            let skip = recovered.events.len().saturating_sub(meta.max_audit_events);
            if skip > 0 {
                saw_audit_truncated = true;
            }
            for ev in recovered.events.into_iter().skip(skip) {
                meta.approx_bytes = meta.approx_bytes.saturating_add(approx_event_bytes(&ev));
                events.push_back(ev);
            }
            while meta.approx_bytes > meta.max_audit_bytes {
                let Some(ev) = events.pop_front() else {
                    break;
                };
                meta.approx_bytes = meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
                saw_audit_truncated = true;
            }
        }

        meta.egress_audit_count = recovered.egress_count;
        meta.egress_audit_truncated = recovered.egress_truncated;
        meta.audit_truncated = saw_audit_truncated;
        meta.next_seq = persisted_next_seq
            .max(recovered.max_seq.saturating_add(1))
            .max(1);

        *self.file.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(Mutex::new(file)));
    }

    /// Append an audit event, assigning a monotonic `seq`, enforcing egress
    /// and overall caps, emitting a single `AuditTruncated` sentinel on the
    /// first general eviction, and appending to the durable file outside the
    /// in-memory `meta`/`events` locks via `durable::blocking`.
    pub(crate) fn record(&self, kind: AuditEventKind) {
        self.record_inner(kind, true);
    }

    /// Record an audit event in memory only (used when closing a session whose
    /// durable audit file is about to be unlinked immediately).
    pub(crate) fn record_memory_only(&self, kind: AuditEventKind) {
        self.record_inner(kind, false);
    }

    fn record_inner(&self, kind: AuditEventKind, persist: bool) {
        let (to_persist, max_audit_events, max_audit_bytes, file) = {
            let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
            let max_audit_events = meta.max_audit_events;
            let max_audit_bytes = meta.max_audit_bytes;
            if max_audit_events == 0 || max_audit_bytes == 0 {
                return;
            }
            let (mut kind, inc_egress_count, mark_egress_truncated) = match kind {
                AuditEventKind::EgressDenied { .. } | AuditEventKind::EgressSummary { .. } => {
                    if meta.egress_audit_truncated {
                        return;
                    }
                    if meta.egress_audit_count >= meta.max_egress_audit_events {
                        (AuditEventKind::EgressAuditTruncated, false, true)
                    } else {
                        (kind, true, false)
                    }
                }
                AuditEventKind::EgressAuditTruncated => {
                    if meta.egress_audit_truncated {
                        return;
                    }
                    (kind, false, true)
                }
                other => (other, false, false),
            };

            sanitize_audit_kind(&mut kind);
            let ev_bytes =
                std::mem::size_of::<AuditEvent>().saturating_add(approx_kind_bytes(&kind));

            let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
            let mut evicted_general = false;
            if is_egress_audit_kind(&kind) {
                while events.len() >= max_audit_events
                    || (meta.approx_bytes.saturating_add(ev_bytes) > max_audit_bytes
                        && !events.is_empty())
                {
                    if let Some(idx) = events.iter().position(|e| is_egress_audit_kind(&e.kind)) {
                        if let Some(ev) = events.remove(idx) {
                            meta.approx_bytes =
                                meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
                        }
                    } else {
                        return;
                    }
                }
            } else {
                while events.len() >= max_audit_events
                    || (meta.approx_bytes.saturating_add(ev_bytes) > max_audit_bytes
                        && !events.is_empty())
                {
                    if let Some(ev) = events.pop_front() {
                        meta.approx_bytes =
                            meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
                        evicted_general = true;
                    } else {
                        break;
                    }
                }
            }

            let now = SystemTime::now();
            let mut to_persist = Vec::with_capacity(2);
            if evicted_general && !meta.audit_truncated {
                meta.audit_truncated = true;
                let sentinel_bytes = std::mem::size_of::<AuditEvent>();
                if max_audit_events >= 2 {
                    while events.len() + 2 > max_audit_events
                        || (meta
                            .approx_bytes
                            .saturating_add(sentinel_bytes)
                            .saturating_add(ev_bytes)
                            > max_audit_bytes
                            && !events.is_empty())
                    {
                        if let Some(ev) = events.pop_front() {
                            meta.approx_bytes =
                                meta.approx_bytes.saturating_sub(approx_event_bytes(&ev));
                        } else {
                            break;
                        }
                    }
                    let sentinel_seq = meta.next_seq;
                    meta.next_seq = meta.next_seq.saturating_add(1);
                    let sentinel = AuditEvent {
                        seq: sentinel_seq,
                        timestamp: now,
                        kind: AuditEventKind::AuditTruncated,
                    };
                    if persist {
                        to_persist.push(sentinel.clone());
                    }
                    meta.approx_bytes = meta.approx_bytes.saturating_add(sentinel_bytes);
                    events.push_back(sentinel);
                }
            }

            if mark_egress_truncated {
                meta.egress_audit_truncated = true;
            }
            if inc_egress_count {
                meta.egress_audit_count += 1;
            }

            let seq = meta.next_seq;
            meta.next_seq = meta.next_seq.saturating_add(1);
            let event = AuditEvent {
                seq,
                timestamp: now,
                kind,
            };
            if persist {
                to_persist.push(event.clone());
            }
            meta.approx_bytes = meta.approx_bytes.saturating_add(ev_bytes);
            events.push_back(event);

            let file = if persist {
                self.file
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .map(Arc::clone)
            } else {
                None
            };
            (to_persist, max_audit_events, max_audit_bytes, file)
        };

        let Some(f) = file else {
            return;
        };
        if to_persist.is_empty() {
            return;
        }

        // Perform disk I/O after dropping `meta`/`events` locks so readers
        // never block on disk, wrapped in `durable::blocking` so Tokio worker
        // threads never stall.
        crate::durable::blocking(|| {
            let mut guard = f.lock().unwrap_or_else(|p| p.into_inner());
            for ev in &to_persist {
                if let Err(err) = guard.append(ev) {
                    if guard.take_poison_log_token() {
                        crate::durable::log_line(&format!(
                            "cannot persist session audit event: {err}"
                        ));
                    }
                    return;
                }
            }
            let compact_lines = max_audit_events.saturating_mul(2).max(64);
            let compact_bytes = (max_audit_bytes.saturating_mul(2).max(64 * 1024)) as u64;
            if guard.line_count() >= compact_lines || guard.byte_len() >= compact_bytes {
                let tail: Vec<AuditEvent> = self
                    .events
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .cloned()
                    .collect();
                if let Err(err) = guard.compact(&tail) {
                    crate::durable::log_line(&format!("cannot compact session audit log: {err}"));
                }
            }
        });
    }

    pub(crate) fn events(&self) -> MutexGuard<'_, VecDeque<AuditEvent>> {
        self.events.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_respects_char_boundaries_and_max_bytes() {
        let mut short = "hello".to_owned();
        truncate_utf8(&mut short, 10);
        assert_eq!(short, "hello");

        let mut exact = "abcde".to_owned();
        truncate_utf8(&mut exact, 5);
        assert_eq!(exact, "abcde");

        let mut multibyte = "é".repeat(300); // 600 bytes
        truncate_utf8(&mut multibyte, MAX_AUDIT_FIELD_BYTES);
        assert!(multibyte.len() <= MAX_AUDIT_FIELD_BYTES);
        assert!(multibyte.ends_with('…'));

        let mut emoji = "🚀".repeat(5); // 20 bytes
        truncate_utf8(&mut emoji, 10); // 7 bytes budget before 3-byte ellipsis -> 1 emoji (4) + ellipsis (3) = 7
        assert_eq!(emoji, "🚀…");
        assert!(emoji.len() <= 10);

        let mut tiny = "éé".to_owned();
        truncate_utf8(&mut tiny, 2);
        assert_eq!(tiny, "é");
        assert!(tiny.len() <= 2);
    }

    #[test]
    fn sanitize_audit_kind_truncates_all_string_fields() {
        let long = "x".repeat(MAX_AUDIT_FIELD_BYTES + 200);
        let cases = vec![
            AuditEventKind::JobDenied {
                required: long.clone(),
            },
            AuditEventKind::JobFinished {
                job_id: JobId("j1".into()),
                status: JobStatusProto::Failed {
                    reason: long.clone(),
                    detail: Some(
                        axp_proto::ErrorDetail::new(axp_proto::ErrorKind::InvalidParams)
                            .with_field_path(long.clone())
                            .with_details(serde_json::json!({ "blob": long.clone() })),
                    ),
                },
            },
            AuditEventKind::GrantAclPartial {
                grant: long.clone(),
                skipped_hard_links: 1,
                skipped_reparse_points: 2,
                labelled: 3,
            },
            AuditEventKind::ApprovalRequested {
                job_id: JobId("j1".into()),
                approval_id: long.clone(),
                summary: long.clone(),
            },
            AuditEventKind::ApprovalResponded {
                job_id: JobId("j1".into()),
                approval_id: long.clone(),
                decision: ApprovalDecision::Approve,
            },
            AuditEventKind::ChannelOpened {
                channel_id: ChannelId("c1".into()),
                kind: long.clone(),
            },
            AuditEventKind::EgressDenied {
                job_id: None,
                channel_id: None,
                host: long.clone(),
                port: 443,
                reason: long.clone(),
            },
            AuditEventKind::EgressSummary {
                job_id: None,
                channel_id: None,
                destinations: vec![axp_proto::EgressDestinationSummary::new(
                    long.clone(),
                    443,
                    1,
                    0,
                    10,
                    20,
                )],
                truncated: false,
            },
            AuditEventKind::EnvironmentCreated {
                environment_id: long.clone(),
                generation: 1,
                template: long.clone(),
            },
            AuditEventKind::EnvironmentFailed {
                environment_id: long.clone(),
                generation: 1,
                cause: long.clone(),
            },
            AuditEventKind::EnvironmentRemoved {
                environment_id: long.clone(),
                generation: 1,
                reason: axp_proto::EnvironmentRemoveReason::Client,
                by_session_id: None,
            },
            AuditEventKind::EnvironmentDenied {
                operation: axp_proto::EnvironmentOperation::Create,
                template: Some(long.clone()),
                environment_id: Some(long.clone()),
                reason: long,
            },
        ];

        for mut kind in cases {
            sanitize_audit_kind(&mut kind);
            match kind {
                AuditEventKind::JobDenied { required } => {
                    assert!(required.len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(required.ends_with('…'));
                }
                AuditEventKind::JobFinished {
                    status: JobStatusProto::Failed { reason, detail },
                    ..
                } => {
                    assert!(reason.len() <= MAX_AUDIT_FIELD_BYTES);
                    let detail = detail.expect("detail retained");
                    assert!(detail.field_path.unwrap().len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(detail.details.is_none());
                }
                AuditEventKind::GrantAclPartial { grant, .. } => {
                    assert!(grant.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::ApprovalRequested {
                    approval_id,
                    summary,
                    ..
                } => {
                    assert!(approval_id.len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(summary.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::ApprovalResponded { approval_id, .. } => {
                    assert!(approval_id.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::ChannelOpened { kind, .. } => {
                    assert!(kind.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EgressDenied { host, reason, .. } => {
                    assert!(host.len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(reason.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EgressSummary { destinations, .. } => {
                    assert!(destinations[0].host.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EnvironmentCreated {
                    environment_id,
                    template,
                    ..
                } => {
                    assert!(environment_id.len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(template.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EnvironmentFailed {
                    environment_id,
                    cause,
                    ..
                } => {
                    assert!(environment_id.len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(cause.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EnvironmentRemoved { environment_id, .. } => {
                    assert!(environment_id.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                AuditEventKind::EnvironmentDenied {
                    template,
                    environment_id,
                    reason,
                    ..
                } => {
                    assert!(template.unwrap().len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(environment_id.unwrap().len() <= MAX_AUDIT_FIELD_BYTES);
                    assert!(reason.len() <= MAX_AUDIT_FIELD_BYTES);
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }

    #[test]
    fn max_audit_bytes_evicts_and_tracks_approx_bytes_accurately() {
        let log = SessionAuditLog::default();
        let per_event = std::mem::size_of::<AuditEvent>() + 128;
        let budget = per_event * 3;
        log.set_max_audit_bytes(budget);

        for i in 0..4 {
            log.record_memory_only(AuditEventKind::JobDenied {
                required: format!("{i:0>128}"),
            });
        }

        // Immediately after the first byte-triggered eviction, the sentinel is present.
        let (first_events, first_truncated, _) = log.snapshot(None, None);
        assert!(first_truncated);
        assert!(
            first_events
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::AuditTruncated))
        );
        let first_bytes: usize = first_events.iter().map(approx_event_bytes).sum();
        assert_eq!(log.meta.lock().unwrap().approx_bytes, first_bytes);
        assert!(first_bytes <= budget);

        // Recording more events continues evicting oldest entries while keeping approx_bytes exact.
        for i in 4..10 {
            log.record_memory_only(AuditEventKind::JobDenied {
                required: format!("{i:0>128}"),
            });
        }

        let (events, truncated, _) = log.snapshot(None, None);
        assert!(truncated);
        let actual_bytes: usize = events.iter().map(approx_event_bytes).sum();
        assert_eq!(
            log.meta.lock().unwrap().approx_bytes,
            actual_bytes,
            "approx_bytes drifted from sum of retained events"
        );
        assert!(actual_bytes <= budget);

        // Shrinking max_audit_bytes trims oldest events and keeps approx_bytes exact.
        log.set_max_audit_bytes(per_event);
        let (events_after, _, _) = log.snapshot(None, None);
        let actual_after: usize = events_after.iter().map(approx_event_bytes).sum();
        assert_eq!(log.meta.lock().unwrap().approx_bytes, actual_after);
        assert!(actual_after <= per_event);

        // Shrinking max_audit_events also keeps approx_bytes exact.
        log.set_max_audit_events(0);
        assert_eq!(log.meta.lock().unwrap().approx_bytes, 0);
        assert!(log.snapshot(None, None).0.is_empty());
    }

    #[test]
    fn max_audit_bytes_evicts_egress_and_triggers_byte_compaction() {
        let log = SessionAuditLog::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sess.audit");
        let file = SessionAuditFile::create(&path).expect("create");
        log.attach_durable_file(file, false);

        // Budget large enough for a few events, far smaller than the 64 KiB compaction floor.
        let budget = 2 * 1024;
        log.set_max_audit_bytes(budget);
        log.set_max_audit_events(10_000);

        for i in 0..250 {
            log.record(AuditEventKind::EgressDenied {
                job_id: None,
                channel_id: None,
                host: format!("{i}.example.com"),
                port: 443,
                reason: "r".repeat(250),
            });
        }

        let (events, _, _) = log.snapshot(None, None);
        let actual: usize = events.iter().map(approx_event_bytes).sum();
        assert_eq!(log.meta.lock().unwrap().approx_bytes, actual);
        assert!(actual <= budget);

        // Disk file should have been compacted by the byte threshold (< 64 KiB lines = 10_000 * 2).
        let file_guard = log.file.lock().unwrap();
        let audit_file = file_guard.as_ref().unwrap().lock().unwrap();
        assert!(
            audit_file.line_count() < 250,
            "expected byte-triggered compaction, got {} lines",
            audit_file.line_count()
        );
    }

    #[test]
    fn dropped_egress_event_does_not_increment_egress_audit_count() {
        let log = SessionAuditLog::default();
        log.set_max_audit_events(2);
        log.set_max_egress_audit_events(2);

        log.record(AuditEventKind::SessionOpened);
        log.record(AuditEventKind::SessionOpened);

        // Log is full of non-egress events; this egress event must be dropped
        // without advancing egress_audit_count or setting egress_audit_truncated.
        log.record(AuditEventKind::EgressDenied {
            job_id: None,
            channel_id: None,
            host: "example.com".to_string(),
            port: 443,
            reason: "blocked".to_string(),
        });

        let meta = log.meta.lock().unwrap();
        assert_eq!(meta.egress_audit_count, 0);
        assert!(!meta.egress_audit_truncated);
    }
}
