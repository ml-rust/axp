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

impl SessionAuditLog {
    pub(crate) fn set_max_audit_events(&self, max: usize) {
        let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
        meta.max_audit_events = max;
        let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
        while events.len() > meta.max_audit_events {
            events.pop_front();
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

        let mut saw_audit_truncated = persisted_truncated || recovered.truncated;
        if meta.max_audit_events == 0 {
            if !recovered.events.is_empty() {
                saw_audit_truncated = true;
            }
        } else {
            let skip = recovered.events.len().saturating_sub(meta.max_audit_events);
            if skip > 0 {
                saw_audit_truncated = true;
            }
            for ev in recovered.events.into_iter().skip(skip) {
                events.push_back(ev);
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
        let (to_persist, max_audit_events, file) = {
            let mut meta = self.meta.lock().unwrap_or_else(|p| p.into_inner());
            let max_audit_events = meta.max_audit_events;
            if max_audit_events == 0 {
                return;
            }
            let kind = match kind {
                AuditEventKind::EgressDenied { .. } | AuditEventKind::EgressSummary { .. } => {
                    if meta.egress_audit_truncated {
                        return;
                    }
                    if meta.egress_audit_count >= meta.max_egress_audit_events {
                        meta.egress_audit_truncated = true;
                        AuditEventKind::EgressAuditTruncated
                    } else {
                        meta.egress_audit_count += 1;
                        kind
                    }
                }
                AuditEventKind::EgressAuditTruncated => {
                    if meta.egress_audit_truncated {
                        return;
                    }
                    meta.egress_audit_truncated = true;
                    kind
                }
                other => other,
            };

            let mut events = self.events.lock().unwrap_or_else(|p| p.into_inner());
            let mut evicted_general = false;
            if is_egress_audit_kind(&kind) {
                while events.len() >= max_audit_events {
                    if let Some(idx) = events.iter().position(|e| is_egress_audit_kind(&e.kind)) {
                        events.remove(idx);
                    } else {
                        return;
                    }
                }
            } else {
                while events.len() >= max_audit_events {
                    events.pop_front();
                    evicted_general = true;
                }
            }

            let now = SystemTime::now();
            let mut to_persist = Vec::with_capacity(2);
            if evicted_general && !meta.audit_truncated {
                meta.audit_truncated = true;
                if max_audit_events >= 2 {
                    while events.len() + 2 > max_audit_events {
                        events.pop_front();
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
                    events.push_back(sentinel);
                }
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
            (to_persist, max_audit_events, file)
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
            let compact_threshold = max_audit_events.saturating_mul(2).max(64);
            if guard.line_count() >= compact_threshold {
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
