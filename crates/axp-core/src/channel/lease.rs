//! Channel control lease table, state projection, and `HostStateStore` provider (RFC 0004).
//!
//! # Locking discipline
//!
//! No `std::sync` lock guard is held across `.await` or [`HostStateStore`] notifications.
//!
//! # Panic policy
//!
//! No `unwrap`, `expect`, or `panic!` in non-test code.

use std::collections::{HashMap, VecDeque};
use std::sync::{RwLock, Weak};

use axp_proto::{
    ChannelId, LeaseActor, LeaseHolderRelation, LeaseId, LeaseOrigin, LeaseStateView, LeaseStatus,
    PendingLeaseView, SessionId, StateEntry, StateSummary,
};

use super::{CHANNEL_STATE_URI_PREFIX, Channel};
use crate::StateProvider;

/// Content type used for channel control-lease host state entries (`state://channel/<id>/lease`).
pub(crate) const LEASE_STATE_CONTENT_TYPE: &str = "application/json";

/// Maximum number of ended `(control_epoch, epoch_end_seq)` records retained per channel.
pub(crate) const EPOCH_HISTORY_CAP: usize = 16;

/// Build the host state URI for a lease-managed channel's lease state:
/// `state://channel/<channel_id>/lease`.
#[must_use]
pub fn lease_uri(channel_id: &ChannelId) -> String {
    format!("{CHANNEL_STATE_URI_PREFIX}{channel_id}/lease")
}

/// Extract `<channel_id>` from `state://channel/<channel_id>/lease`.
///
/// Returns `None` if `uri` does not match `state://channel/<channel_id>/lease`
/// with a non-empty single-segment `<channel_id>`.
#[must_use]
pub fn parse_lease_uri(uri: &str) -> Option<ChannelId> {
    let rest = uri.strip_prefix(CHANNEL_STATE_URI_PREFIX)?;
    let id = rest.strip_suffix("/lease")?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some(ChannelId(id.to_owned()))
}

/// Active held lease on a lease-managed channel.
#[derive(Debug, Clone)]
pub(crate) struct HeldLease {
    pub(crate) lease_id: LeaseId,
    pub(crate) session_id: SessionId,
    pub(crate) origin: LeaseOrigin,
    pub(crate) actor: Option<LeaseActor>,
    pub(crate) note: Option<String>,
    pub(crate) ttl_ms: u64,
    pub(crate) acquired_at_millis: u64,
    pub(crate) expires_at_millis: Option<u64>,
    pub(crate) implicit_attachment_id: Option<u64>,
}

/// Previous holder displaced onto the channel's return stack by a takeover.
#[derive(Debug, Clone)]
pub(crate) struct ReturnStackEntry {
    pub(crate) session_id: SessionId,
    pub(crate) origin: LeaseOrigin,
    pub(crate) actor: Option<LeaseActor>,
    pub(crate) note: Option<String>,
    pub(crate) ttl_ms: u64,
    pub(crate) demoted_attachment_id: Option<u64>,
}

/// Queued `mode = "request"` lease entry waiting for control release/expiry.
#[derive(Debug, Clone)]
pub(crate) struct PendingRequest {
    pub(crate) lease_id: LeaseId,
    pub(crate) session_id: SessionId,
    pub(crate) actor: Option<LeaseActor>,
    pub(crate) note: Option<String>,
    pub(crate) ttl_ms: u64,
    pub(crate) expires_at_millis: u64,
}

/// Per-channel control-lease state machine stored inside `ChannelStateInner`.
#[derive(Debug)]
pub(crate) struct LeaseTable {
    pub(crate) enabled: bool,
    pub(crate) control_epoch: u64,
    pub(crate) epoch_history: VecDeque<(u64, u64)>,
    pub(crate) held: Option<HeldLease>,
    pub(crate) return_stack: Vec<ReturnStackEntry>,
    pub(crate) pending: VecDeque<PendingRequest>,
    pub(crate) state_revision: u64,
    pub(crate) draining_free_epoch: Option<u64>,
    pub(crate) draining_free_session: Option<SessionId>,
    pub(crate) current_epoch_start_seq: u64,
}

impl LeaseTable {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            control_epoch: 0,
            epoch_history: VecDeque::with_capacity(EPOCH_HISTORY_CAP),
            held: None,
            return_stack: Vec::new(),
            pending: VecDeque::new(),
            state_revision: 1,
            draining_free_epoch: None,
            draining_free_session: None,
            current_epoch_start_seq: 0,
        }
    }

    pub(crate) fn record_epoch_end(&mut self, epoch: u64, epoch_end_seq: u64) {
        if self.epoch_history.len() >= EPOCH_HISTORY_CAP {
            self.epoch_history.pop_front();
        }
        self.epoch_history.push_back((epoch, epoch_end_seq));
    }

    pub(crate) fn find_epoch_end(&self, epoch: u64) -> Option<u64> {
        self.epoch_history
            .iter()
            .rev()
            .find(|(e, _)| *e == epoch)
            .map(|(_, end_seq)| *end_seq)
    }

    pub(crate) fn project_pending(&self, viewer: &SessionId) -> Vec<PendingLeaseView> {
        self.pending
            .iter()
            .map(|req| PendingLeaseView {
                holder: if &req.session_id == viewer {
                    LeaseHolderRelation::SelfHolder
                } else {
                    LeaseHolderRelation::Other
                },
                actor: req.actor,
                note: req.note.clone(),
                expires_at_millis: req.expires_at_millis,
            })
            .collect()
    }

    pub(crate) fn project_view(&self, viewer: &SessionId) -> LeaseStateView {
        let pending = self.project_pending(viewer);
        match self.held.as_ref() {
            Some(held) => LeaseStateView {
                status: LeaseStatus::Held,
                control_epoch: self.control_epoch,
                holder: Some(if &held.session_id == viewer {
                    LeaseHolderRelation::SelfHolder
                } else {
                    LeaseHolderRelation::Other
                }),
                actor: held.actor,
                note: held.note.clone(),
                origin: Some(held.origin),
                acquired_at_millis: Some(held.acquired_at_millis),
                expires_at_millis: held.expires_at_millis,
                depth: u32::try_from(self.return_stack.len().saturating_add(1)).unwrap_or(u32::MAX),
                pending,
            },
            None => LeaseStateView {
                status: LeaseStatus::Free,
                control_epoch: self.control_epoch,
                holder: None,
                actor: None,
                note: None,
                origin: None,
                acquired_at_millis: None,
                expires_at_millis: None,
                depth: 0,
                pending,
            },
        }
    }

    pub(crate) fn earliest_deadline_millis(&self, controller_attached: bool) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        let held_deadline = if controller_attached {
            None
        } else {
            self.held
                .as_ref()
                .filter(|h| h.origin == LeaseOrigin::Explicit)
                .and_then(|h| h.expires_at_millis)
        };
        let pending_deadline = self.pending.iter().map(|p| p.expires_at_millis).min();
        match (held_deadline, pending_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

/// Lazy [`StateProvider`] exposing `state://channel/<id>/lease` summaries in
/// `state.list` and `state.subscribe` for open lease-managed channels.
///
/// [`StateProvider::read`] always returns `None` because lease state carries
/// per-reader `self`/`other` relations and is projected per session by
/// `AxpRuntime::read_state` and `AxpRuntime::read_state_batch`.
#[derive(Clone)]
pub(crate) struct LeaseStateProvider {
    channels: Weak<RwLock<HashMap<ChannelId, std::sync::Arc<Channel>>>>,
}

impl std::fmt::Debug for LeaseStateProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseStateProvider").finish()
    }
}

impl LeaseStateProvider {
    pub(crate) fn new(channels: Weak<RwLock<HashMap<ChannelId, std::sync::Arc<Channel>>>>) -> Self {
        Self { channels }
    }
}

impl StateProvider for LeaseStateProvider {
    fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let Some(map_arc) = self.channels.upgrade() else {
            return Vec::new();
        };
        let snapshot: Vec<std::sync::Arc<Channel>> = {
            let guard = map_arc.read().unwrap_or_else(|p| p.into_inner());
            guard.values().cloned().collect()
        };
        let mut entries: Vec<StateSummary> = snapshot
            .into_iter()
            .filter_map(|ch| {
                let (is_open, lease_managed, revision) = ch.lease_summary_meta();
                if !is_open || !lease_managed {
                    return None;
                }
                let uri = lease_uri(ch.id());
                if prefix.is_none_or(|p| uri.starts_with(p)) {
                    Some(StateSummary {
                        uri,
                        content_type: LEASE_STATE_CONTENT_TYPE.to_owned(),
                        revision,
                    })
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by(|a, b| a.uri.cmp(&b.uri));
        entries
    }

    fn read(&self, _uri: &str) -> Option<StateEntry> {
        // Per-reader `self`/`other` projection is handled in `AxpRuntime::read_state`
        // and `AxpRuntime::read_state_batch`.
        None
    }
}
