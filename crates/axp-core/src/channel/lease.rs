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
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, RwLock, Weak};
use std::time::Duration;

use axp_proto::{
    ChannelId, ChannelRole, LeaseAcquireResponse, LeaseActor, LeaseEndReason, LeaseHolderRelation,
    LeaseId, LeaseMode, LeaseOrigin, LeasePassReason, LeaseReleaseResponse, LeaseRenewResponse,
    LeaseRoleReason, LeaseState, LeaseStateView, LeaseStatus, PendingLeaseView, SessionId,
    StateEntry, StateSummary,
};
use serde::{Deserialize, Serialize};

use super::{
    AttachmentCommand, AttachmentState, CHANNEL_STATE_URI_PREFIX, Channel, ChannelControlFrame,
    ChannelDetachReason, ChannelState, ChannelStateInner, LeasePostActions, PendingDetach,
    UpApplyOutcome, now_millis, record_session_audit,
};

/// Bounded wait for a terminal keeper to acknowledge `LeaseCommit` (RFC 0009 §9).
const KEEPER_LEASE_COMMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Least and most wait between two sends of a lease table the keeper did not
/// commit (RFC 0009 §9).
const KEEPER_COMMIT_RETRY_MIN: Duration = Duration::from_millis(250);
const KEEPER_COMMIT_RETRY_MAX: Duration = Duration::from_secs(2);

type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// A runtime for lease commits started from a thread with no Tokio runtime.
static LEASE_HELPER_TX: LazyLock<tokio::sync::mpsc::UnboundedSender<BoxedTask>> =
    LazyLock::new(|| {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BoxedTask>();
        let _ = std::thread::Builder::new()
            .name("axp-lease-commit-helper".to_owned())
            .spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(async move {
                        while let Some(fut) = rx.recv().await {
                            tokio::spawn(fut);
                        }
                    });
                }
            });
        tx
    });

/// Run `fut` on the caller's runtime, or on the lease helper runtime when the
/// caller has none.
fn spawn_lease_task<F>(fut: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        let _ = LEASE_HELPER_TX.send(Box::pin(fut));
    }
}

/// Post actions a keeper channel holds back until the keeper commits the
/// lease table they come from (RFC 0009 §9).
pub(crate) struct KeeperHeldActions {
    commands: Vec<(
        tokio::sync::mpsc::UnboundedSender<AttachmentCommand>,
        AttachmentCommand,
    )>,
    notify_state_rev: Option<u64>,
}

use crate::StateProvider;
use crate::error::{Error, Result};
use crate::keeper::protocol::{InputFence, QueuedInput};
use crate::session::AuditEventKind;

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

/// Deferred demotion/takeover notification emitted once a draining-to-free
/// `up_queue` finishes (or is finalized by a subsequent `lease_acquire`/`attach`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingDrainFinish {
    pub(crate) attachment_id: Option<u64>,
    pub(crate) demoted_lease_aware: bool,
}

/// Serializable snapshot of an active held lease (RFC 0009 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldLeaseSnapshot {
    /// Active lease identifier.
    pub lease_id: LeaseId,
    /// Holding session identifier.
    pub session_id: SessionId,
    /// Explicit or implicit origin.
    pub origin: LeaseOrigin,
    /// Optional actor classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional holder note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Lease TTL in milliseconds.
    pub ttl_ms: u64,
    /// Wall-clock acquisition time in Unix milliseconds.
    pub acquired_at_millis: u64,
    /// Wall-clock expiration deadline in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_millis: Option<u64>,
}

/// Serializable snapshot of a displaced return-stack entry (RFC 0009 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnStackEntrySnapshot {
    /// Prior holder session identifier.
    pub session_id: SessionId,
    /// Explicit or implicit origin.
    pub origin: LeaseOrigin,
    /// Optional actor classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional holder note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Lease TTL in milliseconds.
    pub ttl_ms: u64,
}

/// Serializable snapshot of a pending control-lease request (RFC 0009 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRequestSnapshot {
    /// Pending request lease identifier.
    pub lease_id: LeaseId,
    /// Requesting session identifier.
    pub session_id: SessionId,
    /// Optional actor classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LeaseActor>,
    /// Optional request note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Requested lease TTL in milliseconds.
    pub ttl_ms: u64,
    /// Wall-clock request expiration time in Unix milliseconds.
    pub expires_at_millis: u64,
}

/// Serializable snapshot of a channel's [`LeaseTable`] stored in a terminal
/// keeper across server restarts (RFC 0009 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseTableSnapshot {
    /// Whether lease management is enabled on the channel.
    pub enabled: bool,
    /// Current monotonic control epoch.
    pub control_epoch: u64,
    /// Bounded `(control_epoch, epoch_end_seq)` history ring (max 16 entries).
    #[serde(default)]
    pub epoch_history: Vec<(u64, u64)>,
    /// Currently held lease, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<HeldLeaseSnapshot>,
    /// Displaced holder return stack (bottom to top).
    #[serde(default)]
    pub return_stack: Vec<ReturnStackEntrySnapshot>,
    /// Pending lease requests in FIFO order.
    #[serde(default)]
    pub pending: Vec<PendingRequestSnapshot>,
    /// Monotonic lease state revision counter.
    pub state_revision: u64,
    /// First upstream `seq` belonging to `control_epoch`.
    pub current_epoch_start_seq: u64,
    /// Where the last hand-over cut the input. Absent in a table written
    /// before 0.10.1, where every epoch change cut it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputFence>,
}

/// One `LeaseCommit`: the table, its epoch and its input fence, read under
/// one lock (RFC 0009 §9).
pub(crate) struct KeeperLeaseCommit {
    pub(crate) table_json: String,
    pub(crate) control_epoch: u64,
    pub(crate) input: InputFence,
}

/// Per-channel control-lease state machine stored inside `ChannelStateInner`.
#[derive(Debug, Clone)]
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
    pub(crate) draining_finish: Option<PendingDrainFinish>,
    pub(crate) current_epoch_start_seq: u64,
    /// Where the last hand-over cut the input. A change that gives control
    /// to no other session leaves it, so the queued input still applies.
    pub(crate) input: InputFence,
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
            draining_finish: None,
            current_epoch_start_seq: 0,
            input: InputFence::default(),
        }
    }

    /// The table as one `LeaseCommit`.
    pub(crate) fn keeper_commit(&self) -> Result<KeeperLeaseCommit> {
        let table_json =
            serde_json::to_string(&self.to_snapshot()).map_err(|e| Error::ExecutionFailed {
                reason: format!("serialize lease table snapshot failed: {e}"),
            })?;
        Ok(KeeperLeaseCommit {
            table_json,
            control_epoch: self.control_epoch,
            input: self.input,
        })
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

    pub(crate) fn to_snapshot(&self) -> LeaseTableSnapshot {
        LeaseTableSnapshot {
            enabled: self.enabled,
            control_epoch: self.control_epoch,
            epoch_history: self.epoch_history.iter().copied().collect(),
            held: self.held.as_ref().map(|h| HeldLeaseSnapshot {
                lease_id: h.lease_id.clone(),
                session_id: h.session_id.clone(),
                origin: h.origin,
                actor: h.actor,
                note: h.note.clone(),
                ttl_ms: h.ttl_ms,
                acquired_at_millis: h.acquired_at_millis,
                expires_at_millis: h.expires_at_millis,
            }),
            return_stack: self
                .return_stack
                .iter()
                .map(|e| ReturnStackEntrySnapshot {
                    session_id: e.session_id.clone(),
                    origin: e.origin,
                    actor: e.actor,
                    note: e.note.clone(),
                    ttl_ms: e.ttl_ms,
                })
                .collect(),
            pending: self
                .pending
                .iter()
                .map(|p| PendingRequestSnapshot {
                    lease_id: p.lease_id.clone(),
                    session_id: p.session_id.clone(),
                    actor: p.actor,
                    note: p.note.clone(),
                    ttl_ms: p.ttl_ms,
                    expires_at_millis: p.expires_at_millis,
                })
                .collect(),
            state_revision: self.state_revision,
            current_epoch_start_seq: self.current_epoch_start_seq,
            input: Some(self.input),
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
                if !is_open || !lease_managed || ch.awaits_lease_table() {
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

impl Channel {
    pub(crate) fn finish_pending_drain_locked(
        st: &mut ChannelStateInner,
        new_epoch: u64,
        epoch_end_seq: u64,
        actions: &mut LeasePostActions,
    ) {
        let Some(pending) = st.lease.draining_finish.take() else {
            return;
        };
        let Some(att_id) = pending.attachment_id else {
            return;
        };
        if pending.demoted_lease_aware {
            if let Some(obs) = st.observers.get_mut(&att_id) {
                if obs.fenced_until_epoch.is_some_and(|e| e < new_epoch) {
                    obs.fenced_until_epoch = Some(new_epoch);
                }
                if obs.hello_written {
                    let final_up_ack = if epoch_end_seq > obs.up_ack_min_seq {
                        Some(epoch_end_seq.saturating_sub(1))
                    } else {
                        None
                    };
                    actions.commands.push((
                        obs.cmd_tx.clone(),
                        AttachmentCommand::RoleChanged {
                            frame: ChannelControlFrame::Role {
                                role: ChannelRole::Observe,
                                reason: LeaseRoleReason::Released,
                                control_epoch: new_epoch,
                                up_next_seq: st.up_next_seq,
                                epoch_end_seq: Some(epoch_end_seq),
                                lease_id: None,
                                actor: None,
                            },
                            final_up_ack,
                        },
                    ));
                }
            }
        } else if let Some(obs) = st.observers.remove(&att_id) {
            let cmd_tx = obs.cmd_tx.clone();
            actions.detaches.push(PendingDetach {
                att: obs,
                was_controller: false,
                reason: ChannelDetachReason::ControlTaken {
                    control_epoch: new_epoch,
                    epoch_end_seq,
                },
                role: ChannelRole::Control,
            });
            actions.commands.push((
                cmd_tx,
                AttachmentCommand::ControlTaken {
                    control_epoch: new_epoch,
                    epoch_end_seq,
                },
            ));
        }
    }

    pub(crate) fn finalize_draining_epoch_deferred_locked(
        st: &mut ChannelStateInner,
        caller_session: &SessionId,
        actions: &mut LeasePostActions,
    ) -> u64 {
        if let Some(drain_epoch) = st.lease.draining_free_epoch.take() {
            let same_session =
                st.lease.draining_free_session.take().as_ref() == Some(caller_session);
            let epoch_end_seq = if same_session {
                // Same-session reconnect/re-acquire preserves queued input;
                // every queued frame `< st.up_next_seq` will apply.
                st.up_next_seq
            } else {
                Self::discard_up_queue_deferred_locked(st, actions);
                Self::compute_epoch_end_seq(st)
            };
            st.lease.record_epoch_end(drain_epoch, epoch_end_seq);
            st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
            st.lease.current_epoch_start_seq = st.up_next_seq;
            actions.wake_up_drain = true;
            Self::finish_pending_drain_locked(st, st.lease.control_epoch, epoch_end_seq, actions);

            // Free -> held transition for the new lease (without discarding `up_queue`
            // on same-session reconnect).
            let free_epoch = st.lease.control_epoch;
            st.lease.record_epoch_end(free_epoch, epoch_end_seq);
            st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
            if !same_session {
                Self::cut_input_locked(st);
            }
            free_epoch
        } else {
            Self::end_epoch_handover_deferred_locked(st, actions).0
        }
    }

    /// End the current epoch when control passes to no session. Queued input
    /// applies first, and the epoch then ends with it. Returns the epoch when
    /// it ended here.
    fn end_epoch_to_free_locked(st: &mut ChannelStateInner, ended: &SessionId) -> Option<u64> {
        let epoch = st.lease.control_epoch;
        if Self::has_unapplied_input(st) {
            st.lease.draining_free_epoch = Some(epoch);
            st.lease.draining_free_session = Some(ended.clone());
            return None;
        }
        let epoch_end_seq = Self::compute_epoch_end_seq(st);
        st.lease.record_epoch_end(epoch, epoch_end_seq);
        st.lease.control_epoch = epoch.saturating_add(1);
        st.lease.current_epoch_start_seq = st.up_next_seq;
        Some(epoch)
    }

    #[allow(clippy::too_many_arguments)]
    fn demote_controller_locked(
        &self,
        st: &mut ChannelStateInner,
        reason: LeaseRoleReason,
        new_epoch: u64,
        epoch_end_seq: u64,
        actor: Option<LeaseActor>,
        unstacked: bool,
        actions: &mut LeasePostActions,
    ) -> Option<u64> {
        let mut ctrl = st.controller.take()?;
        if ctrl.lease_aware {
            let final_up_ack = if epoch_end_seq > ctrl.up_ack_min_seq {
                Some(epoch_end_seq.saturating_sub(1))
            } else {
                None
            };
            let att_id = ctrl.id;
            let hello_written = ctrl.hello_written;
            let cmd_tx = ctrl.cmd_tx.clone();
            let win_notify = Arc::clone(&ctrl.window_notify);
            ctrl.role = ChannelRole::Observe;
            ctrl.fenced_until_epoch = Some(new_epoch);
            ctrl.window_full_since = None;
            if unstacked {
                st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
                ctrl.demoted_unstacked_since = Some(st.next_unstack_seq);
            }
            st.observers.insert(att_id, ctrl);
            if hello_written {
                actions.commands.push((
                    cmd_tx,
                    AttachmentCommand::RoleChanged {
                        frame: ChannelControlFrame::Role {
                            role: ChannelRole::Observe,
                            reason,
                            control_epoch: new_epoch,
                            up_next_seq: st.up_next_seq,
                            epoch_end_seq: Some(epoch_end_seq),
                            lease_id: None,
                            actor,
                        },
                        final_up_ack,
                    },
                ));
            }
            actions.wake_windows.push(win_notify);
            actions.wake_source = true;
            Some(att_id)
        } else {
            let detach_reason = ChannelDetachReason::ControlTaken {
                control_epoch: new_epoch,
                epoch_end_seq,
            };
            let cmd_tx = ctrl.cmd_tx.clone();
            actions.detaches.push(PendingDetach {
                att: ctrl,
                was_controller: true,
                reason: detach_reason,
                role: ChannelRole::Control,
            });
            actions.commands.push((
                cmd_tx,
                AttachmentCommand::ControlTaken {
                    control_epoch: new_epoch,
                    epoch_end_seq,
                },
            ));
            actions.wake_source = true;
            None
        }
    }

    fn unstack_and_evict_observers_locked(
        &self,
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
    ) {
        let mut newly_unstacked: Vec<u64> = st
            .observers
            .iter()
            .filter_map(|(&id, obs)| {
                (obs.attach_requested_role == ChannelRole::Control
                    && obs.demoted_unstacked_since.is_none()
                    && !Self::is_attachment_stacked(st, id))
                .then_some(id)
            })
            .collect();
        newly_unstacked.sort_unstable();
        for id in newly_unstacked {
            st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
            let seq = st.next_unstack_seq;
            if let Some(obs) = st.observers.get_mut(&id) {
                obs.demoted_unstacked_since = Some(seq);
            }
        }

        let mut counted = Self::counted_observers_len(st);
        let max_obs = self.limits.max_observers as usize;
        while counted > max_obs {
            let victim_id = st
                .observers
                .iter()
                .filter_map(|(&id, obs)| obs.demoted_unstacked_since.map(|seq| (seq, id)))
                .min()
                .map(|(_, id)| id);
            let Some(id) = victim_id else {
                break;
            };
            if let Some(obs) = st.observers.remove(&id) {
                counted = counted.saturating_sub(1);
                let role = obs.role;
                let cmd_tx = obs.cmd_tx.clone();
                actions.detaches.push(PendingDetach {
                    att: obs,
                    was_controller: false,
                    reason: ChannelDetachReason::ObserverLimit,
                    role,
                });
                actions
                    .commands
                    .push((cmd_tx, AttachmentCommand::EvictObserver));
            } else {
                break;
            }
        }
    }

    fn pop_live_pending_locked(&self, st: &mut ChannelStateInner) -> Option<PendingRequest> {
        while let Some(req) = st.lease.pending.pop_front() {
            if self.is_session_active_with_control(&req.session_id)
                && self.can_session_hold_env_lease(&req.session_id)
            {
                return Some(req);
            }
        }
        None
    }

    fn pop_live_restore_locked(&self, st: &mut ChannelStateInner) -> Option<ReturnStackEntry> {
        while let Some(entry) = st.lease.return_stack.pop() {
            let implicit_ok = entry.origin != LeaseOrigin::Implicit
                || entry
                    .demoted_attachment_id
                    .is_some_and(|id| st.observers.contains_key(&id));
            if implicit_ok
                && self.is_session_active_with_control(&entry.session_id)
                && self.can_session_hold_env_lease(&entry.session_id)
            {
                return Some(entry);
            }
        }
        None
    }

    fn notify_session_lease_granted_locked(
        st: &ChannelStateInner,
        session_id: &SessionId,
        lease_id: &LeaseId,
        control_epoch: u64,
        actions: &mut LeasePostActions,
    ) {
        let frame = ChannelControlFrame::LeaseGranted {
            lease_id: lease_id.clone(),
            control_epoch,
            up_next_seq: st.up_next_seq,
        };
        for obs in st.observers.values() {
            if &obs.attaching_session_id == session_id && obs.hello_written {
                actions.commands.push((
                    obs.cmd_tx.clone(),
                    AttachmentCommand::LeaseGranted(frame.clone()),
                ));
            }
        }
    }

    fn install_granted_request_locked(
        &self,
        st: &mut ChannelStateInner,
        req: PendingRequest,
        from_session: &SessionId,
        now: u64,
        actions: &mut LeasePostActions,
    ) {
        let new_epoch = st.lease.control_epoch;
        let expires_at = now.saturating_add(req.ttl_ms);
        let to_session = req.session_id.clone();
        let lease_id = req.lease_id.clone();
        st.lease.held = Some(HeldLease {
            lease_id: lease_id.clone(),
            session_id: to_session.clone(),
            origin: LeaseOrigin::Explicit,
            actor: req.actor,
            note: req.note,
            ttl_ms: req.ttl_ms,
            acquired_at_millis: now,
            expires_at_millis: Some(expires_at),
            implicit_attachment_id: None,
        });
        Self::notify_session_lease_granted_locked(st, &to_session, &lease_id, new_epoch, actions);
        actions.audits.push((
            from_session.clone(),
            AuditEventKind::LeasePassed {
                channel_id: self.channel_id.clone(),
                from_session_id: from_session.clone(),
                to_session_id: to_session.clone(),
                reason: LeasePassReason::Granted,
            },
        ));
        actions.audits.push((
            to_session,
            AuditEventKind::LeasePassed {
                channel_id: self.channel_id.clone(),
                from_session_id: from_session.clone(),
                to_session_id: req.session_id,
                reason: LeasePassReason::Granted,
            },
        ));
        actions.wake_lease_timer = true;
    }

    pub(super) fn cancel_session_pending_locked(
        &self,
        st: &mut ChannelStateInner,
        session_id: &SessionId,
        end_reason: LeaseEndReason,
        actions: &mut LeasePostActions,
    ) -> bool {
        let mut removed_any = false;
        let mut i = 0;
        while i < st.lease.pending.len() {
            if &st.lease.pending[i].session_id == session_id {
                if let Some(req) = st.lease.pending.remove(i) {
                    removed_any = true;
                    actions.removed_leases.push(req.lease_id.clone());
                    actions.audits.push((
                        req.session_id,
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: req.lease_id,
                            end_reason,
                        },
                    ));
                }
            } else {
                i += 1;
            }
        }
        removed_any
    }

    pub(crate) fn on_attachment_removed_locked(
        &self,
        st: &mut ChannelStateInner,
        att: AttachmentState,
        was_controller: bool,
        reason: ChannelDetachReason,
    ) -> LeasePostActions {
        let mut actions = LeasePostActions::default();
        let att_id = att.id;
        let att_role = if was_controller {
            ChannelRole::Control
        } else {
            att.role
        };
        let att_sid = att.attaching_session_id.clone();

        actions.detaches.push(PendingDetach {
            att,
            was_controller,
            reason: reason.clone(),
            role: att_role,
        });
        if was_controller {
            actions.wake_source = true;
        }

        if !st.lease.enabled || st.state == ChannelState::Closed {
            return actions;
        }

        let now = now_millis();

        // Remove any implicit return-stack entry bound to this attachment.
        let stack_before = st.lease.return_stack.len();
        st.lease.return_stack.retain(|e| {
            !(e.origin == LeaseOrigin::Implicit && e.demoted_attachment_id == Some(att_id))
        });
        let mut state_changed = st.lease.return_stack.len() != stack_before;

        if was_controller && let Some(held) = st.lease.held.as_mut() {
            match held.origin {
                LeaseOrigin::Explicit => {
                    // Explicit lease outlives detachment and starts/resets its TTL timer.
                    held.expires_at_millis = Some(now.saturating_add(held.ttl_ms));
                    actions.wake_lease_timer = true;
                    state_changed = true;
                }
                LeaseOrigin::Implicit => {
                    if held.implicit_attachment_id == Some(att_id) || held.session_id == att_sid {
                        let ended_held = st.lease.held.take();
                        if let Some(ended) = ended_held {
                            let end_reason = match reason {
                                ChannelDetachReason::Revoked => LeaseEndReason::SessionEnded,
                                _ => LeaseEndReason::Released,
                            };
                            actions.removed_leases.push(ended.lease_id.clone());
                            actions.audits.push((
                                ended.session_id.clone(),
                                AuditEventKind::LeaseEnded {
                                    channel_id: self.channel_id.clone(),
                                    lease_id: ended.lease_id,
                                    end_reason,
                                },
                            ));
                            // Implicit end acts as `restore: false`: clear stack.
                            st.lease.return_stack.clear();
                            self.unstack_and_evict_observers_locked(st, &mut actions);

                            if let Some(next_req) = self.pop_live_pending_locked(st) {
                                Self::end_epoch_handover_locked(st);
                                self.install_granted_request_locked(
                                    st,
                                    next_req,
                                    &ended.session_id,
                                    now,
                                    &mut actions,
                                );
                            } else {
                                Self::end_epoch_to_free_locked(st, &ended.session_id);
                            }
                            state_changed = true;
                        }
                    }
                }
            }
        }

        if state_changed {
            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            actions.notify_state_rev = Some(st.lease.state_revision);
        }

        actions
    }

    /// Take the gate that orders lease changes on a keeper channel. A
    /// restored channel holds it until its keeper returned the lease table.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeeperNotReady`] when the gate stays taken for
    /// `KEEPER_LEASE_COMMIT_TIMEOUT`.
    pub(crate) async fn lock_keeper_lease(&self) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let gate = Arc::clone(&self.keeper_lease_gate).lock_owned();
        tokio::time::timeout(KEEPER_LEASE_COMMIT_TIMEOUT, gate)
            .await
            .map_err(|_| self.keeper_not_ready())
    }

    pub(crate) fn keeper_not_ready(&self) -> Error {
        Error::KeeperNotReady {
            channel_id: self.channel_id.clone(),
        }
    }

    /// Wait until the lease state of a restored channel is known. Returns at
    /// once for every other channel.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeeperNotReady`] when the keeper stays silent.
    pub(crate) async fn wait_lease_table(&self) -> Result<()> {
        if self.awaits_lease_table() {
            self.lock_keeper_lease().await?;
            // The gate is also free when the reconnect ended without a table.
            if self.awaits_lease_table() {
                return Err(self.keeper_not_ready());
            }
        }
        Ok(())
    }

    /// Record that the keeper returned the lease table, and tell the state
    /// subscribers.
    pub(crate) fn lease_table_returned(&self) {
        self.lease_table_pending
            .store(false, std::sync::atomic::Ordering::Release);
        let (open, managed, revision) = self.lease_summary_meta();
        if open && managed {
            self.notify_lease_state_changed(revision);
        }
    }

    pub(crate) async fn commit_lease_to_keeper(
        &self,
        commit: KeeperLeaseCommit,
    ) -> Result<(u64, Option<u64>)> {
        let Some(bridge) = self.keeper_bridge() else {
            return Ok((commit.control_epoch, None));
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if !bridge.send(super::KeeperChannelCmd::LeaseCommit {
            commit,
            reply: reply_tx,
        }) {
            return Err(Error::ExecutionFailed {
                reason: "terminal keeper channel closed before LeaseCommit".to_owned(),
            });
        }
        match tokio::time::timeout(KEEPER_LEASE_COMMIT_TIMEOUT, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::ExecutionFailed {
                reason: "terminal keeper dropped LeaseCommit reply".to_owned(),
            }),
            Err(_) => Err(Error::ExecutionFailed {
                reason: "timed out waiting for terminal keeper LeaseCommitted".to_owned(),
            }),
        }
    }

    pub(crate) fn capture_lease_rollback_locked(
        &self,
        st: &ChannelStateInner,
    ) -> LeaseTransitionRollback {
        let mut attachment_meta =
            Vec::with_capacity(st.observers.len() + usize::from(st.controller.is_some()));
        if let Some(c) = st.controller.as_ref() {
            attachment_meta.push((
                c.id,
                c.role,
                c.fenced_until_epoch,
                c.demoted_unstacked_since,
                c.window_full_since,
            ));
        }
        for o in st.observers.values() {
            attachment_meta.push((
                o.id,
                o.role,
                o.fenced_until_epoch,
                o.demoted_unstacked_since,
                o.window_full_since,
            ));
        }
        LeaseTransitionRollback {
            lease: st.lease.clone(),
            restored_input: st.restored_input,
            next_unstack_seq: st.next_unstack_seq,
            controller_id: st.controller.as_ref().map(|c| c.id),
            attachment_meta,
        }
    }

    pub(crate) fn rollback_lease_locked(
        &self,
        st: &mut ChannelStateInner,
        snap: LeaseTransitionRollback,
        actions: LeasePostActions,
    ) {
        st.lease = snap.lease;
        st.restored_input = snap
            .restored_input
            .filter(|r| st.last_applied_seq.is_none_or(|s| s < r.last_seq));
        st.next_unstack_seq = snap.next_unstack_seq;
        Self::restore_discarded_up_items_locked(st, actions.discarded_up_items);
        for detach in actions.detaches {
            if detach.was_controller {
                if st.controller.is_none() {
                    st.controller = Some(detach.att);
                } else {
                    st.observers.insert(detach.att.id, detach.att);
                }
            } else {
                st.observers.insert(detach.att.id, detach.att);
            }
        }
        let current_ctrl_id = st.controller.as_ref().map(|c| c.id);
        if current_ctrl_id != snap.controller_id {
            if let Some(wrong_ctrl) = st.controller.take() {
                st.observers.insert(wrong_ctrl.id, wrong_ctrl);
            }
            if let Some(orig_id) = snap.controller_id
                && let Some(orig_ctrl) = st.observers.remove(&orig_id)
            {
                st.controller = Some(orig_ctrl);
            }
        }
        for (id, role, fenced_until_epoch, demoted_unstacked_since, window_full_since) in
            snap.attachment_meta
        {
            if let Some(c) = st.controller.as_mut().filter(|c| c.id == id) {
                c.role = role;
                c.fenced_until_epoch = fenced_until_epoch;
                c.demoted_unstacked_since = demoted_unstacked_since;
                c.window_full_since = window_full_since;
            } else if let Some(o) = st.observers.get_mut(&id) {
                o.role = role;
                o.fenced_until_epoch = fenced_until_epoch;
                o.demoted_unstacked_since = demoted_unstacked_since;
                o.window_full_since = window_full_since;
            }
        }
    }

    /// Take the keeper's end of `ended_epoch` over the one computed here: only
    /// the keeper knows which frames it had started to write.
    #[cfg(any(unix, windows))]
    pub(crate) fn set_keeper_epoch_end(&self, ended_epoch: u64, end_seq: u64) {
        let mut st = self.lock_state();
        Self::reconcile_keeper_epoch_end_locked(
            &mut st,
            &mut LeasePostActions::default(),
            ended_epoch,
            end_seq,
        );
    }

    pub(crate) fn reconcile_keeper_epoch_end_locked(
        st: &mut ChannelStateInner,
        actions: &mut LeasePostActions,
        ended_epoch: u64,
        keeper_end_seq: u64,
    ) {
        if let Some((_, end_seq)) = st
            .lease
            .epoch_history
            .iter_mut()
            .rev()
            .find(|(e, _)| *e == ended_epoch)
        {
            *end_seq = keeper_end_seq;
        }
        // An epoch that ended while its input was still queued recorded that
        // input as applied. This hand-over discarded it.
        for (_, end_seq) in &mut st.lease.epoch_history {
            *end_seq = (*end_seq).min(keeper_end_seq);
        }
        let target_new_epoch = ended_epoch.saturating_add(1);
        for (_, cmd) in &mut actions.commands {
            match cmd {
                AttachmentCommand::RoleChanged {
                    frame:
                        ChannelControlFrame::Role {
                            control_epoch,
                            epoch_end_seq: Some(end_seq),
                            ..
                        },
                    final_up_ack,
                } if *control_epoch == target_new_epoch => {
                    *end_seq = keeper_end_seq;
                    if let Some(ack) = final_up_ack
                        && *ack >= keeper_end_seq
                    {
                        *final_up_ack = (keeper_end_seq > 0).then(|| keeper_end_seq - 1);
                    }
                }
                AttachmentCommand::ControlTaken {
                    control_epoch,
                    epoch_end_seq,
                } if *control_epoch == target_new_epoch => {
                    *epoch_end_seq = keeper_end_seq;
                }
                _ => {}
            }
        }
        for detach in &mut actions.detaches {
            if let ChannelDetachReason::ControlTaken {
                control_epoch,
                epoch_end_seq,
            } = &mut detach.reason
                && *control_epoch == target_new_epoch
            {
                *epoch_end_seq = keeper_end_seq;
            }
        }
    }

    /// Apply `actions` after a lease change. On a keeper channel whose
    /// change the keeper has not committed yet, role changes, grants and the
    /// state notification wait for an async commit (RFC 0009 §9).
    pub(crate) fn emit_post_actions(&self, mut actions: LeasePostActions) {
        let held = if actions.notify_state_rev.is_some()
            && !actions.skip_keeper_commit
            && self.keeper_bridge().is_some()
        {
            let mut commands = Vec::new();
            let mut rest = Vec::with_capacity(actions.commands.len());
            for (tx, cmd) in actions.commands.drain(..) {
                if matches!(
                    cmd,
                    AttachmentCommand::RoleChanged { .. } | AttachmentCommand::LeaseGranted(_)
                ) {
                    commands.push((tx, cmd));
                } else {
                    rest.push((tx, cmd));
                }
            }
            actions.commands = rest;
            Some(KeeperHeldActions {
                commands,
                notify_state_rev: actions.notify_state_rev.take(),
            })
        } else {
            None
        };

        for item in actions.discarded_up_items.drain(..) {
            let _ = item.ack_tx.send(UpApplyOutcome::Discarded);
        }
        for (sid, kind) in actions.audits {
            record_session_audit(&self.sessions, &sid, kind);
        }
        for detach in actions.detaches {
            let sid = detach.att.attaching_session_id;
            let _ = detach.att.detach_tx.send(Some(detach.reason));
            detach.att.window_notify.notify_waiters();
            self.record_detached_audit(&sid, detach.role);
        }
        for (cmd_tx, cmd) in actions.commands {
            let _ = cmd_tx.send(cmd);
        }
        for win in actions.wake_windows {
            win.notify_waiters();
        }
        if actions.wake_source {
            self.source_resume_notify.notify_waiters();
        }
        if actions.wake_lease_timer {
            self.lease_timer_wake.notify_waiters();
        }
        if actions.wake_up_drain {
            self.up_drain_notify.notify_waiters();
        }
        if let Some(rev) = actions.notify_state_rev {
            self.notify_lease_state_changed(rev);
        }
        if let Some(rev) = actions.notify_state_removed_rev {
            self.notify_lease_state_removed(rev);
        }
        if !actions.added_leases.is_empty() || !actions.removed_leases.is_empty() {
            let index = self
                .lease_index
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let mut guard = index.write().unwrap_or_else(|p| p.into_inner());
            for id in actions.removed_leases {
                guard.remove(&id);
            }
            for id in actions.added_leases {
                guard.insert(id, self.channel_id.clone());
            }
        }
        if let Some(held) = held
            && let Some(channel) = self.self_arc()
        {
            // Taking the gate here, when it is free, keeps this commit ahead
            // of any lease request that starts after this change.
            let gate = Arc::clone(&self.keeper_lease_gate).try_lock_owned().ok();
            spawn_lease_task(channel.commit_held_lease_actions(gate, held));
        }
    }

    /// Commit the current lease table to the keeper, then send the actions
    /// held for that commit. A commit the keeper does not acknowledge is
    /// sent again with backoff until it lands, the channel closes, or the
    /// keeper link ends (RFC 0009 §9).
    async fn commit_held_lease_actions(
        self: Arc<Self>,
        gate: Option<tokio::sync::OwnedMutexGuard<()>>,
        mut held: KeeperHeldActions,
    ) {
        let _gate = match gate {
            Some(g) => g,
            None => Arc::clone(&self.keeper_lease_gate).lock_owned().await,
        };
        let mut backoff = KEEPER_COMMIT_RETRY_MIN;
        loop {
            let commit = {
                let st = self.lock_state();
                if st.state != ChannelState::Open {
                    return;
                }
                st.lease.keeper_commit()
            };
            let Ok(commit) = commit else {
                return;
            };
            if let Ok((epoch, end_seq)) = self.commit_lease_to_keeper(commit).await {
                if let Some(end_seq) = end_seq {
                    let mut actions = LeasePostActions {
                        commands: std::mem::take(&mut held.commands),
                        ..Default::default()
                    };
                    Self::reconcile_keeper_epoch_end_locked(
                        &mut self.lock_state(),
                        &mut actions,
                        epoch.saturating_sub(1),
                        end_seq,
                    );
                    held.commands = actions.commands;
                }
                break;
            }
            let link_alive = self.keeper_bridge().is_some_and(|b| !b.is_closed());
            if !link_alive || self.is_detached_for_restart() {
                return;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(KEEPER_COMMIT_RETRY_MAX);
        }
        for (cmd_tx, cmd) in held.commands {
            let _ = cmd_tx.send(cmd);
        }
        if let Some(rev) = held.notify_state_rev {
            self.notify_lease_state_changed(rev);
        }
    }

    pub(crate) fn next_lease_deadline_millis(&self) -> Option<u64> {
        let st = self.lock_state();
        if st.state != ChannelState::Open || !st.lease.enabled {
            return None;
        }
        st.lease.earliest_deadline_millis(st.controller.is_some())
    }

    pub(crate) async fn process_lease_timeouts_async(&self, now: u64) {
        let has_keeper = self.keeper_bridge().is_some();
        let _lease_gate = if has_keeper {
            Some(Arc::clone(&self.keeper_lease_gate).lock_owned().await)
        } else {
            None
        };
        let (mut actions, commit_info) = {
            let mut st = self.lock_state();
            if st.state != ChannelState::Open || !st.lease.enabled {
                return;
            }
            let rollback_snap = has_keeper.then(|| self.capture_lease_rollback_locked(&st));
            let mut actions = LeasePostActions::default();
            let mut changed = false;
            let mut ended_epoch: Option<u64> = None;

            // 1. Expire timed-out pending requests.
            let mut i = 0;
            while i < st.lease.pending.len() {
                if st.lease.pending[i].expires_at_millis <= now {
                    if let Some(req) = st.lease.pending.remove(i) {
                        changed = true;
                        actions.removed_leases.push(req.lease_id.clone());
                        actions.audits.push((
                            req.session_id,
                            AuditEventKind::LeaseEnded {
                                channel_id: self.channel_id.clone(),
                                lease_id: req.lease_id,
                                end_reason: LeaseEndReason::Expired,
                            },
                        ));
                    }
                } else {
                    i += 1;
                }
            }

            // 2. Expire held explicit lease if unattached and past deadline.
            let should_expire_held = st.controller.is_none()
                && st.lease.held.as_ref().is_some_and(|h| {
                    h.origin == LeaseOrigin::Explicit
                        && h.expires_at_millis.is_some_and(|exp| exp <= now)
                });
            if should_expire_held && let Some(held) = st.lease.held.take() {
                changed = true;
                actions.removed_leases.push(held.lease_id.clone());
                actions.audits.push((
                    held.session_id.clone(),
                    AuditEventKind::LeaseEnded {
                        channel_id: self.channel_id.clone(),
                        lease_id: held.lease_id,
                        end_reason: LeaseEndReason::Expired,
                    },
                ));
                // Expiry acts as `restore: false`: clear return stack.
                st.lease.return_stack.clear();
                self.unstack_and_evict_observers_locked(&mut st, &mut actions);

                if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                    let (old_ep, _, _) =
                        Self::end_epoch_handover_deferred_locked(&mut st, &mut actions);
                    ended_epoch = Some(old_ep);
                    self.install_granted_request_locked(
                        &mut st,
                        next_req,
                        &held.session_id,
                        now,
                        &mut actions,
                    );
                } else {
                    ended_epoch = Self::end_epoch_to_free_locked(&mut st, &held.session_id);
                }
            }

            if !changed {
                return;
            }
            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            actions.notify_state_rev = Some(st.lease.state_revision);
            let commit_info = if has_keeper {
                st.lease
                    .keeper_commit()
                    .ok()
                    .map(|commit| (commit, ended_epoch, rollback_snap))
            } else {
                None
            };
            (actions, commit_info)
        };

        if let Some((commit, ended_epoch, rollback_snap)) = commit_info {
            match self.commit_lease_to_keeper(commit).await {
                Ok((_, Some(k_end))) => {
                    if let Some(old_ep) = ended_epoch {
                        let mut st = self.lock_state();
                        Self::reconcile_keeper_epoch_end_locked(
                            &mut st,
                            &mut actions,
                            old_ep,
                            k_end,
                        );
                    }
                    actions.skip_keeper_commit = true;
                }
                Ok((_, None)) => {
                    actions.skip_keeper_commit = true;
                }
                Err(_) => {
                    if let Some(snap) = rollback_snap {
                        let mut st = self.lock_state();
                        self.rollback_lease_locked(&mut st, snap, actions);
                    }
                    return;
                }
            }
        }

        self.emit_post_actions(actions);
    }

    pub(crate) fn on_non_owner_session_closed(&self, session_id: &SessionId) {
        let actions = {
            let mut st = self.lock_state();
            let mut actions = LeasePostActions::default();
            let mut lease_changed = false;

            // Remove any attachments owned by `session_id` without triggering implicit
            // re-handover per attachment before we tear down the session's leases cleanly.
            if let Some(ctrl) = st
                .controller
                .take_if(|c| &c.attaching_session_id == session_id)
            {
                actions.detaches.push(PendingDetach {
                    att: ctrl,
                    was_controller: true,
                    reason: ChannelDetachReason::Revoked,
                    role: ChannelRole::Control,
                });
                actions.wake_source = true;
            }
            let obs_ids: Vec<u64> = st
                .observers
                .iter()
                .filter_map(|(&id, obs)| (&obs.attaching_session_id == session_id).then_some(id))
                .collect();
            for id in obs_ids {
                if let Some(obs) = st.observers.remove(&id) {
                    let role = obs.role;
                    actions.detaches.push(PendingDetach {
                        att: obs,
                        was_controller: false,
                        reason: ChannelDetachReason::Revoked,
                        role,
                    });
                }
            }

            if st.lease.enabled && st.state == ChannelState::Open {
                let stack_before = st.lease.return_stack.len();
                st.lease
                    .return_stack
                    .retain(|e| &e.session_id != session_id);
                if st.lease.return_stack.len() != stack_before {
                    lease_changed = true;
                }
                if self.cancel_session_pending_locked(
                    &mut st,
                    session_id,
                    LeaseEndReason::SessionEnded,
                    &mut actions,
                ) {
                    lease_changed = true;
                }

                if st
                    .lease
                    .held
                    .as_ref()
                    .is_some_and(|h| &h.session_id == session_id)
                    && let Some(held) = st.lease.held.take()
                {
                    lease_changed = true;
                    actions.removed_leases.push(held.lease_id.clone());
                    actions.audits.push((
                        held.session_id.clone(),
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: held.lease_id,
                            end_reason: LeaseEndReason::SessionEnded,
                        },
                    ));
                    // Session end acts as `restore: false`.
                    st.lease.return_stack.clear();

                    let now = now_millis();
                    if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                        Self::end_epoch_handover_locked(&mut st);
                        self.install_granted_request_locked(
                            &mut st,
                            next_req,
                            &held.session_id,
                            now,
                            &mut actions,
                        );
                    } else {
                        Self::end_epoch_to_free_locked(&mut st, &held.session_id);
                    }
                }

                self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                if lease_changed {
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                }
            }

            actions
        };

        self.emit_post_actions(actions);
    }

    pub(crate) async fn lease_acquire(
        &self,
        caller: &SessionId,
        mode: LeaseMode,
        ttl_ms: Option<u64>,
        actor: Option<LeaseActor>,
        note: Option<String>,
    ) -> Result<(LeaseAcquireResponse, bool)> {
        let claimed_lease = self.claim_lease_id()?;
        let has_keeper = self.keeper_bridge().is_some();
        let _lease_gate = if has_keeper {
            Some(self.lock_keeper_lease().await?)
        } else {
            None
        };
        let now = now_millis();
        let (resp, consumed_takeover, mut actions, commit_info) = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::ChannelClosed {
                    channel_id: self.channel_id.clone(),
                });
            }

            let min_ttl = 3u64.saturating_mul(self.limits.ping_interval_ms);
            let effective_ttl = ttl_ms
                .unwrap_or(self.limits.max_lease_ttl_ms)
                .clamp(min_ttl, self.limits.max_lease_ttl_ms);

            let rollback_snap = has_keeper.then(|| self.capture_lease_rollback_locked(&st));
            let mut actions = LeasePostActions::default();
            let mut ended_epoch: Option<u64> = None;

            // 1. Caller already holds the lease.
            let (resp, consumed_takeover, actions) = if st
                .lease
                .held
                .as_ref()
                .is_some_and(|h| &h.session_id == caller)
            {
                let control_epoch = st.lease.control_epoch;
                let depth = u32::try_from(st.lease.return_stack.len().saturating_add(1))
                    .unwrap_or(u32::MAX);
                let upgraded = if let Some(held) = st.lease.held.as_mut() {
                    if held.origin == LeaseOrigin::Implicit {
                        let expires_at = now.saturating_add(effective_ttl);
                        held.origin = LeaseOrigin::Explicit;
                        held.ttl_ms = effective_ttl;
                        held.expires_at_millis = Some(expires_at);
                        held.implicit_attachment_id = None;
                        if actor.is_some() {
                            held.actor = actor;
                        }
                        if note.is_some() {
                            held.note = note;
                        }
                        Some((held.lease_id.clone(), held.actor, Some(expires_at)))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let resp = if let Some((lease_id, held_actor, expires_at)) = upgraded {
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                    actions.audits.push((
                        caller.clone(),
                        AuditEventKind::LeaseAcquired {
                            channel_id: self.channel_id.clone(),
                            lease_id: lease_id.clone(),
                            mode: Some(mode),
                            origin: LeaseOrigin::Explicit,
                            actor: held_actor,
                        },
                    ));
                    LeaseAcquireResponse {
                        lease_id,
                        state: LeaseState::Held,
                        channel_id: self.channel_id.clone(),
                        control_epoch,
                        depth: Some(depth),
                        expires_at_millis: expires_at,
                    }
                } else {
                    let (lease_id, expires_at) = st
                        .lease
                        .held
                        .as_ref()
                        .map(|h| (h.lease_id.clone(), h.expires_at_millis))
                        .unwrap_or_else(|| (LeaseId(String::new()), None));
                    LeaseAcquireResponse {
                        lease_id,
                        state: LeaseState::Held,
                        channel_id: self.channel_id.clone(),
                        control_epoch,
                        depth: Some(depth),
                        expires_at_millis: expires_at,
                    }
                };
                (resp, false, actions)
            } else if st.lease.held.is_none() {
                // 2. Lease is currently free (any mode acquires it immediately).
                ended_epoch = Some(Self::finalize_draining_epoch_deferred_locked(
                    &mut st,
                    caller,
                    &mut actions,
                ));

                self.cancel_session_pending_locked(
                    &mut st,
                    caller,
                    LeaseEndReason::Cancelled,
                    &mut actions,
                );

                let lease_id = claimed_lease.clone();
                actions.added_leases.push(lease_id.clone());
                let expires_at = now.saturating_add(effective_ttl);
                st.lease.held = Some(HeldLease {
                    lease_id: lease_id.clone(),
                    session_id: caller.clone(),
                    origin: LeaseOrigin::Explicit,
                    actor,
                    note,
                    ttl_ms: effective_ttl,
                    acquired_at_millis: now,
                    expires_at_millis: Some(expires_at),
                    implicit_attachment_id: None,
                });
                st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                actions.notify_state_rev = Some(st.lease.state_revision);
                actions.wake_lease_timer = true;
                actions.audits.push((
                    caller.clone(),
                    AuditEventKind::LeaseAcquired {
                        channel_id: self.channel_id.clone(),
                        lease_id: lease_id.clone(),
                        mode: Some(mode),
                        origin: LeaseOrigin::Explicit,
                        actor,
                    },
                ));
                let resp = LeaseAcquireResponse {
                    lease_id,
                    state: LeaseState::Held,
                    channel_id: self.channel_id.clone(),
                    control_epoch: st.lease.control_epoch,
                    depth: Some(
                        u32::try_from(st.lease.return_stack.len().saturating_add(1))
                            .unwrap_or(u32::MAX),
                    ),
                    expires_at_millis: Some(expires_at),
                };
                (resp, mode == LeaseMode::Takeover, actions)
            } else {
                // 3. Lease is held by another session.
                match mode {
                    LeaseMode::IfFree => {
                        let attached_at_millis = st
                            .controller
                            .as_ref()
                            .map(|c| c.attached_at_millis)
                            .or_else(|| st.lease.held.as_ref().map(|h| h.acquired_at_millis))
                            .unwrap_or(now);
                        return Err(Error::ChannelControllerBusy {
                            channel_id: self.channel_id.clone(),
                            attached_at_millis,
                            lease: Some(Box::new(st.lease.project_view(caller))),
                        });
                    }
                    LeaseMode::Request => {
                        if let Some(existing) =
                            st.lease.pending.iter().find(|p| &p.session_id == caller)
                        {
                            return Ok((
                                LeaseAcquireResponse {
                                    lease_id: existing.lease_id.clone(),
                                    state: LeaseState::Pending,
                                    channel_id: self.channel_id.clone(),
                                    control_epoch: st.lease.control_epoch,
                                    depth: None,
                                    expires_at_millis: Some(existing.expires_at_millis),
                                },
                                false,
                            ));
                        }
                        if st.lease.pending.len() >= self.limits.max_lease_requests as usize {
                            return Err(Error::resource_limit(
                                "max_lease_requests",
                                format!(
                                    "max_lease_requests ({}) exceeded for channel `{}`",
                                    self.limits.max_lease_requests, self.channel_id
                                ),
                            ));
                        }
                        let lease_id = claimed_lease.clone();
                        actions.added_leases.push(lease_id.clone());
                        let req_expires_at =
                            now.saturating_add(self.limits.lease_request_timeout_ms);
                        let holder_sid = st.lease.held.as_ref().map(|h| h.session_id.clone());
                        st.lease.pending.push_back(PendingRequest {
                            lease_id: lease_id.clone(),
                            session_id: caller.clone(),
                            actor,
                            note: note.clone(),
                            ttl_ms: effective_ttl,
                            expires_at_millis: req_expires_at,
                        });
                        st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                        actions.notify_state_rev = Some(st.lease.state_revision);
                        actions.wake_lease_timer = true;
                        if let Some(ctrl) = st.controller.as_ref()
                            && ctrl.hello_written
                        {
                            actions.commands.push((
                                ctrl.cmd_tx.clone(),
                                AttachmentCommand::LeaseRequest(
                                    ChannelControlFrame::LeaseRequest {
                                        actor,
                                        note,
                                        expires_at_millis: req_expires_at,
                                    },
                                ),
                            ));
                        }
                        actions.audits.push((
                            caller.clone(),
                            AuditEventKind::LeaseRequested {
                                channel_id: self.channel_id.clone(),
                                lease_id: lease_id.clone(),
                                actor,
                            },
                        ));
                        if let Some(hs) = holder_sid {
                            actions.audits.push((
                                hs,
                                AuditEventKind::LeaseRequested {
                                    channel_id: self.channel_id.clone(),
                                    lease_id: lease_id.clone(),
                                    actor,
                                },
                            ));
                        }
                        let resp = LeaseAcquireResponse {
                            lease_id,
                            state: LeaseState::Pending,
                            channel_id: self.channel_id.clone(),
                            control_epoch: st.lease.control_epoch,
                            depth: None,
                            expires_at_millis: Some(req_expires_at),
                        };
                        (resp, false, actions)
                    }
                    LeaseMode::Takeover => {
                        let Some(prev_held) = st.lease.held.take() else {
                            return Err(Error::ChannelClosed {
                                channel_id: self.channel_id.clone(),
                            });
                        };

                        self.cancel_session_pending_locked(
                            &mut st,
                            caller,
                            LeaseEndReason::Cancelled,
                            &mut actions,
                        );

                        let (old_ep, new_epoch, epoch_end_seq) =
                            Self::end_epoch_handover_deferred_locked(&mut st, &mut actions);
                        ended_epoch = Some(old_ep);
                        let demoted_att_id = self.demote_controller_locked(
                            &mut st,
                            LeaseRoleReason::Takeover,
                            new_epoch,
                            epoch_end_seq,
                            actor,
                            false,
                            &mut actions,
                        );

                        // Remove any duplicate entry of the taking session before pushing.
                        st.lease.return_stack.retain(|e| &e.session_id != caller);

                        let push_entry = !(prev_held.origin == LeaseOrigin::Implicit
                            && demoted_att_id.is_none());
                        let max_stack = (self.limits.max_lease_depth as usize).saturating_sub(1);
                        if push_entry && max_stack > 0 {
                            while st.lease.return_stack.len() >= max_stack {
                                st.lease.return_stack.remove(0);
                            }
                            st.lease.return_stack.push(ReturnStackEntry {
                                session_id: prev_held.session_id.clone(),
                                origin: prev_held.origin,
                                actor: prev_held.actor,
                                note: prev_held.note,
                                ttl_ms: prev_held.ttl_ms,
                                demoted_attachment_id: demoted_att_id,
                            });
                        }

                        self.unstack_and_evict_observers_locked(&mut st, &mut actions);

                        let lease_id = claimed_lease.clone();
                        actions.added_leases.push(lease_id.clone());
                        let expires_at = now.saturating_add(effective_ttl);
                        st.lease.held = Some(HeldLease {
                            lease_id: lease_id.clone(),
                            session_id: caller.clone(),
                            origin: LeaseOrigin::Explicit,
                            actor,
                            note,
                            ttl_ms: effective_ttl,
                            acquired_at_millis: now,
                            expires_at_millis: Some(expires_at),
                            implicit_attachment_id: None,
                        });
                        st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                        actions.notify_state_rev = Some(st.lease.state_revision);
                        actions.wake_lease_timer = true;

                        actions.audits.push((
                            caller.clone(),
                            AuditEventKind::LeaseAcquired {
                                channel_id: self.channel_id.clone(),
                                lease_id: lease_id.clone(),
                                mode: Some(LeaseMode::Takeover),
                                origin: LeaseOrigin::Explicit,
                                actor,
                            },
                        ));
                        actions.removed_leases.push(prev_held.lease_id.clone());
                        let taken_event = AuditEventKind::LeaseTaken {
                            channel_id: self.channel_id.clone(),
                            lease_id: lease_id.clone(),
                            taker_session_id: caller.clone(),
                            previous_holder_session_id: prev_held.session_id.clone(),
                            actor,
                        };
                        actions.audits.push((caller.clone(), taken_event.clone()));
                        actions.audits.push((prev_held.session_id, taken_event));

                        let resp = LeaseAcquireResponse {
                            lease_id,
                            state: LeaseState::Held,
                            channel_id: self.channel_id.clone(),
                            control_epoch: new_epoch,
                            depth: Some(
                                u32::try_from(st.lease.return_stack.len().saturating_add(1))
                                    .unwrap_or(u32::MAX),
                            ),
                            expires_at_millis: Some(expires_at),
                        };
                        (resp, true, actions)
                    }
                }
            };
            let commit_info = if has_keeper && actions.notify_state_rev.is_some() {
                Some((st.lease.keeper_commit()?, ended_epoch, rollback_snap))
            } else {
                None
            };
            (resp, consumed_takeover, actions, commit_info)
        };

        if let Some((commit, ended_epoch, rollback_snap)) = commit_info {
            match self.commit_lease_to_keeper(commit).await {
                Ok((_, Some(k_end))) => {
                    if let Some(old_ep) = ended_epoch {
                        let mut st = self.lock_state();
                        Self::reconcile_keeper_epoch_end_locked(
                            &mut st,
                            &mut actions,
                            old_ep,
                            k_end,
                        );
                    }
                    actions.skip_keeper_commit = true;
                }
                Ok((_, None)) => {
                    actions.skip_keeper_commit = true;
                }
                Err(err) => {
                    if let Some(snap) = rollback_snap {
                        let mut st = self.lock_state();
                        self.rollback_lease_locked(&mut st, snap, actions);
                    }
                    return Err(err);
                }
            }
        }

        self.emit_post_actions(actions);
        Ok((resp, consumed_takeover))
    }

    pub(crate) fn is_held_by(&self, session_id: &SessionId) -> bool {
        let st = self.lock_state();
        st.lease
            .held
            .as_ref()
            .is_some_and(|h| &h.session_id == session_id)
    }

    pub(crate) async fn lease_renew(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        ttl_ms: Option<u64>,
    ) -> Result<LeaseRenewResponse> {
        let has_keeper = self.keeper_bridge().is_some();
        let _lease_gate = if has_keeper {
            Some(self.lock_keeper_lease().await?)
        } else {
            None
        };
        let now = now_millis();
        let (resp, mut actions, commit_info) = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }
            if let Some(pending) = st.lease.pending.iter().find(|p| &p.lease_id == lease_id) {
                if &pending.session_id == caller {
                    return Err(Error::LeaseNotHeld {
                        lease_id: lease_id.clone(),
                    });
                }
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }
            let min_ttl = 3u64.saturating_mul(self.limits.ping_interval_ms);
            let (effective_ttl, new_expires, origin) = {
                let Some(held) = st.lease.held.as_ref() else {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                };
                if &held.lease_id != lease_id || &held.session_id != caller {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                }
                let effective_ttl = ttl_ms
                    .unwrap_or(held.ttl_ms)
                    .clamp(min_ttl, self.limits.max_lease_ttl_ms);
                (
                    effective_ttl,
                    now.saturating_add(effective_ttl),
                    held.origin,
                )
            };
            if origin == LeaseOrigin::Implicit {
                return Err(Error::InvalidParams {
                    reason: "cannot renew an implicit lease; call lease.acquire to upgrade it to an explicit lease"
                        .to_owned(),
                });
            }
            let rollback_snap = has_keeper.then(|| self.capture_lease_rollback_locked(&st));
            if let Some(held) = st.lease.held.as_mut() {
                held.ttl_ms = effective_ttl;
                held.expires_at_millis = Some(new_expires);
            }
            st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            let actions = LeasePostActions {
                notify_state_rev: Some(st.lease.state_revision),
                wake_lease_timer: true,
                ..Default::default()
            };
            let commit_info = if has_keeper {
                Some((st.lease.keeper_commit()?, rollback_snap))
            } else {
                None
            };
            (
                LeaseRenewResponse {
                    lease_id: lease_id.clone(),
                    expires_at_millis: new_expires,
                },
                actions,
                commit_info,
            )
        };
        if let Some((commit, rollback_snap)) = commit_info {
            if let Err(err) = self.commit_lease_to_keeper(commit).await {
                if let Some(snap) = rollback_snap {
                    let mut st = self.lock_state();
                    self.rollback_lease_locked(&mut st, snap, actions);
                }
                return Err(err);
            }
            actions.skip_keeper_commit = true;
        }
        self.emit_post_actions(actions);
        Ok(resp)
    }

    pub(crate) async fn lease_release(
        &self,
        caller: &SessionId,
        lease_id: &LeaseId,
        restore: bool,
    ) -> Result<LeaseReleaseResponse> {
        let claimed_lease = self.claim_lease_id()?;
        let has_keeper = self.keeper_bridge().is_some();
        let _lease_gate = if has_keeper {
            Some(self.lock_keeper_lease().await?)
        } else {
            None
        };
        let (resp, mut actions, commit_info) = {
            let mut st = self.lock_state();
            if !st.lease.enabled {
                return Err(Error::LeaseUnsupported {
                    channel_id: self.channel_id.clone(),
                });
            }
            if st.state == ChannelState::Closed {
                return Err(Error::LeaseNotFound {
                    lease_id: lease_id.clone(),
                });
            }

            let rollback_snap = has_keeper.then(|| self.capture_lease_rollback_locked(&st));
            let mut ended_epoch: Option<u64> = None;

            let (resp, actions) = if let Some(pos) = st
                .lease
                .pending
                .iter()
                .position(|p| &p.lease_id == lease_id)
            {
                let req = match st.lease.pending.get(pos) {
                    Some(p) if &p.session_id == caller => st.lease.pending.remove(pos),
                    _ => {
                        return Err(Error::LeaseNotFound {
                            lease_id: lease_id.clone(),
                        });
                    }
                };
                let mut actions = LeasePostActions::default();
                if let Some(req) = req {
                    actions.removed_leases.push(req.lease_id.clone());
                    actions.audits.push((
                        req.session_id,
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: req.lease_id,
                            end_reason: LeaseEndReason::Cancelled,
                        },
                    ));
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                }
                (
                    LeaseReleaseResponse {
                        ok: true,
                        control_epoch: st.lease.control_epoch,
                    },
                    actions,
                )
            } else {
                let held_matches = st
                    .lease
                    .held
                    .as_ref()
                    .is_some_and(|h| &h.lease_id == lease_id && &h.session_id == caller);
                if !held_matches {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                }
                let Some(held) = st.lease.held.take() else {
                    return Err(Error::LeaseNotFound {
                        lease_id: lease_id.clone(),
                    });
                };

                let mut actions = LeasePostActions::default();
                actions.removed_leases.push(held.lease_id.clone());
                actions.audits.push((
                    held.session_id.clone(),
                    AuditEventKind::LeaseEnded {
                        channel_id: self.channel_id.clone(),
                        lease_id: held.lease_id,
                        end_reason: LeaseEndReason::Released,
                    },
                ));

                let allow_restore = restore && held.origin == LeaseOrigin::Explicit;
                let restore_target = if allow_restore {
                    self.pop_live_restore_locked(&mut st)
                } else {
                    st.lease.return_stack.clear();
                    None
                };
                let pending_target = if restore_target.is_none() {
                    self.pop_live_pending_locked(&mut st)
                } else {
                    None
                };

                let now = now_millis();

                if restore_target.is_some() || pending_target.is_some() {
                    // Hand-over to another session: discard queued input immediately.
                    let (old_ep, new_epoch, epoch_end_seq) =
                        Self::end_epoch_handover_deferred_locked(&mut st, &mut actions);
                    ended_epoch = Some(old_ep);
                    let target_actor = restore_target
                        .as_ref()
                        .and_then(|e| e.actor)
                        .or_else(|| pending_target.as_ref().and_then(|p| p.actor));

                    self.demote_controller_locked(
                        &mut st,
                        LeaseRoleReason::Released,
                        new_epoch,
                        epoch_end_seq,
                        target_actor,
                        true,
                        &mut actions,
                    );

                    if let Some(entry) = restore_target {
                        self.cancel_session_pending_locked(
                            &mut st,
                            &entry.session_id,
                            LeaseEndReason::Cancelled,
                            &mut actions,
                        );
                        let new_lease_id = claimed_lease.clone();
                        actions.added_leases.push(new_lease_id.clone());
                        let (expires_at, implicit_att_id) = match entry.origin {
                            LeaseOrigin::Explicit => (Some(now.saturating_add(entry.ttl_ms)), None),
                            LeaseOrigin::Implicit => (None, entry.demoted_attachment_id),
                        };
                        st.lease.held = Some(HeldLease {
                            lease_id: new_lease_id.clone(),
                            session_id: entry.session_id.clone(),
                            origin: entry.origin,
                            actor: entry.actor,
                            note: entry.note,
                            ttl_ms: entry.ttl_ms,
                            acquired_at_millis: now,
                            expires_at_millis: expires_at,
                            implicit_attachment_id: implicit_att_id,
                        });

                        let upgraded = entry
                            .demoted_attachment_id
                            .and_then(|id| st.observers.remove(&id));
                        if let Some(mut obs) = upgraded {
                            let hello_written = obs.hello_written;
                            let cmd_tx = obs.cmd_tx.clone();
                            let win_notify = Arc::clone(&obs.window_notify);
                            obs.role = ChannelRole::Control;
                            obs.fenced_until_epoch = Some(new_epoch);
                            obs.demoted_unstacked_since = None;
                            obs.window_full_since = if obs.unacked_bytes >= self.limits.window_bytes
                            {
                                Some(tokio::time::Instant::now())
                            } else {
                                None
                            };
                            st.controller = Some(obs);
                            if hello_written {
                                actions.commands.push((
                                    cmd_tx,
                                    AttachmentCommand::RoleChanged {
                                        frame: ChannelControlFrame::Role {
                                            role: ChannelRole::Control,
                                            reason: LeaseRoleReason::Restored,
                                            control_epoch: new_epoch,
                                            up_next_seq: st.up_next_seq,
                                            epoch_end_seq: None,
                                            lease_id: Some(new_lease_id),
                                            actor: entry.actor,
                                        },
                                        final_up_ack: None,
                                    },
                                ));
                            }
                            actions.wake_windows.push(win_notify);
                            actions.wake_source = true;
                        } else {
                            Self::notify_session_lease_granted_locked(
                                &st,
                                &entry.session_id,
                                &new_lease_id,
                                new_epoch,
                                &mut actions,
                            );
                        }

                        actions.audits.push((
                            held.session_id.clone(),
                            AuditEventKind::LeasePassed {
                                channel_id: self.channel_id.clone(),
                                from_session_id: held.session_id.clone(),
                                to_session_id: entry.session_id.clone(),
                                reason: LeasePassReason::Restored,
                            },
                        ));
                        actions.audits.push((
                            entry.session_id.clone(),
                            AuditEventKind::LeasePassed {
                                channel_id: self.channel_id.clone(),
                                from_session_id: held.session_id,
                                to_session_id: entry.session_id,
                                reason: LeasePassReason::Restored,
                            },
                        ));
                        actions.wake_lease_timer = true;
                    } else if let Some(req) = pending_target {
                        self.install_granted_request_locked(
                            &mut st,
                            req,
                            &held.session_id,
                            now,
                            &mut actions,
                        );
                    }

                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    (
                        LeaseReleaseResponse {
                            ok: true,
                            control_epoch: new_epoch,
                        },
                        actions,
                    )
                } else if !Self::has_unapplied_input(&st) {
                    // Release to free with nothing queued: finalize immediately.
                    let old_epoch = st.lease.control_epoch;
                    ended_epoch = Some(old_epoch);
                    let epoch_end_seq = Self::compute_epoch_end_seq(&st);
                    st.lease.record_epoch_end(old_epoch, epoch_end_seq);
                    st.lease.control_epoch = st.lease.control_epoch.saturating_add(1);
                    let new_epoch = st.lease.control_epoch;

                    self.demote_controller_locked(
                        &mut st,
                        LeaseRoleReason::Released,
                        new_epoch,
                        epoch_end_seq,
                        None,
                        true,
                        &mut actions,
                    );
                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;
                    (
                        LeaseReleaseResponse {
                            ok: true,
                            control_epoch: new_epoch,
                        },
                        actions,
                    )
                } else {
                    // Release to free with queued/in-flight input: fence/demote controller
                    // immediately and return non-blockingly; drain completion delivers
                    // `RoleChanged`/`ControlTaken` via `finish_pending_drain_locked`.
                    let drain_epoch = st.lease.control_epoch;
                    let finalized_epoch = drain_epoch.saturating_add(1);
                    st.lease.draining_free_epoch = Some(drain_epoch);
                    st.lease.draining_free_session = Some(caller.clone());

                    let mut demoted_id = None;
                    let mut demoted_lease_aware = false;
                    if let Some(mut ctrl) = st.controller.take() {
                        demoted_id = Some(ctrl.id);
                        demoted_lease_aware = ctrl.lease_aware;
                        let win_notify = Arc::clone(&ctrl.window_notify);
                        ctrl.role = ChannelRole::Observe;
                        ctrl.fenced_until_epoch = Some(finalized_epoch);
                        ctrl.window_full_since = None;
                        st.next_unstack_seq = st.next_unstack_seq.saturating_add(1);
                        ctrl.demoted_unstacked_since = Some(st.next_unstack_seq);
                        st.observers.insert(ctrl.id, ctrl);
                        actions.wake_windows.push(win_notify);
                        actions.wake_source = true;
                    }
                    st.lease.draining_finish = Some(PendingDrainFinish {
                        attachment_id: demoted_id,
                        demoted_lease_aware,
                    });

                    self.unstack_and_evict_observers_locked(&mut st, &mut actions);
                    st.lease.state_revision = st.lease.state_revision.saturating_add(1);
                    actions.notify_state_rev = Some(st.lease.state_revision);
                    actions.wake_lease_timer = true;

                    (
                        LeaseReleaseResponse {
                            ok: true,
                            control_epoch: finalized_epoch,
                        },
                        actions,
                    )
                }
            };
            let commit_info = if has_keeper && actions.notify_state_rev.is_some() {
                Some((st.lease.keeper_commit()?, ended_epoch, rollback_snap))
            } else {
                None
            };
            (resp, actions, commit_info)
        };

        if let Some((commit, ended_epoch, rollback_snap)) = commit_info {
            match self.commit_lease_to_keeper(commit).await {
                Ok((_, Some(k_end))) => {
                    if let Some(old_ep) = ended_epoch {
                        let mut st = self.lock_state();
                        Self::reconcile_keeper_epoch_end_locked(
                            &mut st,
                            &mut actions,
                            old_ep,
                            k_end,
                        );
                    }
                    actions.skip_keeper_commit = true;
                }
                Ok((_, None)) => {
                    actions.skip_keeper_commit = true;
                }
                Err(err) => {
                    if let Some(snap) = rollback_snap {
                        let mut st = self.lock_state();
                        self.rollback_lease_locked(&mut st, snap, actions);
                    }
                    return Err(err);
                }
            }
        }

        self.emit_post_actions(actions);
        Ok(resp)
    }

    /// Serialize the channel's lease table as JSON for atomic commit to a
    /// terminal keeper (`LeaseCommit`, RFC 0009 §9).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExecutionFailed`] if JSON serialization fails.
    pub fn export_lease_table_json(&self) -> Result<String> {
        let snap = {
            let st = self.lock_state();
            st.lease.to_snapshot()
        };
        serde_json::to_string(&snap).map_err(|e| Error::ExecutionFailed {
            reason: format!("serialize lease table snapshot failed: {e}"),
        })
    }

    /// Restore the channel's lease table from `StatusResp.lease_table_json`
    /// after a host restart, ending implicit leases and expiring past-deadline
    /// explicit leases and pending requests (RFC 0009 §9).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidParams`] if `json` is malformed or
    /// [`Error::ChannelClosed`] if the channel is already closed.
    pub fn import_lease_table_json(&self, json: &str) -> Result<()> {
        let _ = self.import_lease_table_json_internal(json, now_millis(), false)?;
        Ok(())
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn import_lease_table_json_for_reattach(
        &self,
        json: &str,
    ) -> Result<Option<KeeperLeaseCommit>> {
        self.import_lease_table_json_internal(json, now_millis(), true)
    }

    #[cfg(test)]
    pub(crate) fn import_lease_table_json_at(&self, json: &str, now: u64) -> Result<()> {
        let _ = self.import_lease_table_json_internal(json, now, false)?;
        Ok(())
    }

    fn import_lease_table_json_internal(
        &self,
        json: &str,
        now: u64,
        defer_keeper_commit: bool,
    ) -> Result<Option<KeeperLeaseCommit>> {
        let snap: LeaseTableSnapshot =
            serde_json::from_str(json).map_err(|e| Error::InvalidParams {
                reason: format!("invalid lease table snapshot JSON: {e}"),
            })?;

        let mut max_lease_num: Option<u64> = None;
        for id in snap
            .held
            .iter()
            .map(|h| &h.lease_id)
            .chain(snap.pending.iter().map(|p| &p.lease_id))
        {
            if let Some(n) = id.0.strip_prefix("l_").and_then(|s| s.parse::<u64>().ok()) {
                max_lease_num = Some(max_lease_num.map_or(n, |cur| cur.max(n)));
            }
        }
        if let Some(max_n) = max_lease_num {
            self.raise_lease_id_floor(max_n.saturating_add(1));
        }

        let (actions, deferred_commit) = {
            let mut st = self.lock_state();
            if st.state == ChannelState::Closed {
                return Err(Error::ChannelClosed {
                    channel_id: self.channel_id.clone(),
                });
            }

            let mut actions = LeasePostActions::default();
            if let Some(prev) = st.lease.held.take() {
                actions.removed_leases.push(prev.lease_id);
            }
            while let Some(prev) = st.lease.pending.pop_front() {
                actions.removed_leases.push(prev.lease_id);
            }

            st.lease.enabled = snap.enabled;
            st.lease.control_epoch = snap.control_epoch;
            st.lease.epoch_history.clear();
            let hist_skip = snap.epoch_history.len().saturating_sub(EPOCH_HISTORY_CAP);
            for (ep, end_seq) in snap.epoch_history.into_iter().skip(hist_skip) {
                st.lease.epoch_history.push_back((ep, end_seq));
            }
            st.lease.state_revision = snap.state_revision.max(1);
            st.lease.current_epoch_start_seq = snap.current_epoch_start_seq;
            st.lease.input = snap.input.unwrap_or(InputFence {
                epoch: snap.control_epoch,
                first_seq: snap.current_epoch_start_seq,
            });
            st.lease.draining_free_epoch = None;
            st.lease.draining_free_session = None;
            st.lease.draining_finish = None;

            let mut state_changed = false;

            // Control attachments drop at restart, so implicit return-stack entries end.
            st.lease.return_stack.clear();
            for entry in snap.return_stack {
                if entry.origin == LeaseOrigin::Explicit {
                    st.lease.return_stack.push(ReturnStackEntry {
                        session_id: entry.session_id,
                        origin: LeaseOrigin::Explicit,
                        actor: entry.actor,
                        note: entry.note,
                        ttl_ms: entry.ttl_ms,
                        demoted_attachment_id: None,
                    });
                } else {
                    state_changed = true;
                }
            }

            // Restore pending requests, expiring any whose deadline elapsed.
            st.lease.pending.clear();
            for req in snap.pending {
                if req.expires_at_millis <= now {
                    state_changed = true;
                    actions.audits.push((
                        req.session_id,
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: req.lease_id,
                            end_reason: LeaseEndReason::Expired,
                        },
                    ));
                } else {
                    st.lease.pending.push_back(PendingRequest {
                        lease_id: req.lease_id,
                        session_id: req.session_id,
                        actor: req.actor,
                        note: req.note,
                        ttl_ms: req.ttl_ms,
                        expires_at_millis: req.expires_at_millis,
                    });
                }
            }

            // Restore held lease; end implicit leases and past-deadline explicit leases.
            match snap.held {
                None => {}
                Some(held) if held.origin == LeaseOrigin::Implicit => {
                    state_changed = true;
                    actions.audits.push((
                        held.session_id.clone(),
                        AuditEventKind::LeaseEnded {
                            channel_id: self.channel_id.clone(),
                            lease_id: held.lease_id,
                            end_reason: LeaseEndReason::Released,
                        },
                    ));
                    st.lease.return_stack.clear();
                    if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                        Self::end_epoch_handover_locked(&mut st);
                        self.install_granted_request_locked(
                            &mut st,
                            next_req,
                            &held.session_id,
                            now,
                            &mut actions,
                        );
                    } else {
                        Self::end_epoch_to_free_locked(&mut st, &held.session_id);
                    }
                }
                Some(held) => {
                    let end_reason = if held.expires_at_millis.is_some_and(|exp| exp <= now) {
                        Some(LeaseEndReason::Expired)
                    } else if !self.is_session_active_with_control(&held.session_id) {
                        // The session ended while no runtime was there to
                        // end its lease.
                        Some(LeaseEndReason::SessionEnded)
                    } else {
                        None
                    };
                    if let Some(end_reason) = end_reason {
                        state_changed = true;
                        actions.audits.push((
                            held.session_id.clone(),
                            AuditEventKind::LeaseEnded {
                                channel_id: self.channel_id.clone(),
                                lease_id: held.lease_id,
                                end_reason,
                            },
                        ));
                        st.lease.return_stack.clear();
                        if let Some(next_req) = self.pop_live_pending_locked(&mut st) {
                            Self::end_epoch_handover_locked(&mut st);
                            self.install_granted_request_locked(
                                &mut st,
                                next_req,
                                &held.session_id,
                                now,
                                &mut actions,
                            );
                        } else {
                            Self::end_epoch_to_free_locked(&mut st, &held.session_id);
                        }
                    } else {
                        st.lease.held = Some(HeldLease {
                            lease_id: held.lease_id,
                            session_id: held.session_id,
                            origin: LeaseOrigin::Explicit,
                            actor: held.actor,
                            note: held.note,
                            ttl_ms: held.ttl_ms,
                            acquired_at_millis: held.acquired_at_millis,
                            expires_at_millis: held.expires_at_millis,
                            implicit_attachment_id: None,
                        });
                    }
                }
            }

            if let Some(held) = st.lease.held.as_ref() {
                actions.added_leases.push(held.lease_id.clone());
            }
            for req in &st.lease.pending {
                actions.added_leases.push(req.lease_id.clone());
            }

            if st.lease.enabled && (st.lease.held.is_some() || !st.lease.pending.is_empty()) {
                actions.wake_lease_timer = true;
            }
            if state_changed {
                st.lease.state_revision = st.lease.state_revision.saturating_add(1);
            }
            let deferred_commit = if defer_keeper_commit && state_changed {
                st.lease.keeper_commit().ok()
            } else {
                None
            };
            if st.lease.enabled {
                actions.notify_state_rev = Some(st.lease.state_revision);
                actions.skip_keeper_commit = !state_changed || defer_keeper_commit;
            }
            (actions, deferred_commit)
        };

        self.emit_post_actions(actions);
        Ok(deferred_commit)
    }
}

pub(crate) struct LeaseTransitionRollback {
    lease: LeaseTable,
    restored_input: Option<QueuedInput>,
    next_unstack_seq: u64,
    controller_id: Option<u64>,
    #[allow(clippy::type_complexity)]
    attachment_meta: Vec<(
        u64,
        ChannelRole,
        Option<u64>,
        Option<u64>,
        Option<tokio::time::Instant>,
    )>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicU64;

    use axp_proto::{ChannelBindingSpec, ChannelDirectionSpec, ChannelDirections, DeliveryClass};

    use super::*;
    use crate::channel::{ChannelLimitsPolicy, ChannelSource, SourceFuture, TerminalControl};
    use crate::{CapabilitySet, SessionOptions, SessionStore};

    struct NoopSource;

    impl ChannelSource for NoopSource {
        fn write_all<'a>(&'a self, _data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn apply_control<'a>(
            &'a self,
            _ctrl: TerminalControl,
        ) -> SourceFuture<'a, std::io::Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn send_hup(&self) {}
    }

    fn open_test_session(sessions: &SessionStore, id: &SessionId) {
        let token = crate::CapToken::generate().expect("token");
        sessions
            .open_with_options(
                id.clone(),
                None,
                axp_proto::EnforcementTier::DevNone,
                CapabilitySet::new(vec![crate::RuntimeCapability::ChannelControl {
                    kind: "terminal".to_owned(),
                    channel_id: None,
                }]),
                token,
                SessionOptions {
                    protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
                    negotiated_profiles: BTreeMap::new(),
                    ..SessionOptions::default()
                },
            )
            .expect("open session");
    }

    fn make_lease_channel(
        sessions: &SessionStore,
        lease_index: &Arc<RwLock<HashMap<LeaseId, ChannelId>>>,
        next_lease_id: &Arc<AtomicU64>,
        owner: &SessionId,
        id: &str,
    ) -> Arc<Channel> {
        let (ch, _) = Channel::new(
            ChannelId(id.to_owned()),
            "terminal".to_owned(),
            owner.clone(),
            None,
            ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            },
            ChannelBindingSpec::ws(),
            ChannelLimitsPolicy::default(),
            Arc::new(NoopSource),
            sessions.clone(),
            None,
            None,
            false,
            true,
        )
        .expect("create channel");
        ch.set_lease_context(Arc::clone(next_lease_id), None, Arc::clone(lease_index));
        ch
    }

    #[tokio::test]
    async fn lease_table_snapshot_round_trip_preserves_explicit_lease_and_expires_on_restart() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_owner".to_owned());
        let human = SessionId("s_human".to_owned());
        open_test_session(&sessions, &owner);
        open_test_session(&sessions, &human);

        let lease_index1 = Arc::new(RwLock::new(HashMap::new()));
        let next_id1 = Arc::new(AtomicU64::new(1));
        let ch1 = make_lease_channel(&sessions, &lease_index1, &next_id1, &owner, "c_1");

        let (acq, _) = ch1
            .lease_acquire(
                &human,
                LeaseMode::IfFree,
                Some(60_000),
                Some(LeaseActor::Human),
                Some("operator".to_owned()),
            )
            .await
            .expect("acquire explicit lease");
        let (req, _) = ch1
            .lease_acquire(&owner, LeaseMode::Request, Some(60_000), None, None)
            .await
            .expect("queue pending request");
        assert_eq!(req.state, LeaseState::Pending);

        let json = ch1.export_lease_table_json().expect("export json");

        // Restart into a fresh Channel instance while deadline is still in the future.
        let lease_index2 = Arc::new(RwLock::new(HashMap::new()));
        let next_id2 = Arc::new(AtomicU64::new(1));
        let ch2 = make_lease_channel(&sessions, &lease_index2, &next_id2, &owner, "c_1");
        let before_expiry = acq.expires_at_millis.expect("exp").saturating_sub(1_000);
        ch2.import_lease_table_json_at(&json, before_expiry)
            .expect("import before expiry");

        let view = ch2.status_snapshot(&human).lease.expect("lease view");
        assert_eq!(view.status, LeaseStatus::Held);
        assert_eq!(view.control_epoch, acq.control_epoch);
        assert_eq!(view.holder, Some(LeaseHolderRelation::SelfHolder));
        assert_eq!(view.origin, Some(LeaseOrigin::Explicit));
        assert_eq!(view.actor, Some(LeaseActor::Human));
        assert_eq!(view.note.as_deref(), Some("operator"));
        assert_eq!(view.pending.len(), 1);
        assert_eq!(
            lease_index2
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&acq.lease_id),
            Some(&ChannelId("c_1".to_owned()))
        );

        // Renewing restored lease works and next claimed lease id does not collide.
        ch2.lease_renew(&human, &acq.lease_id, Some(60_000))
            .await
            .expect("renew restored lease");
        assert!(next_id2.load(std::sync::atomic::Ordering::SeqCst) > 2);

        // Restart after deadline elapsed expires both the explicit held lease and pending request.
        let lease_index3 = Arc::new(RwLock::new(HashMap::new()));
        let next_id3 = Arc::new(AtomicU64::new(1));
        let ch3 = make_lease_channel(&sessions, &lease_index3, &next_id3, &owner, "c_1");
        let after_expiry = acq
            .expires_at_millis
            .expect("exp")
            .max(req.expires_at_millis.expect("req exp"))
            .saturating_add(1);
        ch3.import_lease_table_json_at(&json, after_expiry)
            .expect("import after expiry");

        let expired_view = ch3.status_snapshot(&human).lease.expect("lease view");
        assert_eq!(expired_view.status, LeaseStatus::Free);
        assert_eq!(expired_view.holder, None);
        assert!(expired_view.pending.is_empty());
        assert_eq!(expired_view.control_epoch, acq.control_epoch + 1);
        assert!(
            lease_index3
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );

        let human_handle = sessions.get(&human).expect("human session");
        let human_audits = human_handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .audit_events()
            .clone();
        assert!(human_audits.iter().any(|ev| matches!(
            &ev.kind,
            AuditEventKind::LeaseEnded {
                lease_id,
                end_reason: LeaseEndReason::Expired,
                ..
            } if *lease_id == acq.lease_id
        )));
    }

    #[tokio::test]
    async fn lease_table_snapshot_ends_implicit_leases_and_implicit_stack_on_restart() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_owner".to_owned());
        let taker = SessionId("s_taker".to_owned());
        open_test_session(&sessions, &owner);
        open_test_session(&sessions, &taker);

        let lease_index1 = Arc::new(RwLock::new(HashMap::new()));
        let next_id1 = Arc::new(AtomicU64::new(1));
        let ch1 = make_lease_channel(&sessions, &lease_index1, &next_id1, &owner, "c_imp");

        // Implicit lease established by control attachment.
        let att = ch1
            .attach(owner.clone(), ChannelRole::Control, None, true, None)
            .await
            .expect("implicit attach");
        let implicit_json = ch1.export_lease_table_json().expect("export implicit");

        let lease_index2 = Arc::new(RwLock::new(HashMap::new()));
        let next_id2 = Arc::new(AtomicU64::new(1));
        let ch2 = make_lease_channel(&sessions, &lease_index2, &next_id2, &owner, "c_imp");
        ch2.import_lease_table_json(&implicit_json)
            .expect("import implicit");
        let view = ch2.status_snapshot(&owner).lease.expect("lease view");
        assert_eq!(view.status, LeaseStatus::Free);
        assert_eq!(view.control_epoch, 2);

        // Takeover over implicit lease places an implicit entry on return_stack;
        // on restart, explicit holder survives and implicit stack entry is pruned.
        let (takeover_resp, _) = ch1
            .lease_acquire(
                &taker,
                LeaseMode::Takeover,
                Some(60_000),
                Some(LeaseActor::Human),
                None,
            )
            .await
            .expect("takeover");
        let stack_json = ch1.export_lease_table_json().expect("export with stack");

        let lease_index3 = Arc::new(RwLock::new(HashMap::new()));
        let next_id3 = Arc::new(AtomicU64::new(1));
        let ch3 = make_lease_channel(&sessions, &lease_index3, &next_id3, &owner, "c_imp");
        ch3.import_lease_table_json(&stack_json)
            .expect("import with stack");
        let stack_view = ch3.status_snapshot(&taker).lease.expect("view");
        assert_eq!(stack_view.status, LeaseStatus::Held);
        assert_eq!(stack_view.holder, Some(LeaseHolderRelation::SelfHolder));
        assert_eq!(stack_view.control_epoch, takeover_resp.control_epoch);
        assert_eq!(stack_view.depth, 1);

        drop(att);
    }

    #[tokio::test]
    async fn lease_table_snapshot_promotes_live_pending_when_held_expires_on_restart() {
        let sessions = SessionStore::new();
        let owner = SessionId("s_owner".to_owned());
        let waiter = SessionId("s_waiter".to_owned());
        open_test_session(&sessions, &owner);
        open_test_session(&sessions, &waiter);

        let lease_index1 = Arc::new(RwLock::new(HashMap::new()));
        let next_id1 = Arc::new(AtomicU64::new(1));
        let ch1 = make_lease_channel(&sessions, &lease_index1, &next_id1, &owner, "c_prom");

        let (held, _) = ch1
            .lease_acquire(&owner, LeaseMode::IfFree, Some(45_000), None, None)
            .await
            .expect("owner held");
        let (pending, _) = ch1
            .lease_acquire(
                &waiter,
                LeaseMode::Request,
                Some(60_000),
                Some(LeaseActor::Agent),
                None,
            )
            .await
            .expect("waiter request");

        let json = ch1.export_lease_table_json().expect("export");
        // Pick a timestamp strictly after held expiry (45s) and before request expiry (60s).
        let held_exp = held.expires_at_millis.expect("held exp");
        let req_exp = pending.expires_at_millis.expect("req exp");
        assert!(held_exp < req_exp);
        let mid_now = held_exp + 1;

        let lease_index2 = Arc::new(RwLock::new(HashMap::new()));
        let next_id2 = Arc::new(AtomicU64::new(1));
        let ch2 = make_lease_channel(&sessions, &lease_index2, &next_id2, &owner, "c_prom");
        ch2.import_lease_table_json_at(&json, mid_now)
            .expect("import mid_now");

        let waiter_view = ch2.status_snapshot(&waiter).lease.expect("waiter view");
        assert_eq!(waiter_view.status, LeaseStatus::Held);
        assert_eq!(waiter_view.holder, Some(LeaseHolderRelation::SelfHolder));
        assert_eq!(waiter_view.origin, Some(LeaseOrigin::Explicit));
        assert_eq!(waiter_view.actor, Some(LeaseActor::Agent));
        assert_eq!(waiter_view.control_epoch, held.control_epoch + 1);
        assert!(waiter_view.pending.is_empty());
        assert_eq!(
            lease_index2
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&pending.lease_id),
            Some(&ChannelId("c_prom".to_owned()))
        );
    }
}
