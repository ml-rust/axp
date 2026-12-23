//! Read-only host state store, lazy [`StateProvider`] trait, and resumable
//! [`StateEventStream`] exposed via `state.list`, `state.read`, `state.read_batch`,
//! and `state.subscribe`.

use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use std::ops::Bound;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use axp_proto::{
    HOST_PRESENCE_URI, HostPresence, SessionId, StateChangeEvent, StateChangeKind, StateEntry,
    StateSummary,
};
use tokio::sync::Notify;

use crate::{Error, Result, SessionStore};

/// Default maximum number of [`StateChangeEvent`] entries retained in the replay ring buffer.
pub const DEFAULT_STATE_EVENT_CAPACITY: usize = 1024;

/// Dynamic URI access filter applied to [`StateEventStream`] notifications.
pub type StateUriFilter = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// On-demand provider for host state URIs.
///
/// Embedders with high-frequency host state (such as 60 fps UI or simulation scenes)
/// implement [`StateProvider`] so JSON payloads are only materialized when a client
/// actually calls `state.read`, while pushing lightweight change notifications via
/// [`HostStateStore::notify_changed`].
pub trait StateProvider: Send + Sync {
    /// List metadata summaries for URIs supplied by this provider, optionally filtered by `prefix`.
    fn list(&self, prefix: Option<&str>) -> Vec<StateSummary>;

    /// Materialize the full [`StateEntry`] for `uri` on demand, returning `None` if absent.
    fn read(&self, uri: &str) -> Option<StateEntry>;
}

/// How many state-event sequence numbers a durable host reserves at a time.
pub(crate) const STATE_SEQ_RESERVE: u64 = 1 << 20;

/// Stores a new reservation bound. Returns `false` when it could not.
pub(crate) type SeqReserveHook = Arc<dyn Fn(u64) -> bool + Send + Sync>;

struct StateStoreInner {
    entries: BTreeMap<String, StateEntry>,
    /// Globally monotonic O(1)-memory revision allocator. Guarantees per-URI
    /// revision monotonicity across `remove` + `set` without retaining tombstones.
    next_revision: u64,
    providers: Vec<(String, Arc<dyn StateProvider>)>,
    events: VecDeque<StateChangeEvent>,
    event_capacity: usize,
    next_seq: u64,
    closed: bool,
    /// The first `seq` not yet reserved in the durable store.
    reserved_until: u64,
    /// Reserves more sequence numbers on a durable host.
    reserve_hook: Option<SeqReserveHook>,
}

impl StateStoreInner {
    fn new(event_capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            next_revision: 1,
            providers: Vec::new(),
            events: VecDeque::new(),
            event_capacity: event_capacity.max(1),
            next_seq: 1,
            closed: false,
            reserved_until: u64::MAX,
            reserve_hook: None,
        }
    }

    fn push_event(
        &mut self,
        uri: String,
        content_type: Option<String>,
        revision: u64,
        kind: StateChangeKind,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.next_seq >= self.reserved_until
            && let Some(hook) = &self.reserve_hook
        {
            let target = self.next_seq.saturating_add(STATE_SEQ_RESERVE);
            if hook(target) {
                self.reserved_until = target;
            }
        }
        let ts_millis = now_millis();
        if self.events.len() >= self.event_capacity {
            self.events.pop_front();
        }
        let mut ev = StateChangeEvent::new(seq, uri, revision, kind, ts_millis);
        ev.content_type = content_type;
        self.events.push_back(ev);
        seq
    }

    fn try_push_event(
        &mut self,
        uri: String,
        content_type: Option<String>,
        revision: u64,
        kind: StateChangeKind,
    ) -> crate::Result<u64> {
        if revision > axp_proto::MAX_SAFE_INTEGER {
            return Err(crate::Error::IntegerOutOfRange {
                field_path: "revision".to_owned(),
                value: revision,
            });
        }
        if self.next_seq > axp_proto::MAX_SAFE_INTEGER {
            return Err(crate::Error::IntegerOutOfRange {
                field_path: "seq".to_owned(),
                value: self.next_seq,
            });
        }
        Ok(self.push_event(uri, content_type, revision, kind))
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Thread-safe, in-memory store of read-only host state resources keyed by URI,
/// supporting eager entries, lazy [`StateProvider`]s, and resumable change streams.
///
/// Cheap to clone — all clones share the same underlying state and notification channel via [`Arc`].
#[derive(Clone)]
pub struct HostStateStore {
    inner: Arc<RwLock<StateStoreInner>>,
    notify: Arc<Notify>,
}

/// Weak handle to a [`HostStateStore`] that avoids `Arc` reference cycles when
/// stored inside a lazy [`StateProvider`] registered on that store.
#[derive(Clone)]
pub(crate) struct WeakHostStateStore {
    inner: Weak<RwLock<StateStoreInner>>,
    notify: Weak<Notify>,
}

impl WeakHostStateStore {
    pub(crate) fn upgrade(&self) -> Option<HostStateStore> {
        Some(HostStateStore {
            inner: self.inner.upgrade()?,
            notify: self.notify.upgrade()?,
        })
    }
}

impl std::fmt::Debug for HostStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.read_inner();
        f.debug_struct("HostStateStore")
            .field("entries", &guard.entries.len())
            .field("providers", &guard.providers.len())
            .field("buffered_events", &guard.events.len())
            .field("next_seq", &guard.next_seq)
            .field("closed", &guard.closed)
            .finish()
    }
}

impl Default for HostStateStore {
    fn default() -> Self {
        Self::with_event_capacity(DEFAULT_STATE_EVENT_CAPACITY)
    }
}

impl HostStateStore {
    /// Create a new, empty [`HostStateStore`] with [`DEFAULT_STATE_EVENT_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Continue the event sequence of a durable host (RFC 0002 §5). Events
    /// start at `floor`, above every `seq` an earlier boot issued, so a
    /// `Last-Event-ID` from before the restart fails with `replay_gap`.
    /// `reserved_until` is the bound already stored. `hook` stores the next one.
    pub(crate) fn continue_durable_seq(
        &self,
        floor: u64,
        reserved_until: u64,
        hook: SeqReserveHook,
    ) {
        let mut inner = self.write_inner();
        inner.next_seq = inner.next_seq.max(floor);
        inner.reserved_until = reserved_until;
        inner.reserve_hook = Some(hook);
    }

    /// Create a new, empty [`HostStateStore`] retaining up to `event_capacity` change events.
    #[must_use]
    pub fn with_event_capacity(event_capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(StateStoreInner::new(event_capacity))),
            notify: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn downgrade(&self) -> WeakHostStateStore {
        WeakHostStateStore {
            inner: Arc::downgrade(&self.inner),
            notify: Arc::downgrade(&self.notify),
        }
    }

    fn read_inner(&self) -> RwLockReadGuard<'_, StateStoreInner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write_inner(&self) -> RwLockWriteGuard<'_, StateStoreInner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Insert or overwrite an eager state entry at `uri`, bumping its per-URI revision starting at `1`,
    /// and publishing a [`StateChangeKind::Updated`] event to subscribers.
    pub fn set(
        &self,
        uri: impl Into<String>,
        content_type: impl Into<String>,
        value: serde_json::Value,
    ) -> u64 {
        let uri = uri.into();
        let content_type = content_type.into();
        let rev = {
            let mut inner = self.write_inner();
            let existing_next = inner
                .entries
                .get(&uri)
                .map_or(1, |e| e.revision.saturating_add(1));
            let next_rev = inner.next_revision.max(existing_next);
            inner.next_revision = next_rev.saturating_add(1);
            match inner.entries.entry(uri.clone()) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    entry.content_type = content_type.clone();
                    entry.revision = next_rev;
                    entry.value = value;
                }
                Entry::Vacant(vacant) => {
                    let key = vacant.key().clone();
                    vacant.insert(StateEntry::new(key, content_type.clone(), next_rev, value));
                }
            }
            inner.push_event(uri, Some(content_type), next_rev, StateChangeKind::Updated);
            next_rev
        };
        self.notify.notify_waiters();
        rev
    }

    /// Publish a cooperative [`HostPresence`] snapshot at [`HOST_PRESENCE_URI`] (`state://host/presence`).
    pub fn set_presence(&self, presence: &HostPresence) -> u64 {
        let value = serde_json::to_value(presence)
            .expect("HostPresence serialization to JSON is infallible");
        self.set(HOST_PRESENCE_URI, "application/json", value)
    }

    /// Fallible [`Self::set`] that rejects revisions or sequence numbers
    /// exceeding [`axp_proto::MAX_SAFE_INTEGER`] before mutating state.
    pub fn try_set(
        &self,
        uri: impl Into<String>,
        content_type: impl Into<String>,
        value: serde_json::Value,
    ) -> crate::Result<u64> {
        let uri = uri.into();
        let content_type = content_type.into();
        let rev = {
            let mut inner = self.write_inner();
            if inner.next_seq > axp_proto::MAX_SAFE_INTEGER {
                return Err(crate::Error::IntegerOutOfRange {
                    field_path: "seq".to_owned(),
                    value: inner.next_seq,
                });
            }
            let candidate_from_entry = match inner.entries.get(&uri) {
                Some(existing) => existing
                    .revision
                    .checked_add(1)
                    .filter(|&r| r <= axp_proto::MAX_SAFE_INTEGER)
                    .ok_or(crate::Error::IntegerOutOfRange {
                        field_path: "revision".to_owned(),
                        value: existing.revision.saturating_add(1),
                    })?,
                None => 1,
            };
            let next_rev = inner.next_revision.max(candidate_from_entry);
            if next_rev > axp_proto::MAX_SAFE_INTEGER {
                return Err(crate::Error::IntegerOutOfRange {
                    field_path: "revision".to_owned(),
                    value: next_rev,
                });
            }
            inner.next_revision = next_rev.saturating_add(1);
            match inner.entries.entry(uri.clone()) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    entry.content_type = content_type.clone();
                    entry.revision = next_rev;
                    entry.value = value;
                }
                Entry::Vacant(vacant) => {
                    let key = vacant.key().clone();
                    vacant.insert(StateEntry::new(key, content_type.clone(), next_rev, value));
                }
            }
            inner.try_push_event(uri, Some(content_type), next_rev, StateChangeKind::Updated)?;
            next_rev
        };
        self.notify.notify_waiters();
        Ok(rev)
    }

    /// Fallible [`Self::set_presence`] that rejects revisions or sequence numbers
    /// exceeding [`axp_proto::MAX_SAFE_INTEGER`] before mutating state.
    pub fn try_set_presence(&self, presence: &HostPresence) -> crate::Result<u64> {
        let value = serde_json::to_value(presence)
            .expect("HostPresence serialization to JSON is infallible");
        self.try_set(HOST_PRESENCE_URI, "application/json", value)
    }

    /// Register a lazy [`StateProvider`] under `id` (replacing any previous provider with the same `id`).
    pub fn register_provider(&self, id: impl Into<String>, provider: Arc<dyn StateProvider>) {
        let id = id.into();
        let mut inner = self.write_inner();
        if let Some((_, slot)) = inner.providers.iter_mut().find(|(k, _)| k == &id) {
            *slot = provider;
        } else {
            inner.providers.push((id, provider));
        }
    }

    /// Unregister a previously registered lazy [`StateProvider`], returning `true` if present.
    pub fn unregister_provider(&self, id: &str) -> bool {
        let mut inner = self.write_inner();
        let before = inner.providers.len();
        inner.providers.retain(|(k, _)| k != id);
        inner.providers.len() != before
    }

    /// Emit a lightweight [`StateChangeKind::Updated`] event for a lazy provider URI without
    /// serializing its value. Returns the assigned monotonic event sequence number.
    pub fn notify_changed(
        &self,
        uri: impl Into<String>,
        content_type: impl Into<String>,
        revision: u64,
    ) -> u64 {
        let seq = {
            let mut inner = self.write_inner();
            inner.push_event(
                uri.into(),
                Some(content_type.into()),
                revision,
                StateChangeKind::Updated,
            )
        };
        self.notify.notify_waiters();
        seq
    }

    /// Emit a [`StateChangeKind::Removed`] event for a lazy provider URI.
    /// Returns the assigned monotonic event sequence number.
    pub fn notify_removed(&self, uri: impl Into<String>, revision: u64) -> u64 {
        let seq = {
            let mut inner = self.write_inner();
            inner.push_event(uri.into(), None, revision, StateChangeKind::Removed)
        };
        self.notify.notify_waiters();
        seq
    }

    /// Fallible [`Self::notify_changed`] that rejects `revision` or `seq`
    /// exceeding [`axp_proto::MAX_SAFE_INTEGER`] before mutating state.
    pub fn try_notify_changed(
        &self,
        uri: impl Into<String>,
        content_type: impl Into<String>,
        revision: u64,
    ) -> crate::Result<u64> {
        let seq = {
            let mut inner = self.write_inner();
            inner.try_push_event(
                uri.into(),
                Some(content_type.into()),
                revision,
                StateChangeKind::Updated,
            )?
        };
        self.notify.notify_waiters();
        Ok(seq)
    }

    /// Fallible [`Self::notify_removed`] that rejects `revision` or `seq`
    /// exceeding [`axp_proto::MAX_SAFE_INTEGER`] before mutating state.
    pub fn try_notify_removed(&self, uri: impl Into<String>, revision: u64) -> crate::Result<u64> {
        let seq = {
            let mut inner = self.write_inner();
            inner.try_push_event(uri.into(), None, revision, StateChangeKind::Removed)?
        };
        self.notify.notify_waiters();
        Ok(seq)
    }

    /// List summaries of all stored and lazy-provided state entries ordered by URI,
    /// optionally filtered by `prefix`.
    ///
    /// Eager entries take precedence if a lazy provider emits the same URI.
    pub fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let (eager, providers) = {
            let inner = self.read_inner();
            let to_summary = |entry: &StateEntry| {
                StateSummary::new(
                    entry.uri.clone(),
                    entry.content_type.clone(),
                    entry.revision,
                )
            };
            let eager: Vec<StateSummary> = match prefix {
                Some(p) => inner
                    .entries
                    .range::<str, _>((Bound::Included(p), Bound::Unbounded))
                    .take_while(|(uri, _)| uri.starts_with(p))
                    .map(|(_, entry)| to_summary(entry))
                    .collect(),
                None => inner.entries.values().map(to_summary).collect(),
            };
            let providers: Vec<Arc<dyn StateProvider>> = inner
                .providers
                .iter()
                .map(|(_, provider)| Arc::clone(provider))
                .collect();
            (eager, providers)
        };

        if providers.is_empty() {
            return eager;
        }

        let mut merged: BTreeMap<String, StateSummary> = BTreeMap::new();
        for provider in providers {
            for summary in provider.list(prefix) {
                if prefix.is_none_or(|p| summary.uri.starts_with(p)) {
                    merged.entry(summary.uri.clone()).or_insert(summary);
                }
            }
        }
        // Eager entries overwrite lazy summaries for the same URI.
        for summary in eager {
            merged.insert(summary.uri.clone(), summary);
        }
        merged.into_values().collect()
    }

    /// Read the full state entry for `uri`, checking eager entries first and then
    /// querying registered lazy [`StateProvider`]s on demand.
    pub fn read(&self, uri: &str) -> Option<StateEntry> {
        let providers = {
            let inner = self.read_inner();
            if let Some(entry) = inner.entries.get(uri) {
                return Some(entry.clone());
            }
            if inner.providers.is_empty() {
                return None;
            }
            inner
                .providers
                .iter()
                .map(|(_, provider)| Arc::clone(provider))
                .collect::<Vec<_>>()
        };

        for provider in providers {
            if let Some(entry) = provider.read(uri) {
                return Some(entry);
            }
        }
        None
    }

    /// Remove the eager state entry for `uri`, publishing a [`StateChangeKind::Removed`]
    /// event and returning `true` if an entry existed.
    pub fn remove(&self, uri: &str) -> bool {
        let removed = {
            let mut inner = self.write_inner();
            if let Some(old) = inner.entries.remove(uri) {
                let removed_rev = inner.next_revision.max(old.revision.saturating_add(1));
                inner.next_revision = removed_rev.saturating_add(1);
                inner.push_event(old.uri, None, removed_rev, StateChangeKind::Removed);
                true
            } else {
                false
            }
        };
        if removed {
            self.notify.notify_waiters();
        }
        removed
    }

    /// Open a resumable [`StateEventStream`] starting at inclusive sequence `from_seq`,
    /// optionally filtered by URI `prefix`.
    #[must_use]
    pub fn subscribe(&self, prefix: Option<String>, from_seq: u64) -> StateEventStream {
        StateEventStream {
            store: self.clone(),
            prefix,
            cursor: from_seq,
            session_guard: None,
            uri_filter: None,
        }
    }

    /// Open a resumable [`StateEventStream`] bound to an active session.
    ///
    /// Ends automatically when `session_id` closes/expires or the store shuts down.
    pub(crate) fn subscribe_for_session(
        &self,
        sessions: SessionStore,
        session_id: SessionId,
        prefix: Option<String>,
        from_seq: u64,
    ) -> StateEventStream {
        StateEventStream {
            store: self.clone(),
            prefix,
            cursor: from_seq,
            session_guard: Some((sessions, session_id)),
            uri_filter: None,
        }
    }

    fn check_replay_window(&self, from_seq: u64) -> Result<()> {
        if from_seq == 0 {
            return Ok(());
        }
        let inner = self.read_inner();
        let latest_seq = inner.next_seq.saturating_sub(1);
        let earliest_seq = inner.events.front().map_or(inner.next_seq, |e| e.seq);
        if from_seq < earliest_seq || from_seq > latest_seq.saturating_add(1) {
            return Err(Error::ReplayGap {
                earliest_seq,
                latest_seq,
            });
        }
        Ok(())
    }

    /// Open a resumable [`StateEventStream`] starting at inclusive sequence `from_seq`,
    /// optionally filtered by URI `prefix`, failing with [`Error::ReplayGap`] if
    /// `from_seq > 0` falls outside the retained replay window.
    pub fn try_subscribe(&self, prefix: Option<String>, from_seq: u64) -> Result<StateEventStream> {
        self.check_replay_window(from_seq)?;
        Ok(self.subscribe(prefix, from_seq))
    }

    /// Open a resumable [`StateEventStream`] bound to an active session, failing
    /// with [`Error::ReplayGap`] if `from_seq > 0` falls outside the retained
    /// replay window.
    pub(crate) fn try_subscribe_for_session(
        &self,
        prefix: Option<String>,
        from_seq: u64,
        sessions: SessionStore,
        session_id: SessionId,
    ) -> Result<StateEventStream> {
        self.check_replay_window(from_seq)?;
        Ok(self.subscribe_for_session(sessions, session_id, prefix, from_seq))
    }

    /// Wake waiting subscribers (e.g. after a session closes so session-scoped streams exit).
    pub(crate) fn wake_subscribers(&self) {
        self.notify.notify_waiters();
    }

    /// Mark the store closed for streaming subscribers and wake all waiters so SSE streams drain.
    pub fn close_subscribers(&self) {
        {
            let mut inner = self.write_inner();
            inner.closed = true;
        }
        self.notify.notify_waiters();
    }
}

/// Async stream of monotonic [`StateChangeEvent`] notifications from a [`HostStateStore`].
pub struct StateEventStream {
    store: HostStateStore,
    prefix: Option<String>,
    cursor: u64,
    session_guard: Option<(SessionStore, SessionId)>,
    uri_filter: Option<StateUriFilter>,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<StateEventStream>();
};

impl StateEventStream {
    /// Attach a dynamic URI access filter to this stream.
    ///
    /// Events for which `filter` returns `false` are silently skipped while
    /// advancing the stream cursor past them.
    #[must_use]
    pub fn with_uri_filter(mut self, filter: StateUriFilter) -> Self {
        self.uri_filter = Some(filter);
        self
    }

    /// Yield the next matching [`StateChangeEvent`] at or after the current cursor,
    /// or `None` once the owning session closes/expires or the store shuts down.
    pub async fn next(&mut self) -> Option<StateChangeEvent> {
        enum Step {
            Yield(StateChangeEvent),
            Closed,
            Wait,
        }

        loop {
            let notified = self.store.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let mut wait_budget: Option<std::time::Duration> = None;
            if let Some((sessions, sid)) = &self.session_guard {
                let status = sessions.get(sid).map(|handle| {
                    let s = handle.read().unwrap_or_else(|p| p.into_inner());
                    (!s.closing && !s.is_expired(), s.remaining_lifetime())
                });
                let Some((true, remaining)) = status else {
                    return None;
                };
                if let Some(rem) = remaining {
                    if rem.is_zero() {
                        return None;
                    }
                    wait_budget = Some(rem);
                }
            }

            let step = loop {
                let candidate = {
                    let inner = self.store.read_inner();
                    let found = inner
                        .events
                        .iter()
                        .find(|evt| {
                            evt.seq >= self.cursor
                                && self
                                    .prefix
                                    .as_deref()
                                    .is_none_or(|p| evt.uri.starts_with(p))
                        })
                        .cloned();
                    match found {
                        Some(evt) => Ok(evt),
                        None if inner.closed => Err(true),
                        None => Err(false),
                    }
                };

                match candidate {
                    Ok(evt) => {
                        self.cursor = evt.seq.saturating_add(1);
                        if self
                            .uri_filter
                            .as_ref()
                            .is_none_or(|filter| filter(&evt.uri))
                        {
                            break Step::Yield(evt);
                        }
                    }
                    Err(true) => break Step::Closed,
                    Err(false) => break Step::Wait,
                }
            };

            match step {
                Step::Yield(event) => return Some(event),
                Step::Closed => return None,
                Step::Wait => match wait_budget {
                    Some(rem) => {
                        let _ = tokio::time::timeout(rem, notified).await;
                    }
                    None => notified.await,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axp_proto::HostActor;

    use super::*;

    struct CountingLazyProvider {
        reads: Arc<AtomicUsize>,
    }

    impl StateProvider for CountingLazyProvider {
        fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
            let summary = StateSummary::new("state://scene/camera", "application/json", 7);
            if prefix.is_none_or(|p| summary.uri.starts_with(p)) {
                vec![summary]
            } else {
                Vec::new()
            }
        }

        fn read(&self, uri: &str) -> Option<StateEntry> {
            if uri != "state://scene/camera" {
                return None;
            }
            let count = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
            Some(StateEntry::new(
                uri.to_owned(),
                "application/json",
                7,
                serde_json::json!({ "read_count": count }),
            ))
        }
    }

    #[test]
    fn set_bumps_revision_and_read_returns_latest_entry() {
        let store = HostStateStore::new();
        assert_eq!(store.read("state://mesh/1"), None);

        let rev1 = store.set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"nodes": 10}),
        );
        assert_eq!(rev1, 1);

        let rev2 = store.set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"nodes": 20}),
        );
        assert_eq!(rev2, 2);

        let entry = store.read("state://mesh/1").expect("entry present");
        assert_eq!(entry.uri, "state://mesh/1");
        assert_eq!(entry.content_type, "application/json");
        assert_eq!(entry.revision, 2);
        assert_eq!(entry.value, serde_json::json!({"nodes": 20}));
    }

    #[test]
    fn list_filters_by_prefix_in_sorted_order_and_remove_deletes() {
        let store = HostStateStore::new();
        store.set(
            "state://solver/tol",
            "application/json",
            serde_json::json!(1e-6),
        );
        store.set(
            "state://mesh/b",
            "application/json",
            serde_json::json!({"id": "b"}),
        );
        store.set(
            "state://mesh/a",
            "application/json",
            serde_json::json!({"id": "a"}),
        );

        let all = store.list(None);
        let uris: Vec<&str> = all.iter().map(|s| s.uri.as_str()).collect();
        assert_eq!(
            uris,
            vec!["state://mesh/a", "state://mesh/b", "state://solver/tol"]
        );

        let mesh = store.list(Some("state://mesh/"));
        let mesh_uris: Vec<&str> = mesh.iter().map(|s| s.uri.as_str()).collect();
        assert_eq!(mesh_uris, vec!["state://mesh/a", "state://mesh/b"]);

        assert!(store.remove("state://mesh/a"));
        assert!(!store.remove("state://mesh/a"));
        assert_eq!(store.read("state://mesh/a"), None);
    }

    #[test]
    fn lazy_state_provider_only_materializes_on_read() {
        let store = HostStateStore::new();
        let reads = Arc::new(AtomicUsize::new(0));
        store.register_provider(
            "scene",
            Arc::new(CountingLazyProvider {
                reads: Arc::clone(&reads),
            }),
        );

        let summaries = store.list(Some("state://scene/"));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].uri, "state://scene/camera");
        assert_eq!(reads.load(Ordering::SeqCst), 0, "list must not call read()");

        let entry = store
            .read("state://scene/camera")
            .expect("lazy read materializes");
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(entry.value["read_count"], 1);

        assert!(store.unregister_provider("scene"));
        assert!(store.read("state://scene/camera").is_none());
    }

    #[tokio::test]
    async fn subscribe_replays_filters_and_streams_live_updates_and_removals() {
        let store = HostStateStore::with_event_capacity(8);
        store.set("state://mesh/1", "application/json", serde_json::json!(1));
        store.set("state://other/1", "application/json", serde_json::json!(2));
        let seq3 = store.notify_changed("state://mesh/lazy", "application/json", 5);
        assert_eq!(seq3, 3);

        let mut stream = store.subscribe(Some("state://mesh/".into()), 0);
        let first = stream.next().await.expect("first replayed event");
        assert_eq!(first.seq, 1);
        assert_eq!(first.uri, "state://mesh/1");
        assert_eq!(first.kind, StateChangeKind::Updated);

        let second = stream.next().await.expect("lazy notify replayed");
        assert_eq!(second.seq, 3);
        assert_eq!(second.uri, "state://mesh/lazy");
        assert_eq!(second.revision, 5);

        let store_bg = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            store_bg.remove("state://mesh/1");
            store_bg.set_presence(
                &HostPresence::new(HostActor::Human, true, 1234).with_reason("dragging"),
            );
            store_bg.close_subscribers();
        });

        let third = stream.next().await.expect("live removal event");
        assert_eq!(third.seq, 4);
        assert_eq!(third.uri, "state://mesh/1");
        assert_eq!(third.kind, StateChangeKind::Removed);
        assert_eq!(third.content_type, None);

        // Presence event is outside prefix "state://mesh/", so close drains to None.
        assert_eq!(stream.next().await, None);

        // Presence itself was stored at HOST_PRESENCE_URI.
        let presence = store.read(HOST_PRESENCE_URI).expect("presence stored");
        assert_eq!(presence.value["actor"], "human");
        assert_eq!(presence.value["busy"], true);
    }

    #[test]
    fn try_subscribe_checks_replay_window() {
        let store = HostStateStore::with_event_capacity(3);

        // Empty store: next_seq = 1, latest_seq = 0, earliest_seq = 1.
        assert!(store.try_subscribe(None, 0).is_ok());
        assert!(store.try_subscribe(None, 1).is_ok());
        assert!(matches!(
            store.try_subscribe(None, 2),
            Err(Error::ReplayGap {
                earliest_seq: 1,
                latest_seq: 0,
            })
        ));

        // Push 5 events into capacity-3 buffer -> retains seqs [3, 4, 5].
        for i in 1..=5 {
            store.set(
                format!("state://k/{i}"),
                "application/json",
                serde_json::json!(i),
            );
        }

        // Evicted seq (< earliest_seq = 3) returns ReplayGap.
        assert!(matches!(
            store.try_subscribe(None, 1),
            Err(Error::ReplayGap {
                earliest_seq: 3,
                latest_seq: 5,
            })
        ));
        assert!(matches!(
            store.try_subscribe(None, 2),
            Err(Error::ReplayGap {
                earliest_seq: 3,
                latest_seq: 5,
            })
        ));

        // Ahead of latest_seq + 1 (= 6) returns ReplayGap.
        assert!(matches!(
            store.try_subscribe(None, 7),
            Err(Error::ReplayGap {
                earliest_seq: 3,
                latest_seq: 5,
            })
        ));

        // from_seq == 0 and [earliest_seq, latest_seq + 1] succeed.
        for seq in [0, 3, 4, 5, 6] {
            assert!(
                store.try_subscribe(None, seq).is_ok(),
                "expected from_seq={seq} to succeed"
            );
        }
    }

    #[tokio::test]
    async fn uri_filter_silently_skips_unauthorized_events_and_advances_cursor() {
        let store = HostStateStore::new();
        store.set(
            "state://channel/c_2/screen",
            "application/json",
            serde_json::json!(1),
        );
        store.set(
            "state://channel/c_1/screen",
            "application/json",
            serde_json::json!(2),
        );

        let mut stream = store
            .subscribe(Some("state://channel/".to_owned()), 1)
            .with_uri_filter(Arc::new(|uri| uri == "state://channel/c_1/screen"));

        let first = stream.next().await.expect("should yield c_1 event");
        assert_eq!(first.uri, "state://channel/c_1/screen");
        assert_eq!(first.seq, 2);

        // Unauthorized event followed by store close ends the stream cleanly.
        store.set(
            "state://channel/c_2/screen",
            "application/json",
            serde_json::json!(3),
        );
        store.close_subscribers();
        assert!(stream.next().await.is_none());
    }

    #[test]
    fn try_notify_rejects_revision_above_max_safe_integer_without_mutating() {
        let store = HostStateStore::new();
        let over = axp_proto::MAX_SAFE_INTEGER + 1;

        let err = store
            .try_notify_changed("state://test/a", "application/json", over)
            .unwrap_err();
        assert!(matches!(
            err,
            crate::Error::IntegerOutOfRange {
                ref field_path,
                value,
            } if field_path == "revision" && value == over
        ));

        let err2 = store
            .try_notify_removed("state://test/a", over)
            .unwrap_err();
        assert!(matches!(
            err2,
            crate::Error::IntegerOutOfRange {
                ref field_path,
                value,
            } if field_path == "revision" && value == over
        ));

        // Sequence number must not have advanced on rejected calls.
        let seq = store
            .try_notify_changed("state://test/a", "application/json", 1)
            .unwrap();
        assert_eq!(seq, 1);
    }

    #[test]
    fn try_set_rejects_revision_above_max_safe_integer_without_mutating() {
        let store = HostStateStore::new();
        {
            let mut inner = store.write_inner();
            inner.entries.insert(
                "state://test/max".to_owned(),
                StateEntry::new(
                    "state://test/max",
                    "application/json",
                    axp_proto::MAX_SAFE_INTEGER,
                    serde_json::json!({"ok": true}),
                ),
            );
        }

        let err = store
            .try_set(
                "state://test/max",
                "application/json",
                serde_json::json!({"ok": false}),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            crate::Error::IntegerOutOfRange {
                ref field_path,
                value,
            } if field_path == "revision" && value == axp_proto::MAX_SAFE_INTEGER + 1
        ));

        let entry = store.read("state://test/max").unwrap();
        assert_eq!(entry.revision, axp_proto::MAX_SAFE_INTEGER);
        assert_eq!(entry.value, serde_json::json!({"ok": true}));
    }
}
