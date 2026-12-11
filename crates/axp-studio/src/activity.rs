//! Real-time activity stream with monotonic sequencing, bounded SSE replay,
//! actor presence, semantic UI tree, and studio state snapshots.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use axp_core::{HostStateStore, StateProvider};
use axp_proto::{HOST_PRESENCE_URI, HostActor, HostPresence, StateEntry, StateSummary};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Well-known AXP state URI for [`ActivitySnapshot`].
pub const STATE_URI_STUDIO_ACTIVITY: &str = "state://studio/activity";

/// Well-known AXP state URI for [`UiTreeSnapshot`].
pub const STATE_URI_STUDIO_UI_TREE: &str = "state://studio/ui-tree";

/// Well-known AXP state URI for the studio-defined state snapshot `S`.
pub const STATE_URI_STUDIO_STATE: &str = "state://studio/state";

/// Provider identifier used when registering [`ActivityStateProvider`] on a [`HostStateStore`].
pub const ACTIVITY_STATE_PROVIDER_ID: &str = "axp-studio:activity";

const JSON_CONTENT_TYPE: &str = "application/json";
/// Capacity of the in-memory [`ActivityEvent`] ring buffer used for SSE replay.
pub const ACTIVITY_RING_CAPACITY: usize = 256;

/// Default inactivity window in milliseconds after which human presence expires.
pub const HUMAN_ACTIVE_TTL_MS: u64 = 2_000;

/// Broadcast channel capacity for live SSE subscribers.
const BROADCAST_CHANNEL_CAPACITY: usize = 256;

/// Actor identity published on an [`ActivityBus`].
///
/// Each studio implements this for its own actor enum so the wire names of its
/// delegated workers stay stable.
pub trait StudioActor:
    Copy + Ord + Debug + Serialize + DeserializeOwned + Send + Sync + 'static
{
    /// The local interactive desktop user.
    const HUMAN: Self;
    /// The primary in-app assistant orchestrator.
    const ASSISTANT: Self;

    /// Returns `true` when this actor is the assistant or a delegated AI worker.
    fn is_ai(self) -> bool;

    /// Returns `true` when this actor is a delegated AI worker.
    fn is_worker(self) -> bool;
}

/// Structured lifecycle phase carried by an [`ActivityEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActivityPhase {
    /// Actor is idle.
    Idle,
    /// Human user is typing into a semantic UI target.
    Typing {
        /// Semantic UI element identifier receiving text input.
        target_id: String,
    },
    /// Human user is dragging or clicking inside the viewport or UI.
    PointerActive {
        /// Short action label (for example `"orbit"`, `"pan"`, `"pick"`).
        action: String,
    },
    /// Assistant or worker is reasoning or awaiting an LLM step.
    Thinking {
        /// Human-readable status label for the current step.
        step: String,
        /// Elapsed wall-clock seconds for the current turn.
        elapsed_s: u64,
    },
    /// Assistant or worker is executing a tool.
    ToolRunning {
        /// Internal capability name.
        tool: String,
        /// Human-readable activity label.
        label: String,
    },
    /// Assistant is streaming a reply payload.
    StreamingReply,
    /// Assistant completed a turn.
    Responded {
        /// Resulting document revision label.
        rev: String,
        /// Number of tool or worker actions executed in the turn.
        actions: usize,
        /// Total turn duration in milliseconds.
        elapsed_ms: u64,
    },
    /// Viewport scene or camera state changed.
    ViewportUpdated {
        /// Active camera orientation label (for example `"Isometric"`).
        view_label: String,
        /// Number of scene entities (bodies, elements, ...).
        #[serde(alias = "body_count", alias = "element_count")]
        entity_count: usize,
    },
    /// Turn or tool ended with an error.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

impl ActivityPhase {
    /// Returns `true` when this phase represents ongoing work.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Typing { .. }
                | Self::PointerActive { .. }
                | Self::Thinking { .. }
                | Self::ToolRunning { .. }
                | Self::StreamingReply
        )
    }

    /// Returns a short step description when the phase is active.
    #[must_use]
    pub fn step_label(&self) -> Option<String> {
        match self {
            Self::Thinking { step, .. } => Some(step.clone()),
            Self::ToolRunning { label, .. } => Some(label.clone()),
            Self::StreamingReply => Some("Streaming reply".to_owned()),
            Self::Typing { target_id } => Some(format!("Typing in {target_id}")),
            Self::PointerActive { action } => Some(format!("Pointer {action}")),
            Self::Idle
            | Self::Responded { .. }
            | Self::ViewportUpdated { .. }
            | Self::Error { .. } => None,
        }
    }
}

/// Monotonically sequenced activity event published on an [`ActivityBus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent<A> {
    /// Event sequence number, starting at `1` and strictly increasing.
    pub seq: u64,
    /// Event timestamp in milliseconds since the Unix epoch.
    pub ts_ms: u64,
    /// Actor that produced this event.
    pub actor: A,
    /// Phase transition or status payload.
    pub phase: ActivityPhase,
    /// Optional supplementary context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Desktop window position, size, and DPI scale factor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowGeometry {
    /// Window origin X coordinate in physical screen pixels.
    pub x: i32,
    /// Window origin Y coordinate in physical screen pixels.
    pub y: i32,
    /// Window width in physical screen pixels.
    pub w: u32,
    /// Window height in physical screen pixels.
    pub h: u32,
    /// Display DPI scale factor (`1.0` = 100%).
    pub scale: f32,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            w: 1440,
            h: 900,
            scale: 1.0,
        }
    }
}

/// Point-in-time presence and activity summary exposed at [`STATE_URI_STUDIO_ACTIVITY`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivitySnapshot<A> {
    /// `true` when the human or any AI actor is active.
    pub any_active: bool,
    /// `true` when the human emitted active input within the inactivity window.
    pub human_active: bool,
    /// `true` when the assistant or any delegated worker is active.
    pub ai_active: bool,
    /// Delegated workers currently active, in actor order.
    pub active_workers: Vec<A>,
    /// Most recent active step label from an AI actor, else from an active human.
    pub current_step: Option<String>,
    /// Milliseconds since the most recent event (`0` if none).
    pub silent_ms: u64,
    /// Sequence number of the most recent event (`0` if none).
    pub last_seq: u64,
    /// Latest reported window geometry, when available.
    pub window_geometry: Option<WindowGeometry>,
}

/// Semantic UI element bounds in physical screen coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElementRect {
    /// Stable semantic identifier (for example `"assistant.input"`).
    pub id: String,
    /// Semantic UI role (for example `"button"`, `"textbox"`, `"canvas"`).
    pub role: String,
    /// Whether the element is interactive and enabled.
    pub enabled: bool,
    /// Whether the element is visible.
    pub visible: bool,
    /// Physical screen bounding box `[x, y, w, h]`.
    pub rect_physical: [i32; 4],
}

/// Semantic UI geometry tree exposed at [`STATE_URI_STUDIO_UI_TREE`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UiTreeSnapshot {
    /// Window geometry used to project logical rects to physical screen space.
    pub window_geometry: WindowGeometry,
    /// Physical screen point `[x, y]` inside the viewport that is safe for drags.
    pub safe_open_center: [i32; 2],
    /// Semantic UI elements with visibility, enabled state, and bounds.
    pub elements: Vec<UiElementRect>,
}

/// Receiver of activity events, implemented by [`ActivityBus`].
///
/// The harness publishes through this trait so it does not depend on the
/// studio state type stored in the bus.
pub trait ActivitySink<A>: Send + Sync {
    /// Publishes one activity event.
    fn publish_activity(&self, actor: A, phase: ActivityPhase, detail: Option<String>);
}

#[derive(Debug, Clone)]
struct ActorRecord {
    phase: ActivityPhase,
    ts_ms: u64,
}

#[derive(Debug)]
struct BusState<A, S> {
    ring: VecDeque<ActivityEvent<A>>,
    actors: BTreeMap<A, ActorRecord>,
    last_event_ms: u64,
    window_geometry: Option<WindowGeometry>,
    ui_tree: UiTreeSnapshot,
    studio_state: S,
    activity_rev: u64,
    ui_tree_rev: u64,
    studio_state_rev: u64,
    presence_rev: u64,
    state_store: Option<HostStateStore>,
}

/// Thread-safe activity bus with a bounded replay ring, presence tracking,
/// semantic UI tree storage, and a studio-defined state snapshot `S`.
#[derive(Debug)]
pub struct ActivityBus<A, S> {
    seq: AtomicU64,
    tx: broadcast::Sender<ActivityEvent<A>>,
    state: Mutex<BusState<A, S>>,
    human_ttl_ms: u64,
}

impl<A: StudioActor, S: Clone + Default> Default for ActivityBus<A, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: StudioActor, S: Clone + Default> ActivityBus<A, S> {
    /// Creates a bus that expires human presence after [`HUMAN_ACTIVE_TTL_MS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_human_ttl_ms(HUMAN_ACTIVE_TTL_MS)
    }

    /// Creates a bus with a custom human inactivity window in milliseconds.
    #[must_use]
    pub fn with_human_ttl_ms(human_ttl_ms: u64) -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CHANNEL_CAPACITY);
        Self {
            seq: AtomicU64::new(0),
            tx,
            state: Mutex::new(BusState {
                ring: VecDeque::with_capacity(ACTIVITY_RING_CAPACITY),
                actors: BTreeMap::new(),
                last_event_ms: 0,
                window_geometry: None,
                ui_tree: UiTreeSnapshot::default(),
                studio_state: S::default(),
                activity_rev: 0,
                ui_tree_rev: 0,
                studio_state_rev: 0,
                presence_rev: 0,
                state_store: None,
            }),
            human_ttl_ms,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, BusState<A, S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes an event stamped with the current Unix time in milliseconds.
    pub fn publish(
        &self,
        actor: A,
        phase: ActivityPhase,
        detail: Option<String>,
    ) -> ActivityEvent<A> {
        self.publish_at(actor, phase, detail, now_unix_ms())
    }

    /// Publishes an event at an explicit Unix millisecond timestamp.
    ///
    /// The sequence number is assigned under the state lock, so ring order and
    /// broadcast order always match sequence order.
    pub fn publish_at(
        &self,
        actor: A,
        phase: ActivityPhase,
        detail: Option<String>,
        ts_ms: u64,
    ) -> ActivityEvent<A> {
        let mut guard = self.lock_state();
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let event = ActivityEvent {
            seq,
            ts_ms,
            actor,
            phase: phase.clone(),
            detail,
        };

        if guard.ring.len() >= ACTIVITY_RING_CAPACITY {
            let _ = guard.ring.pop_front();
        }
        guard.ring.push_back(event.clone());
        guard.last_event_ms = guard.last_event_ms.max(ts_ms);

        // A viewport frame update is informational and must not clear an
        // in-flight Thinking / ToolRunning / StreamingReply phase.
        let preserve_active = matches!(phase, ActivityPhase::ViewportUpdated { .. })
            && guard
                .actors
                .get(&actor)
                .is_some_and(|rec| rec.phase.is_active());
        if !preserve_active {
            guard.actors.insert(actor, ActorRecord { phase, ts_ms });
        }
        guard.activity_rev = guard.activity_rev.saturating_add(1);
        guard.presence_rev = guard.presence_rev.saturating_add(1);
        let activity_rev = guard.activity_rev;
        let presence_rev = guard.presence_rev;
        let store = guard.state_store.clone();

        let _ = self.tx.send(event.clone());
        drop(guard);
        if let Some(store) = store {
            store.notify_changed(STATE_URI_STUDIO_ACTIVITY, JSON_CONTENT_TYPE, activity_rev);
            store.notify_changed(HOST_PRESENCE_URI, JSON_CONTENT_TYPE, presence_rev);
        }
        event
    }

    /// Subscribes to live event broadcasts.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ActivityEvent<A>> {
        self.tx.subscribe()
    }

    /// Returns buffered events with `seq > last_seq` in ascending order.
    #[must_use]
    pub fn replay_since(&self, last_seq: u64) -> Vec<ActivityEvent<A>> {
        self.lock_state()
            .ring
            .iter()
            .filter(|ev| ev.seq > last_seq)
            .cloned()
            .collect()
    }

    /// Returns the sequence number of the most recent event (`0` if none).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Computes a presence snapshot at the current wall-clock time.
    #[must_use]
    pub fn snapshot(&self) -> ActivitySnapshot<A> {
        self.snapshot_at(now_unix_ms())
    }

    /// Computes a presence snapshot at an explicit Unix millisecond timestamp.
    #[must_use]
    pub fn snapshot_at(&self, now_ms: u64) -> ActivitySnapshot<A> {
        let guard = self.lock_state();
        let last_seq = self.seq.load(Ordering::Acquire);
        Self::snapshot_from_guard(&guard, last_seq, self.human_ttl_ms, now_ms)
    }

    fn snapshot_from_guard(
        guard: &BusState<A, S>,
        last_seq: u64,
        human_ttl_ms: u64,
        now_ms: u64,
    ) -> ActivitySnapshot<A> {
        let human_active = guard.actors.get(&A::HUMAN).is_some_and(|rec| {
            rec.phase.is_active() && now_ms.saturating_sub(rec.ts_ms) < human_ttl_ms
        });

        let mut ai_active = false;
        let mut active_workers = Vec::new();
        let mut latest_ai_step: Option<(u64, String)> = None;
        for (&actor, rec) in &guard.actors {
            if !(actor.is_ai() && rec.phase.is_active()) {
                continue;
            }
            ai_active = true;
            if actor.is_worker() {
                active_workers.push(actor);
            }
            if let Some(label) = rec.phase.step_label() {
                let replace = latest_ai_step
                    .as_ref()
                    .is_none_or(|(prev_ts, _)| rec.ts_ms >= *prev_ts);
                if replace {
                    latest_ai_step = Some((rec.ts_ms, label));
                }
            }
        }

        let current_step = latest_ai_step.map(|(_, label)| label).or_else(|| {
            if human_active {
                guard
                    .actors
                    .get(&A::HUMAN)
                    .and_then(|rec| rec.phase.step_label())
            } else {
                None
            }
        });

        let silent_ms = if guard.last_event_ms == 0 {
            0
        } else {
            now_ms.saturating_sub(guard.last_event_ms)
        };

        ActivitySnapshot {
            any_active: human_active || ai_active,
            human_active,
            ai_active,
            active_workers,
            current_step,
            silent_ms,
            last_seq,
            window_geometry: guard.window_geometry,
        }
    }

    /// Computes cooperative AXP [`HostPresence`] at the current wall-clock time.
    #[must_use]
    pub fn host_presence(&self) -> HostPresence {
        self.host_presence_at(now_unix_ms())
    }

    /// Computes cooperative AXP [`HostPresence`] at an explicit Unix millisecond timestamp.
    ///
    /// Human activity takes precedence over agent activity so agents yield while a user
    /// is actively interacting with the studio UI.
    #[must_use]
    pub fn host_presence_at(&self, now_ms: u64) -> HostPresence {
        let guard = self.lock_state();
        Self::host_presence_from_guard(&guard, self.human_ttl_ms, now_ms)
    }

    fn host_presence_from_guard(
        guard: &BusState<A, S>,
        human_ttl_ms: u64,
        now_ms: u64,
    ) -> HostPresence {
        let human_record = guard
            .actors
            .get(&A::HUMAN)
            .filter(|rec| rec.phase.is_active() && now_ms.saturating_sub(rec.ts_ms) < human_ttl_ms);
        let (actor, busy, reason) = if let Some(rec) = human_record {
            (HostActor::Human, true, rec.phase.step_label())
        } else {
            let mut ai_active = false;
            let mut latest_ai_step: Option<(u64, String)> = None;
            for (&actor_id, rec) in &guard.actors {
                if !(actor_id.is_ai() && rec.phase.is_active()) {
                    continue;
                }
                ai_active = true;
                if let Some(label) = rec.phase.step_label() {
                    let replace = latest_ai_step
                        .as_ref()
                        .is_none_or(|(prev_ts, _)| rec.ts_ms >= *prev_ts);
                    if replace {
                        latest_ai_step = Some((rec.ts_ms, label));
                    }
                }
            }
            if ai_active {
                (HostActor::Agent, true, latest_ai_step.map(|(_, l)| l))
            } else {
                (HostActor::Idle, false, None)
            }
        };
        HostPresence {
            actor,
            busy,
            updated_at_millis: if guard.last_event_ms == 0 {
                now_ms
            } else {
                guard.last_event_ms
            },
            reason,
        }
    }

    /// Stores the latest window geometry and mirrors it into the UI tree.
    pub fn set_window_geometry(&self, geom: WindowGeometry) {
        let (activity_rev, ui_tree_rev, store) = {
            let mut guard = self.lock_state();
            guard.window_geometry = Some(geom);
            guard.ui_tree.window_geometry = geom;
            guard.activity_rev = guard.activity_rev.saturating_add(1);
            guard.ui_tree_rev = guard.ui_tree_rev.saturating_add(1);
            (
                guard.activity_rev,
                guard.ui_tree_rev,
                guard.state_store.clone(),
            )
        };
        if let Some(store) = store {
            store.notify_changed(STATE_URI_STUDIO_ACTIVITY, JSON_CONTENT_TYPE, activity_rev);
            store.notify_changed(STATE_URI_STUDIO_UI_TREE, JSON_CONTENT_TYPE, ui_tree_rev);
        }
    }

    /// Replaces the stored UI tree and synchronizes the window geometry.
    pub fn set_ui_tree(&self, tree: UiTreeSnapshot) {
        let (activity_rev, ui_tree_rev, store) = {
            let mut guard = self.lock_state();
            guard.window_geometry = Some(tree.window_geometry);
            guard.ui_tree = tree;
            guard.activity_rev = guard.activity_rev.saturating_add(1);
            guard.ui_tree_rev = guard.ui_tree_rev.saturating_add(1);
            (
                guard.activity_rev,
                guard.ui_tree_rev,
                guard.state_store.clone(),
            )
        };
        if let Some(store) = store {
            store.notify_changed(STATE_URI_STUDIO_ACTIVITY, JSON_CONTENT_TYPE, activity_rev);
            store.notify_changed(STATE_URI_STUDIO_UI_TREE, JSON_CONTENT_TYPE, ui_tree_rev);
        }
    }

    /// Returns the latest UI tree.
    #[must_use]
    pub fn ui_tree(&self) -> UiTreeSnapshot {
        self.lock_state().ui_tree.clone()
    }

    /// Replaces the stored studio state snapshot.
    pub fn set_studio_state(&self, studio_state: S) {
        let (studio_state_rev, store) = {
            let mut guard = self.lock_state();
            guard.studio_state = studio_state;
            guard.studio_state_rev = guard.studio_state_rev.saturating_add(1);
            (guard.studio_state_rev, guard.state_store.clone())
        };
        if let Some(store) = store {
            store.notify_changed(STATE_URI_STUDIO_STATE, JSON_CONTENT_TYPE, studio_state_rev);
        }
    }

    /// Returns the latest studio state snapshot.
    #[must_use]
    pub fn studio_state(&self) -> S {
        self.lock_state().studio_state.clone()
    }
}

impl<A, S> ActivityBus<A, S>
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    /// Attaches an AXP [`HostStateStore`] to this bus and registers a lazy
    /// [`ActivityStateProvider`] serving [`HOST_PRESENCE_URI`],
    /// [`STATE_URI_STUDIO_ACTIVITY`], [`STATE_URI_STUDIO_UI_TREE`], and
    /// [`STATE_URI_STUDIO_STATE`].
    ///
    /// The registered provider holds a [`Weak`] reference back to the bus so attaching a
    /// state store never creates an `Arc` reference cycle. Subsequent mutations on the bus
    /// push lightweight change notifications via [`HostStateStore::notify_changed`] without
    /// eagerly serializing payloads.
    pub fn attach_state_store(self: &Arc<Self>, store: HostStateStore) {
        store.register_provider(
            ACTIVITY_STATE_PROVIDER_ID,
            Arc::new(ActivityStateProvider::from_bus(self)),
        );
        self.lock_state().state_store = Some(store);
    }
}

/// Lazy AXP [`StateProvider`] backed by a [`Weak`] handle to an [`ActivityBus`].
///
/// Serves four URIs on demand without eager per-frame serialization:
/// - [`HOST_PRESENCE_URI`] (`state://host/presence`)
/// - [`STATE_URI_STUDIO_ACTIVITY`] (`state://studio/activity`)
/// - [`STATE_URI_STUDIO_STATE`] (`state://studio/state`)
/// - [`STATE_URI_STUDIO_UI_TREE`] (`state://studio/ui-tree`)
///
/// Holding [`Weak`] prevents an `Arc` cycle when the bus also stores the [`HostStateStore`]
/// for change notifications; once the bus is dropped, `list` returns empty and `read`
/// returns `None`.
#[derive(Debug)]
pub struct ActivityStateProvider<A, S> {
    bus: Weak<ActivityBus<A, S>>,
}

impl<A, S> ActivityStateProvider<A, S> {
    /// Creates a lazy [`StateProvider`] from a [`Weak`] reference to an [`ActivityBus`].
    #[must_use]
    pub fn new(bus: Weak<ActivityBus<A, S>>) -> Self {
        Self { bus }
    }

    /// Creates a lazy [`StateProvider`] by downgrading `bus` to a [`Weak`] reference.
    #[must_use]
    pub fn from_bus(bus: &Arc<ActivityBus<A, S>>) -> Self {
        Self {
            bus: Arc::downgrade(bus),
        }
    }
}

impl<A, S> StateProvider for ActivityStateProvider<A, S>
where
    A: StudioActor,
    S: Serialize + Clone + Default + Send + Sync + 'static,
{
    fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let Some(bus) = self.bus.upgrade() else {
            return Vec::new();
        };
        let (presence_rev, activity_rev, studio_state_rev, ui_tree_rev) = {
            let guard = bus.lock_state();
            (
                guard.presence_rev,
                guard.activity_rev,
                guard.studio_state_rev,
                guard.ui_tree_rev,
            )
        };
        let all = [
            (HOST_PRESENCE_URI, presence_rev),
            (STATE_URI_STUDIO_ACTIVITY, activity_rev),
            (STATE_URI_STUDIO_STATE, studio_state_rev),
            (STATE_URI_STUDIO_UI_TREE, ui_tree_rev),
        ];
        all.into_iter()
            .filter(|(uri, _)| prefix.is_none_or(|p| uri.starts_with(p)))
            .map(|(uri, revision)| StateSummary {
                uri: uri.to_owned(),
                content_type: JSON_CONTENT_TYPE.to_owned(),
                revision,
            })
            .collect()
    }

    fn read(&self, uri: &str) -> Option<StateEntry> {
        let bus = self.bus.upgrade()?;
        let (revision, value) = match uri {
            HOST_PRESENCE_URI => {
                let (rev, presence) = {
                    let guard = bus.lock_state();
                    (
                        guard.presence_rev,
                        ActivityBus::host_presence_from_guard(
                            &guard,
                            bus.human_ttl_ms,
                            now_unix_ms(),
                        ),
                    )
                };
                (rev, serde_json::to_value(presence).ok()?)
            }
            STATE_URI_STUDIO_ACTIVITY => {
                let (rev, snap) = {
                    let guard = bus.lock_state();
                    let last_seq = bus.seq.load(Ordering::Acquire);
                    (
                        guard.activity_rev,
                        ActivityBus::snapshot_from_guard(
                            &guard,
                            last_seq,
                            bus.human_ttl_ms,
                            now_unix_ms(),
                        ),
                    )
                };
                (rev, serde_json::to_value(snap).ok()?)
            }
            STATE_URI_STUDIO_UI_TREE => {
                let (rev, tree) = {
                    let guard = bus.lock_state();
                    (guard.ui_tree_rev, guard.ui_tree.clone())
                };
                (rev, serde_json::to_value(tree).ok()?)
            }
            STATE_URI_STUDIO_STATE => {
                let (rev, state) = {
                    let guard = bus.lock_state();
                    (guard.studio_state_rev, guard.studio_state.clone())
                };
                (rev, serde_json::to_value(state).ok()?)
            }
            _ => return None,
        };
        Some(StateEntry {
            uri: uri.to_owned(),
            content_type: JSON_CONTENT_TYPE.to_owned(),
            revision,
            value,
        })
    }
}

impl<A, S> ActivitySink<A> for ActivityBus<A, S>
where
    A: StudioActor,
    S: Clone + Default + Send,
{
    fn publish_activity(&self, actor: A, phase: ActivityPhase, detail: Option<String>) {
        let _ = self.publish(actor, phase, detail);
    }
}

/// Returns the current wall-clock time in milliseconds since the Unix epoch.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
