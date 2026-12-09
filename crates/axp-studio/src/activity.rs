//! Real-time activity stream with monotonic sequencing, bounded SSE replay,
//! actor presence, semantic UI tree, and studio state snapshots.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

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

/// Point-in-time presence and activity summary served by `GET /v1/activity`.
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

/// Semantic UI geometry tree served by `GET /v1/ui-tree`.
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

        let _ = self.tx.send(event.clone());
        drop(guard);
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

        let human_active = guard.actors.get(&A::HUMAN).is_some_and(|rec| {
            rec.phase.is_active() && now_ms.saturating_sub(rec.ts_ms) < self.human_ttl_ms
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

    /// Stores the latest window geometry and mirrors it into the UI tree.
    pub fn set_window_geometry(&self, geom: WindowGeometry) {
        let mut guard = self.lock_state();
        guard.window_geometry = Some(geom);
        guard.ui_tree.window_geometry = geom;
    }

    /// Replaces the stored UI tree and synchronizes the window geometry.
    pub fn set_ui_tree(&self, tree: UiTreeSnapshot) {
        let mut guard = self.lock_state();
        guard.window_geometry = Some(tree.window_geometry);
        guard.ui_tree = tree;
    }

    /// Returns the latest UI tree.
    #[must_use]
    pub fn ui_tree(&self) -> UiTreeSnapshot {
        self.lock_state().ui_tree.clone()
    }

    /// Replaces the stored studio state snapshot.
    pub fn set_studio_state(&self, studio_state: S) {
        self.lock_state().studio_state = studio_state;
    }

    /// Returns the latest studio state snapshot.
    #[must_use]
    pub fn studio_state(&self) -> S {
        self.lock_state().studio_state.clone()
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
