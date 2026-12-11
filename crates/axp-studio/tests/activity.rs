//! Activity bus sequencing, replay, presence, and wire compatibility.

mod support;

use axp_studio::{ACTIVITY_RING_CAPACITY, ActivityBus, ActivityEvent, ActivityPhase};
use serde::{Deserialize, Serialize};
use support::{Actor, TestResult};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    title: String,
}

fn thinking(step: &str) -> ActivityPhase {
    ActivityPhase::Thinking {
        step: step.to_owned(),
        elapsed_s: 0,
    }
}

#[test]
fn sequence_numbers_are_strictly_increasing_from_one() {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    let seqs: Vec<u64> = (0..5)
        .map(|i| {
            bus.publish(Actor::Assistant, thinking(&format!("s{i}")), None)
                .seq
        })
        .collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
    assert_eq!(bus.last_seq(), 5);
}

#[test]
fn replay_since_returns_only_newer_events_and_ring_is_bounded() {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    let total = ACTIVITY_RING_CAPACITY + 10;
    for _ in 0..total {
        bus.publish(Actor::Human, ActivityPhase::Idle, None);
    }
    let tail = bus.replay_since(total as u64 - 3);
    let seqs: Vec<u64> = tail.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![total as u64 - 2, total as u64 - 1, total as u64]);

    let all = bus.replay_since(0);
    assert_eq!(all.len(), ACTIVITY_RING_CAPACITY);
    assert_eq!(all.first().map(|e| e.seq), Some(11));
}

#[tokio::test]
async fn subscribers_receive_events_in_sequence_order() -> TestResult {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    let mut rx = bus.subscribe();
    bus.publish(Actor::Assistant, thinking("a"), None);
    bus.publish(
        Actor::WorkerModeler,
        thinking("b"),
        Some("detail".to_owned()),
    );
    let first = rx.recv().await?;
    let second = rx.recv().await?;
    assert_eq!((first.seq, second.seq), (1, 2));
    assert_eq!(second.actor, Actor::WorkerModeler);
    assert_eq!(second.detail.as_deref(), Some("detail"));
    Ok(())
}

#[test]
fn human_presence_expires_after_ttl() {
    let bus: ActivityBus<Actor, State> = ActivityBus::with_human_ttl_ms(1_000);
    bus.publish_at(
        Actor::Human,
        ActivityPhase::PointerActive {
            action: "orbit".to_owned(),
        },
        None,
        10_000,
    );
    assert!(bus.snapshot_at(10_500).human_active);
    assert!(!bus.snapshot_at(11_500).human_active);
}

#[test]
fn viewport_update_preserves_active_ai_phase() {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    bus.publish_at(Actor::WorkerModeler, thinking("modeling"), None, 1_000);
    bus.publish_at(
        Actor::WorkerModeler,
        ActivityPhase::ViewportUpdated {
            view_label: "Iso".to_owned(),
            entity_count: 3,
        },
        None,
        1_100,
    );
    let snap = bus.snapshot_at(1_200);
    assert!(snap.ai_active);
    assert_eq!(snap.active_workers, vec![Actor::WorkerModeler]);
    assert_eq!(snap.current_step.as_deref(), Some("modeling"));
    assert_eq!(snap.last_seq, 2);
}

#[test]
fn studio_state_round_trips() {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    bus.set_studio_state(State {
        title: "Bracket".to_owned(),
    });
    assert_eq!(bus.studio_state().title, "Bracket");
}

#[test]
fn viewport_phase_accepts_legacy_count_field_names() -> TestResult {
    for legacy in ["body_count", "element_count", "entity_count"] {
        let raw = format!(r#"{{"kind":"viewport_updated","view_label":"Top","{legacy}":7}}"#);
        let phase: ActivityPhase = serde_json::from_str(&raw)?;
        assert_eq!(
            phase,
            ActivityPhase::ViewportUpdated {
                view_label: "Top".to_owned(),
                entity_count: 7,
            }
        );
    }
    Ok(())
}

#[test]
fn events_serialize_with_studio_actor_names() -> TestResult {
    let bus: ActivityBus<Actor, State> = ActivityBus::new();
    let ev = bus.publish(Actor::WorkerModeler, ActivityPhase::Idle, None);
    let json = serde_json::to_value(&ev)?;
    assert_eq!(json["actor"], "worker_modeler");
    assert_eq!(json["phase"]["kind"], "idle");
    let back: ActivityEvent<Actor> = serde_json::from_value(json)?;
    assert_eq!(back, ev);
    Ok(())
}

#[test]
fn host_presence_and_attach_state_store_serve_lazy_snapshots_and_notify() -> TestResult {
    use axp_core::HostStateStore;
    use axp_proto::{HOST_PRESENCE_URI, HostActor, HostPresence};
    use axp_studio::{
        STATE_URI_STUDIO_ACTIVITY, STATE_URI_STUDIO_STATE, STATE_URI_STUDIO_UI_TREE,
        UiTreeSnapshot, WindowGeometry,
    };

    let bus = std::sync::Arc::new(ActivityBus::<Actor, State>::with_human_ttl_ms(2_000));
    let store = HostStateStore::new();
    bus.attach_state_store(store.clone());

    // All 4 standard studio URIs are listed via the lazy StateProvider.
    let listed: Vec<String> = store.list(None).into_iter().map(|s| s.uri).collect();
    assert!(listed.contains(&HOST_PRESENCE_URI.to_owned()), "{listed:?}");
    assert!(
        listed.contains(&STATE_URI_STUDIO_ACTIVITY.to_owned()),
        "{listed:?}"
    );
    assert!(
        listed.contains(&STATE_URI_STUDIO_STATE.to_owned()),
        "{listed:?}"
    );
    assert!(
        listed.contains(&STATE_URI_STUDIO_UI_TREE.to_owned()),
        "{listed:?}"
    );

    // Initial presence is Idle.
    let idle: HostPresence =
        serde_json::from_value(store.read(HOST_PRESENCE_URI).expect("presence").value)?;
    assert_eq!(idle.actor, HostActor::Idle);
    assert!(!idle.busy);

    // Agent activity reports Agent + busy, human activity takes precedence over agent.
    bus.publish_at(
        Actor::Assistant,
        ActivityPhase::ToolRunning {
            tool: "extrude".to_owned(),
            label: "Extruding profile".to_owned(),
        },
        None,
        1_000,
    );
    let agent_p = bus.host_presence_at(1_100);
    assert_eq!(agent_p.actor, HostActor::Agent);
    assert!(agent_p.busy);
    assert_eq!(agent_p.reason.as_deref(), Some("Extruding profile"));

    bus.publish_at(
        Actor::Human,
        ActivityPhase::PointerActive {
            action: "dragging slider".to_owned(),
        },
        None,
        1_200,
    );
    let human_p = bus.host_presence_at(1_500);
    assert_eq!(human_p.actor, HostActor::Human);
    assert!(human_p.busy);
    assert_eq!(
        human_p.reason.as_deref(),
        Some("Pointer dragging slider"),
        "human presence reason must reflect the human step, not the active AI step"
    );
    // After human TTL expires, falls back to active agent.
    let expired_human_p = bus.host_presence_at(3_500);
    assert_eq!(expired_human_p.actor, HostActor::Agent);
    assert_eq!(expired_human_p.reason.as_deref(), Some("Extruding profile"));

    // State and UI tree mutations bump revisions and materialize lazily on read.
    bus.set_studio_state(State {
        title: "Flange".to_owned(),
    });
    bus.set_ui_tree(UiTreeSnapshot {
        window_geometry: WindowGeometry {
            x: 10,
            y: 20,
            w: 1280,
            h: 720,
            scale: 2.0,
        },
        safe_open_center: [640, 360],
        elements: Vec::new(),
    });

    let st = store.read(STATE_URI_STUDIO_STATE).expect("studio state");
    assert_eq!(st.revision, 1);
    assert_eq!(st.value["title"], "Flange");

    let ui = store.read(STATE_URI_STUDIO_UI_TREE).expect("ui tree");
    assert_eq!(ui.revision, 1);
    assert_eq!(ui.value["window_geometry"]["w"], 1280);
    Ok(())
}

#[test]
fn attach_state_store_does_not_leak_arc_cycle_when_bus_drops() {
    use axp_core::HostStateStore;
    use axp_proto::HOST_PRESENCE_URI;
    use axp_studio::STATE_URI_STUDIO_STATE;

    let bus = std::sync::Arc::new(ActivityBus::<Actor, State>::new());
    let weak = std::sync::Arc::downgrade(&bus);
    let store = HostStateStore::new();
    bus.attach_state_store(store.clone());

    assert_eq!(std::sync::Arc::strong_count(&bus), 1);
    assert!(store.read(HOST_PRESENCE_URI).is_some());

    drop(bus);
    assert!(
        weak.upgrade().is_none(),
        "ActivityBus leaked through HostStateStore Arc cycle"
    );
    assert!(store.list(None).is_empty());
    assert!(store.read(STATE_URI_STUDIO_STATE).is_none());
}
