#[cfg(unix)]
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

#[cfg(unix)]
use axp_proto::{Capability, NegotiatedProfile};
use axp_proto::{ChannelDirectionSpec, DeliveryClass, EnforcementTier};

use super::*;
#[cfg(unix)]
use crate::{AxpRuntime, SessionOptions, Workspace};

#[cfg(unix)]
fn v0_2_terminal_options() -> SessionOptions {
    let mut profiles = BTreeMap::new();
    profiles.insert(
        axp_proto::PROFILE_CORE.to_owned(),
        NegotiatedProfile {
            version: "0.2".to_owned(),
            optional: Vec::new(),
        },
    );
    profiles.insert(
        axp_proto::PROFILE_CHANNEL.to_owned(),
        NegotiatedProfile {
            version: "0.1".to_owned(),
            optional: Vec::new(),
        },
    );
    profiles.insert(
        axp_proto::PROFILE_TERMINAL.to_owned(),
        NegotiatedProfile {
            version: "0.1".to_owned(),
            optional: Vec::new(),
        },
    );
    SessionOptions {
        protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
        negotiated_profiles: profiles,
        ..SessionOptions::default()
    }
}

fn full_terminal_caps() -> CapabilitySet {
    CapabilitySet::new(vec![
        RuntimeCapability::ProcSpawn,
        RuntimeCapability::ChannelOpen {
            kind: "terminal".to_owned(),
        },
        RuntimeCapability::ChannelControl {
            kind: "terminal".to_owned(),
            channel_id: None,
        },
        RuntimeCapability::ChannelObserve {
            kind: "terminal".to_owned(),
            channel_id: None,
        },
    ])
}

#[cfg(unix)]
fn make_workspace() -> (tempfile::TempDir, Workspace) {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = Workspace::new(dir.path()).expect("workspace");
    (dir, ws)
}

#[tokio::test]
async fn zero_max_up_frames_rejected() {
    let policy = ChannelLimitsPolicy {
        max_up_frames: 0,
        ..ChannelLimitsPolicy::default()
    };
    assert!(matches!(
        policy.validate(),
        Err(Error::InvalidParams { .. })
    ));

    let sessions = SessionStore::new();
    let source = MockSource::new();
    let res = Channel::new(
        ChannelId("c_zero".to_owned()),
        "terminal".to_owned(),
        SessionId("s_owner".to_owned()),
        None,
        ChannelDirections {
            down: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
            up: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
        },
        ChannelBindingSpec {
            binding: "ws".to_owned(),
            path: Some("/channel/attach".to_owned()),
            params: None,
        },
        policy,
        source,
        sessions,
        None,
        None,
        false,
    );
    assert!(matches!(res, Err(Error::InvalidParams { .. })));
}

/// Deterministic in-memory mock source for testing `up` apply/dedup/failure,
/// slow observer vs healthy controller, and stalled controller without PTY timing jitter.
struct MockSource {
    written: Mutex<Vec<Vec<u8>>>,
    controls: Mutex<Vec<TerminalControl>>,
    fail_on_write: AtomicBool,
    hup_count: AtomicUsize,
}

impl MockSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            written: Mutex::new(Vec::new()),
            controls: Mutex::new(Vec::new()),
            fail_on_write: AtomicBool::new(false),
            hup_count: AtomicUsize::new(0),
        })
    }
}

impl ChannelSource for MockSource {
    fn write_all<'a>(&'a self, data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        let owned = data.to_vec();
        Box::pin(async move {
            if self.fail_on_write.load(Ordering::Acquire) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mock write failure",
                ));
            }
            self.written.lock().unwrap().push(owned);
            Ok(())
        })
    }

    fn apply_control<'a>(&'a self, ctrl: TerminalControl) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.controls.lock().unwrap().push(ctrl);
            Ok(())
        })
    }

    fn send_hup(&self) {
        self.hup_count.fetch_add(1, Ordering::Relaxed);
    }
}

fn make_mock_channel(
    sessions: SessionStore,
    owner: SessionId,
    policy: ChannelLimitsPolicy,
) -> (Arc<Channel>, Arc<MockSource>) {
    let source = MockSource::new();
    let (ch, _rx) = Channel::new(
        ChannelId("c_mock".to_owned()),
        "terminal".to_owned(),
        owner,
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
        policy,
        source.clone(),
        sessions,
        None,
        None,
        false,
    )
    .expect("channel requires active tokio runtime");
    (ch, source)
}

#[tokio::test]
async fn up_apply_dedup_malformed_too_large_and_partial_failure() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let policy = ChannelLimitsPolicy {
        max_frame_bytes: 8,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, src) = make_mock_channel(sessions, owner.clone(), policy);

    let ctl = ch
        .attach(owner.clone(), ChannelRole::Control, None)
        .expect("attach control");
    let obs = ch
        .attach(owner.clone(), ChannelRole::Observe, None)
        .expect("attach observe");

    // Observer cannot send up frames.
    assert_eq!(
        obs.apply_up_data(0, Bytes::from_static(b"hi")).await,
        Err(UpFrameError::ReadOnly)
    );

    // Oversized frame rejected with TooLarge.
    assert_eq!(
        ctl.apply_up_data(0, Bytes::from_static(b"123456789")).await,
        Err(UpFrameError::TooLarge { len: 9, max: 8 })
    );

    // Skipping seq ahead rejected with Malformed.
    assert!(matches!(
        ctl.apply_up_data(1, Bytes::from_static(b"hi")).await,
        Err(UpFrameError::Malformed { .. })
    ));

    // Seq 0 applies cleanly.
    assert_eq!(
        ctl.apply_up_data(0, Bytes::from_static(b"abc")).await,
        Ok(UpApplyOutcome::Applied { seq: 0 })
    );

    // Duplicate seq 0 discarded idempotently without re-writing to source.
    assert_eq!(
        ctl.apply_up_data(0, Bytes::from_static(b"abc")).await,
        Ok(UpApplyOutcome::Duplicate { ack_seq: Some(0) })
    );
    assert_eq!(src.written.lock().unwrap().len(), 1);

    // Source control shares the same up sequence (seq 1).
    assert_eq!(
        ctl.apply_up_control(
            1,
            TerminalControl::Resize {
                cols: 100,
                rows: 30
            }
        )
        .await,
        Ok(UpApplyOutcome::Applied { seq: 1 })
    );
    assert_eq!(
        *src.controls.lock().unwrap(),
        vec![TerminalControl::Resize {
            cols: 100,
            rows: 30
        }]
    );

    // Duplicate seq 1 discarded idempotently.
    assert_eq!(
        ctl.apply_up_control(1, TerminalControl::Signal(TerminalSignal::Int))
            .await,
        Ok(UpApplyOutcome::Duplicate { ack_seq: Some(1) })
    );
    assert_eq!(src.controls.lock().unwrap().len(), 1);

    // Write failure on seq 2 closes channel with Error and last_applied_seq = Some(1).
    src.fail_on_write.store(true, Ordering::Release);
    assert_eq!(
        ctl.apply_up_data(2, Bytes::from_static(b"boom")).await,
        Ok(UpApplyOutcome::SourceFailed {
            last_applied_seq: Some(1)
        })
    );
    let status = ch.status_snapshot();
    assert_eq!(status.state, ChannelState::Closed);
    assert_eq!(status.close_reason, Some(ChannelCloseReason::Error));
    assert_eq!(status.detail.as_ref().unwrap()["last_applied_seq"], 1);
}

struct GatedSource {
    gate: Arc<Notify>,
}

impl ChannelSource for GatedSource {
    fn write_all<'a>(&'a self, _data: &'a [u8]) -> SourceFuture<'a, std::io::Result<()>> {
        let gate = Arc::clone(&self.gate);
        Box::pin(async move {
            gate.notified().await;
            Ok(())
        })
    }

    fn apply_control<'a>(
        &'a self,
        _ctrl: TerminalControl,
    ) -> SourceFuture<'a, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn send_hup(&self) {}
}

#[tokio::test]
async fn duplicate_up_frame_never_acks_beyond_last_applied_seq() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let policy = ChannelLimitsPolicy {
        window_bytes: 8,
        max_frame_bytes: 8,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _rx) = Channel::new(
        ChannelId("c_gated".to_owned()),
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
        policy,
        source,
        sessions,
        None,
        None,
        false,
    )
    .expect("channel requires active tokio runtime");

    let ctl = ch
        .attach(owner, ChannelRole::Control, None)
        .expect("attach control");

    // Enqueue seq 0 (6 bytes); writer blocks on `gate` before applying it.
    let rx0 = match ctl
        .try_enqueue_up_data(0, Bytes::from_static(b"123456"))
        .expect("enqueue seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // Resending seq 0 while it is still queued must NOT ack seq 0 yet.
    assert!(matches!(
        ctl.try_enqueue_up_data(0, Bytes::from_static(b"123456")),
        Ok(UpEnqueueOutcome::Duplicate { ack_seq: None })
    ));

    // Exceeding `window_bytes` (6 + 4 > 8) must fail with UpWindowFull without advancing up_next_seq.
    assert_eq!(
        ctl.try_enqueue_up_data(1, Bytes::from_static(b"abcd"))
            .unwrap_err(),
        UpFrameError::UpWindowFull { up_next_seq: 1 }
    );
    assert_eq!(ch.status_snapshot().up_seq, 1);

    // Release gate so seq 0 finishes applying.
    gate.notify_one();
    assert_eq!(
        rx0.await.expect("seq 0 apply"),
        UpApplyOutcome::Applied { seq: 0 }
    );

    // Duplicate seq 0 now acks Some(0) (== last_applied_seq).
    assert!(matches!(
        ctl.try_enqueue_up_data(0, Bytes::from_static(b"123456")),
        Ok(UpEnqueueOutcome::Duplicate { ack_seq: Some(0) })
    ));
}

#[tokio::test]
async fn max_up_frames_enforced_with_small_frames() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let policy = ChannelLimitsPolicy {
        window_bytes: 65_536,
        max_up_frames: 2,
        max_frame_bytes: 64,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _rx) = Channel::new(
        ChannelId("c_max_up_frames".to_owned()),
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
        policy,
        source,
        sessions,
        None,
        None,
        false,
    )
    .expect("channel requires active tokio runtime");

    let ctl = ch
        .attach(owner, ChannelRole::Control, None)
        .expect("attach control");

    let rx0 = match ctl
        .try_enqueue_up_data(0, Bytes::from_static(b"a"))
        .expect("enqueue seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    let rx1 = match ctl
        .try_enqueue_up_data(1, Bytes::from_static(b"b"))
        .expect("enqueue seq 1")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // 3rd 1-byte frame must fail with UpWindowFull { up_next_seq: 2 } even though window_bytes has ample room.
    assert_eq!(
        ctl.try_enqueue_up_data(2, Bytes::from_static(b"c"))
            .unwrap_err(),
        UpFrameError::UpWindowFull { up_next_seq: 2 }
    );
    assert_eq!(ch.status_snapshot().up_seq, 2);

    // Release gate so queued frames drain and decrement up_queued_frames.
    gate.notify_one();
    assert_eq!(
        rx0.await.expect("seq 0 apply"),
        UpApplyOutcome::Applied { seq: 0 }
    );
    gate.notify_one();
    assert_eq!(
        rx1.await.expect("seq 1 apply"),
        UpApplyOutcome::Applied { seq: 1 }
    );

    // Now seq 2 succeeds.
    let rx2 = match ctl
        .try_enqueue_up_data(2, Bytes::from_static(b"c"))
        .expect("enqueue seq 2 after drain")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    gate.notify_one();
    assert_eq!(
        rx2.await.expect("seq 2 apply"),
        UpApplyOutcome::Applied { seq: 2 }
    );
}

#[tokio::test]
async fn slow_observer_detaches_without_affecting_healthy_controller() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let policy = ChannelLimitsPolicy {
        window_bytes: 16,
        replay_bytes: 16,
        controller_stall_ms: 5_000,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);

    let mut ctl = ch
        .attach(owner.clone(), ChannelRole::Control, Some(0))
        .expect("attach control");
    let mut obs = ch
        .attach(owner.clone(), ChannelRole::Observe, Some(0))
        .expect("attach observe");

    // Push 2 frames of 8 bytes -> fills observer window (16 bytes), observer never acks.
    ch.push_down_chunk(Bytes::from_static(b"aaaaaaaa")); // seq 0
    ch.push_down_chunk(Bytes::from_static(b"bbbbbbbb")); // seq 1

    // Both receive seq 0 and seq 1.
    for expected_seq in 0..=1 {
        match ctl.next_down_frame().await {
            DownEvent::Data(f) => {
                assert_eq!(f.seq, expected_seq);
                ctl.ack_down(f.seq).expect("controller ack");
            }
            other => panic!("unexpected controller event: {other:?}"),
        }
        match obs.next_down_frame().await {
            DownEvent::Data(f) => assert_eq!(f.seq, expected_seq),
            other => panic!("unexpected observer event: {other:?}"),
        }
    }

    // Now observer has cursor=2 and unacked=16 (window full).
    // Push 3 more 8-byte frames so seq 2 is evicted (ring retains seq 3, 4 -> earliest_seq=3).
    ch.push_down_chunk(Bytes::from_static(b"cccccccc")); // seq 2
    ch.push_down_chunk(Bytes::from_static(b"dddddddd")); // seq 3
    ch.push_down_chunk(Bytes::from_static(b"eeeeeeee")); // seq 4

    // Observer is detached with SlowConsumer { earliest_seq: 3, latest_seq: 4 }.
    assert_eq!(
        obs.next_down_frame().await,
        DownEvent::Detached(ChannelDetachReason::SlowConsumer {
            earliest_seq: 3,
            latest_seq: 4,
        })
    );

    // Controller (which acked) can still keep reading unaffected.
    // Note: controller already moved past seq 0,1 and ring holds 3,4; let's verify
    // controller reading when frames are pushed incrementally stays healthy!
    let mut ctl2 = {
        drop(ctl);
        ch.attach(owner.clone(), ChannelRole::Control, None)
            .expect("reattach controller")
    };
    ch.push_down_chunk(Bytes::from_static(b"ffffffff")); // seq 5
    match ctl2.next_down_frame().await {
        DownEvent::Data(f) => {
            assert_eq!(f.seq, 5);
            ctl2.ack_down(5).expect("ack 5");
        }
        other => panic!("expected live frame for healthy controller, got {other:?}"),
    }
}

#[tokio::test]
async fn ack_beyond_last_sent_is_rejected() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let (ch, _src) = make_mock_channel(sessions, owner.clone(), ChannelLimitsPolicy::default());
    let mut ctl = ch
        .attach(owner, ChannelRole::Control, Some(0))
        .expect("attach control");

    // Nothing sent yet -> ack(0) is malformed.
    assert!(ctl.ack_down(0).is_err());

    ch.push_down_chunk(Bytes::from_static(b"hi"));
    let DownEvent::Data(f) = ctl.next_down_frame().await else {
        panic!("expected data frame");
    };
    assert_eq!(f.seq, 0);
    // Ack beyond sent seq -> malformed.
    assert!(ctl.ack_down(1).is_err());
    // Valid ack succeeds and is idempotent.
    assert!(ctl.ack_down(0).is_ok());
    assert!(ctl.ack_down(0).is_ok());
}

#[tokio::test]
async fn stalled_controller_detaches_and_frees_control_slot() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_1".to_owned());
    sessions
        .open(
            owner.clone(),
            None,
            EnforcementTier::DevNone,
            full_terminal_caps(),
            crate::CapToken::generate().expect("token"),
        )
        .expect("open session");

    let policy = ChannelLimitsPolicy {
        window_bytes: 8,
        replay_bytes: 64,
        controller_stall_ms: 40,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);
    let mut ctl = ch
        .attach(owner.clone(), ChannelRole::Control, Some(0))
        .expect("attach control");

    // Second controller immediately fails with ChannelControllerBusy.
    assert!(matches!(
        ch.attach(owner.clone(), ChannelRole::Control, None),
        Err(Error::ChannelControllerBusy { .. })
    ));

    ch.push_down_chunk(Bytes::from_static(b"12345678"));
    assert!(matches!(ctl.next_down_frame().await, DownEvent::Data(_)));

    // Controller does not ack; next_down_frame detaches after controller_stall_ms.
    let ev = tokio::time::timeout(Duration::from_secs(2), ctl.next_down_frame())
        .await
        .expect("stall detach did not time out");
    assert_eq!(
        ev,
        DownEvent::Detached(ChannelDetachReason::SlowConsumer {
            earliest_seq: 0,
            latest_seq: 0,
        })
    );

    // Control slot is now free for a new controller!
    let _ctl2 = ch
        .attach(owner, ChannelRole::Control, None)
        .expect("control slot should be free after stall detach");
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_open_status_list_close_and_idempotency() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        close_grace_ms: 200,
        max_observers: 2,
        max_open_channels_per_session: 4,
        ..ChannelLimitsPolicy::default()
    });
    let (sid, _tok) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_terminal_caps(),
            v0_2_terminal_options(),
        )
        .expect("open session");

    let params = serde_json::json!({
        "argv": ["/bin/sh", "-c", "printf 'hello-chan\\n'; sleep 30"],
        "cwd": "$workspace",
        "cols": 100,
        "rows": 30,
    });

    let open1 = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(params.clone()),
            vec![ChannelBindingSpec::ws()],
            Some("idem-1"),
        )
        .await
        .expect("open terminal channel");
    assert_eq!(open1.kind, "terminal");
    assert_eq!(open1.state, ChannelState::Open);
    assert_eq!(open1.binding.binding, "ws");

    // Same idempotency key + same fingerprint returns same channel without spawning a second.
    let open2 = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(params),
            vec![ChannelBindingSpec::ws()],
            Some("idem-1"),
        )
        .await
        .expect("idempotent retry");
    assert_eq!(open2.channel_id, open1.channel_id);

    // Different fingerprint with same idempotency key fails with IdempotencyConflict.
    let conflict = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "echo other"] })),
            vec![ChannelBindingSpec::ws()],
            Some("idem-1"),
        )
        .await;
    assert!(matches!(conflict, Err(Error::IdempotencyConflict)));

    // Status & list reflect the open channel.
    let status = runtime
        .channel_status(&sid, &open1.channel_id)
        .expect("channel_status");
    assert_eq!(status.state, ChannelState::Open);
    assert_eq!(status.owner_session_id, sid);

    let list = runtime
        .list_channels(&sid, Some("terminal"))
        .expect("list_channels");
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].channel_id, open1.channel_id);

    // Attach controller + 2 observers; 2nd controller fails busy, 3rd observer fails ResourceLimit.
    let ctl = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Control, Some(0))
        .expect("attach control");
    assert!(matches!(
        runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None),
        Err(Error::ChannelControllerBusy { .. })
    ));
    let obs1 = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .expect("attach obs1");
    let obs2 = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .expect("attach obs2");
    assert!(matches!(
        runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None),
        Err(Error::ResourceLimit { .. })
    ));
    drop(ctl);
    drop(obs1);
    drop(obs2);

    // Close channel cleanly.
    let close_resp = runtime
        .close_channel(&sid, &open1.channel_id)
        .await
        .expect("close_channel");
    assert!(close_resp.ok);

    let closed_status = runtime
        .channel_status(&sid, &open1.channel_id)
        .expect("closed status");
    assert_eq!(closed_status.state, ChannelState::Closed);
    assert_eq!(closed_status.close_reason, Some(ChannelCloseReason::Client));

    // Idempotent retry AFTER close still returns the recorded channel (now Closed).
    let open_after_close = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({
                "argv": ["/bin/sh", "-c", "printf 'hello-chan\\n'; sleep 30"],
                "cwd": "$workspace",
                "cols": 100,
                "rows": 30,
            })),
            vec![ChannelBindingSpec::ws()],
            Some("idem-1"),
        )
        .await
        .expect("idempotent retry after close");
    assert_eq!(open_after_close.channel_id, open1.channel_id);
    assert_eq!(open_after_close.state, ChannelState::Closed);

    // Control attach to closed channel fails with ChannelClosed; observe attach replays & ends.
    assert!(matches!(
        runtime.attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None),
        Err(Error::ChannelClosed { .. })
    ));
    let mut closed_obs = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .expect("observe closed channel");
    // Drain until End.
    let mut saw_end = false;
    for _ in 0..16 {
        match closed_obs.next_down_frame().await {
            DownEvent::Data(f) => {
                closed_obs.ack_down(f.seq).expect("ack");
            }
            DownEvent::End { close_reason, .. } => {
                assert_eq!(close_reason, ChannelCloseReason::Client);
                saw_end = true;
                break;
            }
            other => panic!("unexpected event on closed observe: {other:?}"),
        }
    }
    assert!(saw_end);
}

#[cfg(unix)]
#[tokio::test]
async fn session_close_closes_owned_channels_and_revokes_delegated_observer() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        close_grace_ms: 150,
        ..ChannelLimitsPolicy::default()
    });
    let (parent_sid, _tok) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_terminal_caps(),
            v0_2_terminal_options(),
        )
        .expect("open parent");

    let ch = runtime
        .open_channel(
            &parent_sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .expect("open parent terminal");

    // Delegating an instance grant for a nonexistent channel fails with ChannelNotFound.
    let bad_delegate = runtime.delegate_session(
        &parent_sid,
        &[Capability("channel.observe(terminal,c_nonexistent)".into())],
        None,
        None,
    );
    assert!(matches!(bad_delegate, Err(Error::ChannelNotFound { .. })));

    // Delegating an instance grant for the reachable channel succeeds.
    let (child_sid, _tier, _child_tok) = runtime
        .delegate_session(
            &parent_sid,
            &[Capability(format!(
                "channel.observe(terminal,{})",
                ch.channel_id
            ))],
            None,
            None,
        )
        .expect("delegate observer child");

    let mut child_obs = runtime
        .attach_channel(&child_sid, &ch.channel_id, ChannelRole::Observe, None)
        .expect("child observe attach");

    // Closing the child session revokes its attachment immediately while parent channel stays open.
    runtime.close_session(&child_sid).expect("close child");
    let ev = tokio::time::timeout(Duration::from_secs(2), child_obs.next_down_frame())
        .await
        .expect("revocation wake");
    assert_eq!(ev, DownEvent::Detached(ChannelDetachReason::Revoked));
    assert_eq!(
        runtime
            .channel_status(&parent_sid, &ch.channel_id)
            .expect("parent channel still open")
            .state,
        ChannelState::Open
    );

    // Attach on parent, then close parent session -> owned channel closes with SessionEnded.
    let mut parent_obs = runtime
        .attach_channel(&parent_sid, &ch.channel_id, ChannelRole::Observe, None)
        .expect("parent observe attach");
    runtime.close_session(&parent_sid).expect("close parent");

    let end_ev = tokio::time::timeout(Duration::from_secs(2), parent_obs.next_down_frame())
        .await
        .expect("parent end wake");
    assert_eq!(
        end_ev,
        DownEvent::End {
            close_reason: ChannelCloseReason::SessionEnded,
            detail: None,
        }
    );
    assert!(runtime.channels().get(&ch.channel_id).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn pty_stalled_controller_detaches_and_source_resumes() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        max_frame_bytes: 32,
        window_bytes: 16,
        replay_bytes: 256,
        controller_stall_ms: 80,
        close_grace_ms: 150,
        ..ChannelLimitsPolicy::default()
    });
    let (sid, _tok) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_terminal_caps(),
            v0_2_terminal_options(),
        )
        .expect("open session");

    let open = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "printf 'FIRST_CHUNK_1234567890\\n'; sleep 0.2; printf 'SECOND_CHUNK_AFTER_RESUME\\n'"
                ]
            })),
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .expect("open terminal");

    let mut ctl = runtime
        .attach_channel(&sid, &open.channel_id, ChannelRole::Control, Some(0))
        .expect("attach control");

    // Read frames without acking until the 16-byte window is filled, then expect stall detach.
    let mut received_bytes = 0usize;
    let mut detached_event = None;
    for _ in 0..32 {
        let ev = tokio::time::timeout(Duration::from_secs(3), ctl.next_down_frame())
            .await
            .expect("controller frame or detach");
        match ev {
            DownEvent::Data(f) => {
                received_bytes += f.payload.len();
            }
            DownEvent::Detached(reason) => {
                detached_event = Some(reason);
                break;
            }
            other => panic!("unexpected controller event: {other:?}"),
        }
    }
    assert!(
        received_bytes >= 16,
        "expected at least 16 bytes to fill window, got {received_bytes}"
    );
    assert!(matches!(
        detached_event,
        Some(ChannelDetachReason::SlowConsumer { .. })
    ));

    // Source resumed and runs to natural completion (`SourceEnded`, exit_code 0).
    let mut obs = runtime
        .attach_channel(&sid, &open.channel_id, ChannelRole::Observe, Some(0))
        .expect("attach observer after resume");
    let mut collected = Vec::new();
    let mut saw_source_ended = false;
    for _ in 0..32 {
        match tokio::time::timeout(Duration::from_secs(3), obs.next_down_frame())
            .await
            .expect("observer drain")
        {
            DownEvent::Data(f) => {
                collected.extend_from_slice(&f.payload);
                obs.ack_down(f.seq).expect("obs ack");
            }
            DownEvent::End {
                close_reason,
                detail,
            } => {
                assert_eq!(close_reason, ChannelCloseReason::SourceEnded);
                assert_eq!(detail.as_ref().unwrap()["exit_code"], 0);
                saw_source_ended = true;
                break;
            }
            other => panic!("unexpected event while draining resumed source: {other:?}"),
        }
    }
    assert!(saw_source_ended);
    let text = String::from_utf8_lossy(&collected);
    assert!(
        text.contains("SECOND_CHUNK_AFTER_RESUME"),
        "expected resumed output in {text:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn session_open_channel_and_buffer_limits_are_enforced() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        replay_bytes: 512,
        max_open_channels_per_session: 2,
        max_buffered_bytes_per_session: 1024,
        close_grace_ms: 150,
        ..ChannelLimitsPolicy::default()
    });
    let (sid, _tok) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_terminal_caps(),
            v0_2_terminal_options(),
        )
        .expect("open session");

    let c1 = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await
        .expect("open c1");
    let c2 = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await
        .expect("open c2");

    // Third open exceeds max_open_channels_per_session (2).
    let third = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await;
    assert!(matches!(third, Err(Error::ResourceLimit { .. })));

    // Closing c1 lowers open count to 1; opening c3 exceeds max_buffered_bytes_per_session
    // (1024) unless c1's closed retention is automatically evicted oldest-first.
    runtime
        .close_channel(&sid, &c1.channel_id)
        .await
        .expect("close c1");
    let c3 = runtime
        .open_channel(
            &sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await
        .expect("open c3 after evicting c1 closed retention");

    // Late observe attach to evicted closed channel c1 must fail with ReplayGap.
    let late_obs = runtime.attach_channel(&sid, &c1.channel_id, ChannelRole::Observe, Some(0));
    assert!(
        matches!(late_obs, Err(Error::ReplayGap { .. })),
        "expected ReplayGap for evicted closed channel, got {late_obs:?}"
    );

    runtime
        .close_channel(&sid, &c2.channel_id)
        .await
        .expect("close c2");
    runtime
        .close_channel(&sid, &c3.channel_id)
        .await
        .expect("close c3");
}
