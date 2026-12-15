#[cfg(unix)]
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

#[cfg(unix)]
use axp_proto::{Capability, NegotiatedProfile};
use axp_proto::{ChannelDirectionSpec, DeliveryClass, EnforcementTier, LeaseMode};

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
        true,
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
        .attach(owner.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("attach control");
    let obs = ch
        .attach(owner.clone(), ChannelRole::Observe, None, true, None)
        .await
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
    let status = ch.status_snapshot(&owner);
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
        true,
    )
    .expect("channel requires active tokio runtime");

    let ctl = ch
        .attach(owner.clone(), ChannelRole::Control, None, true, None)
        .await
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
    assert_eq!(ch.status_snapshot(&owner).up_seq, 1);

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
        true,
    )
    .expect("channel requires active tokio runtime");

    let ctl = ch
        .attach(owner.clone(), ChannelRole::Control, None, true, None)
        .await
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
    assert_eq!(ch.status_snapshot(&owner).up_seq, 2);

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
        .attach(owner.clone(), ChannelRole::Control, Some(0), true, None)
        .await
        .expect("attach control");
    let mut obs = ch
        .attach(owner.clone(), ChannelRole::Observe, Some(0), true, None)
        .await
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
        ch.attach(owner.clone(), ChannelRole::Control, None, true, None)
            .await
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
        .attach(owner, ChannelRole::Control, Some(0), true, None)
        .await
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
        .attach(owner.clone(), ChannelRole::Control, Some(0), true, None)
        .await
        .expect("attach control");

    // Second controller immediately fails with ChannelControllerBusy.
    assert!(matches!(
        ch.attach(owner.clone(), ChannelRole::Control, None, true, None)
            .await,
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
        .attach(owner, ChannelRole::Control, None, true, None)
        .await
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
        .await
        .expect("attach control");
    assert!(matches!(
        runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None)
            .await,
        Err(Error::ChannelControllerBusy { .. })
    ));
    let obs1 = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .await
        .expect("attach obs1");
    let obs2 = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .await
        .expect("attach obs2");
    assert!(matches!(
        runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
            .await,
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
        runtime
            .attach_channel(&sid, &open1.channel_id, ChannelRole::Control, None)
            .await,
        Err(Error::ChannelClosed { .. })
    ));
    let mut closed_obs = runtime
        .attach_channel(&sid, &open1.channel_id, ChannelRole::Observe, None)
        .await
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
        .await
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
        .await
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
        .await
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
        .await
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
    let late_obs = runtime
        .attach_channel(&sid, &c1.channel_id, ChannelRole::Observe, Some(0))
        .await;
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

// ── RFC 0004 Control Lease Tests ─────────────────────────────────────────────

#[cfg(unix)]
fn v0_2_lease_options() -> SessionOptions {
    let mut opts = v0_2_terminal_options();
    opts.negotiated_profiles.insert(
        axp_proto::PROFILE_LEASE.to_owned(),
        NegotiatedProfile {
            version: "0.1".to_owned(),
            optional: Vec::new(),
        },
    );
    opts.negotiated_profiles.insert(
        axp_proto::PROFILE_STATE.to_owned(),
        NegotiatedProfile {
            version: "0.1".to_owned(),
            optional: Vec::new(),
        },
    );
    opts
}

fn full_lease_caps() -> CapabilitySet {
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
        RuntimeCapability::ChannelTakeover {
            kind: "terminal".to_owned(),
            channel_id: None,
        },
    ])
}

#[test]
fn lease_policy_validation_and_proto_limits() {
    let bad_depth = ChannelLimitsPolicy {
        max_lease_depth: 0,
        ..ChannelLimitsPolicy::default()
    };
    assert!(matches!(
        bad_depth.validate(),
        Err(Error::InvalidParams { .. })
    ));

    let bad_ttl = ChannelLimitsPolicy {
        ping_interval_ms: 10_000,
        max_lease_ttl_ms: 29_999,
        ..ChannelLimitsPolicy::default()
    };
    assert!(matches!(
        bad_ttl.validate(),
        Err(Error::InvalidParams { .. })
    ));

    let ok = ChannelLimitsPolicy {
        ping_interval_ms: 10_000,
        max_lease_ttl_ms: 30_000,
        ..ChannelLimitsPolicy::default()
    };
    assert!(ok.validate().is_ok());

    let unmanaged = ok.to_proto_limits_for(false);
    assert_eq!(unmanaged.max_lease_ttl_ms, None);
    assert_eq!(unmanaged.max_lease_depth, None);
    assert_eq!(unmanaged.max_lease_requests, None);
    assert_eq!(unmanaged.lease_request_timeout_ms, None);
    assert_eq!(unmanaged.max_takeovers_per_minute, None);

    let managed = ok.to_proto_limits_for(true);
    assert_eq!(managed.max_lease_ttl_ms, Some(30_000));
    assert_eq!(managed.max_lease_depth, Some(DEFAULT_MAX_LEASE_DEPTH));
    assert_eq!(managed.max_lease_requests, Some(DEFAULT_MAX_LEASE_REQUESTS));
    assert_eq!(
        managed.lease_request_timeout_ms,
        Some(DEFAULT_LEASE_REQUEST_TIMEOUT_MS)
    );
    assert_eq!(
        managed.max_takeovers_per_minute,
        Some(DEFAULT_MAX_TAKEOVERS_PER_MINUTE)
    );
}

#[tokio::test]
async fn lease_acquire_takeover_restore_and_stack_bounds() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_owner".to_owned());
    let agent = SessionId("s_agent".to_owned());
    let human = SessionId("s_human".to_owned());
    let op2 = SessionId("s_op2".to_owned());
    for (sid, caps) in [
        (&owner, full_lease_caps()),
        (&agent, full_terminal_caps()),
        (&human, full_lease_caps()),
        (&op2, full_lease_caps()),
    ] {
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                caps,
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");
    }

    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 10,
        max_lease_ttl_ms: 1_000,
        max_lease_depth: 3,
        max_lease_requests: 2,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);

    // Agent acquires explicit lease on free channel -> epoch 1.
    let (acq_agent, _) = ch
        .lease_acquire(
            &agent,
            LeaseMode::IfFree,
            Some(500),
            Some(axp_proto::LeaseActor::Agent),
            Some("migrating".to_owned()),
        )
        .await
        .expect("agent acquire");
    assert_eq!(acq_agent.state, axp_proto::LeaseState::Held);
    assert_eq!(acq_agent.control_epoch, 1);
    assert_eq!(acq_agent.depth, Some(1));

    // Agent attaches as lease-aware controller and writes hello.
    let mut agent_att = ch
        .attach(agent.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("agent attach control");
    let hello = agent_att.build_and_mark_hello(None);
    assert!(!hello.needs_role_ack);
    assert_eq!(hello.control_epoch, 1);

    // Another session calling IfFree fails with ChannelControllerBusy + projected lease.
    let busy = ch
        .lease_acquire(&human, LeaseMode::IfFree, None, None, None)
        .await
        .unwrap_err();
    match busy {
        Error::ChannelControllerBusy {
            lease: Some(view), ..
        } => {
            assert_eq!(view.status, axp_proto::LeaseStatus::Held);
            assert_eq!(view.holder, Some(axp_proto::LeaseHolderRelation::Other));
            assert_eq!(view.control_epoch, 1);
        }
        other => panic!("expected ChannelControllerBusy with lease, got {other:?}"),
    }

    // Human takes over -> epoch 2, agent attachment demoted in place.
    let (acq_human, consumed) = ch
        .lease_acquire(
            &human,
            LeaseMode::Takeover,
            None,
            Some(axp_proto::LeaseActor::Human),
            None,
        )
        .await
        .expect("human takeover");
    assert!(consumed);
    assert_eq!(acq_human.control_epoch, 2);
    assert_eq!(acq_human.depth, Some(2));
    assert_eq!(agent_att.role(), ChannelRole::Observe);

    match agent_att.recv_command().await {
        Some(AttachmentCommand::RoleChanged {
            frame:
                ChannelControlFrame::Role {
                    role: ChannelRole::Observe,
                    reason: axp_proto::LeaseRoleReason::Takeover,
                    control_epoch: 2,
                    epoch_end_seq: Some(0),
                    up_next_seq: 0,
                    actor: Some(axp_proto::LeaseActor::Human),
                    ..
                },
            final_up_ack: None,
        }) => {}
        other => panic!("expected RoleChanged takeover demotion, got {other:?}"),
    }

    // Before role_ack(2), agent's up frames are fenced (silently discarded).
    assert!(matches!(
        agent_att.try_enqueue_up_data(0, Bytes::from_static(b"fenced")),
        Ok(UpEnqueueOutcome::Fenced)
    ));
    // Stale role_ack(1) is ignored.
    assert!(!agent_att.ack_role(1));
    // Valid role_ack(2) clears fence; subsequent up frames fail with ReadOnly.
    assert!(agent_att.ack_role(2));
    assert!(matches!(
        agent_att.try_enqueue_up_data(0, Bytes::from_static(b"after")),
        Err(UpFrameError::ReadOnly)
    ));

    // Human queues a pending request from owner, then op2 takes over (depth=3, stack=[agent, human]).
    let (req_owner, _) = ch
        .lease_acquire(&owner, LeaseMode::Request, None, None, None)
        .await
        .expect("owner request");
    assert_eq!(req_owner.state, axp_proto::LeaseState::Pending);

    let (acq_op2, _) = ch
        .lease_acquire(&op2, LeaseMode::Takeover, None, None, None)
        .await
        .expect("op2 takeover");
    assert_eq!(acq_op2.control_epoch, 3);
    assert_eq!(acq_op2.depth, Some(3));

    // Agent takes over at max_lease_depth=3:
    // - removes any existing entry for agent from stack (no duplicates)
    // - pushes op2; stack holds [human, op2] (max 2 entries).
    let (acq_agent2, _) = ch
        .lease_acquire(&agent, LeaseMode::Takeover, None, None, None)
        .await
        .expect("agent takeover");
    assert_eq!(acq_agent2.control_epoch, 4);
    assert_eq!(acq_agent2.depth, Some(3));

    // Release with restore=true returns control to op2 (top of stack), skipping closed/dead if any.
    let rel1 = ch
        .lease_release(&agent, &acq_agent2.lease_id, true)
        .await
        .expect("agent release restore");
    assert_eq!(rel1.control_epoch, 5);
    let view = ch.status_snapshot(&op2).lease.expect("lease view");
    assert_eq!(
        view.holder,
        Some(axp_proto::LeaseHolderRelation::SelfHolder)
    );
    assert_eq!(view.depth, 2); // stack now [human]

    // Release with restore=false clears remaining stack ([human]) and grants oldest pending request (owner).
    let op2_lease = ch
        .lock_state()
        .lease
        .held
        .as_ref()
        .expect("held")
        .lease_id
        .clone();
    let rel2 = ch
        .lease_release(&op2, &op2_lease, false)
        .await
        .expect("op2 release without restore");
    assert_eq!(rel2.control_epoch, 6);
    let owner_view = ch.status_snapshot(&owner).lease.expect("lease view");
    assert_eq!(
        owner_view.holder,
        Some(axp_proto::LeaseHolderRelation::SelfHolder)
    );
    assert_eq!(owner_view.depth, 1);
    assert!(owner_view.pending.is_empty());
}

#[tokio::test]
async fn handover_discards_up_queue_while_release_to_free_drains_it() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_1".to_owned());
    let s2 = SessionId("s_2".to_owned());
    for sid in [&s1, &s2] {
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                full_lease_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");
    }

    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 10,
        max_lease_ttl_ms: 1_000,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _rx) = Channel::new(
        ChannelId("c_handover".to_owned()),
        "terminal".to_owned(),
        s1.clone(),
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
        true,
    )
    .expect("channel");

    let (l1, _) = ch
        .lease_acquire(&s1, LeaseMode::IfFree, None, None, None)
        .await
        .expect("s1 acquire");
    let mut att1 = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("s1 attach");
    let _ = att1.build_and_mark_hello(None);

    // Enqueue seq 0 (in-flight on GatedSource) and seq 1, 2 (queued in up_queue).
    let rx0 = match att1
        .try_enqueue_up_data(0, Bytes::from_static(b"a"))
        .expect("seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    tokio::task::yield_now().await;
    let rx1 = match att1
        .try_enqueue_up_data(1, Bytes::from_static(b"b"))
        .expect("seq 1")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    let rx2 = match att1
        .try_enqueue_up_data(2, Bytes::from_static(b"c"))
        .expect("seq 2")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // Hand-over via takeover by s2:
    // - seq 0 is in-flight so epoch_end_seq = 1
    // - seq 1 & 2 are discarded immediately
    // - up_next_seq stays 3
    let (l2, _) = ch
        .lease_acquire(&s2, LeaseMode::Takeover, None, None, None)
        .await
        .expect("s2 takeover");
    assert_eq!(l2.control_epoch, 2);
    assert_eq!(rx1.await.expect("rx1"), UpApplyOutcome::Discarded);
    assert_eq!(rx2.await.expect("rx2"), UpApplyOutcome::Discarded);
    assert_eq!(ch.status_snapshot(&s2).up_seq, 3);

    match att1.recv_command().await {
        Some(AttachmentCommand::RoleChanged {
            frame:
                ChannelControlFrame::Role {
                    epoch_end_seq: Some(1),
                    up_next_seq: 3,
                    control_epoch: 2,
                    ..
                },
            final_up_ack: Some(0),
        }) => {}
        other => panic!("expected RoleChanged with epoch_end_seq=1, got {other:?}"),
    }

    // Complete in-flight seq 0.
    gate.notify_one();
    assert_eq!(rx0.await.expect("rx0"), UpApplyOutcome::Applied { seq: 0 });
    assert!(att1.ack_role(2));

    // Now s2 attaches, sends seq 3 (queued behind gate), and calls release(restore=false) to free.
    let mut att2 = ch
        .attach(s2.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("s2 attach");
    let _ = att2.build_and_mark_hello(None);
    let rx3 = match att2
        .try_enqueue_up_data(3, Bytes::from_static(b"d"))
        .expect("seq 3")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    tokio::task::yield_now().await;

    let rel_resp = ch
        .lease_release(&s2, &l2.lease_id, false)
        .await
        .expect("release ok");
    assert_eq!(rel_resp.control_epoch, 3);
    // Input seq 3 is still gated; `RoleChanged` must not be emitted until drain completes.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), att2.recv_command())
            .await
            .is_err()
    );

    gate.notify_one();
    assert_eq!(rx3.await.expect("rx3"), UpApplyOutcome::Applied { seq: 3 });
    match att2.recv_command().await {
        Some(AttachmentCommand::RoleChanged {
            frame:
                ChannelControlFrame::Role {
                    reason: axp_proto::LeaseRoleReason::Released,
                    control_epoch: 3,
                    epoch_end_seq: Some(4),
                    up_next_seq: 4,
                    ..
                },
            final_up_ack: Some(3),
        }) => {}
        other => panic!("expected RoleChanged after drain, got {other:?}"),
    }

    // Reattaching with old control_epoch=1 reports prior_epoch_end_seq=1.
    let att_re = ch
        .attach(s1, ChannelRole::Observe, None, true, Some(1))
        .await
        .expect("reattach with prior epoch 1");
    let hello_re = att_re.build_and_mark_hello(Some(1));
    match hello_re.frame {
        ChannelControlFrame::Hello {
            control_epoch: Some(3),
            prior_epoch_end_seq: Some(1),
            prior_epoch_unknown: None,
            ..
        } => {}
        other => panic!("expected prior_epoch_end_seq=1, got {other:?}"),
    }
    drop(l1);
}

#[tokio::test]
async fn pre_hello_takeover_and_restore_fold_into_hello_and_max_observers_evicts() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_1".to_owned());
    let s2 = SessionId("s_2".to_owned());
    let s3 = SessionId("s_3".to_owned());
    let obs_native = SessionId("s_obs".to_owned());
    for sid in [&s1, &s2, &s3, &obs_native] {
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                full_lease_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");
    }

    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 10,
        max_lease_ttl_ms: 1_000,
        max_observers: 1,
        max_lease_depth: 3,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _src) = make_mock_channel(sessions, s1.clone(), policy);

    // Native observer occupies the single max_observers slot.
    let _native = ch
        .attach(obs_native, ChannelRole::Observe, None, true, None)
        .await
        .expect("native observer");

    // s1 attaches as Control (implicit lease) BEFORE writing hello.
    let att1 = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("s1 attach");

    // Takeover by s2 happens before att1 writes hello -> att1 is demoted & stacked (does NOT count against max_observers).
    let (l2, _) = ch
        .lease_acquire(&s2, LeaseMode::Takeover, None, None, None)
        .await
        .expect("s2 takeover");
    let hello_demoted = att1.build_and_mark_hello(None);
    assert!(hello_demoted.needs_role_ack);
    assert_eq!(hello_demoted.control_epoch, 2);
    assert!(matches!(
        hello_demoted.frame,
        ChannelControlFrame::Hello {
            role: ChannelRole::Observe,
            ..
        }
    ));
    assert!(att1.ack_role(2));

    // Attach s2 before hello, take over by s3, and restore s2 BEFORE s2 writes hello:
    // takeover + restore both fold cleanly into hello (no role_ack needed, current epoch shown).
    let att2 = ch
        .attach(s2.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("s2 attach");
    let (l3, _) = ch
        .lease_acquire(&s3, LeaseMode::Takeover, None, None, None)
        .await
        .expect("s3 takeover");
    let _ = ch
        .lease_release(&s3, &l3.lease_id, true)
        .await
        .expect("restore s2");
    let hello_restored = att2.build_and_mark_hello(None);
    assert!(!hello_restored.needs_role_ack);
    assert_eq!(hello_restored.control_epoch, 4);
    let restored_s2_lease_id = match hello_restored.frame {
        ChannelControlFrame::Hello {
            role: ChannelRole::Control,
            lease_id: Some(id),
            ..
        } => id,
        other => panic!("expected restored Control Hello with lease_id, got {other:?}"),
    };
    assert_ne!(restored_s2_lease_id, l2.lease_id);

    // Now s2 releases with restore=false -> att1's stack entry drops, so att1 now counts
    // against max_observers (native + att1 = 2 > 1) -> att1 is evicted while native stays!
    ch.lease_release(&s2, &restored_s2_lease_id, false)
        .await
        .expect("s2 release false");
    let mut att1 = att1;
    assert!(matches!(
        att1.recv_command().await,
        Some(AttachmentCommand::EvictObserver)
    ));
    assert_eq!(
        att1.next_down_frame().await,
        DownEvent::Detached(ChannelDetachReason::ObserverLimit)
    );
}

#[tokio::test]
async fn lease_expiry_only_while_unattached_and_implicit_to_explicit_upgrade() {
    let sessions = SessionStore::new();
    let owner = SessionId("s_owner".to_owned());
    let requester = SessionId("s_req".to_owned());
    for sid in [&owner, &requester] {
        sessions
            .open(
                sid.clone(),
                None,
                EnforcementTier::DevNone,
                full_lease_caps(),
                crate::CapToken::generate().expect("token"),
            )
            .expect("open session");
    }

    let policy = ChannelLimitsPolicy {
        ping_interval_ms: 10,
        max_lease_ttl_ms: 60,
        lease_request_timeout_ms: 5_000,
        ..ChannelLimitsPolicy::default()
    };
    let (ch, _src) = make_mock_channel(sessions, owner.clone(), policy);

    // Implicit attach -> implicit lease.
    let att = ch
        .attach(owner.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("implicit attach");
    let implicit_id = ch
        .lock_state()
        .lease
        .held
        .as_ref()
        .expect("implicit held")
        .lease_id
        .clone();

    // Upgrade implicit -> explicit preserves lease_id.
    let (upgraded, _) = ch
        .lease_acquire(&owner, LeaseMode::IfFree, Some(50), None, None)
        .await
        .expect("upgrade implicit to explicit");
    assert_eq!(upgraded.lease_id, implicit_id);

    // Requester queues a pending request.
    let mut req_obs = ch
        .attach(requester.clone(), ChannelRole::Observe, None, true, None)
        .await
        .expect("req obs");
    let _ = req_obs.build_and_mark_hello(None);
    let _ = ch
        .lease_acquire(&requester, LeaseMode::Request, Some(50), None, None)
        .await
        .expect("queue request");

    // While attached, owner's lease NEVER expires even past TTL.
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(ch.is_held_by(&owner));

    // Detach owner -> explicit lease stays held and TTL timer starts; after TTL it passes to requester!
    att.detach();
    assert!(ch.is_held_by(&owner));

    match tokio::time::timeout(Duration::from_secs(2), req_obs.recv_command()).await {
        Ok(Some(AttachmentCommand::LeaseGranted(ChannelControlFrame::LeaseGranted { .. }))) => {}
        other => panic!("expected LeaseGranted on requester observer after TTL, got {other:?}"),
    }
    assert!(ch.is_held_by(&requester));
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_lease_state_projection_and_non_lease_aware_takeover() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        close_grace_ms: 150,
        ping_interval_ms: 20,
        max_lease_ttl_ms: 2_000,
        max_takeovers_per_minute: 1,
        ..ChannelLimitsPolicy::default()
    });

    // Open a lease-capable parent and delegate a child without axp.lease/takeover.
    let (parent_sid, _) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_lease_caps(),
            v0_2_lease_options(),
        )
        .expect("open parent");
    let child = runtime
        .delegate_session_with_resources(
            &parent_sid,
            &[
                Capability("channel.open(terminal)".to_owned()),
                Capability("channel.control(terminal)".to_owned()),
                Capability("channel.observe(terminal)".to_owned()),
                Capability("proc.spawn".to_owned()),
            ],
            None,
            None,
            None,
            true,
        )
        .expect("delegate child");

    // Child opens terminal channel.
    let opened = runtime
        .open_channel(
            &child.session_id,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await
        .expect("open terminal");

    // Delegate legacy_child under `child` (the channel owner) so `child`'s channel is reachable.
    let legacy_child = runtime
        .delegate_session_with_resources(
            &child.session_id,
            &[
                Capability("channel.control(terminal)".to_owned()),
                Capability("channel.observe(terminal)".to_owned()),
            ],
            None,
            None,
            None,
            true,
        )
        .expect("delegate legacy child");
    // Attach legacy_child using ChannelRegistry directly with lease_aware = false.
    let mut legacy_att = runtime
        .channels()
        .attach_channel(
            &legacy_child.session_id,
            &full_terminal_caps(),
            &opened.channel_id,
            ChannelRole::Control,
            None,
            false,
            None,
        )
        .await
        .expect("legacy attach");

    // State list includes state://channel/<id>/lease.
    let state_uri = lease_uri(&opened.channel_id);
    let listed = runtime
        .list_state(&parent_sid, Some("state://channel/"))
        .expect("list state");
    assert!(listed.entries.iter().any(|e| e.uri == state_uri));

    // Per-reader projection: legacy_child sees SelfHolder, parent_sid sees Other.
    let child_read = runtime
        .read_state(&legacy_child.session_id, &state_uri)
        .expect("child read");
    let parent_read = runtime.read_batch_or_single_check(&parent_sid, &state_uri);
    assert_eq!(child_read.value["holder"], "self");
    assert_eq!(parent_read.value["holder"], "other");
    assert!(child_read.value.get("lease_id").is_none());
    assert!(child_read.value.get("session_id").is_none());

    // Parent takes over from non-lease-aware legacy_child -> legacy_att gets ControlTaken & 1008.
    let acq = runtime
        .lease_acquire(
            &parent_sid,
            &opened.channel_id,
            LeaseMode::Takeover,
            None,
            Some(axp_proto::LeaseActor::Human),
            None,
        )
        .await
        .expect("parent takeover");
    assert_eq!(acq.control_epoch, 2);
    assert!(matches!(
        legacy_att.next_down_frame().await,
        DownEvent::Detached(ChannelDetachReason::ControlTaken {
            control_epoch: 2,
            epoch_end_seq: 0
        })
    ));

    // Second takeover by parent exceeds max_takeovers_per_minute (1).
    runtime
        .lease_release(&parent_sid, &acq.lease_id, false)
        .await
        .expect("release");
    let _ = runtime
        .lease_acquire(
            &child.session_id,
            &opened.channel_id,
            LeaseMode::IfFree,
            None,
            None,
            None,
        )
        .await
        .expect("child re-acquire");
    let rate_err = runtime
        .lease_acquire(
            &parent_sid,
            &opened.channel_id,
            LeaseMode::Takeover,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rate_err,
        Error::ResourceLimit { ref limit, .. } if limit == "max_takeovers_per_minute"
    ));

    // Closing channel removes state://channel/<id>/lease.
    runtime
        .close_channel(&parent_sid, &opened.channel_id)
        .await
        .expect("close");
    assert!(matches!(
        runtime.read_state(&parent_sid, &state_uri),
        Err(Error::StateNotFound { .. })
    ));
}

#[cfg(unix)]
trait RuntimeBatchCheckExt {
    fn read_batch_or_single_check(&self, sid: &SessionId, uri: &str) -> axp_proto::StateEntry;
}

#[cfg(unix)]
impl RuntimeBatchCheckExt for AxpRuntime {
    fn read_batch_or_single_check(&self, sid: &SessionId, uri: &str) -> axp_proto::StateEntry {
        let batch = self
            .read_state_batch(sid, &[uri.to_owned()])
            .expect("read_state_batch");
        batch.entries.get(uri).cloned().expect("entry in batch")
    }
}

#[cfg(unix)]
#[tokio::test]
async fn lease_renew_request_limit_subscribe_and_session_end_handoff() {
    let (_dir, ws) = make_workspace();
    let runtime = AxpRuntime::new().with_channel_policy(ChannelLimitsPolicy {
        close_grace_ms: 150,
        ping_interval_ms: 10,
        max_lease_ttl_ms: 2_000,
        max_lease_requests: 1,
        ..ChannelLimitsPolicy::default()
    });

    let (parent_sid, _) = runtime
        .open_session(
            Some(ws),
            EnforcementTier::DevNone,
            full_lease_caps(),
            v0_2_lease_options(),
        )
        .expect("open parent");
    let holder = runtime
        .delegate_session_with_resources(
            &parent_sid,
            &[
                Capability("channel.open(terminal)".to_owned()),
                Capability("channel.control(terminal)".to_owned()),
                Capability("channel.observe(terminal)".to_owned()),
                Capability("proc.spawn".to_owned()),
            ],
            None,
            None,
            None,
            true,
        )
        .expect("delegate holder");
    let req1 = runtime
        .delegate_session_with_resources(
            &parent_sid,
            &[
                Capability("channel.control(terminal)".to_owned()),
                Capability("channel.observe(terminal)".to_owned()),
            ],
            None,
            None,
            None,
            true,
        )
        .expect("delegate req1");
    let req2 = runtime
        .delegate_session_with_resources(
            &parent_sid,
            &[
                Capability("channel.control(terminal)".to_owned()),
                Capability("channel.observe(terminal)".to_owned()),
            ],
            None,
            None,
            None,
            true,
        )
        .expect("delegate req2");

    let opened = runtime
        .open_channel(
            &parent_sid,
            "terminal",
            None,
            Some(serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 30"] })),
            vec![],
            None,
        )
        .await
        .expect("open");

    // Validation checks: ttl_ms == 0 and note > 256 bytes.
    assert!(matches!(
        runtime
            .lease_acquire(
                &holder.session_id,
                &opened.channel_id,
                LeaseMode::IfFree,
                Some(0),
                None,
                None
            )
            .await,
        Err(Error::InvalidParams { .. })
    ));
    assert!(matches!(
        runtime
            .lease_acquire(
                &holder.session_id,
                &opened.channel_id,
                LeaseMode::IfFree,
                None,
                None,
                Some("x".repeat(257))
            )
            .await,
        Err(Error::InvalidParams { .. })
    ));

    // Subscribe to lease state updates.
    let lease_state_uri = lease_uri(&opened.channel_id);
    let mut stream = runtime
        .subscribe_state(&parent_sid, Some(lease_state_uri.clone()), 1)
        .expect("subscribe");

    let held = runtime
        .lease_acquire(
            &holder.session_id,
            &opened.channel_id,
            LeaseMode::IfFree,
            Some(200),
            None,
            None,
        )
        .await
        .expect("holder acquire");

    // Renew succeeds for holder, fails with LeaseNotFound for foreign session.
    let renewed = runtime
        .lease_renew(&holder.session_id, &held.lease_id, Some(400))
        .await
        .expect("renew");
    assert_eq!(renewed.lease_id, held.lease_id);
    assert!(matches!(
        runtime
            .lease_renew(&req1.session_id, &held.lease_id, None)
            .await,
        Err(Error::LeaseNotFound { .. })
    ));

    // req1 queues (cap=1); renew on pending fails with LeaseNotHeld.
    let pending1 = runtime
        .lease_acquire(
            &req1.session_id,
            &opened.channel_id,
            LeaseMode::Request,
            None,
            None,
            None,
        )
        .await
        .expect("req1 request");
    assert!(matches!(
        runtime
            .lease_renew(&req1.session_id, &pending1.lease_id, None)
            .await,
        Err(Error::LeaseNotHeld { .. })
    ));

    // req2 fails with ResourceLimit(max_lease_requests), while takeover by parent still works.
    assert!(matches!(
        runtime
            .lease_acquire(
                &req2.session_id,
                &opened.channel_id,
                LeaseMode::Request,
                None,
                None,
                None,
            )
            .await,
        Err(Error::ResourceLimit { ref limit, .. }) if limit == "max_lease_requests"
    ));

    // Closing holder session ends holder's lease with SessionEnded (audited before close)
    // and passes control to req1!
    runtime
        .close_session(&holder.session_id)
        .expect("close holder");
    let status = runtime
        .channel_status(&req1.session_id, &opened.channel_id)
        .expect("status");
    let lease_view = status.lease.expect("lease");
    assert_eq!(
        lease_view.holder,
        Some(axp_proto::LeaseHolderRelation::SelfHolder)
    );

    // Takeover still works even if queue is re-filled by req2.
    let _ = runtime
        .lease_acquire(
            &req2.session_id,
            &opened.channel_id,
            LeaseMode::Request,
            None,
            None,
            None,
        )
        .await
        .expect("req2 request");
    let taken = runtime
        .lease_acquire(
            &parent_sid,
            &opened.channel_id,
            LeaseMode::Takeover,
            None,
            None,
            None,
        )
        .await
        .expect("takeover with full request queue");
    assert_eq!(taken.state, axp_proto::LeaseState::Held);

    // State stream should have received at least one Updated event for lease_state_uri.
    let ev = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .expect("event timeout")
        .expect("event");
    assert_eq!(ev.uri, lease_state_uri);

    runtime
        .close_channel(&parent_sid, &opened.channel_id)
        .await
        .expect("close");
}

#[tokio::test]
async fn lease_release_with_queued_input_and_same_session_acquire_advances_epoch() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_drain_reacq".to_owned());
    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let (ch, _rx) = Channel::new(
        ChannelId("c_drain_reacq".to_owned()),
        "terminal".to_owned(),
        s1.clone(),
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
        source,
        sessions,
        None,
        None,
        false,
        true,
    )
    .expect("channel");

    // Acquire explicit lease at epoch 0, attach controller, and queue upstream input
    // so `lease_release` enters `DrainToFree`.
    let (acq1, _) = ch
        .lease_acquire(&s1, LeaseMode::IfFree, None, None, None)
        .await
        .expect("acquire 1");
    assert_eq!(acq1.control_epoch, 1);

    let att = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("attach");
    let rx0 = match att
        .try_enqueue_up_data(0, Bytes::from_static(b"queued-input"))
        .expect("seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // `lease_release` returns immediately while input is gated.
    let rel_resp = ch
        .lease_release(&s1, &acq1.lease_id, false)
        .await
        .expect("lease_release");
    assert_eq!(rel_resp.control_epoch, 2);

    // Immediately re-acquire with the same session while draining: queued input is preserved.
    let (acq2, _) = ch
        .lease_acquire(&s1, LeaseMode::IfFree, None, None, None)
        .await
        .expect("acquire 2");
    assert_eq!(acq2.control_epoch, 3);

    // Open gate and verify queued input applies.
    gate.notify_one();
    assert_eq!(rx0.await.expect("rx0"), UpApplyOutcome::Applied { seq: 0 });

    // `epoch_history` must record epoch 1's end seq as 1 (`up_next_seq`), and `control_epoch` must be 3.
    let st = ch.lock_state();
    assert_eq!(st.lease.control_epoch, 3);
    assert_eq!(st.lease.find_epoch_end(1), Some(1));
    assert_eq!(st.last_applied_seq, Some(0));
    drop(st);

    ch.close_sync(ChannelCloseReason::Client);
}

#[tokio::test]
async fn non_blocking_lease_release_delivers_role_changed_on_drain_finish() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_nonblock_rel".to_owned());
    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let (ch, _rx) = Channel::new(
        ChannelId("c_nonblock_rel".to_owned()),
        "terminal".to_owned(),
        s1.clone(),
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
        source,
        sessions,
        None,
        None,
        false,
        true,
    )
    .expect("channel");

    let (acq, _) = ch
        .lease_acquire(&s1, LeaseMode::IfFree, None, None, None)
        .await
        .expect("acquire");
    assert_eq!(acq.control_epoch, 1);

    let mut att = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("attach");
    let _ = att.build_and_mark_hello(None);

    let rx0 = match att
        .try_enqueue_up_data(0, Bytes::from_static(b"a"))
        .expect("seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    tokio::task::yield_now().await;
    let rx1 = match att
        .try_enqueue_up_data(1, Bytes::from_static(b"b"))
        .expect("seq 1")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // `lease_release` returns immediately even while GatedSource is blocked.
    let rel_resp = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        ch.lease_release(&s1, &acq.lease_id, false),
    )
    .await
    .expect("lease_release must not block on GatedSource")
    .expect("lease_release ok");
    assert_eq!(rel_resp.control_epoch, 2);

    // Attachment is fenced at epoch 2.
    {
        let st = ch.lock_state();
        let obs = st.observers.get(&att.id).expect("demoted observer");
        assert_eq!(obs.fenced_until_epoch, Some(2));
    }

    // Drain both frames.
    gate.notify_one();
    assert_eq!(rx0.await.expect("rx0"), UpApplyOutcome::Applied { seq: 0 });
    gate.notify_one();
    assert_eq!(rx1.await.expect("rx1"), UpApplyOutcome::Applied { seq: 1 });

    // Demoted attachment receives `RoleChanged` with `control_epoch: 2` and `epoch_end_seq: Some(2)`.
    match att.recv_command().await {
        Some(AttachmentCommand::RoleChanged {
            frame:
                ChannelControlFrame::Role {
                    role: ChannelRole::Observe,
                    reason: axp_proto::LeaseRoleReason::Released,
                    control_epoch: 2,
                    epoch_end_seq: Some(2),
                    ..
                },
            final_up_ack: Some(1),
        }) => {}
        other => panic!("expected RoleChanged after drain, got {other:?}"),
    }

    // `ack_role(2)` unfences cleanly.
    assert!(att.ack_role(2));
    assert!(matches!(
        att.try_enqueue_up_data(2, Bytes::from_static(b"c")),
        Err(UpFrameError::ReadOnly)
    ));

    ch.close_sync(ChannelCloseReason::Client);
}

#[tokio::test]
async fn same_session_reattach_during_drain_preserves_queue_and_reports_up_next_seq() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_reattach_drain".to_owned());
    let gate = Arc::new(Notify::new());
    let source = Arc::new(GatedSource {
        gate: Arc::clone(&gate),
    });
    let (ch, _rx) = Channel::new(
        ChannelId("c_reattach_drain".to_owned()),
        "terminal".to_owned(),
        s1.clone(),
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
        source,
        sessions,
        None,
        None,
        false,
        true,
    )
    .expect("channel");

    let att1 = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("implicit attach");
    let hello1 = att1.build_and_mark_hello(None);
    assert!(matches!(
        hello1.frame,
        ChannelControlFrame::Hello {
            control_epoch: Some(1),
            ..
        }
    ));

    let rx0 = match att1
        .try_enqueue_up_data(0, Bytes::from_static(b"a"))
        .expect("seq 0")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    tokio::task::yield_now().await;
    let rx1 = match att1
        .try_enqueue_up_data(1, Bytes::from_static(b"b"))
        .expect("seq 1")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };
    let rx2 = match att1
        .try_enqueue_up_data(2, Bytes::from_static(b"c"))
        .expect("seq 2")
    {
        UpEnqueueOutcome::Queued(rx) => rx,
        other => panic!("expected Queued, got {other:?}"),
    };

    // Drop implicit attachment while seq 0 is in-flight and seqs 1..=2 are queued.
    drop(att1);

    // Same-session reattach with prior `control_epoch = 1` before drain finishes.
    let att2 = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, Some(1))
        .await
        .expect("same-session reattach");
    let hello2 = att2.build_and_mark_hello(Some(1));
    match hello2.frame {
        ChannelControlFrame::Hello {
            control_epoch: Some(3),
            prior_epoch_end_seq: Some(3),
            prior_epoch_unknown: None,
            ..
        } => {}
        other => panic!("expected Hello(epoch=3, prior_epoch_end_seq=3), got {other:?}"),
    }

    // Open gate to drain seqs 0..=2; all 3 must apply.
    gate.notify_one();
    assert_eq!(rx0.await.expect("rx0"), UpApplyOutcome::Applied { seq: 0 });
    gate.notify_one();
    assert_eq!(rx1.await.expect("rx1"), UpApplyOutcome::Applied { seq: 1 });
    gate.notify_one();
    assert_eq!(rx2.await.expect("rx2"), UpApplyOutcome::Applied { seq: 2 });

    let st = ch.lock_state();
    assert_eq!(st.last_applied_seq, Some(2));
    assert_eq!(st.lease.find_epoch_end(1), Some(3));
    drop(st);

    ch.close_sync(ChannelCloseReason::Client);
}

#[tokio::test]
async fn lease_renew_rejects_implicit_lease() {
    let sessions = SessionStore::new();
    let s1 = SessionId("s_renew_implicit".to_owned());
    let source = Arc::new(GatedSource {
        gate: Arc::new(Notify::new()),
    });
    let (ch, _rx) = Channel::new(
        ChannelId("c_renew_implicit".to_owned()),
        "terminal".to_owned(),
        s1.clone(),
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
        source,
        sessions,
        None,
        None,
        false,
        true,
    )
    .expect("channel");

    let _att = ch
        .attach(s1.clone(), ChannelRole::Control, None, true, None)
        .await
        .expect("implicit attach");
    let lease_id = ch
        .lock_state()
        .lease
        .held
        .as_ref()
        .expect("implicit lease held")
        .lease_id
        .clone();

    let err = ch
        .lease_renew(&s1, &lease_id, None)
        .await
        .expect_err("renew on implicit lease must fail");
    assert!(matches!(err, Error::InvalidParams { .. }));

    ch.close_sync(ChannelCloseReason::Client);
}
