//! Terminal screen snapshot state provider (`axp.terminal` optional `snapshot`, RFC 0003 §7).
//!
//! # Locking discipline
//!
//! A `std::sync` lock guard is **never** held across an `.await` or across a
//! [`HostStateStore`] notification call. Every mutating method updates the
//! in-memory `vt100::Parser` under the map mutex, drops the guard, and then
//! notifies [`HostStateStore`].
//!
//! # Panic policy
//!
//! No `unwrap`, `expect`, or `panic!` in non-test code. Poisoned locks are
//! recovered with `unwrap_or_else(|p| p.into_inner())`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axp_proto::{ChannelId, StateEntry, StateSummary, TerminalCursor, TerminalScreenSnapshot};

use crate::state_store::WeakHostStateStore;
use crate::{HostStateStore, StateProvider};

/// URI prefix for all channel-scoped host state entries (RFC 0003 §7).
pub const CHANNEL_STATE_URI_PREFIX: &str = "state://channel/";

/// Content type used for rendered terminal screen snapshots.
const SNAPSHOT_CONTENT_TYPE: &str = "application/json";

/// Build the host state URI for a terminal channel's rendered screen snapshot:
/// `state://channel/<channel_id>/screen`.
#[must_use]
pub fn screen_uri(channel_id: &ChannelId) -> String {
    format!("{CHANNEL_STATE_URI_PREFIX}{channel_id}/screen")
}

/// Extract the `<channel_id>` segment from a `state://channel/<channel_id>/...` URI.
///
/// Returns `None` if `uri` does not start with `state://channel/`, lacks a
/// non-empty `<channel_id>` segment, or has no non-empty trailing path segment.
#[must_use]
pub fn parse_channel_state_uri(uri: &str) -> Option<ChannelId> {
    let rest = uri.strip_prefix(CHANNEL_STATE_URI_PREFIX)?;
    let (id, suffix) = rest.split_once('/')?;
    if id.is_empty() || suffix.is_empty() {
        return None;
    }
    Some(ChannelId(id.to_owned()))
}

fn parse_screen_uri(uri: &str) -> Option<ChannelId> {
    let rest = uri.strip_prefix(CHANNEL_STATE_URI_PREFIX)?;
    let id = rest.strip_suffix("/screen")?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some(ChannelId(id.to_owned()))
}

struct ScreenState {
    parser: vt100::Parser,
    down_seq: u64,
    revision: u64,
    has_output: bool,
    cached_snapshot: Option<TerminalScreenSnapshot>,
}

/// Lazy [`StateProvider`] maintaining a per-channel `vt100` terminal emulator
/// for `state://channel/<channel_id>/screen` snapshots.
///
/// Cheap to clone — all clones share the same underlying emulator map.
#[derive(Clone)]
pub struct TerminalScreenStore {
    screens: Arc<Mutex<HashMap<ChannelId, ScreenState>>>,
    state: WeakHostStateStore,
}

impl std::fmt::Debug for TerminalScreenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.lock_screens().len();
        f.debug_struct("TerminalScreenStore")
            .field("screen_count", &count)
            .finish()
    }
}

impl TerminalScreenStore {
    /// Create a new empty [`TerminalScreenStore`] publishing change notifications
    /// to `state`.
    #[must_use]
    pub fn new(state: HostStateStore) -> Self {
        Self {
            screens: Arc::new(Mutex::new(HashMap::new())),
            state: state.downgrade(),
        }
    }

    fn lock_screens(&self) -> MutexGuard<'_, HashMap<ChannelId, ScreenState>> {
        self.screens.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Register a newly opened terminal channel with initial dimensions `(cols, rows)`.
    ///
    /// Inserts the initial `vt100::Parser` at revision `1` and publishes a
    /// [`axp_proto::StateChangeKind::Updated`] event.
    pub fn register(&self, channel_id: &ChannelId, cols: u16, rows: u16) {
        let uri = screen_uri(channel_id);
        {
            let mut guard = self.lock_screens();
            guard.insert(
                channel_id.clone(),
                ScreenState {
                    parser: vt100::Parser::new(rows, cols, 0),
                    down_seq: 0,
                    revision: 1,
                    has_output: false,
                    cached_snapshot: None,
                },
            );
        }
        if let Some(state) = self.state.upgrade() {
            state.notify_changed(uri, SNAPSHOT_CONTENT_TYPE, 1);
        }
    }

    /// Hydrate `channel_id`'s screen state from a keeper-provided
    /// [`TerminalScreenSnapshot`], seeding the `vt100::Parser` so subsequent
    /// live `down` chunks continue updating from the restored screen.
    pub fn hydrate_snapshot(&self, channel_id: &ChannelId, snapshot: TerminalScreenSnapshot) {
        let mut parser = vt100::Parser::new(snapshot.rows, snapshot.cols, 0);
        if snapshot.alternate_screen {
            parser.process(b"\x1b[?1049h");
        }
        if let Some(title) = &snapshot.title {
            parser.process(format!("\x1b]0;{title}\x07").as_bytes());
        }
        for (idx, line) in snapshot.lines.iter().enumerate() {
            if !line.is_empty() {
                parser.process(format!("\x1b[{};1H{}", idx.saturating_add(1), line).as_bytes());
            }
        }
        if !snapshot.cursor.visible {
            parser.process(b"\x1b[?25l");
        }
        parser.process(
            format!(
                "\x1b[{};{}H",
                snapshot.cursor.row.saturating_add(1),
                snapshot.cursor.col.saturating_add(1)
            )
            .as_bytes(),
        );

        let down_seq = snapshot.down_seq;
        let has_output = down_seq > 0 || snapshot.lines.iter().any(|l| !l.is_empty());
        let uri = screen_uri(channel_id);
        let rev = {
            let mut guard = self.lock_screens();
            if let Some(entry) = guard.get_mut(channel_id) {
                entry.parser = parser;
                entry.down_seq = down_seq;
                entry.has_output = has_output;
                entry.cached_snapshot = Some(snapshot);
                entry.revision = entry.revision.saturating_add(1);
                entry.revision
            } else {
                guard.insert(
                    channel_id.clone(),
                    ScreenState {
                        parser,
                        down_seq,
                        revision: 1,
                        has_output,
                        cached_snapshot: Some(snapshot),
                    },
                );
                1
            }
        };
        if let Some(state) = self.state.upgrade() {
            state.notify_changed(uri, SNAPSHOT_CONTENT_TYPE, rev);
        }
    }

    /// Parse `screen_json` as [`TerminalScreenSnapshot`] and hydrate `channel_id`.
    ///
    /// Returns `true` when `screen_json` parsed and was applied.
    pub fn hydrate_from_json(&self, channel_id: &ChannelId, screen_json: &str) -> bool {
        let Ok(snapshot) = serde_json::from_str::<TerminalScreenSnapshot>(screen_json) else {
            return false;
        };
        self.hydrate_snapshot(channel_id, snapshot);
        true
    }

    /// Feed a sequenced downstream chunk into `channel_id`'s emulator, updating
    /// `down_seq`, incrementing `revision`, and notifying subscribers.
    ///
    /// No-op if `channel_id` is not registered (e.g. session did not negotiate
    /// `axp.state`, or the channel's owner session already closed).
    pub fn on_down_chunk(&self, channel_id: &ChannelId, seq: u64, bytes: &[u8]) {
        let notification = {
            let mut guard = self.lock_screens();
            guard.get_mut(channel_id).and_then(|entry| {
                if entry.has_output && seq <= entry.down_seq {
                    return None;
                }
                entry.cached_snapshot = None;
                entry.parser.process(bytes);
                entry.down_seq = seq;
                entry.has_output = true;
                entry.revision = entry.revision.saturating_add(1);
                Some((screen_uri(channel_id), entry.revision))
            })
        };
        let Some((uri, rev)) = notification else {
            return;
        };
        if let Some(state) = self.state.upgrade() {
            state.notify_changed(uri, SNAPSHOT_CONTENT_TYPE, rev);
        }
    }

    /// Resize `channel_id`'s terminal emulator to `(cols, rows)`, incrementing
    /// `revision` and notifying subscribers.
    ///
    /// No-op if `channel_id` is not registered.
    pub fn on_resize(&self, channel_id: &ChannelId, cols: u16, rows: u16) {
        let notification = {
            let mut guard = self.lock_screens();
            guard.get_mut(channel_id).map(|entry| {
                entry.cached_snapshot = None;
                entry.parser.set_size(rows, cols);
                entry.revision = entry.revision.saturating_add(1);
                (screen_uri(channel_id), entry.revision)
            })
        };
        let Some((uri, rev)) = notification else {
            return;
        };
        if let Some(state) = self.state.upgrade() {
            state.notify_changed(uri, SNAPSHOT_CONTENT_TYPE, rev);
        }
    }

    /// Remove `channel_id`'s screen snapshot state and emit a
    /// [`axp_proto::StateChangeKind::Removed`] notification.
    ///
    /// No-op if `channel_id` is not registered.
    pub fn remove(&self, channel_id: &ChannelId) {
        let notification = {
            let mut guard = self.lock_screens();
            guard
                .remove(channel_id)
                .map(|entry| (screen_uri(channel_id), entry.revision.saturating_add(1)))
        };
        let Some((uri, next_rev)) = notification else {
            return;
        };
        if let Some(state) = self.state.upgrade() {
            state.notify_removed(uri, next_rev);
        }
    }

    /// Returns `true` if `channel_id` is registered and has processed at least
    /// one downstream chunk.
    #[must_use]
    pub fn has_output(&self, channel_id: &ChannelId) -> bool {
        self.lock_screens()
            .get(channel_id)
            .is_some_and(|entry| entry.has_output)
    }
}

impl StateProvider for TerminalScreenStore {
    fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let guard = self.lock_screens();
        let mut entries: Vec<StateSummary> = guard
            .iter()
            .filter_map(|(id, entry)| {
                let uri = screen_uri(id);
                if prefix.is_none_or(|p| uri.starts_with(p)) {
                    Some(StateSummary {
                        uri,
                        content_type: SNAPSHOT_CONTENT_TYPE.to_owned(),
                        revision: entry.revision,
                    })
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by(|a, b| a.uri.cmp(&b.uri));
        entries
    }

    fn read(&self, uri: &str) -> Option<StateEntry> {
        let channel_id = parse_screen_uri(uri)?;
        let (snapshot, revision) = {
            let guard = self.lock_screens();
            let entry = guard.get(&channel_id)?;
            let snapshot = if let Some(cached) = &entry.cached_snapshot {
                cached.clone()
            } else {
                let screen = entry.parser.screen();
                let (rows, cols) = screen.size();
                let (row, col) = screen.cursor_position();
                let visible = !screen.hide_cursor();
                let alternate_screen = screen.alternate_screen();
                let lines: Vec<String> = screen
                    .rows(0, cols)
                    .map(|line| line.trim_end().to_owned())
                    .collect();
                let title_str = screen.title();
                let title = (!title_str.is_empty()).then(|| title_str.to_owned());
                TerminalScreenSnapshot {
                    cols,
                    rows,
                    cursor: TerminalCursor { row, col, visible },
                    alternate_screen,
                    lines,
                    title,
                    down_seq: entry.down_seq,
                }
            };
            (snapshot, entry.revision)
        };
        let value = serde_json::to_value(snapshot).ok()?;
        Some(StateEntry {
            uri: uri.to_owned(),
            content_type: SNAPSHOT_CONTENT_TYPE.to_owned(),
            revision,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::collections::BTreeMap;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    use axp_proto::{
        Capability, ChannelBindingSpec, ChannelRole, EnforcementTier, NegotiatedProfile,
        StateChangeKind,
    };
    #[cfg(unix)]
    use bytes::Bytes;

    use super::*;
    #[cfg(unix)]
    use crate::{
        AxpRuntime, CapabilitySet, Error, RuntimeCapability, SessionOptions, TerminalControl,
        Workspace,
    };

    #[test]
    fn parse_channel_state_uri_handles_valid_and_invalid_inputs() {
        assert_eq!(
            parse_channel_state_uri("state://channel/c_1/screen"),
            Some(ChannelId("c_1".to_owned()))
        );
        assert_eq!(
            parse_channel_state_uri("state://channel/c_42/meta/extra"),
            Some(ChannelId("c_42".to_owned()))
        );
        assert_eq!(parse_channel_state_uri("state://channel/"), None);
        assert_eq!(parse_channel_state_uri("state://channel//screen"), None);
        assert_eq!(parse_channel_state_uri("state://channel/c_1"), None);
        assert_eq!(parse_channel_state_uri("state://channel/c_1/"), None);
        assert_eq!(parse_channel_state_uri("state://host/presence"), None);
    }

    #[test]
    fn screen_store_renders_output_cursor_title_alt_screen_and_resize() {
        let state = HostStateStore::new();
        let screens = Arc::new(TerminalScreenStore::new(state.clone()));
        state.register_provider("terminal_screens", screens.clone());

        let cid = ChannelId("c_1".to_owned());
        let uri = screen_uri(&cid);
        screens.register(&cid, 20, 4);
        assert!(!screens.has_output(&cid));

        let initial_entry = state.read(&uri).expect("initial screen entry");
        assert_eq!(initial_entry.revision, 1);
        let initial_snap: TerminalScreenSnapshot =
            serde_json::from_value(initial_entry.value).expect("parse snapshot");
        assert_eq!(initial_snap.cols, 20);
        assert_eq!(initial_snap.rows, 4);
        assert_eq!(
            initial_snap.cursor,
            TerminalCursor {
                row: 0,
                col: 0,
                visible: true
            }
        );
        assert!(!initial_snap.alternate_screen);
        assert_eq!(initial_snap.down_seq, 0);
        assert_eq!(initial_snap.title, None);

        // Process text with trailing spaces, OSC title, and cursor hide.
        screens.on_down_chunk(&cid, 0, b"\x1b]0;my-shell\x07hello   \r\nworld\x1b[?25l");
        assert!(screens.has_output(&cid));
        screens.on_down_chunk(&cid, 1, b"!");

        let entry = state.read(&uri).expect("updated screen entry");
        assert_eq!(entry.revision, 3);
        let snap: TerminalScreenSnapshot =
            serde_json::from_value(entry.value).expect("parse snapshot");
        assert_eq!(snap.down_seq, 1);
        assert_eq!(snap.title.as_deref(), Some("my-shell"));
        assert!(!snap.cursor.visible);
        assert_eq!(snap.cursor.row, 1);
        assert_eq!(snap.cursor.col, 6);
        assert_eq!(snap.lines[0], "hello");
        assert_eq!(snap.lines[1], "world!");

        // Enter alternate screen buffer.
        screens.on_down_chunk(&cid, 2, b"\x1b[?1049hALT");
        let alt_entry = state.read(&uri).expect("alt screen entry");
        let alt_snap: TerminalScreenSnapshot =
            serde_json::from_value(alt_entry.value).expect("parse alt snapshot");
        assert!(alt_snap.alternate_screen);
        assert_eq!(alt_snap.down_seq, 2);
        assert_eq!(alt_snap.lines[0], "ALT");

        // Resize updates cols and rows.
        screens.on_resize(&cid, 80, 24);
        let resized_entry = state.read(&uri).expect("resized screen entry");
        assert_eq!(resized_entry.revision, 5);
        let resized_snap: TerminalScreenSnapshot =
            serde_json::from_value(resized_entry.value).expect("parse resized snapshot");
        assert_eq!(resized_snap.cols, 80);
        assert_eq!(resized_snap.rows, 24);
        assert_eq!(resized_snap.lines.len(), 24);

        // Remove clears entry.
        screens.remove(&cid);
        assert!(state.read(&uri).is_none());
        assert!(state.list(Some(CHANNEL_STATE_URI_PREFIX)).is_empty());
    }

    #[cfg(unix)]
    fn v0_2_terminal_state_options(include_state: bool) -> SessionOptions {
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
                optional: vec!["snapshot".to_owned()],
            },
        );
        if include_state {
            profiles.insert(
                axp_proto::PROFILE_STATE.to_owned(),
                NegotiatedProfile {
                    version: "0.2".to_owned(),
                    optional: Vec::new(),
                },
            );
        }
        SessionOptions {
            protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: profiles,
            ..SessionOptions::default()
        }
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_output_and_resize_update_screen_state_and_subscribe_events() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new();
        let (sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_state_options(true),
            )
            .expect("open session");

        let mut events = runtime
            .subscribe_state(&sid, Some(CHANNEL_STATE_URI_PREFIX.to_owned()), 1)
            .expect("subscribe state");

        let opened = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({
                    "argv": ["/bin/sh", "-c", "printf 'HELLO_SNAP\\r\\n'; sleep 30"],
                    "cols": 60,
                    "rows": 12
                })),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open terminal");
        let uri = screen_uri(&opened.channel_id);

        // Wait for subscribe events until the rendered screen contains HELLO_SNAP.
        let mut saw_update_event = false;
        let snap = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let evt = events.next().await.expect("state event");
                if evt.uri != uri {
                    continue;
                }
                assert_eq!(evt.kind, StateChangeKind::Updated);
                saw_update_event = true;

                let entry = runtime.read_state(&sid, &uri).expect("read screen state");
                let snap: TerminalScreenSnapshot =
                    serde_json::from_value(entry.value).expect("deserialize snapshot");
                if snap.lines.iter().any(|l| l.contains("HELLO_SNAP")) {
                    return snap;
                }
            }
        })
        .await
        .expect("timed out waiting for HELLO_SNAP in screen snapshot");

        assert!(saw_update_event);
        assert_eq!(snap.cols, 60);
        assert_eq!(snap.rows, 12);
        assert!(snap.cursor.visible);
        assert!(runtime.terminal_screens().has_output(&opened.channel_id));

        // Resize via controller attachment and verify snapshot dimensions + subscribe event.
        let ctl = runtime
            .attach_channel(&sid, &opened.channel_id, ChannelRole::Control, None)
            .await
            .expect("attach control");
        ctl.apply_up_control(
            0,
            TerminalControl::Resize {
                cols: 100,
                rows: 30,
            },
        )
        .await
        .expect("apply resize");

        let resized_snap = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let evt = events.next().await.expect("resize state event");
                if evt.uri == uri {
                    let entry = runtime.read_state(&sid, &uri).expect("read resized state");
                    let s: TerminalScreenSnapshot =
                        serde_json::from_value(entry.value).expect("deserialize resized");
                    if s.cols == 100 && s.rows == 30 {
                        return s;
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for resized snapshot");
        assert_eq!(resized_snap.cols, 100);
        assert_eq!(resized_snap.rows, 30);

        // Closing the channel keeps the screen readable until the owner session closes.
        drop(ctl);
        runtime
            .close_channel(&sid, &opened.channel_id)
            .await
            .expect("close channel");
        assert!(runtime.read_state(&sid, &uri).is_ok());

        // Closing the owner session removes the screen entry.
        runtime.close_session(&sid).expect("close owner session");
        assert!(runtime.state().read(&uri).is_none());
        assert!(
            runtime
                .state()
                .list(Some(CHANNEL_STATE_URI_PREFIX))
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn channel_state_is_grant_gated_across_list_read_batch_and_subscribe() {
        let (_dir1, ws1) = make_workspace();
        let (_dir2, ws2) = make_workspace();
        let runtime = AxpRuntime::new();

        // Publish a regular non-channel state entry to ensure it stays visible to all sessions.
        runtime.state().set(
            "state://app/status",
            "application/json",
            serde_json::json!({"ok": true}),
        );

        let (owner_sid, _tok) = runtime
            .open_session(
                Some(ws1),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_state_options(true),
            )
            .expect("open owner session");

        let c1 = runtime
            .open_channel(
                &owner_sid,
                "terminal",
                None,
                Some(serde_json::json!({"argv": ["/bin/sh", "-c", "sleep 30"]})),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open c1");
        let c2 = runtime
            .open_channel(
                &owner_sid,
                "terminal",
                None,
                Some(serde_json::json!({"argv": ["/bin/sh", "-c", "sleep 30"]})),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open c2");

        let uri_c1 = screen_uri(&c1.channel_id);
        let uri_c2 = screen_uri(&c2.channel_id);
        let lease_uri_c1 = super::super::lease_uri(&c1.channel_id);

        // Delegated child session with observe grant ONLY for c1.
        let obs = runtime
            .delegate_session_with_resources(
                &owner_sid,
                &[Capability(format!(
                    "channel.observe(terminal,{})",
                    c1.channel_id
                ))],
                None,
                None,
                None,
                false,
            )
            .expect("delegate observer for c1");
        let obs_sid = obs.session_id;

        // Unrelated session (even with wildcard terminal caps cannot reach owner's channels).
        let (other_sid, _other_tok) = runtime
            .open_session(
                Some(ws2),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_state_options(true),
            )
            .expect("open unrelated session");

        // --- Observer with channel.observe(terminal, c1) ---
        let obs_list = runtime
            .list_state(&obs_sid, Some(CHANNEL_STATE_URI_PREFIX))
            .expect("obs list_state");
        assert_eq!(obs_list.entries.len(), 2);
        assert!(obs_list.entries.iter().any(|e| e.uri == uri_c1));
        assert!(obs_list.entries.iter().any(|e| e.uri == lease_uri_c1));

        assert!(runtime.read_state(&obs_sid, &uri_c1).is_ok());
        assert!(matches!(
            runtime.read_state(&obs_sid, &uri_c2),
            Err(Error::StateNotFound { .. })
        ));

        let batch_ok = runtime
            .read_state_batch(&obs_sid, std::slice::from_ref(&uri_c1))
            .expect("obs batch read c1");
        assert!(batch_ok.entries.contains_key(&uri_c1));
        assert!(matches!(
            runtime.read_state_batch(&obs_sid, &[uri_c1.clone(), uri_c2.clone()]),
            Err(Error::StateNotFound { .. })
        ));

        // --- Unrelated session without grant/reachability ---
        let other_channel_list = runtime
            .list_state(&other_sid, Some(CHANNEL_STATE_URI_PREFIX))
            .expect("other list_state channel prefix");
        assert!(other_channel_list.entries.is_empty());

        let other_all_list = runtime
            .list_state(&other_sid, None)
            .expect("other list_state all");
        assert!(
            other_all_list
                .entries
                .iter()
                .any(|e| e.uri == "state://app/status")
        );
        assert!(
            other_all_list
                .entries
                .iter()
                .all(|e| !e.uri.starts_with(CHANNEL_STATE_URI_PREFIX))
        );

        assert!(matches!(
            runtime.read_state(&other_sid, &uri_c1),
            Err(Error::StateNotFound { .. })
        ));
        assert!(matches!(
            runtime.read_state_batch(&other_sid, std::slice::from_ref(&uri_c1)),
            Err(Error::StateNotFound { .. })
        ));

        // --- Live subscribe filtering (both subscribe_state and subscribe_state_for_session_checked) ---
        // Start streams after existing events by advancing past current revisions.
        let mut obs_stream = runtime
            .subscribe_state(&obs_sid, Some(CHANNEL_STATE_URI_PREFIX.to_owned()), 1)
            .expect("obs subscribe");
        let mut obs_checked_stream = runtime
            .subscribe_state_for_session_checked(
                Some(CHANNEL_STATE_URI_PREFIX.to_owned()),
                1,
                obs_sid.clone(),
            )
            .expect("obs subscribe checked");
        let mut other_stream = runtime
            .subscribe_state(&other_sid, Some(CHANNEL_STATE_URI_PREFIX.to_owned()), 1)
            .expect("other subscribe");

        // Drain initial registration events for c1 (c2 must never appear!).
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let evt = obs_stream.next().await.expect("some event");
                assert!(
                    evt.uri == uri_c1 || evt.uri == lease_uri_c1,
                    "unexpected channel state event: {}",
                    evt.uri
                );
                if evt.uri == uri_c1 {
                    break;
                }
            }
        })
        .await
        .expect("obs initial screen event");

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let evt = obs_checked_stream.next().await.expect("some checked event");
                assert!(
                    evt.uri == uri_c1 || evt.uri == lease_uri_c1,
                    "unexpected checked channel state event: {}",
                    evt.uri
                );
                if evt.uri == uri_c1 {
                    break;
                }
            }
        })
        .await
        .expect("obs checked initial screen event");

        // Push a chunk on c2 (unauthorized for obs), then a chunk on c1 (authorized for obs).
        let ch2 = runtime.channels().get(&c2.channel_id).expect("ch2");
        let ch1 = runtime.channels().get(&c1.channel_id).expect("ch1");
        ch2.push_down_chunk(Bytes::from_static(b"SECRET_C2\r\n"));
        ch1.push_down_chunk(Bytes::from_static(b"VISIBLE_C1\r\n"));

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let evt = obs_stream.next().await.expect("some c1 event");
                assert!(
                    evt.uri == uri_c1 || evt.uri == lease_uri_c1,
                    "unexpected channel state event: {}",
                    evt.uri
                );
                if evt.uri == uri_c1 {
                    break;
                }
            }
        })
        .await
        .expect("obs c1 update");

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let evt = obs_checked_stream
                    .next()
                    .await
                    .expect("some checked c1 event");
                assert!(
                    evt.uri == uri_c1 || evt.uri == lease_uri_c1,
                    "unexpected checked channel state event: {}",
                    evt.uri
                );
                if evt.uri == uri_c1 {
                    break;
                }
            }
        })
        .await
        .expect("obs checked c1 update");

        // Unrelated session receives no events for either c1 or c2.
        let other_res = tokio::time::timeout(Duration::from_millis(150), other_stream.next()).await;
        assert!(
            other_res.is_err(),
            "unrelated session should not receive channel state events"
        );

        // Owner session close removes both screens.
        runtime.close_session(&owner_sid).expect("close owner");
        assert!(runtime.state().read(&uri_c1).is_none());
        assert!(runtime.state().read(&uri_c2).is_none());
        runtime.close_session(&other_sid).expect("close other");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_without_state_profile_does_not_publish_screen_snapshot() {
        let (_dir, ws) = make_workspace();
        let runtime = AxpRuntime::new();
        let (sid, _tok) = runtime
            .open_session(
                Some(ws),
                EnforcementTier::DevNone,
                full_terminal_caps(),
                v0_2_terminal_state_options(false),
            )
            .expect("open session without axp.state");

        let opened = runtime
            .open_channel(
                &sid,
                "terminal",
                None,
                Some(serde_json::json!({"argv": ["/bin/sh", "-c", "sleep 30"]})),
                vec![ChannelBindingSpec::ws()],
                None,
            )
            .await
            .expect("open terminal");

        let uri = screen_uri(&opened.channel_id);
        assert!(runtime.state().read(&uri).is_none());
        assert!(
            runtime
                .state()
                .list(Some(CHANNEL_STATE_URI_PREFIX))
                .iter()
                .all(|e| e.uri != uri)
        );

        runtime.close_session(&sid).expect("close session");
    }

    #[test]
    fn hydrate_from_json_populates_read_and_live_chunks_continue_updating() {
        let state = HostStateStore::new();
        let screens = Arc::new(TerminalScreenStore::new(state.clone()));
        state.register_provider("terminal_screens", screens.clone());

        let cid = ChannelId("c_reattach".to_owned());
        let uri = screen_uri(&cid);

        let snap = TerminalScreenSnapshot {
            cols: 20,
            rows: 4,
            cursor: TerminalCursor {
                row: 0,
                col: 5,
                visible: true,
            },
            alternate_screen: false,
            lines: vec![
                "hello".to_owned(),
                String::new(),
                String::new(),
                String::new(),
            ],
            title: Some("restored-shell".to_owned()),
            down_seq: 7,
        };
        let json = serde_json::to_string(&snap).expect("serialize snapshot");
        assert!(screens.hydrate_from_json(&cid, &json));
        assert!(!screens.hydrate_from_json(&cid, "{not-valid-json"));

        let entry = state.read(&uri).expect("hydrated screen entry");
        let read_snap: TerminalScreenSnapshot =
            serde_json::from_value(entry.value).expect("parse snapshot");
        assert_eq!(read_snap, snap);

        // Replayed pre-hydration frames (seq <= hydrated down_seq) are ignored.
        screens.on_down_chunk(&cid, 7, b"ignored");
        let after_replay = state.read(&uri).expect("screen entry after replay");
        let replay_snap: TerminalScreenSnapshot =
            serde_json::from_value(after_replay.value).expect("parse replay snapshot");
        assert_eq!(replay_snap, snap);

        // Subsequent live down bytes continue updating from the hydrated screen.
        screens.on_down_chunk(&cid, 8, b" world");
        let updated_entry = state.read(&uri).expect("updated screen entry");
        let updated_snap: TerminalScreenSnapshot =
            serde_json::from_value(updated_entry.value).expect("parse updated snapshot");
        assert_eq!(updated_snap.down_seq, 8);
        assert_eq!(updated_snap.lines[0], "hello world");
        assert_eq!(updated_snap.title.as_deref(), Some("restored-shell"));
    }
}
