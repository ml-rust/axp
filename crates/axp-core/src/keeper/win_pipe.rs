//! Keeper end of the Windows named-pipe link (RFC 0009 §6).
//!
//! The keeper serves overlapped pipe instances on its tokio runtime:
//! - Each connection authenticates within [`PENDING_TIMEOUT`]. At most
//!   [`MAX_PENDING_CONNS`] connections authenticate at once.
//! - Each authenticated link carries an id. A new link closes the link it
//!   replaces, and events from a replaced link are ignored.
//! - Writes run in a task per link with a byte cap. A stalled server never
//!   blocks the keeper loop.

use std::os::windows::io::AsRawHandle as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axp_sandbox::windows::WindowsJobObject;
use tokio::io::{AsyncWrite, AsyncWriteExt as _, ReadHalf};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{Notify, mpsc};
use tokio::task::{AbortHandle, JoinHandle};

use crate::error::{Error, Result};
use crate::keeper::frame_io::{
    recv_control_async, recv_control_buffered, recv_frame_exact, send_frame_async,
};
use crate::keeper::link::ChallengeStore;
use crate::keeper::protocol::{
    AuthFrame1, AuthFrame2, FrameKind, KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl,
    KeeperSpawnSpec, MAX_PENDING_CONNS, PENDING_TIMEOUT, compute_auth2_proof, encode_control_frame,
    encode_frame, verify_auth1_proof,
};

/// Most bytes queued for one link before the keeper drops it. The keeper
/// keeps its own retention, so a dropped server reconnects and fetches.
const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;

/// Queued bytes from which [`ActiveLink::has_room`] is `false`. A terminal
/// keeper then holds its output back, so a long replay cannot reach
/// [`MAX_QUEUED_BYTES`] and drop the link.
const QUEUE_HIGH_WATER: usize = 1024 * 1024;

/// Wait before retrying a failed pipe instance creation.
const CREATE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// An event from the keeper's link tasks.
pub(crate) enum LinkEvent {
    /// A connection completed authentication.
    Connected(LinkWriter),
    /// A control message arrived on link `id`.
    Control { id: u64, ctrl: KeeperControl },
    /// Link `id` closed.
    Disconnected { id: u64 },
}

/// Write side of one authenticated link.
///
/// Dropping it closes the link: its reader and writer tasks stop and the
/// pipe instance closes.
pub(crate) struct LinkWriter {
    id: u64,
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    queued: Arc<AtomicUsize>,
    /// Signalled after each write.
    written: Arc<Notify>,
    reader: AbortHandle,
    writer: Option<JoinHandle<()>>,
}

impl LinkWriter {
    /// The link id. Ids grow with each authenticated connection.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Queue `msg` for the server. Returns `false` when the link is closed
    /// or its queue passed [`MAX_QUEUED_BYTES`]. The caller then treats the
    /// link as gone.
    pub(crate) fn send(&self, msg: &KeeperControl) -> bool {
        let Some(tx) = self.tx.as_ref().filter(|tx| !tx.is_closed()) else {
            return false;
        };
        let Ok((kind, payload)) = encode_control_frame(msg) else {
            return false;
        };
        let Ok(bytes) = encode_frame(kind, &payload) else {
            return false;
        };
        let len = bytes.len();
        if self.queued.fetch_add(len, Ordering::AcqRel) + len > MAX_QUEUED_BYTES {
            self.close();
            return false;
        }
        if tx.send(bytes).is_err() {
            self.close();
            return false;
        }
        true
    }

    /// Stop the link tasks. The pipe instance closes with them.
    pub(crate) fn close(&self) {
        self.reader.abort();
        if let Some(writer) = self.writer.as_ref() {
            writer.abort();
        }
    }

    /// Deliver every queued message within `budget`, then close the link.
    pub(crate) async fn finish(mut self, budget: Duration) {
        self.tx = None;
        if let Some(writer) = self.writer.take() {
            let abort = writer.abort_handle();
            if tokio::time::timeout(budget, writer).await.is_err() {
                abort.abort();
            }
        }
        self.reader.abort();
    }
}

impl Drop for LinkWriter {
    fn drop(&mut self) {
        self.close();
    }
}

/// Create one overlapped keeper pipe instance on the current runtime.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] when the instance cannot be created.
pub(crate) fn create_server(pipe_name: &str, first_instance: bool) -> Result<NamedPipeServer> {
    axp_sandbox::create_keeper_pipe_server_async(pipe_name, first_instance).map_err(|e| {
        Error::ExecutionFailed {
            reason: format!("create keeper pipe `{pipe_name}` failed: {e}"),
        }
    })
}

/// Run both authentication frames on a connected instance (RFC 0009 §6).
///
/// The peer must run as the keeper's user. When `job` is given, the peer
/// must not be inside it. The challenge rotates after a valid frame 1.
///
/// # Errors
///
/// Returns [`Error::InvalidToken`] on a peer or proof error, and
/// [`Error::ExecutionFailed`] on an I/O error.
pub(crate) async fn authenticate(
    server: &mut NamedPipeServer,
    key: &[u8; 32],
    challenges: &Mutex<ChallengeStore>,
    job: Option<&WindowsJobObject>,
) -> Result<()> {
    if !axp_sandbox::verify_named_pipe_peer(server.as_raw_handle(), job).unwrap_or(false) {
        return Err(Error::InvalidToken {
            reason: "named pipe peer check failed".to_owned(),
        });
    }
    let (kind, payload) = recv_frame_exact(server).await?;
    if kind != FrameKind::Auth {
        return Err(Error::InvalidToken {
            reason: format!("expected AuthFrame1, got {kind:?}"),
        });
    }
    let frame1: AuthFrame1 = serde_json::from_slice(&payload).map_err(|e| Error::InvalidToken {
        reason: format!("invalid AuthFrame1 payload: {e}"),
    })?;
    {
        let mut store = challenges.lock().map_err(|_| Error::ExecutionFailed {
            reason: "keeper challenge store lock poisoned".to_owned(),
        })?;
        if !verify_auth1_proof(key, store.current(), &frame1) {
            return Err(Error::InvalidToken {
                reason: "keeper Frame 1 HMAC check failed".to_owned(),
            });
        }
        store.rotate()?;
    }
    let mut keeper_nonce = [0u8; 32];
    getrandom::getrandom(&mut keeper_nonce).map_err(|_| Error::Entropy)?;
    let frame2 = AuthFrame2 {
        keeper_nonce,
        proof: compute_auth2_proof(key, &frame1.server_nonce, &keeper_nonce),
        proto_min: KEEPER_PROTO_MIN,
        proto_max: KEEPER_PROTO_MAX,
    };
    let frame2_json = serde_json::to_vec(&frame2).map_err(|e| Error::ExecutionFailed {
        reason: format!("serialize AuthFrame2 failed: {e}"),
    })?;
    send_frame_async(server, FrameKind::Auth, &frame2_json).await
}

/// Accept the runtime's first connection and read its spawn spec, all
/// before `deadline` (RFC 0009 §5).
///
/// # Errors
///
/// Returns an error when the deadline passes, authentication fails, or the
/// first message is not `Spawn`.
pub(crate) async fn accept_spawn(
    pipe_name: &str,
    key: &[u8; 32],
    challenges: &Mutex<ChallengeStore>,
    deadline: tokio::time::Instant,
) -> Result<(NamedPipeServer, KeeperSpawnSpec)> {
    let timed_out = || Error::ExecutionFailed {
        reason: "keeper timed out waiting for its spawn spec".to_owned(),
    };
    let mut server = create_server(pipe_name, true)?;
    tokio::time::timeout_at(deadline, server.connect())
        .await
        .map_err(|_| timed_out())?
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("keeper pipe connect failed: {e}"),
        })?;
    tokio::time::timeout_at(deadline, authenticate(&mut server, key, challenges, None))
        .await
        .map_err(|_| timed_out())??;
    let msg = tokio::time::timeout_at(deadline, recv_control_async(&mut server))
        .await
        .map_err(|_| timed_out())??;
    match msg {
        KeeperControl::Spawn { spec } => Ok((server, *spec)),
        other => Err(Error::ExecutionFailed {
            reason: format!("expected Spawn as the first keeper message, got {other:?}"),
        }),
    }
}

/// Start the reader and writer tasks of an authenticated link.
pub(crate) fn start_link(
    id: u64,
    server: NamedPipeServer,
    events: mpsc::UnboundedSender<LinkEvent>,
) -> LinkWriter {
    let (read_half, write_half) = tokio::io::split(server);
    let reader = tokio::spawn(run_reader(id, read_half, events)).abort_handle();
    let (tx, rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let written = Arc::new(Notify::new());
    let writer = tokio::spawn(run_writer(
        write_half,
        rx,
        Arc::clone(&queued),
        Arc::clone(&written),
    ));
    LinkWriter {
        id,
        tx: Some(tx),
        queued,
        written,
        reader,
        writer: Some(writer),
    }
}

async fn run_reader(
    id: u64,
    mut read_half: ReadHalf<NamedPipeServer>,
    events: mpsc::UnboundedSender<LinkEvent>,
) {
    let mut buf = Vec::new();
    loop {
        match recv_control_buffered(&mut read_half, &mut buf).await {
            Ok(ctrl) => {
                if events.send(LinkEvent::Control { id, ctrl }).is_err() {
                    return;
                }
            }
            Err(_) => {
                let _ = events.send(LinkEvent::Disconnected { id });
                return;
            }
        }
    }
}

async fn run_writer<W>(
    mut write_half: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    written: Arc<Notify>,
) where
    W: AsyncWrite + Unpin,
{
    while let Some(bytes) = rx.recv().await {
        let len = bytes.len();
        if write_half.write_all(&bytes).await.is_err() {
            rx.close();
            return;
        }
        queued.fetch_sub(len, Ordering::AcqRel);
        written.notify_one();
    }
}

struct PendingGuard(Arc<AtomicUsize>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_admit(pending: &Arc<AtomicUsize>) -> Option<PendingGuard> {
    let mut cur = pending.load(Ordering::Acquire);
    while cur < MAX_PENDING_CONNS {
        match pending.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(PendingGuard(Arc::clone(pending))),
            Err(actual) => cur = actual,
        }
    }
    None
}

/// Accept later connections for the life of the keeper.
///
/// Each admitted connection gets [`PENDING_TIMEOUT`] to authenticate. A
/// connection that arrives while [`MAX_PENDING_CONNS`] are pending closes at
/// once, and the runtime retries with backoff. Link ids start at `first_id`.
pub(crate) fn spawn_accept_loop(
    pipe_name: String,
    key: [u8; 32],
    challenges: Arc<Mutex<ChallengeStore>>,
    job: Arc<WindowsJobObject>,
    events: mpsc::UnboundedSender<LinkEvent>,
    first_id: u64,
) {
    tokio::spawn(async move {
        let pending = Arc::new(AtomicUsize::new(0));
        let ids = Arc::new(AtomicU64::new(first_id));
        let mut listening: Option<NamedPipeServer> = None;
        loop {
            if events.is_closed() {
                return;
            }
            let server = match listening.take() {
                Some(s) => s,
                None => match create_server(&pipe_name, false) {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::time::sleep(CREATE_RETRY_DELAY).await;
                        continue;
                    }
                },
            };
            if server.connect().await.is_err() {
                continue;
            }
            // Keep an instance listening while this one authenticates.
            listening = create_server(&pipe_name, false).ok();
            let Some(guard) = try_admit(&pending) else {
                drop(server);
                continue;
            };
            let key_ref = key;
            let challenges_ref = Arc::clone(&challenges);
            let job_ref = Arc::clone(&job);
            let events_ref = events.clone();
            let ids_ref = Arc::clone(&ids);
            tokio::spawn(async move {
                let mut server = server;
                let auth = tokio::time::timeout(
                    PENDING_TIMEOUT,
                    authenticate(&mut server, &key_ref, &challenges_ref, Some(&job_ref)),
                )
                .await;
                drop(guard);
                if !matches!(auth, Ok(Ok(()))) {
                    return;
                }
                let id = ids_ref.fetch_add(1, Ordering::AcqRel);
                let writer = start_link(id, server, events_ref.clone());
                let _ = events_ref.send(LinkEvent::Connected(writer));
            });
        }
    });
}

/// The keeper loop's view of its current link.
pub(crate) struct ActiveLink {
    current: Option<LinkWriter>,
}

/// What an event means for the keeper loop.
pub(crate) enum LinkChange {
    /// A new link replaced any previous one.
    Connected,
    /// The current link closed.
    Disconnected,
    /// A control message from the current link.
    Control(KeeperControl),
    /// An event from a replaced link. The loop ignores it.
    Stale,
}

impl ActiveLink {
    /// Start with `first` as the current link.
    pub(crate) fn new(first: Option<LinkWriter>) -> Self {
        Self { current: first }
    }

    /// Whether a link is connected.
    pub(crate) fn is_connected(&self) -> bool {
        self.current.is_some()
    }

    /// Whether the current link takes more output now.
    pub(crate) fn has_room(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|w| w.queued.load(Ordering::Acquire) < QUEUE_HIGH_WATER)
    }

    /// Wait until the current link wrote a message. Pends while no link is
    /// connected.
    pub(crate) async fn wrote(&self) {
        match self.current.as_ref() {
            Some(w) => w.written.notified().await,
            None => std::future::pending().await,
        }
    }

    /// Apply `event`. A new link closes the one it replaces (RFC 0009 §6).
    pub(crate) fn apply(&mut self, event: LinkEvent) -> LinkChange {
        match event {
            LinkEvent::Connected(writer) => {
                if let Some(old) = self.current.replace(writer) {
                    old.close();
                }
                LinkChange::Connected
            }
            LinkEvent::Disconnected { id } => {
                if self.current.as_ref().is_some_and(|w| w.id() == id) {
                    self.current = None;
                    LinkChange::Disconnected
                } else {
                    LinkChange::Stale
                }
            }
            LinkEvent::Control { id, ctrl } => {
                if self.current.as_ref().is_some_and(|w| w.id() == id) {
                    LinkChange::Control(ctrl)
                } else {
                    LinkChange::Stale
                }
            }
        }
    }

    /// Send `msg` on the current link. Returns `false` and drops the link
    /// when it cannot take the message.
    pub(crate) fn send(&mut self, msg: &KeeperControl) -> bool {
        let Some(writer) = self.current.as_ref() else {
            return false;
        };
        if writer.send(msg) {
            return true;
        }
        self.current = None;
        false
    }

    /// Close the current link, as on `Detach`.
    pub(crate) fn close(&mut self) {
        self.current = None;
    }

    /// Deliver queued messages within `budget`, then close the link.
    pub(crate) async fn finish(&mut self, budget: Duration) {
        if let Some(writer) = self.current.take() {
            writer.finish(budget).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer(id: u64) -> (LinkWriter, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let reader = tokio::spawn(std::future::pending::<()>()).abort_handle();
        let writer = tokio::spawn(std::future::pending::<()>());
        (
            LinkWriter {
                id,
                tx: Some(tx),
                queued: Arc::new(AtomicUsize::new(0)),
                written: Arc::new(Notify::new()),
                reader,
                writer: Some(writer),
            },
            rx,
        )
    }

    #[tokio::test]
    async fn stale_disconnect_from_replaced_link_keeps_the_new_link() {
        let (w1, _rx1) = writer(1);
        let (w2, _rx2) = writer(2);
        let mut link = ActiveLink::new(Some(w1));
        assert!(matches!(
            link.apply(LinkEvent::Connected(w2)),
            LinkChange::Connected
        ));
        assert!(matches!(
            link.apply(LinkEvent::Disconnected { id: 1 }),
            LinkChange::Stale
        ));
        assert!(matches!(
            link.apply(LinkEvent::Control {
                id: 1,
                ctrl: KeeperControl::StatusReq
            }),
            LinkChange::Stale
        ));
        assert!(link.is_connected());
        assert!(matches!(
            link.apply(LinkEvent::Control {
                id: 2,
                ctrl: KeeperControl::StatusReq
            }),
            LinkChange::Control(KeeperControl::StatusReq)
        ));
        assert!(matches!(
            link.apply(LinkEvent::Disconnected { id: 2 }),
            LinkChange::Disconnected
        ));
        assert!(!link.is_connected());
    }

    #[tokio::test]
    async fn writer_drops_link_once_queue_passes_the_byte_cap() {
        let (w, _rx) = writer(1);
        w.queued.store(MAX_QUEUED_BYTES, Ordering::Release);
        let mut link = ActiveLink::new(Some(w));
        assert!(!link.send(&KeeperControl::StatusReq));
        assert!(!link.is_connected());
    }

    #[tokio::test]
    async fn link_has_no_room_until_its_queue_drains() {
        let (keeper, server) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Notify::new());
        let writer = tokio::spawn(run_writer(
            keeper,
            rx,
            Arc::clone(&queued),
            Arc::clone(&written),
        ));
        let mut link = ActiveLink::new(Some(LinkWriter {
            id: 1,
            tx: Some(tx),
            queued,
            written,
            reader: tokio::spawn(std::future::pending::<()>()).abort_handle(),
            writer: Some(writer),
        }));

        let frame = KeeperControl::TerminalDown {
            seq: 0,
            data: vec![b'x'; 64 * 1024],
        };
        // Twice the byte cap, which dropped the link before it had a limit.
        let mut left = 2 * MAX_QUEUED_BYTES / (64 * 1024);
        let reader = tokio::spawn(async move {
            let mut server = server;
            tokio::io::copy(&mut server, &mut tokio::io::sink()).await
        });
        while left > 0 {
            while left > 0 && link.has_room() {
                assert!(link.send(&frame), "the link dropped");
                left -= 1;
            }
            if left > 0 {
                link.wrote().await;
            }
        }
        link.finish(Duration::from_secs(10)).await;
        let sent = reader.await.expect("join").expect("read");
        assert!(sent > 2 * MAX_QUEUED_BYTES as u64);
    }

    #[tokio::test]
    async fn pending_admission_caps_at_max_pending_conns() {
        let pending = Arc::new(AtomicUsize::new(0));
        let guards: Vec<_> = (0..MAX_PENDING_CONNS)
            .map(|_| try_admit(&pending).expect("admit"))
            .collect();
        assert!(try_admit(&pending).is_none());
        drop(guards);
        assert_eq!(pending.load(Ordering::Acquire), 0);
        assert!(try_admit(&pending).is_some());
    }
}
