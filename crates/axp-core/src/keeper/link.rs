//! Challenge rotation, flood-bounded listener pool, and mutual-auth client
//! handshake for the keeper link (RFC 0009 §6).

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::records::write_atomic_file;
use crate::error::{Error, Result};

const CHALLENGE_FILE: &str = "challenge";

/// Default timeout for connecting and completing mutual authentication with a
/// keeper (RFC 0009 §6).
pub const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a test waits for a keeper to answer a reconnect. The keeper writes to disk before it
/// answers, and a busy disk can take longer than [`DEFAULT_LOGIN_TIMEOUT`]. Production retries.
#[cfg(all(test, unix))]
pub(crate) const TEST_RECONNECT_WAIT: Duration = Duration::from_secs(60);

/// Return `true` when `err` represents a keeper protocol version mismatch
/// returned during handshake negotiation.
#[must_use]
pub fn is_protocol_mismatch(err: &Error) -> bool {
    matches!(
        err,
        Error::ExecutionFailed { reason }
            if reason.starts_with("incompatible keeper protocol range ")
    )
}

/// Manages the 32-byte random `<keeper_dir>/challenge` file (RFC 0009 §6).
#[derive(Debug)]
pub struct ChallengeStore {
    dir: PathBuf,
    current: [u8; 32],
    #[cfg(test)]
    fail_next_rotate: bool,
}

impl ChallengeStore {
    /// Generate an initial 32-byte challenge and write `<keeper_dir>/challenge`
    /// with mode `0600` (no fsync, per RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] or [`Error::DurableState`] on failure.
    pub fn init(keeper_dir: &Path) -> Result<Self> {
        let mut current = [0u8; 32];
        getrandom::getrandom(&mut current).map_err(|_| Error::Entropy)?;
        write_atomic_file(keeper_dir, CHALLENGE_FILE, &current, false, false)?;
        Ok(Self {
            dir: keeper_dir.to_path_buf(),
            current,
            #[cfg(test)]
            fail_next_rotate: false,
        })
    }

    /// Return the active 32-byte challenge.
    #[must_use]
    pub fn current(&self) -> &[u8; 32] {
        &self.current
    }

    /// Rotate `<keeper_dir>/challenge` via temp + rename (no fsync).
    ///
    /// On error, leaves the previous challenge intact both in memory and on
    /// disk and returns `Err` (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Entropy`] or [`Error::DurableState`] on failure.
    pub fn rotate(&mut self) -> Result<()> {
        #[cfg(test)]
        if self.fail_next_rotate {
            self.fail_next_rotate = false;
            return Err(Error::DurableState {
                path: self.dir.join(CHALLENGE_FILE),
                reason: "injected challenge rotation failure".to_owned(),
            });
        }
        let mut next = [0u8; 32];
        getrandom::getrandom(&mut next).map_err(|_| Error::Entropy)?;
        write_atomic_file(&self.dir, CHALLENGE_FILE, &next, false, false)?;
        self.current = next;
        Ok(())
    }

    /// Read the 32-byte challenge from `<keeper_dir>/challenge`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] on I/O failure or [`Error::InvalidToken`]
    /// if the file length is not 32 bytes.
    pub fn read_challenge(keeper_dir: &Path) -> Result<[u8; 32]> {
        let path = keeper_dir.join(CHALLENGE_FILE);
        let bytes = std::fs::read(&path).map_err(|e| Error::DurableState {
            path: path.clone(),
            reason: format!("read keeper challenge failed: {e}"),
        })?;
        bytes.try_into().map_err(|v: Vec<u8>| Error::InvalidToken {
            reason: format!(
                "keeper challenge length {} does not equal 32 bytes",
                v.len()
            ),
        })
    }
}

/// Statistics returned by a single nonblocking step of [`PendingPool`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PoolStepStats {
    /// Whether a new controller authenticated during this step.
    pub authenticated: bool,
    /// Number of new pending connections accepted.
    pub accepted: usize,
    /// Number of pending connections closed (EOF, timeout, error, or bad auth).
    pub closed: usize,
    /// Number of oldest `read_once` pending connections evicted at capacity.
    pub evicted: usize,
}

#[cfg(unix)]
mod unix_link {
    use std::collections::VecDeque;
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::RawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Instant;

    use super::super::protocol::{
        AuthFrame1, AuthFrame2, FRAME_HEADER_BYTES, FrameKind, KEEPER_PROTO_MAX, KEEPER_PROTO_MIN,
        KeeperControl, MAX_AUTH_FRAME_BYTES, MAX_PENDING_CONNS, PENDING_TIMEOUT,
        compute_auth1_proof, compute_auth2_proof, decode_control_frame, decode_frame_from_buf,
        encode_control_frame, encode_frame, negotiate_protocol_version, read_frame,
        verify_auth1_proof, verify_auth2_proof, write_frame,
    };
    use super::*;

    /// Unauthenticated connection awaiting Frame 1 in [`PendingPool`].
    #[derive(Debug)]
    pub struct PendingConn {
        /// Nonblocking peer stream.
        pub stream: UnixStream,
        /// Monotonic acceptance timestamp for the 1-second pending timeout.
        pub accepted_at: Instant,
        /// Set to `true` once the event loop has attempted to read this socket.
        pub read_once: bool,
        /// Buffered Frame 1 bytes read so far.
        pub buf: Vec<u8>,
    }

    /// Authenticated keeper-side link to the single active server controller.
    #[derive(Debug)]
    pub struct ControllerLink {
        stream: UnixStream,
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_offset: usize,
    }

    impl ControllerLink {
        /// Wrap an existing nonblocking `UnixStream` as an active controller link.
        #[must_use]
        pub fn new(stream: UnixStream) -> Self {
            Self {
                stream,
                read_buf: Vec::new(),
                write_buf: Vec::new(),
                write_offset: 0,
            }
        }

        /// Borrow the underlying `UnixStream`.
        #[must_use]
        pub fn stream(&self) -> &UnixStream {
            &self.stream
        }

        /// Borrow the underlying `UnixStream` mutably.
        pub fn stream_mut(&mut self) -> &mut UnixStream {
            &mut self.stream
        }

        /// Whether buffered outgoing bytes remain to be flushed.
        #[must_use]
        pub fn has_pending_write(&self) -> bool {
            self.write_offset < self.write_buf.len()
        }

        /// Encode and queue an outgoing frame into the nonblocking write buffer.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] if frame bounds are violated.
        pub fn queue_frame(&mut self, kind: FrameKind, payload: &[u8]) -> Result<()> {
            let encoded = encode_frame(kind, payload)?;
            self.write_buf.extend_from_slice(&encoded);
            Ok(())
        }

        /// Serialize and queue a [`KeeperControl`] frame into the nonblocking write
        /// buffer.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] if serialization or frame bounds fail.
        pub fn queue_control(&mut self, msg: &KeeperControl) -> Result<()> {
            let (kind, payload) = encode_control_frame(msg)?;
            self.queue_frame(kind, &payload)
        }

        /// Attempt a nonblocking flush of queued outgoing bytes.
        ///
        /// Returns `Ok(true)` once all queued bytes have been written to the kernel,
        /// `Ok(false)` when `WouldBlock` occurred with bytes still pending, or `Err`
        /// when the link broke.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on peer closure or fatal write error.
        pub fn try_flush_write(&mut self) -> Result<bool> {
            while self.write_offset < self.write_buf.len() {
                match self.stream.write(&self.write_buf[self.write_offset..]) {
                    Ok(0) => {
                        return Err(Error::ExecutionFailed {
                            reason: "keeper controller write zero (link closed)".to_owned(),
                        });
                    }
                    Ok(n) => self.write_offset += n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(Error::ExecutionFailed {
                            reason: format!("failed writing to keeper controller: {e}"),
                        });
                    }
                }
            }
            self.write_buf.clear();
            self.write_offset = 0;
            Ok(true)
        }

        /// Send a framed payload to the authenticated server.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on framing or I/O failure.
        pub fn send_frame(&mut self, kind: FrameKind, payload: &[u8]) -> Result<()> {
            if self.has_pending_write() {
                self.queue_frame(kind, payload)?;
                let _ = self.try_flush_write()?;
                return Ok(());
            }
            write_frame(&mut self.stream, kind, payload)
        }

        /// Send a [`KeeperControl`] frame to the authenticated server.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on serialization or I/O failure.
        pub fn send_control(&mut self, msg: &KeeperControl) -> Result<()> {
            let (kind, payload) = encode_control_frame(msg)?;
            self.send_frame(kind, &payload)
        }

        /// Try to read one complete frame without blocking.
        ///
        /// Returns `Ok(None)` when `WouldBlock` occurs before a full frame is
        /// available.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on EOF, framing violation, or I/O error.
        pub fn try_recv_frame(&mut self) -> Result<Option<(FrameKind, Vec<u8>)>> {
            let mut tmp = [0u8; 8192];
            loop {
                if let Some((kind, payload, consumed)) = decode_frame_from_buf(&self.read_buf)? {
                    let owned = payload.to_vec();
                    self.read_buf.drain(..consumed);
                    return Ok(Some((kind, owned)));
                }
                match self.stream.read(&mut tmp) {
                    Ok(0) => {
                        return Err(Error::ExecutionFailed {
                            reason: "keeper controller closed connection".to_owned(),
                        });
                    }
                    Ok(n) => {
                        // `decode_frame_from_buf` rejects an oversized frame by
                        // its header, so the buffer holds at most one frame and
                        // one read.
                        self.read_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(Error::ExecutionFailed {
                            reason: format!("failed reading from keeper controller: {e}"),
                        });
                    }
                }
            }
        }

        /// Pass file descriptors to the authenticated server via `SCM_RIGHTS`
        /// (RFC 0009 §10).
        ///
        /// # Errors
        ///
        /// Returns any OS `sendmsg` error.
        pub fn send_fds(&self, fds: &[RawFd]) -> std::io::Result<()> {
            axp_sandbox::send_fds_unix(&self.stream, fds)
        }
    }

    /// Flood-bounded nonblocking pending connection pool and listener driver
    /// (RFC 0009 §6).
    #[derive(Debug)]
    pub struct PendingPool {
        listener: UnixListener,
        pending: VecDeque<PendingConn>,
        controller: Option<ControllerLink>,
        /// The last step stopped before the listen backlog was empty.
        backlog: bool,
    }

    impl PendingPool {
        /// Create a new [`PendingPool`] wrapping a nonblocking `UnixListener`.
        #[must_use]
        pub fn new(listener: UnixListener) -> Self {
            Self {
                listener,
                pending: VecDeque::new(),
                controller: None,
                backlog: false,
            }
        }

        /// Borrow the underlying listener.
        #[must_use]
        pub fn listener(&self) -> &UnixListener {
            &self.listener
        }

        /// Whether the pool has work that no readiness event announces: a
        /// pending connection, or a backlog that the last step did not empty.
        #[must_use]
        pub fn needs_step(&self) -> bool {
            self.backlog || !self.pending.is_empty()
        }

        /// Number of unauthenticated connections currently pending.
        #[must_use]
        pub fn pending_len(&self) -> usize {
            self.pending.len()
        }

        /// Whether an authenticated controller is currently connected.
        #[must_use]
        pub fn has_controller(&self) -> bool {
            self.controller.is_some()
        }

        /// Borrow the authenticated controller link mutably.
        pub fn controller_mut(&mut self) -> Option<&mut ControllerLink> {
            self.controller.as_mut()
        }

        /// Take ownership of the authenticated controller link, if any.
        pub fn take_controller(&mut self) -> Option<ControllerLink> {
            self.controller.take()
        }

        /// Install `controller` as the active authenticated controller, closing
        /// any previous controller.
        pub fn set_controller(&mut self, controller: ControllerLink) {
            self.controller = Some(controller);
        }

        /// Close the active authenticated controller, if any.
        pub fn close_controller(&mut self) {
            self.controller = None;
        }

        /// Run one nonblocking loop step using [`Instant::now`].
        pub fn step(&mut self, key: &[u8; 32], challenges: &mut ChallengeStore) -> PoolStepStats {
            self.step_at(Instant::now(), key, challenges)
        }

        /// Run one nonblocking loop step at timestamp `now` following RFC 0009 §6:
        ///
        /// 1. Read every pending connection first (marking `read_once = true`,
        ///    authenticating valid Frame 1, and closing invalid/expired peers).
        /// 2. Accept at most `MAX_PENDING_CONNS - pending.len()` new connections
        ///    after verifying peer UID.
        /// 3. When full (`MAX_PENDING_CONNS`), evict only the oldest pending
        ///    connection with `read_once == true`.
        pub fn step_at(
            &mut self,
            now: Instant,
            key: &[u8; 32],
            challenges: &mut ChallengeStore,
        ) -> PoolStepStats {
            let mut stats = PoolStepStats::default();
            let mut next_pending = VecDeque::with_capacity(self.pending.len());

            // 1. Read every pending connection first.
            for mut conn in self.pending.drain(..) {
                match process_pending_conn(&mut conn, now, key, challenges) {
                    PendingOutcome::Keep => next_pending.push_back(conn),
                    PendingOutcome::Close => stats.closed += 1,
                    PendingOutcome::Promote(consumed) => {
                        conn.buf.drain(..consumed);
                        // Closing any previous authenticated controller happens on replacement.
                        self.controller = Some(ControllerLink {
                            stream: conn.stream,
                            read_buf: conn.buf,
                            write_buf: Vec::new(),
                            write_offset: 0,
                        });
                        stats.authenticated = true;
                    }
                }
            }
            self.pending = next_pending;

            // 2. Accept up to `MAX_PENDING_CONNS` new connections per step, evicting
            //    the oldest `read_once` connection only when full and a new
            //    connection actually arrives.
            //    Anything but `WouldBlock` leaves connections in the backlog, and
            //    the listener's readiness is already used up.
            self.backlog = true;
            for _ in 0..MAX_PENDING_CONNS {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        let same_uid =
                            axp_sandbox::verify_unix_peer_same_uid(&stream).unwrap_or(false);
                        if !same_uid || stream.set_nonblocking(true).is_err() {
                            stats.closed += 1;
                            continue;
                        }
                        if self.pending.len() >= MAX_PENDING_CONNS {
                            if let Some(pos) = self.pending.iter().position(|c| c.read_once) {
                                self.pending.remove(pos);
                                stats.evicted += 1;
                                stats.closed += 1;
                            } else {
                                stats.closed += 1;
                                continue;
                            }
                        }
                        self.pending.push_back(PendingConn {
                            stream,
                            accepted_at: now,
                            read_once: false,
                            buf: Vec::new(),
                        });
                        stats.accepted += 1;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        self.backlog = false;
                        break;
                    }
                    // macOS reports a peer that already left as an error of
                    // `accept`. The connections behind it still wait.
                    Err(_) => {}
                }
            }

            stats
        }
    }

    enum PendingOutcome {
        Keep,
        Close,
        Promote(usize),
    }

    fn process_pending_conn(
        conn: &mut PendingConn,
        now: Instant,
        key: &[u8; 32],
        challenges: &mut ChallengeStore,
    ) -> PendingOutcome {
        let mut tmp = [0u8; MAX_AUTH_FRAME_BYTES];
        let mut decoded_frame: Option<(FrameKind, usize)> = None;

        loop {
            match decode_frame_from_buf(&conn.buf) {
                Ok(Some((kind, _, consumed))) => {
                    decoded_frame = Some((kind, consumed));
                    break;
                }
                Ok(None) => {}
                Err(_) => return PendingOutcome::Close,
            }

            match conn.stream.read(&mut tmp) {
                Ok(0) => return PendingOutcome::Close,
                Ok(n) => {
                    conn.read_once = true;
                    if conn.buf.len() + n > FRAME_HEADER_BYTES + MAX_AUTH_FRAME_BYTES {
                        return PendingOutcome::Close;
                    }
                    conn.buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    conn.read_once = true;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return PendingOutcome::Close,
            }
        }

        let Some((kind, consumed)) = decoded_frame else {
            if now.duration_since(conn.accepted_at) >= PENDING_TIMEOUT {
                return PendingOutcome::Close;
            }
            return PendingOutcome::Keep;
        };

        if kind != FrameKind::Auth {
            return PendingOutcome::Close;
        }
        let payload = &conn.buf[FRAME_HEADER_BYTES..consumed];
        let Ok(frame1) = serde_json::from_slice::<AuthFrame1>(payload) else {
            return PendingOutcome::Close;
        };
        if !verify_auth1_proof(key, challenges.current(), &frame1) {
            return PendingOutcome::Close;
        }
        // Rotate challenge BEFORE serving the link; on failure close and keep old challenge.
        if challenges.rotate().is_err() {
            return PendingOutcome::Close;
        }

        let mut keeper_nonce = [0u8; 32];
        if getrandom::getrandom(&mut keeper_nonce).is_err() {
            return PendingOutcome::Close;
        }
        let frame2 = AuthFrame2 {
            keeper_nonce,
            proof: compute_auth2_proof(key, &frame1.server_nonce, &keeper_nonce),
            proto_min: KEEPER_PROTO_MIN,
            proto_max: KEEPER_PROTO_MAX,
        };
        let Ok(frame2_json) = serde_json::to_vec(&frame2) else {
            return PendingOutcome::Close;
        };
        let Ok(encoded) = encode_frame(FrameKind::Auth, &frame2_json) else {
            return PendingOutcome::Close;
        };
        if write_nonblocking_all(&mut conn.stream, &encoded).is_err() {
            return PendingOutcome::Close;
        }

        PendingOutcome::Promote(consumed)
    }

    fn write_nonblocking_all(stream: &mut UnixStream, bytes: &[u8]) -> std::io::Result<()> {
        let mut off = 0;
        while off < bytes.len() {
            match stream.write(&bytes[off..]) {
                Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero)),
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Server-side authenticated link returned by [`connect_and_authenticate`].
    #[derive(Debug)]
    pub struct AuthenticatedLink {
        stream: UnixStream,
        proto_version: u16,
    }

    impl AuthenticatedLink {
        /// Negotiated keeper protocol version.
        #[must_use]
        pub fn proto_version(&self) -> u16 {
            self.proto_version
        }

        /// Borrow the underlying `UnixStream`.
        #[must_use]
        pub fn stream(&self) -> &UnixStream {
            &self.stream
        }

        /// Consume this link and return the underlying `UnixStream`.
        #[must_use]
        pub fn into_stream(self) -> UnixStream {
            self.stream
        }

        /// Send a framed payload to the keeper.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on framing or I/O failure.
        pub fn send_frame(&mut self, kind: FrameKind, payload: &[u8]) -> Result<()> {
            write_frame(&mut self.stream, kind, payload)
        }

        /// Read one complete frame from the keeper.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on framing, EOF, or I/O failure.
        pub fn recv_frame(&mut self) -> Result<(FrameKind, Vec<u8>)> {
            read_frame(&mut self.stream)
        }

        /// Set the read timeout on the underlying `UnixStream`.
        ///
        /// # Errors
        ///
        /// Returns any OS socket option error.
        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
            self.stream.set_read_timeout(timeout)
        }

        /// Set the write timeout on the underlying `UnixStream`.
        ///
        /// # Errors
        ///
        /// Returns any OS socket option error.
        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
            self.stream.set_write_timeout(timeout)
        }

        /// Send a [`KeeperControl`] frame to the keeper.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on serialization or I/O failure.
        pub fn send_control(&mut self, msg: &KeeperControl) -> Result<()> {
            let (kind, payload) = encode_control_frame(msg)?;
            self.send_frame(kind, &payload)
        }

        /// Read and deserialize a [`KeeperControl`] frame from the keeper.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on read error, unexpected frame
        /// kind, or payload decode failure.
        pub fn recv_control(&mut self) -> Result<KeeperControl> {
            let (kind, payload) = self.recv_frame()?;
            decode_control_frame(kind, &payload)
        }

        /// Receive egress listener descriptors passed by the keeper via `SCM_RIGHTS`
        /// (RFC 0009 §10).
        ///
        /// # Errors
        ///
        /// Returns any OS `recvmsg` error.
        pub fn recv_fds(&self, max_fds: usize) -> std::io::Result<Vec<std::os::fd::OwnedFd>> {
            axp_sandbox::recv_fds_unix(&self.stream, max_fds)
        }
    }

    /// Read `<keeper_dir>/challenge`, connect to the keeper's Unix socket, send
    /// Frame 1 immediately, verify Frame 2, and negotiate the protocol version
    /// using [`DEFAULT_LOGIN_TIMEOUT`] (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] on filesystem or socket errors,
    /// [`Error::InvalidToken`] on Frame 2 verification failure, or
    /// [`Error::ExecutionFailed`] on timeout or protocol mismatch.
    pub fn connect_and_authenticate(
        keeper_dir: &Path,
        key: &[u8; 32],
    ) -> Result<AuthenticatedLink> {
        connect_and_authenticate_with_timeout(keeper_dir, key, DEFAULT_LOGIN_TIMEOUT)
    }

    /// Read `<keeper_dir>/challenge`, connect to the keeper's Unix socket, send
    /// Frame 1 immediately, verify Frame 2, and negotiate the protocol version
    /// within `timeout` (RFC 0009 §6).
    ///
    /// Sets `SO_RCVTIMEO` / `SO_SNDTIMEO` during the handshake and clears them
    /// after authentication succeeds so the live link does not spuriously time out.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] on filesystem or socket errors,
    /// [`Error::InvalidToken`] on Frame 2 verification failure, or
    /// [`Error::ExecutionFailed`] on timeout or protocol mismatch.
    pub fn connect_and_authenticate_with_timeout(
        keeper_dir: &Path,
        key: &[u8; 32],
        timeout: Duration,
    ) -> Result<AuthenticatedLink> {
        let deadline = Instant::now() + timeout;
        let challenge = ChallengeStore::read_challenge(keeper_dir)?;
        let mut stream = axp_sandbox::connect_keeper_unix_stream(keeper_dir).map_err(|e| {
            Error::DurableState {
                path: keeper_dir.join("sock"),
                reason: format!("connect keeper socket failed: {e}"),
            }
        })?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::ExecutionFailed {
                reason: "keeper login timed out".to_owned(),
            });
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let _ = stream.set_write_timeout(Some(remaining));

        let mut server_nonce = [0u8; 32];
        getrandom::getrandom(&mut server_nonce).map_err(|_| Error::Entropy)?;
        let frame1 = AuthFrame1 {
            server_nonce,
            proof: compute_auth1_proof(key, &challenge, &server_nonce),
        };
        let frame1_json = serde_json::to_vec(&frame1).map_err(|e| Error::ExecutionFailed {
            reason: format!("serialize AuthFrame1 failed: {e}"),
        })?;
        write_frame(&mut stream, FrameKind::Auth, &frame1_json)?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::ExecutionFailed {
                reason: "keeper login timed out".to_owned(),
            });
        }
        let _ = stream.set_read_timeout(Some(remaining));

        let (kind, payload) = read_frame(&mut stream)?;
        if kind != FrameKind::Auth {
            return Err(Error::InvalidToken {
                reason: format!("expected AuthFrame2, got {kind:?}"),
            });
        }
        let frame2: AuthFrame2 =
            serde_json::from_slice(&payload).map_err(|e| Error::InvalidToken {
                reason: format!("invalid AuthFrame2 payload: {e}"),
            })?;
        if !verify_auth2_proof(key, &server_nonce, &frame2) {
            return Err(Error::InvalidToken {
                reason: "keeper Frame 2 HMAC verification failed".to_owned(),
            });
        }
        let proto_version = negotiate_protocol_version(frame2.proto_min, frame2.proto_max)
            .ok_or_else(|| Error::ExecutionFailed {
                reason: format!(
                    "incompatible keeper protocol range [{}, {}]; server supports [{KEEPER_PROTO_MIN}, {KEEPER_PROTO_MAX}]",
                    frame2.proto_min, frame2.proto_max
                ),
            })?;

        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);

        Ok(AuthenticatedLink {
            stream,
            proto_version,
        })
    }
}

#[cfg(unix)]
pub use unix_link::{
    AuthenticatedLink, ControllerLink, PendingConn, PendingPool, connect_and_authenticate,
    connect_and_authenticate_with_timeout,
};

#[cfg(windows)]
mod win_link {
    use std::time::Instant;

    use super::*;
    use crate::keeper::protocol::{
        AuthFrame1, AuthFrame2, FrameKind, KEEPER_PROTO_MAX, KEEPER_PROTO_MIN, KeeperControl,
        compute_auth1_proof, decode_control_frame, encode_control_frame,
        negotiate_protocol_version, read_frame, verify_auth2_proof, write_frame,
    };

    /// Reader over a synchronous keeper pipe that never blocks past `deadline`.
    pub(crate) struct DeadlinePipeReader<'a> {
        pub(crate) pipe: &'a std::fs::File,
        pub(crate) deadline: Instant,
    }

    impl std::io::Read for DeadlinePipeReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            axp_sandbox::read_named_pipe_until(self.pipe, buf, self.deadline)
        }
    }

    /// Read one frame from `pipe`, failing once `deadline` passes.
    pub(crate) fn read_frame_until(
        pipe: &std::fs::File,
        deadline: Instant,
    ) -> Result<(FrameKind, Vec<u8>)> {
        read_frame(&mut DeadlinePipeReader { pipe, deadline })
    }

    /// Authenticated client link to a keeper over a Windows named pipe (RFC 0009 §6).
    #[derive(Debug)]
    pub struct AuthenticatedLink {
        pipe: std::fs::File,
        proto_version: u16,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl AuthenticatedLink {
        /// Negotiated keeper protocol version.
        #[must_use]
        pub fn proto_version(&self) -> u16 {
            self.proto_version
        }

        /// Set the read timeout used for subsequent [`Self::recv_control`] calls.
        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
            self.read_timeout = timeout;
            Ok(())
        }

        /// Set the write timeout stored on this link.
        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
            self.write_timeout = timeout;
            Ok(())
        }

        /// Send a [`KeeperControl`] message over the authenticated pipe.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on serialization or pipe write failure.
        pub fn send_control(&mut self, msg: &KeeperControl) -> Result<()> {
            let (kind, payload) = encode_control_frame(msg)?;
            write_frame(&mut self.pipe, kind, &payload)
        }

        /// Read a [`KeeperControl`] message from the authenticated pipe.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ExecutionFailed`] on timeout, EOF, framing error, or decode failure.
        pub fn recv_control(&mut self) -> Result<KeeperControl> {
            let (kind, payload) = match self.read_timeout {
                Some(timeout) => read_frame_until(&self.pipe, Instant::now() + timeout)?,
                None => read_frame(&mut self.pipe)?,
            };
            decode_control_frame(kind, &payload)
        }
    }

    /// Connect to `<keeper_dir>/pipe` and complete mutual HMAC authentication
    /// with `<keeper_dir>/challenge` using [`DEFAULT_LOGIN_TIMEOUT`] (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] if reading `pipe` or `challenge` or
    /// connecting fails, [`Error::InvalidToken`] on Frame 2 verification failure,
    /// or [`Error::ExecutionFailed`] on timeout or protocol mismatch.
    pub fn connect_and_authenticate(
        keeper_dir: &Path,
        key: &[u8; 32],
    ) -> Result<AuthenticatedLink> {
        connect_and_authenticate_with_timeout(keeper_dir, key, DEFAULT_LOGIN_TIMEOUT)
    }

    /// Connect to `<keeper_dir>/pipe` and complete mutual HMAC authentication
    /// with `<keeper_dir>/challenge` within `timeout` (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] if reading `pipe` or `challenge` or
    /// connecting fails, [`Error::InvalidToken`] on Frame 2 verification failure,
    /// or [`Error::ExecutionFailed`] on timeout or protocol mismatch.
    pub fn connect_and_authenticate_with_timeout(
        keeper_dir: &Path,
        key: &[u8; 32],
        timeout: Duration,
    ) -> Result<AuthenticatedLink> {
        let deadline = Instant::now() + timeout;
        let pipe_path = keeper_dir.join("pipe");
        let pipe_name = std::fs::read_to_string(&pipe_path)
            .map_err(|e| Error::DurableState {
                path: pipe_path.clone(),
                reason: format!("read keeper pipe path failed: {e}"),
            })?
            .trim()
            .to_owned();
        let challenge = ChallengeStore::read_challenge(keeper_dir)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::ExecutionFailed {
                reason: "keeper login timed out".to_owned(),
            });
        }
        let handle = axp_sandbox::connect_keeper_named_pipe_with_timeout(&pipe_name, remaining)
            .map_err(|e| Error::DurableState {
                path: pipe_path,
                reason: format!("connect keeper named pipe `{pipe_name}` failed: {e}"),
            })?;
        let mut pipe = std::fs::File::from(handle);

        let mut server_nonce = [0u8; 32];
        getrandom::getrandom(&mut server_nonce).map_err(|_| Error::Entropy)?;
        let frame1 = AuthFrame1 {
            server_nonce,
            proof: compute_auth1_proof(key, &challenge, &server_nonce),
        };
        let frame1_json = serde_json::to_vec(&frame1).map_err(|e| Error::ExecutionFailed {
            reason: format!("serialize AuthFrame1 failed: {e}"),
        })?;
        write_frame(&mut pipe, FrameKind::Auth, &frame1_json)?;

        let (kind, payload) =
            read_frame_until(&pipe, deadline).map_err(|e| Error::ExecutionFailed {
                reason: format!("keeper login timed out waiting for AuthFrame2: {e}"),
            })?;
        if kind != FrameKind::Auth {
            return Err(Error::InvalidToken {
                reason: format!("expected AuthFrame2, got {kind:?}"),
            });
        }
        let frame2: AuthFrame2 =
            serde_json::from_slice(&payload).map_err(|e| Error::InvalidToken {
                reason: format!("invalid AuthFrame2 payload: {e}"),
            })?;
        if !verify_auth2_proof(key, &server_nonce, &frame2) {
            return Err(Error::InvalidToken {
                reason: "keeper Frame 2 HMAC verification failed".to_owned(),
            });
        }
        let proto_version = negotiate_protocol_version(frame2.proto_min, frame2.proto_max)
            .ok_or_else(|| Error::ExecutionFailed {
                reason: format!(
                    "incompatible keeper protocol range [{}, {}]; server supports [{KEEPER_PROTO_MIN}, {KEEPER_PROTO_MAX}]",
                    frame2.proto_min, frame2.proto_max
                ),
            })?;

        Ok(AuthenticatedLink {
            pipe,
            proto_version,
            read_timeout: None,
            write_timeout: None,
        })
    }

    /// Connect to `<keeper_dir>/pipe` as an overlapped tokio client and run
    /// mutual HMAC authentication within `timeout` (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] if reading `pipe` or `challenge` or
    /// connecting fails, [`Error::InvalidToken`] on a frame 2 proof error,
    /// or [`Error::ExecutionFailed`] on timeout or protocol mismatch.
    pub async fn connect_and_authenticate_async(
        keeper_dir: &Path,
        key: &[u8; 32],
        timeout: Duration,
    ) -> Result<(tokio::net::windows::named_pipe::NamedPipeClient, u16)> {
        use crate::keeper::frame_io::{recv_frame_exact, send_frame_async};

        let deadline = tokio::time::Instant::now() + timeout;
        let timed_out = || Error::ExecutionFailed {
            reason: "keeper login timed out".to_owned(),
        };
        let pipe_path = keeper_dir.join("pipe");
        let pipe_name = std::fs::read_to_string(&pipe_path)
            .map_err(|e| Error::DurableState {
                path: pipe_path.clone(),
                reason: format!("read keeper pipe path failed: {e}"),
            })?
            .trim()
            .to_owned();
        let challenge = ChallengeStore::read_challenge(keeper_dir)?;
        let mut client = axp_sandbox::connect_keeper_pipe_client_async(&pipe_name, deadline)
            .await
            .map_err(|e| Error::DurableState {
                path: pipe_path,
                reason: format!("connect keeper named pipe `{pipe_name}` failed: {e}"),
            })?;

        let mut server_nonce = [0u8; 32];
        getrandom::getrandom(&mut server_nonce).map_err(|_| Error::Entropy)?;
        let frame1 = AuthFrame1 {
            server_nonce,
            proof: compute_auth1_proof(key, &challenge, &server_nonce),
        };
        let frame1_json = serde_json::to_vec(&frame1).map_err(|e| Error::ExecutionFailed {
            reason: format!("serialize AuthFrame1 failed: {e}"),
        })?;
        tokio::time::timeout_at(
            deadline,
            send_frame_async(&mut client, FrameKind::Auth, &frame1_json),
        )
        .await
        .map_err(|_| timed_out())??;
        let (kind, payload) = tokio::time::timeout_at(deadline, recv_frame_exact(&mut client))
            .await
            .map_err(|_| timed_out())??;
        if kind != FrameKind::Auth {
            return Err(Error::InvalidToken {
                reason: format!("expected AuthFrame2, got {kind:?}"),
            });
        }
        let frame2: AuthFrame2 =
            serde_json::from_slice(&payload).map_err(|e| Error::InvalidToken {
                reason: format!("invalid AuthFrame2 payload: {e}"),
            })?;
        if !verify_auth2_proof(key, &server_nonce, &frame2) {
            return Err(Error::InvalidToken {
                reason: "keeper Frame 2 HMAC check failed".to_owned(),
            });
        }
        let proto_version = negotiate_protocol_version(frame2.proto_min, frame2.proto_max)
            .ok_or_else(|| Error::ExecutionFailed {
                reason: format!(
                    "incompatible keeper protocol range [{}, {}]; server supports [{KEEPER_PROTO_MIN}, {KEEPER_PROTO_MAX}]",
                    frame2.proto_min, frame2.proto_max
                ),
            })?;
        Ok((client, proto_version))
    }
}

#[cfg(windows)]
pub use win_link::{
    AuthenticatedLink, connect_and_authenticate, connect_and_authenticate_async,
    connect_and_authenticate_with_timeout,
};

#[cfg(all(not(unix), not(windows)))]
mod non_unix_link {
    use super::*;

    /// Placeholder authenticated link on unsupported targets.
    #[derive(Debug)]
    pub struct AuthenticatedLink {
        proto_version: u16,
    }

    impl AuthenticatedLink {
        /// Negotiated keeper protocol version.
        #[must_use]
        pub fn proto_version(&self) -> u16 {
            self.proto_version
        }

        /// Set the read timeout on unsupported targets.
        pub fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }

        /// Set the write timeout on unsupported targets.
        pub fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Connect and authenticate against a keeper on unsupported platforms.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotImplemented`].
    pub fn connect_and_authenticate(
        _keeper_dir: &Path,
        _key: &[u8; 32],
    ) -> Result<AuthenticatedLink> {
        Err(Error::NotImplemented("keeper link client"))
    }

    /// Connect and authenticate against a keeper with timeout on unsupported platforms.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotImplemented`].
    pub fn connect_and_authenticate_with_timeout(
        _keeper_dir: &Path,
        _key: &[u8; 32],
        _timeout: Duration,
    ) -> Result<AuthenticatedLink> {
        Err(Error::NotImplemented("keeper link client"))
    }
}

#[cfg(all(not(unix), not(windows)))]
pub use non_unix_link::{
    AuthenticatedLink, connect_and_authenticate, connect_and_authenticate_with_timeout,
};

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn controller_link_accepts_a_largest_frame_with_the_next_one_behind_it() {
        use super::super::protocol::{FrameKind, MAX_FRAME_BYTES, encode_frame};
        use std::io::Write as _;

        let (mut server, keeper) = std::os::unix::net::UnixStream::pair().expect("pair");
        keeper.set_nonblocking(true).expect("nonblocking");
        let mut wire =
            encode_frame(FrameKind::Control, &vec![b' '; MAX_FRAME_BYTES]).expect("largest");
        wire.extend(encode_frame(FrameKind::Control, b"{}").expect("next"));
        let writer = std::thread::spawn(move || {
            server.write_all(&wire).expect("write");
            server
        });

        let mut link = ControllerLink::new(keeper);
        let mut sizes = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while sizes.len() < 2 {
            assert!(std::time::Instant::now() < deadline, "got only {sizes:?}");
            match link.try_recv_frame().expect("link stays open") {
                Some((_, payload)) => sizes.push(payload.len()),
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        assert_eq!(sizes, [MAX_FRAME_BYTES, 2]);
        drop(writer.join().expect("writer"));
    }

    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::keeper::protocol::{
        AuthFrame1, FrameKind, KEEPER_PROTO_MIN, KeeperControl, MAX_PENDING_CONNS, PENDING_TIMEOUT,
        compute_auth1_proof, write_frame,
    };
    #[cfg(unix)]
    use crate::keeper::records::generate_keeper_key;
    #[cfg(unix)]
    use std::io::{ErrorKind, Read};
    #[cfg(unix)]
    use std::time::Instant;

    #[cfg(unix)]
    #[test]
    fn handshake_rotates_challenge_and_rejects_replay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let initial_challenge = *challenges.current();

        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        let dir_path = dir.path().to_path_buf();
        let client_handle = std::thread::spawn(move || connect_and_authenticate(&dir_path, &key));

        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !pool.has_controller() {
            assert!(Instant::now() < deadline, "handshake timed out");
            let _ = pool.step(&key, &mut challenges);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let mut client = client_handle
            .join()
            .expect("client thread")
            .expect("client auth");
        assert_eq!(client.proto_version(), KEEPER_PROTO_MIN);

        // Challenge rotated on disk and in memory.
        let rotated_on_disk = ChallengeStore::read_challenge(dir.path()).expect("read challenge");
        assert_ne!(rotated_on_disk, initial_challenge);
        assert_eq!(&rotated_on_disk, challenges.current());

        // Control message round-trip over authenticated link.
        let ctrl = pool.controller_mut().expect("controller");
        ctrl.send_control(&KeeperControl::StatusReq)
            .expect("send control");
        let received = client.recv_control().expect("recv control");
        assert_eq!(received, KeeperControl::StatusReq);

        // Replaying Frame 1 built with the initial challenge must fail.
        let mut replay_nonce = [0u8; 32];
        getrandom::getrandom(&mut replay_nonce).expect("nonce");
        let replay_frame1 = AuthFrame1 {
            server_nonce: replay_nonce,
            proof: compute_auth1_proof(&key, &initial_challenge, &replay_nonce),
        };
        let mut replay_stream =
            axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect replay");
        let replay_json = serde_json::to_vec(&replay_frame1).expect("json");
        write_frame(&mut replay_stream, FrameKind::Auth, &replay_json).expect("write replay");

        let mut replay_closed = false;
        for _ in 0..50 {
            let stats = pool.step(&key, &mut challenges);
            assert!(!stats.authenticated, "replayed frame 1 must not auth");
            let mut byte = [0u8; 1];
            replay_stream.set_nonblocking(true).expect("nonblocking");
            match replay_stream.read(&mut byte) {
                Ok(0) => {
                    replay_closed = true;
                    break;
                }
                Ok(_) => panic!("keeper must not send Frame 2 to replayed Frame 1"),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => {
                    replay_closed = true;
                    break;
                }
            }
        }
        assert!(replay_closed, "replayed connection must be closed");
    }

    #[cfg(unix)]
    #[test]
    fn forged_frame1_closed_immediately_without_disrupting_listener() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        let mut forged = axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect");
        let forged_frame = AuthFrame1 {
            server_nonce: [0xAA; 32],
            proof: [0xBB; 32],
        };
        write_frame(
            &mut forged,
            FrameKind::Auth,
            &serde_json::to_vec(&forged_frame).expect("json"),
        )
        .expect("write forged");

        let mut closed = false;
        for _ in 0..50 {
            let stats = pool.step(&key, &mut challenges);
            assert!(!stats.authenticated);
            if stats.closed > 0 {
                closed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(closed, "forged connection must be closed");
        assert!(!pool.has_controller());

        forged.set_nonblocking(true).expect("nonblocking");
        let mut byte = [0u8; 1];
        assert!(matches!(forged.read(&mut byte), Ok(0) | Err(_)));

        // Listener remains healthy for a legitimate client.
        let dir_path = dir.path().to_path_buf();
        let client_handle = std::thread::spawn(move || connect_and_authenticate(&dir_path, &key));
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !pool.has_controller() {
            assert!(Instant::now() < deadline, "valid handshake timed out");
            let _ = pool.step(&key, &mut challenges);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let client = client_handle.join().expect("join").expect("auth ok");
        assert_eq!(client.proto_version(), KEEPER_PROTO_MIN);
    }

    #[cfg(unix)]
    #[test]
    fn challenge_rotation_failure_closes_conn_and_keeps_old_challenge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let old_challenge = *challenges.current();
        challenges.fail_next_rotate = true;

        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        let dir_path = dir.path().to_path_buf();
        let client_handle = std::thread::spawn(move || connect_and_authenticate(&dir_path, &key));

        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        let mut saw_close = false;
        while Instant::now() < deadline {
            let stats = pool.step(&key, &mut challenges);
            assert!(!stats.authenticated);
            if stats.closed > 0 {
                saw_close = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(saw_close);
        assert!(!pool.has_controller());
        assert_eq!(challenges.current(), &old_challenge);
        assert_eq!(
            ChallengeStore::read_challenge(dir.path()).expect("read"),
            old_challenge
        );
        assert!(client_handle.join().expect("join").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn flood_of_64_idle_connections_does_not_block_authenticated_client() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        // Open 64 idle connections that send nothing.
        let mut idle_conns = Vec::with_capacity(MAX_PENDING_CONNS);
        for _ in 0..MAX_PENDING_CONNS {
            idle_conns
                .push(axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect idle"));
        }

        // Step 1: accepts all 64 (read_once = false, nothing evicted yet).
        let s1 = pool.step(&key, &mut challenges);
        assert_eq!(s1.accepted, MAX_PENDING_CONNS);
        assert_eq!(pool.pending_len(), MAX_PENDING_CONNS);
        assert_eq!(s1.evicted, 0);

        // Step 2: reads all 64 (read_once = true); no new connection arrived so 0 evicted.
        let s2 = pool.step(&key, &mut challenges);
        assert_eq!(s2.evicted, 0);
        assert_eq!(pool.pending_len(), MAX_PENDING_CONNS);

        // Real server connects and sends Frame 1 immediately, well before 1s timeout.
        let dir_path = dir.path().to_path_buf();
        let client_handle = std::thread::spawn(move || connect_and_authenticate(&dir_path, &key));

        let start = Instant::now();
        while !pool.has_controller() {
            assert!(
                start.elapsed() < std::time::Duration::from_millis(500),
                "real authenticated client was blocked by idle flood"
            );
            let _ = pool.step(&key, &mut challenges);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let client = client_handle
            .join()
            .expect("client join")
            .expect("client auth under flood");
        assert_eq!(client.proto_version(), KEEPER_PROTO_MIN);
        drop(idle_conns);
    }

    #[cfg(unix)]
    #[test]
    fn pending_timeout_closes_idle_connection_and_new_controller_replaces_old() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        let _idle = axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect idle");
        let t0 = Instant::now();
        let s1 = pool.step_at(t0, &key, &mut challenges);
        assert_eq!(s1.accepted, 1);
        assert_eq!(pool.pending_len(), 1);

        let s2 = pool.step_at(t0 + PENDING_TIMEOUT, &key, &mut challenges);
        assert_eq!(s2.closed, 1);
        assert_eq!(pool.pending_len(), 0);

        // Authenticate first controller, then second controller replaces it.
        let dir1 = dir.path().to_path_buf();
        let h1 = std::thread::spawn(move || connect_and_authenticate(&dir1, &key));
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !pool.has_controller() {
            assert!(Instant::now() < deadline);
            let _ = pool.step(&key, &mut challenges);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let mut c1 = h1.join().expect("h1").expect("c1");

        let dir2 = dir.path().to_path_buf();
        let h2 = std::thread::spawn(move || connect_and_authenticate(&dir2, &key));
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            assert!(Instant::now() < deadline);
            let stats = pool.step(&key, &mut challenges);
            if stats.authenticated {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let _c2 = h2.join().expect("h2").expect("c2");
        assert!(c1.recv_frame().is_err(), "prior controller must be closed");
    }

    /// The listener reports readiness once. A step that leaves connections in
    /// the backlog must ask for another one.
    #[cfg(unix)]
    #[test]
    fn pool_asks_for_a_step_until_the_backlog_is_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);
        assert!(!pool.needs_step());

        // Peers that already left, as a server that gave up leaves them.
        for _ in 0..MAX_PENDING_CONNS + 10 {
            drop(axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect"));
        }
        let _ = pool.step(&key, &mut challenges);
        assert!(pool.needs_step(), "ten connections still wait");
        let mut steps = 1;
        while pool.needs_step() {
            let _ = pool.step(&key, &mut challenges);
            steps += 1;
            assert!(steps < 10, "the backlog never empties");
        }
        assert_eq!(pool.pending_len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn pending_pool_does_not_evict_non_expired_connections_until_expiry_or_overflow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let mut challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");
        let mut pool = PendingPool::new(listener);

        let mut idle_conns = Vec::with_capacity(MAX_PENDING_CONNS);
        for _ in 0..MAX_PENDING_CONNS {
            idle_conns
                .push(axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect idle"));
        }

        let t0 = Instant::now();
        let s1 = pool.step_at(t0, &key, &mut challenges);
        assert_eq!(s1.accepted, MAX_PENDING_CONNS);
        assert_eq!(s1.evicted, 0);
        assert_eq!(pool.pending_len(), MAX_PENDING_CONNS);

        // Non-expired step without a 65th connection must NOT evict any entry.
        let s2 = pool.step_at(t0 + PENDING_TIMEOUT / 2, &key, &mut challenges);
        assert_eq!(s2.evicted, 0);
        assert_eq!(s2.closed, 0);
        assert_eq!(pool.pending_len(), MAX_PENDING_CONNS);

        // 65th connection arrives before expiry -> evicts exactly 1 oldest read_once entry.
        let extra = axp_sandbox::connect_keeper_unix_stream(dir.path()).expect("connect 65th");
        let s3 = pool.step_at(t0 + PENDING_TIMEOUT / 2, &key, &mut challenges);
        assert_eq!(s3.evicted, 1);
        assert_eq!(s3.accepted, 1);
        assert_eq!(pool.pending_len(), MAX_PENDING_CONNS);

        // Advancing past original PENDING_TIMEOUT evicts the 63 original entries;
        // the 65th entry (accepted at t0 + PENDING_TIMEOUT/2) expires after its own timeout.
        let s4 = pool.step_at(
            t0 + PENDING_TIMEOUT + Duration::from_millis(1),
            &key,
            &mut challenges,
        );
        assert_eq!(s4.closed, MAX_PENDING_CONNS - 1);
        assert_eq!(pool.pending_len(), 1);
        let s5 = pool.step_at(
            t0 + PENDING_TIMEOUT * 2 + Duration::from_millis(1),
            &key,
            &mut challenges,
        );
        assert_eq!(s5.closed, 1);
        assert_eq!(pool.pending_len(), 0);

        drop(extra);
        drop(idle_conns);
    }

    #[cfg(unix)]
    #[test]
    fn login_timeout_aborts_silent_keeper_and_clears_timeouts_on_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = generate_keeper_key().expect("key");
        let _challenges = ChallengeStore::init(dir.path()).expect("init challenge");
        let listener = axp_sandbox::bind_keeper_unix_listener(dir.path()).expect("bind listener");

        let accept_handle = std::thread::spawn(move || {
            let (_stream, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            // Keep accepted socket open silently beyond client's login timeout.
            std::thread::sleep(Duration::from_millis(300));
        });

        let start = Instant::now();
        let err =
            connect_and_authenticate_with_timeout(dir.path(), &key, Duration::from_millis(80))
                .expect_err("silent keeper must time out");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(!is_protocol_mismatch(&err));
        accept_handle.join().expect("join");

        assert!(is_protocol_mismatch(&Error::ExecutionFailed {
            reason: "incompatible keeper protocol range [2, 3]; server supports [1, 1]".to_owned(),
        }));
    }
}
