//! Keeper link wire framing, handshake messages, and control payloads
//! (RFC 0009 §§5, 6, 7, 8, 9, 13).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::records::{KeeperExitReason, hmac_sha256, verify_hmac};
use crate::error::{Error, Result};

/// Minimum keeper link protocol version supported by this build.
pub const KEEPER_PROTO_MIN: u16 = 1;

/// Maximum keeper link protocol version supported by this build.
pub const KEEPER_PROTO_MAX: u16 = 1;

/// Maximum payload length for any keeper link frame (1 MiB, RFC 0009 §6).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum payload length for an authentication frame (4 KiB, RFC 0009 §6).
pub const MAX_AUTH_FRAME_BYTES: usize = 4096;

/// Maximum unauthenticated connections held pending at once (RFC 0009 §6).
pub const MAX_PENDING_CONNS: usize = 64;

/// Maximum age of an unauthenticated pending connection (RFC 0009 §6).
pub const PENDING_TIMEOUT: Duration = Duration::from_secs(1);

/// Fixed wire header size: 4-byte big-endian length + 1-byte frame kind.
pub const FRAME_HEADER_BYTES: usize = 5;

const AUTH1_DOMAIN: &[u8] = b"axp-keeper runtime";
const AUTH2_DOMAIN: &[u8] = b"axp-keeper keeper";
const DATA_TAG_TERMINAL_DOWN: u8 = 0x01;
const DATA_TAG_TERMINAL_UP: u8 = 0x02;

/// Kind byte following the 4-byte big-endian payload length in every frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// JSON-encoded [`KeeperControl`] message.
    Control = 1,
    /// Raw byte payload.
    Data = 2,
    /// JSON-encoded [`AuthFrame1`] or [`AuthFrame2`] handshake payload.
    Auth = 3,
}

impl FrameKind {
    /// Decode the wire `FrameKind` byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExecutionFailed`] if `byte` is not a defined frame kind.
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Control),
            2 => Ok(Self::Data),
            3 => Ok(Self::Auth),
            other => Err(Error::ExecutionFailed {
                reason: format!("unknown keeper frame kind {other}"),
            }),
        }
    }

    /// Encode this `FrameKind` as its wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

fn validate_frame_len(kind: Option<FrameKind>, len: usize) -> Result<()> {
    if len > MAX_FRAME_BYTES {
        return Err(Error::ExecutionFailed {
            reason: format!("keeper frame length {len} exceeds maximum {MAX_FRAME_BYTES} bytes"),
        });
    }
    if kind == Some(FrameKind::Auth) && len > MAX_AUTH_FRAME_BYTES {
        return Err(Error::ExecutionFailed {
            reason: format!(
                "keeper auth frame length {len} exceeds maximum {MAX_AUTH_FRAME_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

/// Encode a single framed message (`u32` BE length + `FrameKind` + `payload`).
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] if `payload` exceeds [`MAX_FRAME_BYTES`]
/// or [`MAX_AUTH_FRAME_BYTES`] for [`FrameKind::Auth`].
pub fn encode_frame(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>> {
    validate_frame_len(Some(kind), payload.len())?;
    let len_u32 = u32::try_from(payload.len()).map_err(|_| Error::ExecutionFailed {
        reason: "keeper frame payload length exceeds u32".to_owned(),
    })?;
    let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.push(kind.as_byte());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Attempt to decode one frame from the front of `buf` without copying.
///
/// Returns `Ok(None)` when `buf` holds an incomplete frame whose declared
/// bounds are valid. Returns `Err` immediately when the length prefix or
/// frame kind violates protocol bounds.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on an invalid frame kind or oversized
/// payload length.
pub fn decode_frame_from_buf(buf: &[u8]) -> Result<Option<(FrameKind, &[u8], usize)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    validate_frame_len(None, len)?;
    if buf.len() < FRAME_HEADER_BYTES {
        return Ok(None);
    }
    let kind = FrameKind::from_byte(buf[4])?;
    validate_frame_len(Some(kind), len)?;
    let total = FRAME_HEADER_BYTES + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((kind, &buf[FRAME_HEADER_BYTES..total], total)))
}

/// Write a single framed message to `writer` and flush.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] if bounds validation or I/O fails.
pub fn write_frame<W: Write>(writer: &mut W, kind: FrameKind, payload: &[u8]) -> Result<()> {
    let encoded = encode_frame(kind, payload)?;
    writer
        .write_all(&encoded)
        .and_then(|()| writer.flush())
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed writing keeper frame: {e}"),
        })
}

/// Read one complete frame from `reader`, validating header bounds before
/// allocating payload storage.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on I/O error, EOF, unknown kind, or
/// oversized frame length.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<(FrameKind, Vec<u8>)> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed reading keeper frame header: {e}"),
        })?;
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let kind = FrameKind::from_byte(header[4])?;
    validate_frame_len(Some(kind), len)?;
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed reading keeper frame payload: {e}"),
        })?;
    Ok((kind, payload))
}

/// Encode a [`KeeperControl`] message into its wire [`FrameKind`] and payload bytes.
///
/// `TerminalDown` and `TerminalUp` are encoded as raw binary [`FrameKind::Data`]
/// frames (`0x01 || seq_be || data` and `0x02 || seq_be || control_epoch_be || data`);
/// all other variants are JSON-encoded as [`FrameKind::Control`].
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on serialization or frame bounds failure.
pub fn encode_control_frame(msg: &KeeperControl) -> Result<(FrameKind, Vec<u8>)> {
    match msg {
        KeeperControl::TerminalDown { seq, data } => {
            let mut payload = Vec::with_capacity(1 + 8 + data.len());
            payload.push(DATA_TAG_TERMINAL_DOWN);
            payload.extend_from_slice(&seq.to_be_bytes());
            payload.extend_from_slice(data);
            validate_frame_len(Some(FrameKind::Data), payload.len())?;
            Ok((FrameKind::Data, payload))
        }
        KeeperControl::TerminalUp {
            seq,
            control_epoch,
            data,
        } => {
            let mut payload = Vec::with_capacity(1 + 8 + 8 + data.len());
            payload.push(DATA_TAG_TERMINAL_UP);
            payload.extend_from_slice(&seq.to_be_bytes());
            payload.extend_from_slice(&control_epoch.to_be_bytes());
            payload.extend_from_slice(data);
            validate_frame_len(Some(FrameKind::Data), payload.len())?;
            Ok((FrameKind::Data, payload))
        }
        other => {
            let json = serde_json::to_vec(other).map_err(|e| Error::ExecutionFailed {
                reason: format!("failed serializing keeper control frame: {e}"),
            })?;
            validate_frame_len(Some(FrameKind::Control), json.len())?;
            Ok((FrameKind::Control, json))
        }
    }
}

/// Decode a [`KeeperControl`] message from its wire [`FrameKind`] and payload bytes.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on unexpected frame kind, unknown data
/// tag, truncated binary header, or JSON deserialization failure.
pub fn decode_control_frame(kind: FrameKind, payload: &[u8]) -> Result<KeeperControl> {
    match kind {
        FrameKind::Control => serde_json::from_slice(payload).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed parsing keeper control frame: {e}"),
        }),
        FrameKind::Data => {
            let (&tag, rest) = payload
                .split_first()
                .ok_or_else(|| Error::ExecutionFailed {
                    reason: "empty keeper data frame".to_owned(),
                })?;
            match tag {
                DATA_TAG_TERMINAL_DOWN => {
                    if rest.len() < 8 {
                        return Err(Error::ExecutionFailed {
                            reason: format!(
                                "truncated TerminalDown data frame: {} bytes",
                                payload.len()
                            ),
                        });
                    }
                    let seq = u64::from_be_bytes([
                        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                    ]);
                    let data = rest[8..].to_vec();
                    Ok(KeeperControl::TerminalDown { seq, data })
                }
                DATA_TAG_TERMINAL_UP => {
                    if rest.len() < 16 {
                        return Err(Error::ExecutionFailed {
                            reason: format!(
                                "truncated TerminalUp data frame: {} bytes",
                                payload.len()
                            ),
                        });
                    }
                    let seq = u64::from_be_bytes([
                        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                    ]);
                    let control_epoch = u64::from_be_bytes([
                        rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14],
                        rest[15],
                    ]);
                    let data = rest[16..].to_vec();
                    Ok(KeeperControl::TerminalUp {
                        seq,
                        control_epoch,
                        data,
                    })
                }
                other => Err(Error::ExecutionFailed {
                    reason: format!("unknown keeper data frame tag 0x{other:02x}"),
                }),
            }
        }
        FrameKind::Auth => Err(Error::ExecutionFailed {
            reason: "unexpected keeper auth frame where control frame expected".to_owned(),
        }),
    }
}

/// Serialize and write a [`KeeperControl`] frame to `writer`.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on serialization, bounds, or I/O failure.
pub fn write_control_frame<W: Write>(writer: &mut W, msg: &KeeperControl) -> Result<()> {
    let (kind, payload) = encode_control_frame(msg)?;
    write_frame(writer, kind, &payload)
}

/// Read and deserialize a [`KeeperControl`] frame from `reader`.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] if reading fails, the frame kind is
/// invalid, or payload decoding fails.
pub fn read_control_frame<R: Read>(reader: &mut R) -> Result<KeeperControl> {
    let (kind, payload) = read_frame(reader)?;
    decode_control_frame(kind, &payload)
}

/// First authentication frame sent by the connecting runtime to the keeper
/// (RFC 0009 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFrame1 {
    /// Fresh 32-byte server nonce.
    pub server_nonce: [u8; 32],
    /// `HMAC-SHA256(key, "axp-keeper runtime" || challenge || server_nonce)`.
    pub proof: [u8; 32],
}

/// Second authentication frame returned by the keeper to the runtime
/// (RFC 0009 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFrame2 {
    /// Fresh 32-byte keeper nonce.
    pub keeper_nonce: [u8; 32],
    /// `HMAC-SHA256(key, "axp-keeper keeper" || server_nonce || keeper_nonce)`.
    pub proof: [u8; 32],
    /// Minimum keeper protocol version supported by the keeper.
    pub proto_min: u16,
    /// Maximum keeper protocol version supported by the keeper.
    pub proto_max: u16,
}

/// Compute `AuthFrame1.proof = HMAC(key, "axp-keeper runtime" || challenge || server_nonce)`.
#[must_use]
pub fn compute_auth1_proof(
    key: &[u8; 32],
    challenge: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_sha256(key, &[AUTH1_DOMAIN, challenge, server_nonce])
}

/// Constant-time verification of `AuthFrame1.proof`.
#[must_use]
pub fn verify_auth1_proof(key: &[u8; 32], challenge: &[u8; 32], frame: &AuthFrame1) -> bool {
    let expected = compute_auth1_proof(key, challenge, &frame.server_nonce);
    verify_hmac(&expected, &frame.proof)
}

/// Compute `AuthFrame2.proof = HMAC(key, "axp-keeper keeper" || server_nonce || keeper_nonce)`.
#[must_use]
pub fn compute_auth2_proof(
    key: &[u8; 32],
    server_nonce: &[u8; 32],
    keeper_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_sha256(key, &[AUTH2_DOMAIN, server_nonce, keeper_nonce])
}

/// Constant-time verification of `AuthFrame2.proof`.
#[must_use]
pub fn verify_auth2_proof(key: &[u8; 32], server_nonce: &[u8; 32], frame: &AuthFrame2) -> bool {
    let expected = compute_auth2_proof(key, server_nonce, &frame.keeper_nonce);
    verify_hmac(&expected, &frame.proof)
}

/// Pick the highest keeper protocol version supported by both this server and
/// the peer (`[peer_min, peer_max]`) (RFC 0009 §6).
#[must_use]
pub fn negotiate_protocol_version(peer_min: u16, peer_max: u16) -> Option<u16> {
    if peer_min > peer_max {
        return None;
    }
    let lo = KEEPER_PROTO_MIN.max(peer_min);
    let hi = KEEPER_PROTO_MAX.min(peer_max);
    (lo <= hi).then_some(hi)
}

/// Kind of process tree supervised by a keeper (RFC 0009 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeeperKind {
    /// Command or subprocess capability job.
    Job,
    /// Terminal channel.
    Terminal,
}

/// Process launch and policy specification sent once over the inherited first
/// control link (RFC 0009 §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeeperSpawnSpec {
    /// Executable and argument vector (`argv[0]` is program).
    pub argv: Vec<String>,
    /// Environment variables for the spawned tree.
    pub env: Vec<(String, String)>,
    /// Working directory for the spawned tree.
    pub cwd: PathBuf,
    /// Resolved sandbox policy enforced by the keeper.
    pub policy: axp_sandbox::SandboxPolicy,
    /// Whether to allocate a PTY / ConPTY.
    pub tty: bool,
    /// Initial terminal columns when `tty` is `true`.
    pub cols: u16,
    /// Initial terminal rows when `tty` is `true`.
    pub rows: u16,
    /// Job replay log path (jobs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
    /// Job log byte cap (jobs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_cap_bytes: Option<usize>,
    /// Unix spawn log path (`<state_dir>/spawn/<owner>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_log_path: Option<PathBuf>,
    /// Retained downstream terminal byte cap (terminals only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_retention_bytes: Option<usize>,
    /// Maximum queued upstream terminal input bytes (terminals only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_window_bytes: Option<usize>,
    /// Maximum terminal frame payload bytes (terminals only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_max_frame_bytes: Option<usize>,
    /// Whether the keeper maintains a terminal screen snapshot model.
    #[serde(default)]
    pub terminal_snapshot: bool,
    /// Monotonic reattach window in milliseconds after server disconnect.
    pub reattach_window_ms: u64,
    /// Remaining monotonic job timeout in milliseconds (jobs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_timeout_ms: Option<u64>,
    /// Absolute session expiry in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires_at_ms: Option<u64>,
    /// Session idle deadline (`last_activity + idle_timeout + 30s`) in Unix ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_idle_deadline_ms: Option<u64>,
    /// Whether the tree uses an egress proxy listener held by the keeper.
    #[serde(default)]
    pub egress_proxy: bool,
    /// Proxy credential assigned to the tree, held by the keeper (RFC 0009 §10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_credential: Option<String>,
    /// Windows AppContainer identity for `ProcessToken` spawns (RFC 0009 §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_app_container: Option<axp_sandbox::WindowsAppContainerSpec>,
    /// The tree runs in an `oci` environment (RFC 0009 §11). The keeper spawns
    /// nothing. It receives the tree's stream descriptors right after `Spawn`
    /// and its exit through [`KeeperControl::TreeExited`].
    #[serde(default)]
    pub env_tree: bool,
}

impl KeeperSpawnSpec {
    /// The spec of a job tree that runs in an environment (RFC 0009 §11). Its
    /// agent started it and enforces its job and session deadlines, so the
    /// keeper gets neither a command nor those deadlines.
    #[cfg(unix)]
    pub(crate) fn for_env_job(
        log_path: PathBuf,
        log_cap_bytes: usize,
        reattach_window: std::time::Duration,
        egress_credential: Option<String>,
    ) -> Self {
        Self {
            argv: Vec::new(),
            env: Vec::new(),
            cwd: PathBuf::new(),
            // Never applied: the environment is the sandbox.
            policy: axp_sandbox::SandboxPolicy::dev_none(),
            tty: false,
            cols: 0,
            rows: 0,
            log_path: Some(log_path),
            log_cap_bytes: Some(log_cap_bytes),
            spawn_log_path: None,
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: u64::try_from(reattach_window.as_millis()).unwrap_or(u64::MAX),
            job_timeout_ms: None,
            session_expires_at_ms: None,
            session_idle_deadline_ms: None,
            egress_proxy: false,
            egress_credential,
            windows_app_container: None,
            env_tree: true,
        }
    }

    /// The spec of a terminal tree that runs in an environment, with the same
    /// split of duties as [`Self::for_env_job`].
    #[cfg(unix)]
    pub(crate) fn for_env_terminal(
        (cols, rows): (u16, u16),
        limits: &crate::channel::ChannelLimitsPolicy,
        terminal_snapshot: bool,
        reattach_window: std::time::Duration,
        egress_credential: Option<String>,
    ) -> Self {
        let bytes = |n: u64| Some(usize::try_from(n).unwrap_or(usize::MAX));
        Self {
            tty: true,
            cols,
            rows,
            log_path: None,
            log_cap_bytes: None,
            terminal_retention_bytes: bytes(limits.replay_bytes),
            terminal_window_bytes: bytes(limits.window_bytes),
            terminal_max_frame_bytes: bytes(limits.max_frame_bytes),
            terminal_snapshot,
            ..Self::for_env_job(PathBuf::new(), 0, reattach_window, egress_credential)
        }
    }

    /// Return whether this spawn spec supervises a terminal or a job.
    #[must_use]
    pub const fn kind(&self) -> KeeperKind {
        if self.tty || (self.log_path.is_none() && self.terminal_retention_bytes.is_some()) {
            KeeperKind::Terminal
        } else {
            KeeperKind::Job
        }
    }
}

/// The point where a hand-over of control cut the terminal input
/// (RFC 0004 §4). Input of an older epoch is discarded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFence {
    /// Oldest control epoch whose input still applies.
    pub epoch: u64,
    /// First `seq` of that epoch. The numbers below it are used up, also
    /// those the keeper never received.
    pub first_seq: u64,
}

/// Input a terminal keeper holds and has not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedInput {
    /// Highest queued `seq`.
    pub last_seq: u64,
    /// Unwritten bytes.
    pub bytes: u64,
}

/// Control messages exchanged over `FrameKind::Control` on the keeper link
/// (RFC 0009 §§5–13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeeperControl {
    /// Initial keeper announcement carrying version bounds, owner id, and kind.
    Hello {
        /// Minimum keeper protocol version supported.
        proto_min: u16,
        /// Maximum keeper protocol version supported.
        proto_max: u16,
        /// Owner id (`j_N` or `c_N`).
        owner: String,
        /// Supervised tree kind.
        kind: KeeperKind,
    },
    /// Server-to-keeper spawn request (accepted only on the inherited first link).
    Spawn {
        /// Launch and policy specification.
        spec: Box<KeeperSpawnSpec>,
    },
    /// Keeper-to-server spawn confirmation.
    Spawned {
        /// Spawned child process id.
        pid: u32,
        /// Process group id on Unix, if applicable.
        pgid: Option<u32>,
        /// Assigned egress loopback port, if applicable.
        egress_port: Option<u16>,
    },
    /// Keeper-to-server spawn failure mapped back to runtime errors.
    SpawnFailed {
        /// Error message.
        error: String,
        /// Optional machine-readable cause.
        cause: Option<String>,
        /// Optional offending path.
        path: Option<String>,
    },
    /// Updated session wall-clock deadlines pushed from server to keeper.
    Deadlines {
        /// Updated session expiry in Unix milliseconds.
        session_expires_at_ms: Option<u64>,
        /// Updated session idle deadline in Unix milliseconds.
        session_idle_deadline_ms: Option<u64>,
    },
    /// Coalesced notification that job log output advanced.
    Appended {
        /// Highest sequence number written to the job log.
        seq: u64,
        /// Current byte length of the job log file.
        log_len: u64,
    },
    /// Server-to-keeper teardown request.
    Kill {
        /// Recorded stop reason.
        reason: KeeperExitReason,
    },
    /// Server-to-keeper clean shutdown detach notification.
    Detach,
    /// Server-to-keeper exit of an environment tree, as its agent reported it
    /// (RFC 0009 §11).
    TreeExited {
        /// Exit classification.
        reason: KeeperExitReason,
        /// Exit status code, if exited normally.
        exit_code: Option<i32>,
        /// Terminating signal, if signaled.
        signal: Option<i32>,
    },
    /// Keeper-to-server terminal exit notification before the keeper exits.
    Exited {
        /// Exit classification.
        reason: KeeperExitReason,
        /// Exit status code, if exited normally.
        exit_code: Option<i32>,
        /// Terminating signal, if signaled on Unix.
        signal: Option<i32>,
    },
    /// Upstream terminal bytes forwarded from server to keeper.
    TerminalUp {
        /// Upstream input sequence number.
        seq: u64,
        /// Control epoch authorizing this input frame.
        control_epoch: u64,
        /// Raw input bytes (encoded as binary `FrameKind::Data` on the wire).
        data: Vec<u8>,
    },
    /// Keeper rejection of an upstream terminal frame (stale epoch, out of order,
    /// or full window).
    TerminalUpRejected {
        /// Rejected upstream input sequence number.
        seq: u64,
        /// Keeper's next expected upstream sequence number.
        up_next_seq: u64,
        /// Human/machine-readable rejection reason.
        reason: String,
    },
    /// Coalesced keeper acknowledgment that upstream frames up to `ack_seq`
    /// were written completely to the terminal.
    TerminalWritten {
        /// Highest written upstream sequence number.
        ack_seq: u64,
    },
    /// Server request to replay retained downstream terminal frames from `from_seq`.
    TerminalFetch {
        /// First downstream sequence number requested.
        from_seq: u64,
    },
    /// Downstream terminal frame emitted by the keeper.
    TerminalDown {
        /// Downstream sequence number.
        seq: u64,
        /// Raw output/control bytes (encoded as binary `FrameKind::Data` on the wire).
        data: Vec<u8>,
    },
    /// Server confirmation of received downstream terminal frames up to `seq`.
    TerminalDownAck {
        /// Highest confirmed downstream sequence number.
        seq: u64,
    },
    /// Terminal window resize request. It uses a number of the same sequence
    /// as `TerminalUp`.
    TerminalResize {
        /// Upstream input sequence number.
        seq: u64,
        /// Control epoch authorizing this request.
        control_epoch: u64,
        /// New column count.
        cols: u16,
        /// New row count.
        rows: u16,
    },
    /// Terminal signal request (e.g. `"SIGINT"`, `"SIGHUP"`).
    TerminalSignal {
        /// Upstream input sequence number, shared with `TerminalUp`.
        seq: u64,
        /// Control epoch authorizing this request.
        control_epoch: u64,
        /// Signal name.
        signal: String,
    },
    /// Request the keeper's current terminal screen model JSON.
    TerminalScreenReq,
    /// Keeper's serialized terminal screen snapshot.
    TerminalScreenResp {
        /// Serialized screen state JSON.
        screen_json: String,
    },
    /// Atomic lease table and optional control-epoch fence commit (RFC 0009 §9).
    LeaseCommit {
        /// Opaque serialized lease table owned by the server.
        table_json: String,
        /// New control epoch when holder changes.
        new_control_epoch: Option<u64>,
        /// Which input stays valid. Absent from a runtime before 0.10.1: the
        /// new epoch then discards all queued input.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<InputFence>,
    },
    /// Keeper confirmation of committed lease table and fence.
    LeaseCommitted {
        /// Active control epoch stored in the keeper.
        control_epoch: u64,
        /// Fence boundary `epoch_end_seq` for the prior epoch, if any.
        epoch_end_seq: Option<u64>,
    },
    /// Query current keeper status after reconnect.
    StatusReq,
    /// Keeper status response after reconnect.
    StatusResp {
        /// Whether the supervised process tree is still running.
        running: bool,
        /// Current downstream/log sequence number.
        seq: u64,
        /// Next expected upstream sequence number.
        up_next_seq: u64,
        /// Highest upstream sequence number written to the terminal. Only the
        /// keeper knows it after a server restart.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_written_seq: Option<u64>,
        /// Input the keeper holds and has not written, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_queued: Option<QueuedInput>,
        /// Active control epoch.
        control_epoch: u64,
        /// Stored lease table JSON, if any.
        lease_table_json: Option<String>,
        /// Stored egress credential, if any.
        egress_credential: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use axp_sandbox::{EnforcementTier, SandboxPolicy};

    use super::*;

    #[test]
    fn framing_rejects_oversized_and_unknown_kinds() {
        let ok_payload = vec![0xAB; 128];
        let encoded = encode_frame(FrameKind::Data, &ok_payload).expect("encode");
        let (kind, decoded, consumed) = decode_frame_from_buf(&encoded)
            .expect("decode")
            .expect("complete");
        assert_eq!(kind, FrameKind::Data);
        assert_eq!(decoded, ok_payload.as_slice());
        assert_eq!(consumed, encoded.len());

        // > 1 MiB rejected on both encode and header decode.
        let too_big = vec![0u8; MAX_FRAME_BYTES + 1];
        assert!(encode_frame(FrameKind::Data, &too_big).is_err());

        let mut bad_hdr = Vec::new();
        bad_hdr.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes());
        bad_hdr.push(FrameKind::Data.as_byte());
        assert!(decode_frame_from_buf(&bad_hdr).is_err());

        // > 4 KiB auth rejected on both encode and header decode.
        let auth_too_big = vec![0u8; MAX_AUTH_FRAME_BYTES + 1];
        assert!(encode_frame(FrameKind::Auth, &auth_too_big).is_err());

        let mut bad_auth_hdr = Vec::new();
        bad_auth_hdr.extend_from_slice(&((MAX_AUTH_FRAME_BYTES as u32) + 1).to_be_bytes());
        bad_auth_hdr.push(FrameKind::Auth.as_byte());
        assert!(decode_frame_from_buf(&bad_auth_hdr).is_err());

        // Unknown frame kind rejected.
        let mut unknown_hdr = Vec::new();
        unknown_hdr.extend_from_slice(&4u32.to_be_bytes());
        unknown_hdr.push(99);
        assert!(decode_frame_from_buf(&unknown_hdr).is_err());

        // Partial frame returns None.
        assert!(
            decode_frame_from_buf(&encoded[..encoded.len() - 1])
                .expect("partial ok")
                .is_none()
        );
    }

    #[test]
    fn write_and_read_frame_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FrameKind::Control, b"{}").expect("write");
        let mut cursor = Cursor::new(buf);
        let (kind, payload) = read_frame(&mut cursor).expect("read");
        assert_eq!(kind, FrameKind::Control);
        assert_eq!(payload, b"{}");
    }

    #[test]
    fn auth_proofs_and_protocol_negotiation() {
        let key = [0x11u8; 32];
        let challenge = [0x22u8; 32];
        let server_nonce = [0x33u8; 32];
        let keeper_nonce = [0x44u8; 32];

        let frame1 = AuthFrame1 {
            server_nonce,
            proof: compute_auth1_proof(&key, &challenge, &server_nonce),
        };
        assert!(verify_auth1_proof(&key, &challenge, &frame1));
        let mut wrong_challenge = challenge;
        wrong_challenge[0] ^= 1;
        assert!(!verify_auth1_proof(&key, &wrong_challenge, &frame1));

        let frame2 = AuthFrame2 {
            keeper_nonce,
            proof: compute_auth2_proof(&key, &server_nonce, &keeper_nonce),
            proto_min: KEEPER_PROTO_MIN,
            proto_max: KEEPER_PROTO_MAX,
        };
        assert!(verify_auth2_proof(&key, &server_nonce, &frame2));
        let mut wrong_nonce = server_nonce;
        wrong_nonce[0] ^= 1;
        assert!(!verify_auth2_proof(&key, &wrong_nonce, &frame2));

        assert_eq!(negotiate_protocol_version(1, 1), Some(1));
        assert_eq!(negotiate_protocol_version(1, 3), Some(1));
        assert_eq!(negotiate_protocol_version(2, 3), None);
        assert_eq!(negotiate_protocol_version(2, 1), None);
    }

    #[test]
    fn keeper_control_serde_round_trips() {
        let spec = KeeperSpawnSpec {
            argv: vec!["sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()],
            env: vec![("PATH".to_owned(), "/usr/bin".to_owned())],
            cwd: PathBuf::from("/tmp"),
            policy: SandboxPolicy::from_parts(
                EnforcementTier::DevNone,
                vec![PathBuf::from("/tmp")],
                vec![PathBuf::from("/tmp")],
                true,
                false,
            ),
            tty: false,
            cols: 80,
            rows: 24,
            log_path: Some(PathBuf::from("/var/lib/axp/jobs/j_1.log")),
            log_cap_bytes: Some(1024 * 1024),
            spawn_log_path: Some(PathBuf::from("/var/lib/axp/spawn/j_1")),
            terminal_retention_bytes: None,
            terminal_window_bytes: None,
            terminal_max_frame_bytes: None,
            terminal_snapshot: false,
            reattach_window_ms: 600_000,
            job_timeout_ms: Some(30_000),
            session_expires_at_ms: Some(1_700_000_000_000),
            session_idle_deadline_ms: Some(1_700_000_030_000),
            egress_proxy: false,
            egress_credential: None,
            windows_app_container: None,
            env_tree: false,
        };

        let messages = vec![
            KeeperControl::Hello {
                proto_min: 1,
                proto_max: 1,
                owner: "j_1".to_owned(),
                kind: KeeperKind::Job,
            },
            KeeperControl::Spawn {
                spec: Box::new(spec),
            },
            KeeperControl::Spawned {
                pid: 1234,
                pgid: Some(1234),
                egress_port: Some(3128),
            },
            KeeperControl::SpawnFailed {
                error: "grant_unenforced".to_owned(),
                cause: Some("reserved_path".to_owned()),
                path: Some("/var/lib/axp".to_owned()),
            },
            KeeperControl::Deadlines {
                session_expires_at_ms: Some(1_700_000_000_000),
                session_idle_deadline_ms: None,
            },
            KeeperControl::Appended {
                seq: 42,
                log_len: 4096,
            },
            KeeperControl::Kill {
                reason: KeeperExitReason::Killed,
            },
            KeeperControl::Detach,
            KeeperControl::Exited {
                reason: KeeperExitReason::Exited,
                exit_code: Some(0),
                signal: None,
            },
            KeeperControl::TerminalUp {
                seq: 1,
                control_epoch: 2,
                data: b"hi".to_vec(),
            },
            KeeperControl::TerminalUpRejected {
                seq: 2,
                up_next_seq: 1,
                reason: "out_of_order".to_owned(),
            },
            KeeperControl::TerminalWritten { ack_seq: 1 },
            KeeperControl::TerminalFetch { from_seq: 1 },
            KeeperControl::TerminalDown {
                seq: 1,
                data: b"hi".to_vec(),
            },
            KeeperControl::TerminalDownAck { seq: 1 },
            KeeperControl::TerminalResize {
                seq: 4,
                control_epoch: 1,
                cols: 120,
                rows: 40,
            },
            KeeperControl::TerminalSignal {
                seq: 5,
                control_epoch: 1,
                signal: "SIGINT".to_owned(),
            },
            KeeperControl::TerminalScreenReq,
            KeeperControl::TerminalScreenResp {
                screen_json: "{}".to_owned(),
            },
            KeeperControl::LeaseCommit {
                table_json: "{}".to_owned(),
                new_control_epoch: Some(3),
                input: Some(InputFence {
                    epoch: 3,
                    first_seq: 12,
                }),
            },
            KeeperControl::LeaseCommitted {
                control_epoch: 3,
                epoch_end_seq: Some(10),
            },
            KeeperControl::StatusReq,
            KeeperControl::StatusResp {
                running: true,
                seq: 10,
                up_next_seq: 5,
                last_written_seq: Some(2),
                up_queued: Some(QueuedInput {
                    last_seq: 4,
                    bytes: 9,
                }),
                control_epoch: 3,
                lease_table_json: Some("{}".to_owned()),
                egress_credential: Some("cred".to_owned()),
            },
        ];

        for msg in messages {
            let mut wire = Vec::new();
            write_control_frame(&mut wire, &msg).expect("write control");
            let mut cursor = Cursor::new(wire);
            let back = read_control_frame(&mut cursor).expect("read control");
            assert_eq!(back, msg);
        }
        assert_eq!(
            KeeperControl::TerminalDownAck { seq: 7 },
            KeeperControl::TerminalDownAck { seq: 7 }
        );
    }

    #[test]
    fn terminal_frames_use_raw_binary_data_encoding_without_base64_bloat() {
        let raw = vec![0x00, 0xFF, 0x1B, b'[', b'3', b'1', b'm', 0x80];
        let down = KeeperControl::TerminalDown {
            seq: 0x0102_0304_0506_0708,
            data: raw.clone(),
        };
        let (kind, payload) = encode_control_frame(&down).expect("encode down");
        assert_eq!(kind, FrameKind::Data);
        assert_eq!(payload.len(), 1 + 8 + raw.len());
        assert_eq!(payload[0], DATA_TAG_TERMINAL_DOWN);
        assert_eq!(&payload[1..9], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&payload[9..], raw.as_slice());
        assert_eq!(
            decode_control_frame(kind, &payload).expect("decode down"),
            down
        );

        let up = KeeperControl::TerminalUp {
            seq: 42,
            control_epoch: 9,
            data: raw.clone(),
        };
        let (kind, payload) = encode_control_frame(&up).expect("encode up");
        assert_eq!(kind, FrameKind::Data);
        assert_eq!(payload.len(), 1 + 8 + 8 + raw.len());
        assert_eq!(payload[0], DATA_TAG_TERMINAL_UP);
        assert_eq!(&payload[1..9], &42u64.to_be_bytes());
        assert_eq!(&payload[9..17], &9u64.to_be_bytes());
        assert_eq!(&payload[17..], raw.as_slice());
        assert_eq!(decode_control_frame(kind, &payload).expect("decode up"), up);

        // Reject unknown tags and truncated payloads.
        assert!(decode_control_frame(FrameKind::Data, &[]).is_err());
        assert!(decode_control_frame(FrameKind::Data, &[0x99, 1, 2, 3]).is_err());
        assert!(decode_control_frame(FrameKind::Data, &[DATA_TAG_TERMINAL_DOWN, 1, 2]).is_err());
        assert!(decode_control_frame(FrameKind::Data, &[DATA_TAG_TERMINAL_UP, 1, 2, 3]).is_err());
    }
}
