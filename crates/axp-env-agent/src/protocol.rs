//! Cross-platform control protocol types, framing, and HMAC-SHA256 authentication
//! for `axp-env-agent` (RFC 0006 §8.2).

use std::fmt;
use std::io::{self, Read, Write};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Current control protocol version sent in [`AgentHello`].
pub const CONTROL_PROTOCOL_VERSION: u32 = 2;

/// Minimum control protocol version accepted by the runtime during handshake.
pub const MIN_CONTROL_PROTOCOL_VERSION: u32 = 1;

fn is_false(v: &bool) -> bool {
    !*v
}

/// Maximum length-prefixed control frame payload size (1 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Heartbeat interval in seconds sent by the PID-1 agent while authenticated.
pub const HEARTBEAT_INTERVAL_SECS: u64 = 10;

/// Maximum length-prefixed frame payload size before authentication (4 KiB).
pub const MAX_UNAUTH_FRAME_BYTES: usize = 4 * 1024;

/// Hypervisor vsock port for the VM control channel.
pub const VSOCK_CONTROL_PORT: u32 = 0x41585001;

/// Hypervisor vsock port for the VM egress proxy relay.
pub const VSOCK_EGRESS_PORT: u32 = 0x41585002;

/// Hypervisor vsock port for VM tree stdio/PTY stream connections.
pub const VSOCK_STREAM_PORT: u32 = 0x41585003;

/// Base Hyper-V socket port for HCS Plan 9 shares (`0x41586000 + n`).
pub const HCS_PLAN9_PORT_BASE: u32 = 0x41586000;

/// HMAC domain separator for VM tree stream authentication frames.
pub const STREAM_MAC_DOMAIN: &[u8] = b"axp-env stream";

/// Seconds without an authenticated control connection before a VM agent powers off.
pub const VM_LOST_RUNTIME_POWEROFF_SECS: u64 = 60;

/// Compiled crate version reported by the agent in [`AgentHello`].
pub const AGENT_BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");

const AGENT_MAC_DOMAIN: &[u8] = b"axp-env agent";
const RUNTIME_MAC_DOMAIN: &[u8] = b"axp-env runtime";

type HmacSha256 = Hmac<Sha256>;

/// Errors produced by control protocol encoding, decoding, or framing.
#[derive(Debug)]
pub enum ProtocolError {
    /// Frame payload exceeded [`MAX_CONTROL_FRAME_BYTES`].
    FrameTooLarge { len: usize, max: usize },
    /// Malformed hex string or unexpected byte length.
    InvalidHex(String),
    /// Malformed base64 string.
    InvalidBase64(String),
    /// JSON serialization or deserialization failure.
    Json(serde_json::Error),
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "control frame length {len} exceeds maximum {max}")
            }
            Self::InvalidHex(msg) => write!(f, "invalid hex encoding: {msg}"),
            Self::InvalidBase64(msg) => write!(f, "invalid base64 encoding: {msg}"),
            Self::Json(err) => write!(f, "protocol JSON error: {err}"),
            Self::Io(err) => write!(f, "protocol I/O error: {err}"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<io::Error> for ProtocolError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// First frame sent by the agent after connecting to `/axp/control.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHello {
    pub version: u32,
    pub environment_id: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
}

/// Authentication frame sent by the runtime during the control handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuntimeAuthMessage {
    /// First-connection key provisioning (sent once over initial PID-1 connection).
    ProvisionKey { key_hex: String },
    /// Challenge for subsequent connections carrying a 32-byte random runtime nonce.
    AuthChallenge { nonce_r_hex: String },
    /// Mutual-auth confirmation carrying the runtime HMAC-SHA256 tag.
    AuthOk {
        mac_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        utc_millis: Option<u64>,
    },
}

/// Agent response to [`RuntimeAuthMessage::AuthChallenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthResponse {
    pub nonce_a_hex: String,
    pub mac_hex: String,
}

/// Specification of a mounted host share to inspect during validation or mount checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCheckSpec {
    pub container_path: String,
    pub writable: bool,
    pub expected_identity: Option<String>,
}

/// Observed properties of a single share mount inside the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedShare {
    pub container_path: String,
    pub exists: bool,
    pub dev: Option<u64>,
    pub ino: Option<u64>,
    pub identity_token: Option<String>,
    pub read_only: bool,
    pub nodev: bool,
    pub nosuid: bool,
    pub unexpected_submounts: Vec<String>,
    pub mount_found: bool,
}

/// Result of instance validation checks 1–10 run inside the environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub pid1_ok: bool,
    pub pid_ns_inode: Option<String>,
    pub shares: Vec<ObservedShare>,
    pub lo_only: bool,
    pub connect_errno: Option<i32>,
    pub marker_absent: bool,
    pub tree_caps_zero: bool,
    pub tree_no_new_privs: bool,
    pub tree_pid_ns_isolated: bool,
    pub tree_proc_masked: bool,
    pub tree_seccomp_enforced: bool,
    pub tree_unix_socket_blocked: bool,
    pub tree_daemon_killed: bool,
    pub tree_fds_clean: bool,
    pub landlock_active: bool,
    pub failed_check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_modules_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_is_pid1: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_dev_entries: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sys_empty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_proc_cmdline_empty: Option<bool>,
}

/// Portable process signal delivered by the per-tree init to the tree's process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSignal {
    Interrupt,
    Terminate,
    Hangup,
    Quit,
    Kill,
}

/// Control request sent by the runtime to the agent, tagged by `op` and carrying `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRequest {
    pub id: u64,
    #[serde(flatten)]
    pub op: AgentRequestOp,
}

/// Operation payload for [`AgentRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequestOp {
    Validate {
        shares: Vec<ShareCheckSpec>,
        marker_path: String,
        share_socket_path: Option<String>,
        has_network: bool,
        uid: u32,
        gid: u32,
    },
    CheckMounts {
        shares: Vec<ShareCheckSpec>,
    },
    ProbeRoDisk {
        device: String,
    },
    Spawn {
        tree_id: String,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        tty: bool,
        terminal_size: Option<(u16, u16)>,
        stdin: bool,
        uid: u32,
        gid: u32,
        has_shares: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        reattach: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_expires_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_idle_deadline_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_timeout_ms: Option<u64>,
    },
    Deadlines {
        tree_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_expires_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_idle_deadline_ms: Option<u64>,
    },
    Trees,
    AckExit {
        tree_id: String,
    },
    Resize {
        tree_id: String,
        cols: u16,
        rows: u16,
    },
    Signal {
        tree_id: String,
        signal: AgentSignal,
    },
    KillTree {
        tree_id: String,
    },
    KillAllTrees,
    HeartbeatAck {
        utc_millis: u64,
    },
    Shutdown,
}

/// Control message emitted by the agent to the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Response {
        id: u64,
        ok: bool,
        payload: Option<AgentResponsePayload>,
        error_reason: Option<String>,
        error_message: Option<String>,
    },
    Heartbeat {
        ts_millis: u64,
    },
    TreeExited {
        tree_id: String,
        code: Option<i32>,
        signal: Option<String>,
        /// The stop deadline the agent enforced: `interrupted`, `timed_out`
        /// or `session_expired` (RFC 0009 §13). `None` when the tree ended
        /// on its own or by `KillTree`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_reason: Option<String>,
    },
}

/// Response body attached to [`AgentMessage::Response`] when `ok == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentResponsePayload {
    Validation(ValidationReport),
    Mounts {
        shares: Vec<ObservedShare>,
    },
    ProbeRoDisk {
        refused: bool,
        detail: String,
    },
    Spawned {
        tree_id: String,
        init_pid: i32,
        fd_count: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        streams: Vec<StreamNonceSpec>,
    },
    Trees(TreesResponse),
    Ack,
}

/// Status record for a kept reattachable tree returned by [`AgentRequestOp::Trees`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptTreeInfo {
    pub tree_id: String,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_stdout_fd: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_stderr_fd: bool,
}

/// Response payload for [`AgentRequestOp::Trees`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreesResponse {
    pub trees: Vec<KeptTreeInfo>,
}

/// Kind of tree stdio or PTY stream carried over `VSOCK_STREAM_PORT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Stdin,
    Stdout,
    Stderr,
    Pty,
}

impl StreamKind {
    /// Canonical lowercase wire label used in stream MAC computation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdin => "stdin",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Pty => "pty",
        }
    }
}

/// Per-stream nonce returned in [`AgentResponsePayload::Spawned`] in VM mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamNonceSpec {
    pub kind: StreamKind,
    pub nonce_hex: String,
}

/// First frame written by the agent on a new `VSOCK_STREAM_PORT` connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamAuthFrame {
    pub tree_id: String,
    pub kind: StreamKind,
    pub nonce_hex: String,
    pub mac_hex: String,
}

/// Rootfs persistence mode in [`VmBootConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmRootfsMode {
    Writable,
    ReadOnly,
}

/// Guest sysfs locator for root and writable block devices.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmDiskLocator {
    VirtioSerial(String),
    VirtioIndex(usize),
    ScsiLun(u32),
}

/// Transport backing a host share inside a VM guest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmShareTransport {
    VirtioFs {
        tag: String,
    },
    /// HCS Plan 9 share: the guest connects to Hyper-V socket `port` and attaches with
    /// `aname`, the share's `AccessName` in the compute system config. The HCS Plan 9
    /// server refuses an attach without it (`ENOENT`).
    Plan9Vsock {
        port: u32,
        aname: String,
    },
}

/// Share mount specification inside [`VmBootConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmShareMount {
    pub guest_path: String,
    pub read_only: bool,
    pub transport: VmShareTransport,
}

/// Virtual device bus exposed by the hypervisor (`vz` = Virtio, `hcs` = Vmbus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmBusKind {
    Virtio,
    Vmbus,
}

/// Non-secret boot configuration written to `/axp-boot/config` for VM init.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmBootConfig {
    pub environment_id: String,
    pub generation: u64,
    pub rootfs: VmRootfsMode,
    pub pids: u32,
    pub memory_bytes: u64,
    pub root_disk: VmDiskLocator,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_disk: Option<VmDiskLocator>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<VmShareMount>,
    #[serde(default)]
    pub has_egress: bool,
    pub bus: VmBusKind,
}

/// Compute the agent's mutual-authentication HMAC-SHA256 tag:
/// `HMAC(key, "axp-env agent" || environment_id || generation_be || nonce_r || nonce_a)`.
pub fn compute_agent_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    nonce_r: &[u8; 32],
    nonce_a: &[u8; 32],
) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0u8; 32];
    };
    mac.update(AGENT_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(nonce_r);
    mac.update(nonce_a);
    mac.finalize().into_bytes().into()
}

/// Compute the runtime's mutual-authentication HMAC-SHA256 tag:
/// `HMAC(key, "axp-env runtime" || environment_id || generation_be || nonce_a || nonce_r)`.
pub fn compute_runtime_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    nonce_a: &[u8; 32],
    nonce_r: &[u8; 32],
) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0u8; 32];
    };
    mac.update(RUNTIME_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(nonce_a);
    mac.update(nonce_r);
    mac.finalize().into_bytes().into()
}

/// Verify the agent's HMAC-SHA256 tag in constant time via `Mac::verify_slice`.
pub fn verify_agent_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    nonce_r: &[u8; 32],
    nonce_a: &[u8; 32],
    expected_mac: &[u8; 32],
) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(AGENT_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(nonce_r);
    mac.update(nonce_a);
    mac.verify_slice(expected_mac).is_ok()
}

/// Verify the runtime's HMAC-SHA256 tag in constant time via `Mac::verify_slice`.
pub fn verify_runtime_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    nonce_a: &[u8; 32],
    nonce_r: &[u8; 32],
    expected_mac: &[u8; 32],
) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(RUNTIME_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(nonce_a);
    mac.update(nonce_r);
    mac.verify_slice(expected_mac).is_ok()
}

/// Compute the VM stream authentication HMAC-SHA256 tag:
/// `HMAC(key, "axp-env stream" || environment_id || generation_be || tree_id || kind_str || nonce)`.
pub fn compute_stream_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    tree_id: &str,
    kind: StreamKind,
    nonce: &[u8; 16],
) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0u8; 32];
    };
    mac.update(STREAM_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(tree_id.as_bytes());
    mac.update(kind.as_str().as_bytes());
    mac.update(nonce);
    mac.finalize().into_bytes().into()
}

/// Verify the VM stream authentication HMAC-SHA256 tag in constant time via `Mac::verify_slice`.
pub fn verify_stream_mac(
    key: &[u8; 32],
    environment_id: &str,
    generation: u64,
    tree_id: &str,
    kind: StreamKind,
    nonce: &[u8; 16],
    expected_mac: &[u8; 32],
) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(STREAM_MAC_DOMAIN);
    mac.update(environment_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(tree_id.as_bytes());
    mac.update(kind.as_str().as_bytes());
    mac.update(nonce);
    mac.verify_slice(expected_mac).is_ok()
}

/// Encode `bytes` as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a hexadecimal string into raw bytes.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, ProtocolError> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(ProtocolError::InvalidHex(format!(
            "odd hex length {}",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode a 32-character hexadecimal string into a fixed 16-byte array.
pub fn hex_decode_16(hex: &str) -> Result<[u8; 16], ProtocolError> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 16 {
        return Err(ProtocolError::InvalidHex(format!(
            "expected 16 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Decode a 64-character hexadecimal string into a fixed 32-byte array.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], ProtocolError> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 32 {
        return Err(ProtocolError::InvalidHex(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_hex_nibble(b: u8) -> Result<u8, ProtocolError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(ProtocolError::InvalidHex(format!(
            "invalid hex byte 0x{other:02x}"
        ))),
    }
}

/// Encode `bytes` with standard base64 padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode a standard base64 string into raw bytes.
pub fn base64_decode(encoded: &str) -> Result<Vec<u8>, ProtocolError> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|err| ProtocolError::InvalidBase64(err.to_string()))
}

/// Serialize `msg` into raw JSON bytes, enforcing [`MAX_CONTROL_FRAME_BYTES`].
pub fn encode_payload<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: payload.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    Ok(payload)
}

/// Serialize `msg` into a length-prefixed frame (`4-byte BE length || JSON`).
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    let payload = encode_payload(msg)?;
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Deserialize a JSON payload slice into `T`, enforcing [`MAX_CONTROL_FRAME_BYTES`].
pub fn decode_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, ProtocolError> {
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: payload.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    Ok(serde_json::from_slice(payload)?)
}

/// Write a length-prefixed JSON frame to `writer`.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let frame = encode_frame(msg).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writer.write_all(&frame)?;
    writer.flush()
}

/// Read a length-prefixed JSON frame from `reader`, enforcing `max_bytes`.
pub fn read_frame_capped<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame length {len} exceeds {max_bytes}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Decode a control JSON payload, enforcing [`MAX_UNAUTH_FRAME_BYTES`] (4 KiB) before
/// authentication or [`MAX_CONTROL_FRAME_BYTES`] (1 MiB) after authentication.
pub fn decode_control_frame_capped(
    payload: &[u8],
    authenticated: bool,
) -> Result<serde_json::Value, ProtocolError> {
    let max = if authenticated {
        MAX_CONTROL_FRAME_BYTES
    } else {
        MAX_UNAUTH_FRAME_BYTES
    };
    if payload.len() > max {
        return Err(ProtocolError::FrameTooLarge {
            len: payload.len(),
            max,
        });
    }
    Ok(serde_json::from_slice(payload)?)
}

/// Read a length-prefixed JSON frame from `reader`, enforcing [`MAX_CONTROL_FRAME_BYTES`].
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    read_frame_capped(reader, MAX_CONTROL_FRAME_BYTES)
}

#[cfg(target_os = "linux")]
mod linux_scm {
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};

    use super::MAX_CONTROL_FRAME_BYTES;

    /// Kernel `SCM_MAX_FD` cap for a single `sendmsg(2)` ancillary payload.
    const SCM_MAX_FDS: usize = 253;

    /// Send a length-prefixed frame (`4-byte BE length || payload`) and optional
    /// file descriptors via `SCM_RIGHTS` over an `AF_UNIX` socket.
    pub fn send_frame_with_fds(sock_fd: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
        if payload.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "control frame length {} exceeds {}",
                    payload.len(),
                    MAX_CONTROL_FRAME_BYTES
                ),
            ));
        }
        if fds.len() > SCM_MAX_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many fds in SCM_RIGHTS: {}", fds.len()),
            ));
        }

        let len_bytes = (payload.len() as u32).to_be_bytes();
        let total_len = 4 + payload.len();
        let mut sent = 0usize;
        let mut fds_sent = false;

        let cmsg_space = if fds.is_empty() {
            0
        } else {
            // SAFETY: `CMSG_SPACE` computes buffer space for `fds.len()` raw descriptors.
            unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as u32) as usize }
        };
        let cbuf_elems = cmsg_space.div_ceil(std::mem::size_of::<libc::cmsghdr>());
        // SAFETY: `libc::cmsghdr` is POD where zeroed bytes are valid.
        let mut cbuf: Vec<libc::cmsghdr> = vec![unsafe { std::mem::zeroed() }; cbuf_elems];

        while sent < total_len {
            let mut iovs = [
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
            ];
            let iov_count = if sent < 4 {
                iovs[0] = libc::iovec {
                    iov_base: len_bytes[sent..].as_ptr() as *mut libc::c_void,
                    iov_len: 4 - sent,
                };
                if payload.is_empty() {
                    1
                } else {
                    iovs[1] = libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    };
                    2
                }
            } else {
                let off = sent - 4;
                iovs[0] = libc::iovec {
                    iov_base: payload[off..].as_ptr() as *mut libc::c_void,
                    iov_len: payload.len() - off,
                };
                1
            };

            // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = iovs.as_mut_ptr();
            msg.msg_iovlen = iov_count;

            if !fds_sent && !fds.is_empty() {
                msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
                msg.msg_controllen = cmsg_space as _;
                // SAFETY: `msg_control` points to `cbuf`, aligned to `cmsghdr` with `cmsg_space` bytes.
                let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
                if cmsg.is_null() {
                    return Err(io::Error::from(io::ErrorKind::InvalidInput));
                }
                // SAFETY: `cmsg` is valid and `CMSG_DATA` has space for `fds`.
                unsafe {
                    (*cmsg).cmsg_level = libc::SOL_SOCKET;
                    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as _;
                    std::ptr::copy_nonoverlapping(
                        fds.as_ptr().cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        std::mem::size_of_val(fds),
                    );
                }
            }

            // SAFETY: `sock_fd` is an open socket descriptor and `msg` points to valid buffers.
            let n = unsafe { libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            fds_sent = true;
            sent += n as usize;
        }

        Ok(())
    }

    /// Receive a length-prefixed frame (`4-byte BE length || payload`) and up to
    /// `max_fds` file descriptors via `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`.
    ///
    /// Reads exact header bytes first, then exact payload bytes, so consecutive
    /// frames on a `SOCK_STREAM` socket are never over-read.
    pub fn recv_frame_with_fds(
        sock_fd: RawFd,
        max_fds: usize,
    ) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
        let mut received_fds = Vec::new();
        let mut len_buf = [0u8; 4];
        recv_exact_with_fds(sock_fd, &mut len_buf, &mut received_fds, max_fds)?;

        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_CONTROL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("control frame length {len} exceeds {MAX_CONTROL_FRAME_BYTES}"),
            ));
        }

        let mut payload = vec![0u8; len];
        if len > 0 {
            recv_exact_with_fds(sock_fd, &mut payload, &mut received_fds, max_fds)?;
        }

        if received_fds.len() > max_fds {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "received {} fds, exceeding max_fds {max_fds}",
                    received_fds.len()
                ),
            ));
        }

        Ok((payload, received_fds))
    }

    fn recv_exact_with_fds(
        sock_fd: RawFd,
        buf: &mut [u8],
        received_fds: &mut Vec<OwnedFd>,
        max_fds: usize,
    ) -> io::Result<()> {
        let cap_fds = max_fds.saturating_add(1).min(SCM_MAX_FDS);
        // SAFETY: `CMSG_SPACE` computes buffer space for `cap_fds` descriptors.
        let cmsg_space =
            unsafe { libc::CMSG_SPACE((cap_fds * std::mem::size_of::<RawFd>()) as u32) as usize };
        let cbuf_elems = cmsg_space.div_ceil(std::mem::size_of::<libc::cmsghdr>());
        // SAFETY: `libc::cmsghdr` is POD where zeroed bytes are valid.
        let mut cbuf: Vec<libc::cmsghdr> = vec![unsafe { std::mem::zeroed() }; cbuf_elems];

        let mut offset = 0usize;
        while offset < buf.len() {
            let mut iov = libc::iovec {
                iov_base: buf[offset..].as_mut_ptr().cast::<libc::c_void>(),
                iov_len: buf.len() - offset,
            };
            cbuf.fill(unsafe { std::mem::zeroed() });
            // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_space as _;

            // SAFETY: `sock_fd` is open and `msg` points to valid writable buffers.
            let n = unsafe { libc::recvmsg(sock_fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }

            // Collect received fds immediately so they are owned and cannot leak on error.
            // SAFETY: `msg` was populated by `recvmsg` using `cbuf`.
            let mut cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            while !cmsg_ptr.is_null() {
                // SAFETY: `cmsg_ptr` points inside `cbuf` to an aligned `cmsghdr`.
                let cmsg = unsafe { &*cmsg_ptr };
                if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == libc::SCM_RIGHTS {
                    // SAFETY: `CMSG_LEN(0)` computes header size.
                    let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                    let cmsg_len = cmsg.cmsg_len as usize;
                    if cmsg_len >= header_len {
                        let data_len = cmsg_len - header_len;
                        let count = data_len / std::mem::size_of::<RawFd>();
                        // SAFETY: `CMSG_DATA` returns pointer to `count` `RawFd` entries.
                        let data_ptr = unsafe { libc::CMSG_DATA(cmsg_ptr) };
                        for idx in 0..count {
                            let mut raw_fd: RawFd = -1;
                            // SAFETY: `data_ptr.add(...)` is within `cmsg_len` bytes of `cmsg_ptr`.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                                    (&raw mut raw_fd).cast::<u8>(),
                                    std::mem::size_of::<RawFd>(),
                                );
                            }
                            if raw_fd >= 0 {
                                // SAFETY: kernel transferred ownership of `raw_fd` via `SCM_RIGHTS`.
                                received_fds.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
                            }
                        }
                    }
                }
                // SAFETY: `cmsg_ptr` is within `msg_control`.
                cmsg_ptr = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg_ptr) };
            }

            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SCM_RIGHTS control data truncated",
                ));
            }
            if received_fds.len() > max_fds {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "received {} fds, exceeding max_fds {max_fds}",
                        received_fds.len()
                    ),
                ));
            }

            offset += n as usize;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux_scm::{recv_frame_with_fds, send_frame_with_fds};

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn hmac_mutual_auth_round_trip_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let env_id = "env_01abc";
        let generation = 7;
        let nonce_r = [0x11u8; 32];
        let nonce_a = [0x22u8; 32];

        let agent_mac = compute_agent_mac(&key, env_id, generation, &nonce_r, &nonce_a);
        assert!(verify_agent_mac(
            &key, env_id, generation, &nonce_r, &nonce_a, &agent_mac
        ));

        let runtime_mac = compute_runtime_mac(&key, env_id, generation, &nonce_a, &nonce_r);
        assert!(verify_runtime_mac(
            &key,
            env_id,
            generation,
            &nonce_a,
            &nonce_r,
            &runtime_mac
        ));

        // Domain separation: agent MAC must not verify as runtime MAC and vice versa.
        assert!(!verify_runtime_mac(
            &key, env_id, generation, &nonce_a, &nonce_r, &agent_mac
        ));
        assert!(!verify_agent_mac(
            &key,
            env_id,
            generation,
            &nonce_r,
            &nonce_a,
            &runtime_mac
        ));

        // Tamper checks.
        let mut bad_mac = agent_mac;
        bad_mac[0] ^= 0x01;
        assert!(!verify_agent_mac(
            &key, env_id, generation, &nonce_r, &nonce_a, &bad_mac
        ));
        assert!(!verify_agent_mac(
            &key,
            "env_other",
            generation,
            &nonce_r,
            &nonce_a,
            &agent_mac
        ));
        assert!(!verify_agent_mac(
            &key,
            env_id,
            generation + 1,
            &nonce_r,
            &nonce_a,
            &agent_mac
        ));
        let mut bad_key = key;
        bad_key[31] ^= 0xff;
        assert!(!verify_runtime_mac(
            &bad_key,
            env_id,
            generation,
            &nonce_a,
            &nonce_r,
            &runtime_mac
        ));
    }

    #[test]
    fn hex_and_base64_round_trips() {
        let raw = [0x00u8, 0x0f, 0xa5, 0xff, 0x12];
        let hex = hex_encode(&raw);
        assert_eq!(hex, "000fa5ff12");
        assert_eq!(hex_decode(&hex).expect("hex decode"), raw);
        assert_eq!(hex_decode("000FA5FF12").expect("uppercase hex"), raw);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode_32(&hex).is_err());

        let key = [0x9au8; 32];
        assert_eq!(hex_decode_32(&hex_encode(&key)).expect("32 bytes"), key);

        let b64 = base64_encode(&raw);
        assert_eq!(base64_decode(&b64).expect("base64 decode"), raw);
        assert!(base64_decode("!!!").is_err());
    }

    #[test]
    fn json_frame_round_trips() {
        let hello = AgentHello {
            version: CONTROL_PROTOCOL_VERSION,
            environment_id: "env_123".to_string(),
            generation: 3,
            boot_id_hex: Some(hex_encode(&[0x55u8; 16])),
            agent_version: Some(AGENT_BINARY_VERSION.to_string()),
        };
        let auth_msgs = vec![
            RuntimeAuthMessage::ProvisionKey {
                key_hex: hex_encode(&[1u8; 32]),
            },
            RuntimeAuthMessage::AuthChallenge {
                nonce_r_hex: hex_encode(&[2u8; 32]),
            },
            RuntimeAuthMessage::AuthOk {
                mac_hex: hex_encode(&[3u8; 32]),
                utc_millis: Some(1_700_000_000_000),
            },
        ];
        let auth_resp = AgentAuthResponse {
            nonce_a_hex: hex_encode(&[4u8; 32]),
            mac_hex: hex_encode(&[5u8; 32]),
        };

        let requests = vec![
            AgentRequest {
                id: 1,
                op: AgentRequestOp::Validate {
                    shares: vec![ShareCheckSpec {
                        container_path: "/workspace".to_string(),
                        writable: true,
                        expected_identity: Some("100:200".to_string()),
                    }],
                    marker_path: "/tmp/marker".to_string(),
                    share_socket_path: Some("/workspace/test.sock".to_string()),
                    has_network: true,
                    uid: 1000,
                    gid: 1000,
                },
            },
            AgentRequest {
                id: 2,
                op: AgentRequestOp::CheckMounts {
                    shares: vec![ShareCheckSpec {
                        container_path: "/data".to_string(),
                        writable: false,
                        expected_identity: None,
                    }],
                },
            },
            AgentRequest {
                id: 3,
                op: AgentRequestOp::Spawn {
                    tree_id: "tree_1".to_string(),
                    argv: vec!["/bin/echo".to_string(), "hi".to_string()],
                    env: vec![("PATH".to_string(), "/bin".to_string())],
                    cwd: "/workspace".to_string(),
                    tty: false,
                    terminal_size: Some((80, 24)),
                    stdin: true,
                    uid: 1000,
                    gid: 1000,
                    has_shares: true,
                    reattach: false,
                    window_secs: None,
                    session_expires_at_ms: None,
                    session_idle_deadline_ms: None,
                    job_timeout_ms: None,
                },
            },
            AgentRequest {
                id: 4,
                op: AgentRequestOp::Resize {
                    tree_id: "tree_1".to_string(),
                    cols: 120,
                    rows: 40,
                },
            },
            AgentRequest {
                id: 5,
                op: AgentRequestOp::Signal {
                    tree_id: "tree_1".to_string(),
                    signal: AgentSignal::Interrupt,
                },
            },
            AgentRequest {
                id: 6,
                op: AgentRequestOp::KillTree {
                    tree_id: "tree_1".to_string(),
                },
            },
            AgentRequest {
                id: 7,
                op: AgentRequestOp::KillAllTrees,
            },
        ];

        let messages = vec![
            AgentMessage::Response {
                id: 1,
                ok: true,
                payload: Some(AgentResponsePayload::Validation(ValidationReport {
                    pid1_ok: true,
                    pid_ns_inode: Some("pid:[4026531836]".to_string()),
                    shares: vec![ObservedShare {
                        container_path: "/workspace".to_string(),
                        exists: true,
                        dev: Some(100),
                        ino: Some(200),
                        identity_token: Some("100:200".to_string()),
                        read_only: false,
                        nodev: true,
                        nosuid: true,
                        unexpected_submounts: Vec::new(),
                        mount_found: true,
                    }],
                    lo_only: true,
                    connect_errno: Some(101),
                    marker_absent: true,
                    tree_caps_zero: true,
                    tree_no_new_privs: true,
                    tree_pid_ns_isolated: true,
                    tree_proc_masked: true,
                    tree_seccomp_enforced: true,
                    tree_unix_socket_blocked: true,
                    tree_daemon_killed: true,
                    tree_fds_clean: true,
                    landlock_active: false,
                    failed_check: None,
                    devices: None,
                    kernel_version: None,
                    proc_modules_present: None,
                    agent_is_pid1: None,
                    tree_dev_entries: None,
                    tree_sys_empty: None,
                    tree_proc_cmdline_empty: None,
                })),
                error_reason: None,
                error_message: None,
            },
            AgentMessage::Response {
                id: 2,
                ok: true,
                payload: Some(AgentResponsePayload::Mounts { shares: Vec::new() }),
                error_reason: None,
                error_message: None,
            },
            AgentMessage::Response {
                id: 3,
                ok: true,
                payload: Some(AgentResponsePayload::Spawned {
                    tree_id: "tree_1".to_string(),
                    init_pid: 42,
                    fd_count: 3,
                    streams: Vec::new(),
                }),
                error_reason: None,
                error_message: None,
            },
            AgentMessage::Response {
                id: 4,
                ok: false,
                payload: None,
                error_reason: Some("environment_cwd_invalid".to_string()),
                error_message: Some("no such directory".to_string()),
            },
            AgentMessage::Heartbeat { ts_millis: 999_000 },
            AgentMessage::TreeExited {
                tree_id: "tree_1".to_string(),
                code: Some(0),
                signal: None,
                exit_reason: None,
            },
        ];

        let mut wire = Vec::new();
        write_frame(&mut wire, &hello).expect("write hello");
        for m in &auth_msgs {
            write_frame(&mut wire, m).expect("write auth");
        }
        write_frame(&mut wire, &auth_resp).expect("write auth resp");
        for req in &requests {
            let val = serde_json::to_value(req).expect("to_value");
            assert!(val.get("op").is_some(), "request must carry op tag: {val}");
            assert!(val.get("id").is_some(), "request must carry id: {val}");
            write_frame(&mut wire, req).expect("write req");
        }
        for msg in &messages {
            write_frame(&mut wire, msg).expect("write msg");
        }

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_frame::<_, AgentHello>(&mut cursor).unwrap(), hello);
        for m in &auth_msgs {
            assert_eq!(
                &read_frame::<_, RuntimeAuthMessage>(&mut cursor).unwrap(),
                m
            );
        }
        assert_eq!(
            read_frame::<_, AgentAuthResponse>(&mut cursor).unwrap(),
            auth_resp
        );
        for req in &requests {
            assert_eq!(&read_frame::<_, AgentRequest>(&mut cursor).unwrap(), req);
        }
        for msg in &messages {
            assert_eq!(&read_frame::<_, AgentMessage>(&mut cursor).unwrap(), msg);
        }

        // Oversized frame rejection.
        let oversized = vec![b'a'; MAX_CONTROL_FRAME_BYTES + 1];
        assert!(matches!(
            encode_payload(&oversized),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
        let bad_len = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        let mut bad_cursor = Cursor::new(bad_len);
        assert!(read_frame::<_, AgentHello>(&mut bad_cursor).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scm_rights_frame_round_trip_over_socketpair() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let mut sock_fds = [-1i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sock_fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed");
        let tx_sock = unsafe { OwnedFd::from_raw_fd(sock_fds[0]) };
        let rx_sock = unsafe { OwnedFd::from_raw_fd(sock_fds[1]) };

        let mut pipe_a = [-1i32; 2];
        let mut pipe_b = [-1i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_a.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        assert_eq!(
            unsafe { libc::pipe2(pipe_b.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pa_r = unsafe { OwnedFd::from_raw_fd(pipe_a[0]) };
        let pa_w = unsafe { OwnedFd::from_raw_fd(pipe_a[1]) };
        let pb_r = unsafe { OwnedFd::from_raw_fd(pipe_b[0]) };
        let pb_w = unsafe { OwnedFd::from_raw_fd(pipe_b[1]) };

        let payload1 = b"{\"hello\":\"world\"}";
        let payload2 = b"{\"second\":\"frame\"}";
        send_frame_with_fds(
            tx_sock.as_raw_fd(),
            payload1,
            &[pa_r.as_raw_fd(), pb_r.as_raw_fd()],
        )
        .expect("send frame 1 with 2 fds");
        send_frame_with_fds(tx_sock.as_raw_fd(), payload2, &[])
            .expect("send coalesced frame 2 with 0 fds");
        drop(pa_r);
        drop(pb_r);

        let (got1, fds1) = recv_frame_with_fds(rx_sock.as_raw_fd(), 4).expect("recv frame 1");
        assert_eq!(got1, payload1);
        assert_eq!(fds1.len(), 2);

        // Verify FD_CLOEXEC and data flow through both received descriptors.
        for fd in &fds1 {
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "received fd must have FD_CLOEXEC"
            );
        }
        assert_eq!(
            unsafe { libc::write(pa_w.as_raw_fd(), b"AA".as_ptr().cast(), 2) },
            2
        );
        assert_eq!(
            unsafe { libc::write(pb_w.as_raw_fd(), b"BB".as_ptr().cast(), 2) },
            2
        );
        let mut buf = [0u8; 2];
        assert_eq!(
            unsafe { libc::read(fds1[0].as_raw_fd(), buf.as_mut_ptr().cast(), 2) },
            2
        );
        assert_eq!(&buf, b"AA");
        assert_eq!(
            unsafe { libc::read(fds1[1].as_raw_fd(), buf.as_mut_ptr().cast(), 2) },
            2
        );
        assert_eq!(&buf, b"BB");

        let (got2, fds2) = recv_frame_with_fds(rx_sock.as_raw_fd(), 0).expect("recv frame 2");
        assert_eq!(got2, payload2);
        assert!(fds2.is_empty());

        // Excess fds must be rejected and closed without leaking.
        send_frame_with_fds(tx_sock.as_raw_fd(), b"x", &[pa_w.as_raw_fd()]).expect("send frame 3");
        assert!(recv_frame_with_fds(rx_sock.as_raw_fd(), 0).is_err());
    }

    #[test]
    fn stream_mac_round_trip_and_tamper_rejection() {
        let key = [0x5au8; 32];
        let env_id = "env_vm_1";
        let generation = 12;
        let tree_id = "tree_9";
        let nonce = [0x33u8; 16];

        for kind in [
            StreamKind::Stdin,
            StreamKind::Stdout,
            StreamKind::Stderr,
            StreamKind::Pty,
        ] {
            let mac = compute_stream_mac(&key, env_id, generation, tree_id, kind, &nonce);
            assert!(verify_stream_mac(
                &key, env_id, generation, tree_id, kind, &nonce, &mac
            ));

            // Domain / kind separation.
            let other_kind = match kind {
                StreamKind::Stdin => StreamKind::Stdout,
                StreamKind::Stdout => StreamKind::Stderr,
                StreamKind::Stderr => StreamKind::Pty,
                StreamKind::Pty => StreamKind::Stdin,
            };
            assert!(!verify_stream_mac(
                &key, env_id, generation, tree_id, other_kind, &nonce, &mac
            ));

            // Tampered MAC / env / tree / generation / nonce / key.
            let mut bad_mac = mac;
            bad_mac[0] ^= 1;
            assert!(!verify_stream_mac(
                &key, env_id, generation, tree_id, kind, &nonce, &bad_mac
            ));
            assert!(!verify_stream_mac(
                &key,
                "env_other",
                generation,
                tree_id,
                kind,
                &nonce,
                &mac
            ));
            assert!(!verify_stream_mac(
                &key,
                env_id,
                generation + 1,
                tree_id,
                kind,
                &nonce,
                &mac
            ));
            assert!(!verify_stream_mac(
                &key,
                env_id,
                generation,
                "tree_other",
                kind,
                &nonce,
                &mac
            ));
            let mut bad_nonce = nonce;
            bad_nonce[15] ^= 0x80;
            assert!(!verify_stream_mac(
                &key, env_id, generation, tree_id, kind, &bad_nonce, &mac
            ));
            let mut bad_key = key;
            bad_key[0] ^= 0xff;
            assert!(!verify_stream_mac(
                &bad_key, env_id, generation, tree_id, kind, &nonce, &mac
            ));
        }
    }

    #[test]
    fn capped_frame_limits_pre_and_post_auth() {
        let mut big_unauth = Vec::new();
        big_unauth.extend_from_slice(&((MAX_UNAUTH_FRAME_BYTES as u32) + 1).to_be_bytes());
        big_unauth.extend_from_slice(&vec![b' '; MAX_UNAUTH_FRAME_BYTES + 1]);
        let mut cursor = Cursor::new(big_unauth);
        assert!(
            read_frame_capped::<_, serde_json::Value>(&mut cursor, MAX_UNAUTH_FRAME_BYTES).is_err()
        );

        // 4 KiB+1 payload rejected pre-auth, accepted post-auth.
        let pad_len = MAX_UNAUTH_FRAME_BYTES + 64;
        let mut json_bytes = Vec::with_capacity(pad_len + 16);
        json_bytes.extend_from_slice(b"{\"pad\":\"");
        json_bytes.extend(std::iter::repeat_n(b'a', pad_len));
        json_bytes.extend_from_slice(b"\"}");
        assert!(json_bytes.len() > MAX_UNAUTH_FRAME_BYTES);
        assert!(json_bytes.len() <= MAX_CONTROL_FRAME_BYTES);

        assert!(matches!(
            decode_control_frame_capped(&json_bytes, false),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
        let parsed =
            decode_control_frame_capped(&json_bytes, true).expect("post-auth accepts >4KiB");
        assert!(parsed.get("pad").is_some());

        // Over 1 MiB rejected even post-auth.
        let huge = vec![b' '; MAX_CONTROL_FRAME_BYTES + 1];
        assert!(matches!(
            decode_control_frame_capped(&huge, true),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn vm_boot_config_serde_round_trip() {
        let cfg = VmBootConfig {
            environment_id: "env_vm_rt".to_string(),
            generation: 5,
            rootfs: VmRootfsMode::Writable,
            pids: 256,
            memory_bytes: 2 * 1024 * 1024 * 1024,
            root_disk: VmDiskLocator::VirtioSerial("axp-root".to_string()),
            writable_disk: Some(VmDiskLocator::ScsiLun(1)),
            shares: vec![
                VmShareMount {
                    guest_path: "/workspace".to_string(),
                    read_only: false,
                    transport: VmShareTransport::VirtioFs {
                        tag: "share0".to_string(),
                    },
                },
                VmShareMount {
                    guest_path: "/c/data".to_string(),
                    read_only: true,
                    transport: VmShareTransport::Plan9Vsock {
                        port: HCS_PLAN9_PORT_BASE,
                        aname: "axp-share-0".to_string(),
                    },
                },
            ],
            has_egress: true,
            bus: VmBusKind::Virtio,
        };

        let json = serde_json::to_string(&cfg).expect("serialize VmBootConfig");
        let decoded: VmBootConfig = serde_json::from_str(&json).expect("deserialize VmBootConfig");
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn spawn_v1_v2_serde_backward_compatibility() {
        let v1_json = r#"{
            "id": 9,
            "op": "spawn",
            "tree_id": "tree_v1",
            "argv": ["/bin/sh"],
            "env": [],
            "cwd": "/workspace",
            "tty": false,
            "terminal_size": null,
            "stdin": false,
            "uid": 1000,
            "gid": 1000,
            "has_shares": false
        }"#;
        let decoded: AgentRequest = serde_json::from_str(v1_json).expect("decode v1 Spawn");
        assert_eq!(decoded.id, 9);
        match &decoded.op {
            AgentRequestOp::Spawn {
                tree_id,
                reattach,
                window_secs,
                session_expires_at_ms,
                session_idle_deadline_ms,
                job_timeout_ms,
                ..
            } => {
                assert_eq!(tree_id, "tree_v1");
                assert!(!reattach);
                assert_eq!(*window_secs, None);
                assert_eq!(*session_expires_at_ms, None);
                assert_eq!(*session_idle_deadline_ms, None);
                assert_eq!(*job_timeout_ms, None);
            }
            other => panic!("expected Spawn, got {other:?}"),
        }

        // Default v1-compatible Spawn omits optional v2 fields on the wire.
        let v1_val = serde_json::to_value(&decoded).expect("serialize default Spawn");
        assert!(v1_val.get("reattach").is_none());
        assert!(v1_val.get("window_secs").is_none());
        assert!(v1_val.get("job_timeout_ms").is_none());

        // v2 Spawn with reattach + deadlines round-trips cleanly.
        let v2_req = AgentRequest {
            id: 10,
            op: AgentRequestOp::Spawn {
                tree_id: "tree_v2".to_string(),
                argv: vec!["/bin/sh".to_string()],
                env: Vec::new(),
                cwd: "/workspace".to_string(),
                tty: true,
                terminal_size: Some((80, 24)),
                stdin: true,
                uid: 1000,
                gid: 1000,
                has_shares: true,
                reattach: true,
                window_secs: Some(600),
                session_expires_at_ms: Some(1_700_000_100_000),
                session_idle_deadline_ms: Some(1_700_000_060_000),
                job_timeout_ms: Some(30_000),
            },
        };
        let v2_json = serde_json::to_string(&v2_req).expect("serialize v2 Spawn");
        let v2_roundtrip: AgentRequest = serde_json::from_str(&v2_json).expect("decode v2 Spawn");
        assert_eq!(v2_roundtrip, v2_req);
    }

    #[test]
    fn deadlines_trees_and_ack_exit_serde_round_trips() {
        let requests = vec![
            AgentRequest {
                id: 11,
                op: AgentRequestOp::Deadlines {
                    tree_id: "tree_2".to_string(),
                    session_expires_at_ms: Some(1_800_000_000_000),
                    session_idle_deadline_ms: Some(1_800_000_030_000),
                },
            },
            AgentRequest {
                id: 12,
                op: AgentRequestOp::Trees,
            },
            AgentRequest {
                id: 13,
                op: AgentRequestOp::AckExit {
                    tree_id: "tree_2".to_string(),
                },
            },
        ];

        for req in &requests {
            let json = serde_json::to_string(req).expect("serialize request");
            let decoded: AgentRequest = serde_json::from_str(&json).expect("deserialize request");
            assert_eq!(&decoded, req);
        }

        let trees_msg = AgentMessage::Response {
            id: 12,
            ok: true,
            payload: Some(AgentResponsePayload::Trees(TreesResponse {
                trees: vec![
                    KeptTreeInfo {
                        tree_id: "tree_running".to_string(),
                        running: true,
                        exit_code: None,
                        signal: None,
                        exit_reason: None,
                        has_stdout_fd: true,
                        has_stderr_fd: true,
                    },
                    KeptTreeInfo {
                        tree_id: "tree_timed_out".to_string(),
                        running: false,
                        exit_code: None,
                        signal: Some(9),
                        exit_reason: Some("timed_out".to_string()),
                        has_stdout_fd: false,
                        has_stderr_fd: false,
                    },
                ],
            })),
            error_reason: None,
            error_message: None,
        };
        let msg_json = serde_json::to_string(&trees_msg).expect("serialize Trees response");
        let msg_decoded: AgentMessage =
            serde_json::from_str(&msg_json).expect("deserialize Trees response");
        assert_eq!(msg_decoded, trees_msg);

        // Older KeptTreeInfo payloads omit has_stdout_fd / has_stderr_fd and default to false.
        let legacy_info: KeptTreeInfo =
            serde_json::from_str(r#"{"tree_id":"tree_legacy","running":true}"#)
                .expect("deserialize legacy KeptTreeInfo");
        assert!(!legacy_info.has_stdout_fd);
        assert!(!legacy_info.has_stderr_fd);
    }
}
