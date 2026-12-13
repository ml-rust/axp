//! Windows Hyper-V socket (`AF_HYPERV`) listener, strict `RuntimeId` peer
//! check, and `VmControlServer` bridge (RFC 0008 §§2, 6, 14).
//!
//! All `unsafe` Winsock FFI code is confined to this module.

use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axp_core::{Error, Result};
use axp_env_agent::protocol::{VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, VSOCK_STREAM_PORT};
use axp_env_vm::control::{BoxedVmStream, VmControlPorts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use windows_sys::Win32::Networking::WinSock::{
    INVALID_SOCKET, SD_BOTH, SO_RCVTIMEO, SO_SNDTIMEO, SOCK_STREAM, SOCKADDR, SOCKET, SOCKET_ERROR,
    SOL_SOCKET, SOMAXCONN, WSADATA, WSAGetLastError, WSAStartup, accept, bind, closesocket,
    connect, getpeername, listen, recv, send, setsockopt, shutdown, socket,
};

use crate::config::{format_guid, hvsock_service_guid};

/// Address family for Windows Hyper-V sockets (`AF_HYPERV`).
pub const AF_HYPERV: i32 = 34;
/// Raw Hyper-V socket protocol (`HV_PROTOCOL_RAW`).
pub const HV_PROTOCOL_RAW: i32 = 1;
/// Wildcard VM GUID (`{00000000-0000-0000-0000-000000000000}`), never used for listening.
pub const HV_GUID_WILDCARD: [u8; 16] = [0u8; 16];
/// Loopback VM GUID (`{e0e16197-dd56-4a10-9195-5ee7a155a838}`).
pub const HV_GUID_LOOPBACK: [u8; 16] = [
    0x97, 0x61, 0xe1, 0xe0, 0x56, 0xdd, 0x10, 0x4a, 0x91, 0x95, 0x5e, 0xe7, 0xa1, 0x55, 0xa8, 0x38,
];
/// Parent partition VM GUID (`{a42e7cda-d03f-480c-9cc2-a4de20abb878}`).
pub const HV_GUID_PARENT: [u8; 16] = [
    0xda, 0x7c, 0x2e, 0xa4, 0x3f, 0xd0, 0x0c, 0x48, 0x9c, 0xc2, 0xa4, 0xde, 0x20, 0xab, 0xb8, 0x78,
];

const DUPLEX_BUF_BYTES: usize = 64 * 1024;
const IO_CHUNK_BYTES: usize = 16 * 1024;

/// Windows `SOCKADDR_HV` structure (`hvsocket.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrHv {
    pub family: u16,
    pub reserved: u16,
    pub vm_id: [u8; 16],
    pub service_id: [u8; 16],
}

static WSA_INIT: LazyLock<std::result::Result<(), i32>> = LazyLock::new(|| {
    // SAFETY: `WSADATA` is POD where zeroed bytes are valid for `WSAStartup`.
    let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: `0x0202` requests Winsock 2.2 and `wsa` is writable.
    let rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
    if rc == 0 { Ok(()) } else { Err(rc) }
});

fn ensure_wsa() -> io::Result<()> {
    match &*WSA_INIT {
        Ok(()) => Ok(()),
        Err(code) => Err(io::Error::from_raw_os_error(*code)),
    }
}

struct OwnedSocket(SOCKET);

impl OwnedSocket {
    fn as_raw(&self) -> SOCKET {
        self.0
    }

    fn into_raw(self) -> SOCKET {
        let s = self.0;
        std::mem::forget(self);
        s
    }
}

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            // SAFETY: `self.0` is an open Winsock socket owned exclusively here.
            unsafe {
                let _ = closesocket(self.0);
            }
        }
    }
}

/// Active Hyper-V socket listeners bound strictly to one VM's `RuntimeId`.
pub struct HvSocketListeners {
    control: HvSocketListener,
    stream: HvSocketListener,
    egress: Option<HvSocketListener>,
}

impl HvSocketListeners {
    /// Bind control (`0x41585001`), stream (`0x41585003`), and optional egress (`0x41585002`)
    /// Hyper-V socket listeners strictly to `runtime_id` and forward accepted, peer-verified
    /// streams into `ports`.
    pub fn bind_and_start(runtime_id: [u8; 16], ports: VmControlPorts) -> Result<Self> {
        let control =
            HvSocketListener::bind(runtime_id, VSOCK_CONTROL_PORT, ports.control_tx.clone())?;
        let stream =
            HvSocketListener::bind(runtime_id, VSOCK_STREAM_PORT, ports.stream_tx.clone())?;
        let egress = if let Some(egress_tx) = ports.egress_tx {
            Some(HvSocketListener::bind(
                runtime_id,
                VSOCK_EGRESS_PORT,
                egress_tx,
            )?)
        } else {
            None
        };
        Ok(Self {
            control,
            stream,
            egress,
        })
    }

    /// Stop all listeners and close their listening sockets.
    pub fn stop(&self) {
        self.control.stop();
        self.stream.stop();
        if let Some(eg) = &self.egress {
            eg.stop();
        }
    }
}

struct HvSocketListener {
    stopped: Arc<AtomicBool>,
    listen_sock: std::sync::Mutex<SOCKET>,
    thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl HvSocketListener {
    fn bind(runtime_id: [u8; 16], port: u32, tx: mpsc::Sender<BoxedVmStream>) -> Result<Self> {
        if runtime_id == HV_GUID_WILDCARD || runtime_id == HV_GUID_LOOPBACK {
            return Err(Error::ExecutionFailed {
                reason: "environment_start_failed: refusing to bind Hyper-V socket to wildcard or loopback GUID".to_owned(),
            });
        }
        ensure_wsa().map_err(|e| Error::ExecutionFailed {
            reason: format!("environment_start_failed: WSAStartup failed: {e}"),
        })?;

        // SAFETY: creating an `AF_HYPERV` `SOCK_STREAM` socket with `HV_PROTOCOL_RAW`.
        let raw_sock = unsafe { socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) };
        if raw_sock == INVALID_SOCKET {
            let err = last_wsa_error();
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "environment_start_failed: socket(AF_HYPERV) failed for port 0x{port:08x}: {err}"
                ),
            });
        }
        let sock = OwnedSocket(raw_sock);

        let addr = SockAddrHv {
            family: AF_HYPERV as u16,
            reserved: 0,
            vm_id: runtime_id,
            service_id: hvsock_service_guid(port),
        };

        // SAFETY: `sock` is valid and `addr` is a 36-byte `SockAddrHv` bound strictly to `runtime_id`.
        let rc = unsafe {
            bind(
                sock.as_raw(),
                (&raw const addr).cast::<SOCKADDR>(),
                size_of::<SockAddrHv>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            let err = last_wsa_error();
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "environment_start_failed: bind(AF_HYPERV, vm={}, port=0x{port:08x}) failed: {err}",
                    format_guid(&runtime_id)
                ),
            });
        }

        // SAFETY: `sock` is bound and ready to listen.
        if unsafe { listen(sock.as_raw(), SOMAXCONN as i32) } == SOCKET_ERROR {
            let err = last_wsa_error();
            return Err(Error::ExecutionFailed {
                reason: format!(
                    "environment_start_failed: listen(AF_HYPERV, port=0x{port:08x}) failed: {err}"
                ),
            });
        }

        let listen_raw = sock.into_raw();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_bg = Arc::clone(&stopped);
        let tokio_handle = tokio::runtime::Handle::current();

        let join = std::thread::Builder::new()
            .name(format!("axp-hvsock-{port:08x}"))
            .spawn(move || {
                accept_worker(listen_raw, runtime_id, stopped_bg, tx, tokio_handle);
            })
            .map_err(|e| {
                // SAFETY: thread spawn failed, close `listen_raw`.
                unsafe {
                    let _ = closesocket(listen_raw);
                }
                Error::ExecutionFailed {
                    reason: format!("environment_start_failed: failed to spawn hvsock thread: {e}"),
                }
            })?;

        Ok(Self {
            stopped,
            listen_sock: std::sync::Mutex::new(listen_raw),
            thread: std::sync::Mutex::new(Some(join)),
        })
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let raw = {
            let mut guard = self.listen_sock.lock().unwrap_or_else(|p| p.into_inner());
            let s = *guard;
            *guard = INVALID_SOCKET;
            s
        };
        if raw != INVALID_SOCKET {
            // SAFETY: closing the listening socket unblocks `accept` in the worker thread.
            unsafe {
                let _ = closesocket(raw);
            }
        }
        if let Some(handle) = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for HvSocketListener {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_worker(
    listen_sock: SOCKET,
    expected_runtime_id: [u8; 16],
    stopped: Arc<AtomicBool>,
    tx: mpsc::Sender<BoxedVmStream>,
    rt: tokio::runtime::Handle,
) {
    while !stopped.load(Ordering::Acquire) {
        // SAFETY: `SockAddrHv` is POD.
        let mut peer: SockAddrHv = unsafe { std::mem::zeroed() };
        let mut peer_len = size_of::<SockAddrHv>() as i32;

        // SAFETY: `listen_sock` is a valid listening `AF_HYPERV` socket until closed by `stop()`.
        let client_raw = unsafe {
            accept(
                listen_sock,
                (&raw mut peer).cast::<SOCKADDR>(),
                &raw mut peer_len,
            )
        };
        if client_raw == INVALID_SOCKET {
            if stopped.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let client = OwnedSocket(client_raw);

        // Strict peer identity verification before reading a single byte (RFC 0008 §6):
        // drop HV_GUID_LOOPBACK, HV_GUID_PARENT, and any other VM ID immediately.
        if !verify_peer_addr(&peer, peer_len, expected_runtime_id)
            || !verify_getpeername(client.as_raw(), expected_runtime_id)
        {
            drop(client);
            continue;
        }

        let stream = bridge_hvsock_to_duplex(client.into_raw(), &rt);
        if tx.blocking_send(stream).is_err() {
            break;
        }
    }
}

fn verify_peer_addr(peer: &SockAddrHv, peer_len: i32, expected_runtime_id: [u8; 16]) -> bool {
    if (peer_len as usize) < size_of::<SockAddrHv>() {
        return false;
    }
    if peer.family != AF_HYPERV as u16 {
        return false;
    }
    if peer.vm_id == HV_GUID_LOOPBACK
        || peer.vm_id == HV_GUID_PARENT
        || peer.vm_id == HV_GUID_WILDCARD
    {
        return false;
    }
    peer.vm_id == expected_runtime_id
}

fn verify_getpeername(sock: SOCKET, expected_runtime_id: [u8; 16]) -> bool {
    // SAFETY: `SockAddrHv` is POD.
    let mut peer: SockAddrHv = unsafe { std::mem::zeroed() };
    let mut peer_len = size_of::<SockAddrHv>() as i32;
    // SAFETY: `sock` is an accepted Winsock socket and `peer` is writable.
    if unsafe { getpeername(sock, (&raw mut peer).cast::<SOCKADDR>(), &raw mut peer_len) }
        == SOCKET_ERROR
    {
        return false;
    }
    verify_peer_addr(&peer, peer_len, expected_runtime_id)
}

fn bridge_hvsock_to_duplex(sock: SOCKET, rt: &tokio::runtime::Handle) -> BoxedVmStream {
    let (async_side, bridge_side) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_side);

    let sock_state = Arc::new(SharedSocket::new(sock));
    let sock_reader = Arc::clone(&sock_state);
    let sock_writer = Arc::clone(&sock_state);

    // Socket -> Duplex writer (blocking OS thread reading from AF_HYPERV socket).
    let rt_clone = rt.clone();
    let _ = std::thread::Builder::new()
        .name("axp-hvsock-rx".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; IO_CHUNK_BYTES];
            loop {
                // SAFETY: `sock_reader.raw()` stays open until both halves finish or close.
                let n = unsafe { recv(sock_reader.raw(), buf.as_mut_ptr(), buf.len() as i32, 0) };
                if n <= 0 {
                    break;
                }
                let slice = &buf[..n as usize];
                if rt_clone.block_on(bridge_write.write_all(slice)).is_err() {
                    break;
                }
            }
            let _ = rt_clone.block_on(bridge_write.shutdown());
            sock_reader.shutdown_both();
        });

    // Duplex reader -> Socket writer (tokio task draining into blocking send).
    rt.spawn(async move {
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut sent = 0usize;
                    while sent < n {
                        let chunk = buf[sent..n].to_vec();
                        let s = Arc::clone(&sock_writer);
                        let res = tokio::task::spawn_blocking(move || {
                            // SAFETY: `s.raw()` is open until `SharedSocket::drop`.
                            unsafe { send(s.raw(), chunk.as_ptr(), chunk.len() as i32, 0) }
                        })
                        .await;
                        match res {
                            Ok(k) if k > 0 => sent += k as usize,
                            _ => {
                                sock_writer.shutdown_both();
                                return;
                            }
                        }
                    }
                }
            }
        }
        sock_writer.shutdown_both();
    });

    Box::new(async_side)
}

struct SharedSocket {
    sock: SOCKET,
    closed: AtomicBool,
}

impl SharedSocket {
    fn new(sock: SOCKET) -> Self {
        Self {
            sock,
            closed: AtomicBool::new(false),
        }
    }

    fn raw(&self) -> SOCKET {
        self.sock
    }

    fn shutdown_both(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            // SAFETY: `self.sock` is valid until `Drop`.
            unsafe {
                let _ = shutdown(self.sock, SD_BOTH as i32);
            }
        }
    }
}

impl Drop for SharedSocket {
    fn drop(&mut self) {
        if self.sock != INVALID_SOCKET {
            // SAFETY: last `Arc<SharedSocket>` dropped, close the socket once.
            unsafe {
                let _ = closesocket(self.sock);
            }
        }
    }
}

/// Attempt a host-side `AF_HYPERV` connection to `(vm_id, port)` with a bounded timeout.
///
/// Used by the §14 host probe to confirm that host-side connections to runtime listeners
/// and Plan 9 share ports fail through both `HV_GUID_LOOPBACK` and `runtime_id`.
pub fn test_connect_hvsock(vm_id: [u8; 16], port: u32, timeout: Duration) -> io::Result<()> {
    ensure_wsa()?;
    // SAFETY: creating a temporary `AF_HYPERV` probe socket.
    let raw_sock = unsafe { socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) };
    if raw_sock == INVALID_SOCKET {
        return Err(last_wsa_error());
    }
    let sock = OwnedSocket(raw_sock);

    let timeout_ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
    // SAFETY: `timeout_ms` is a 4-byte `DWORD` for `SO_RCVTIMEO` / `SO_SNDTIMEO`.
    unsafe {
        let _ = setsockopt(
            sock.as_raw(),
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&raw const timeout_ms).cast::<u8>(),
            size_of::<u32>() as i32,
        );
        let _ = setsockopt(
            sock.as_raw(),
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&raw const timeout_ms).cast::<u8>(),
            size_of::<u32>() as i32,
        );
    }

    let addr = SockAddrHv {
        family: AF_HYPERV as u16,
        reserved: 0,
        vm_id,
        service_id: hvsock_service_guid(port),
    };
    // SAFETY: `sock` is valid and `addr` is an initialized `SockAddrHv`.
    let rc = unsafe {
        connect(
            sock.as_raw(),
            (&raw const addr).cast::<SOCKADDR>(),
            size_of::<SockAddrHv>() as i32,
        )
    };
    if rc == SOCKET_ERROR {
        Err(last_wsa_error())
    } else {
        Ok(())
    }
}

fn last_wsa_error() -> io::Error {
    // SAFETY: `WSAGetLastError` reads thread-local Winsock error status.
    let code = unsafe { WSAGetLastError() };
    io::Error::from_raw_os_error(code)
}
