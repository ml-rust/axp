//! Linux user+network namespace egress confinement and listener handoff.
//!
//! Creates a `SOCK_SEQPACKET` `AF_UNIX` socketpair in the parent, pre-formats
//! `/proc/self/{uid_map,gid_map}` and reads `/proc/sys/kernel/cap_last_cap`,
//! then installs a `pre_exec` hook that:
//! 1. Calls `unshare(CLONE_NEWUSER | CLONE_NEWNET)`.
//! 2. Writes `"deny"` to `/proc/self/setgroups` and maps `gid`/`uid` 1:1.
//! 3. Brings `lo` up (`SIOCGIFFLAGS` / `SIOCSIFFLAGS` with `IFF_UP | IFF_RUNNING`).
//! 4. Binds and listens on `127.0.0.1:3128` (`SO_REUSEADDR`, backlog 128).
//! 5. Sends the listening descriptor to the parent via `SCM_RIGHTS` and closes
//!    both the listener and the child socketpair end.
//! 6. Drops every capability while `CAP_SETPCAP` is still held in the new
//!    namespace (`PR_SET_SECUREBITS`, `PR_CAP_AMBIENT_CLEAR_ALL`,
//!    `PR_CAPBSET_DROP` `0..=cap_last_cap`, and `capset` v3 zeroing).
//!
//! # Safety
//! The `pre_exec` hook runs post-fork, pre-exec using only async-signal-safe
//! syscalls on stack-allocated / pre-formatted `Copy` buffers. It performs no
//! heap allocations, formatting, or locking.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::{EgressHandoff, SandboxError};

/// Fixed loopback port used by every Linux `KernelLsm` tree inside its own
/// network namespace.
pub const LINUX_PROXY_PORT: u16 = 3128;

const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
const SECBIT_NO_SETUID_FIXUP_LOCKED: libc::c_ulong = 1 << 3;
// SECBIT_KEEP_CAPS (1 << 4) intentionally remains clear.
const SECBIT_KEEP_CAPS_LOCKED: libc::c_ulong = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: libc::c_ulong = 1 << 7;

/// Securebits value enforced on every Linux proxied tree (`0xEF`).
pub(crate) const SANDBOX_SECUREBITS: libc::c_ulong = SECBIT_NOROOT
    | SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const DEFAULT_CAP_LAST_CAP: u32 = 63;

// SAFETY: `CMSG_SPACE` computes a compile-time size from `c_int`.
const FD_CMSG_SPACE: usize =
    unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;

#[repr(C)]
union CmsgFdBuf {
    buf: [u8; FD_CMSG_SPACE],
    _align: libc::cmsghdr,
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[derive(Clone, Copy)]
struct MapBuf {
    bytes: [u8; 48],
    len: usize,
}

impl MapBuf {
    fn from_id(id: u32) -> Self {
        use std::io::Write;
        let mut bytes = [0u8; 48];
        let mut cursor = &mut bytes[..];
        let _ = writeln!(cursor, "{id} {id} 1");
        let remaining = cursor.len();
        let len = bytes.len() - remaining;
        Self { bytes, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn read_cap_last_cap() -> (u32, bool) {
    match std::fs::read_to_string("/proc/sys/kernel/cap_last_cap") {
        Ok(text) => match text.trim().parse::<u32>() {
            Ok(val) => (val, false),
            Err(_) => (DEFAULT_CAP_LAST_CAP, true),
        },
        Err(_) => (DEFAULT_CAP_LAST_CAP, true),
    }
}

fn write_proc_file(path: *const libc::c_char, data: &[u8]) -> std::io::Result<()> {
    // SAFETY: `path` is a static NUL-terminated C string.
    let fd = unsafe { libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut off = 0;
    while off < data.len() {
        // SAFETY: `fd` is open and `data[off..]` is readable memory.
        let n = unsafe {
            libc::write(
                fd,
                data[off..].as_ptr().cast::<libc::c_void>(),
                data.len() - off,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // SAFETY: `fd` is an open descriptor owned by this function.
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if n == 0 {
            // SAFETY: `fd` is an open descriptor owned by this function.
            unsafe { libc::close(fd) };
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        off += n as usize;
    }
    // SAFETY: `fd` is an open descriptor owned by this function.
    if unsafe { libc::close(fd) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn bring_lo_up() -> std::io::Result<()> {
    // SAFETY: creates an AF_INET DGRAM socket solely for interface flag ioctls.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `libc::ifreq` is POD where zeroed bytes are valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    // SAFETY: `fd` is open and `&mut ifr` is writable `ifreq` storage.
    if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is an open descriptor owned by this function.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: `ifr_ifru.ifru_flags` was populated by `SIOCGIFFLAGS`.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }

    // SAFETY: `fd` is open and `&ifr` holds the updated interface flags.
    if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is an open descriptor owned by this function.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: `fd` is an open descriptor owned by this function.
    if unsafe { libc::close(fd) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn bind_loopback_listener() -> std::io::Result<libc::c_int> {
    // SAFETY: creates an AF_INET stream socket inside the new netns.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let reuse: libc::c_int = 1;
    // SAFETY: `reuse` is a valid `c_int` for `SO_REUSEADDR`.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const reuse).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is an open descriptor owned by this function.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: `libc::sockaddr_in` is POD where zeroed bytes are valid.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = LINUX_PROXY_PORT.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };

    // SAFETY: `fd` is open and `addr` is a properly initialized `sockaddr_in`.
    if unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is an open descriptor owned by this function.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: `fd` is bound and ready to listen.
    if unsafe { libc::listen(fd, 128) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is an open descriptor owned by this function.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    Ok(fd)
}

fn send_fd(sock_fd: libc::c_int, payload_fd: libc::c_int) -> std::io::Result<()> {
    let mut byte: u8 = 0;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast::<libc::c_void>(),
        iov_len: 1,
    };
    let mut cbuf = CmsgFdBuf {
        buf: [0u8; FD_CMSG_SPACE],
    };
    // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&raw mut cbuf.buf).cast::<libc::c_void>();
    msg.msg_controllen = FD_CMSG_SPACE as _;

    // SAFETY: `msg` has valid `msg_control` and `msg_controllen >= size_of::<cmsghdr>()`.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if cmsg.is_null() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    // SAFETY: `cmsg` points into `cbuf`, aligned for `cmsghdr` and sized `FD_CMSG_SPACE`.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&raw const payload_fd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::c_int>(),
        );
    }

    loop {
        // SAFETY: `sock_fd` is open and `msg` points to valid stack buffers.
        let rc = unsafe { libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL) };
        if rc >= 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn drop_all_capabilities(cap_last_cap: u32, cap_fallback: bool) -> std::io::Result<()> {
    // 1. Set and lock securebits (keeping SECBIT_KEEP_CAPS clear).
    // SAFETY: `PR_SET_SECUREBITS` takes plain integer arguments and is async-signal-safe.
    if unsafe { libc::prctl(libc::PR_SET_SECUREBITS, SANDBOX_SECUREBITS, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 2. Clear the ambient capability set.
    // SAFETY: `PR_CAP_AMBIENT_CLEAR_ALL` takes plain integer arguments and is async-signal-safe.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }

    // 3. Drop each capability from the bounding set while CAP_SETPCAP is held.
    for cap in 0..=cap_last_cap {
        // SAFETY: `PR_CAPBSET_DROP` takes a capability index integer and is async-signal-safe.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            if cap_fallback && cap > 0 && err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(err);
        }
    }

    // 4. Zero effective, permitted, and inheritable sets via capset(2).
    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `hdr` and `data` are valid v3 capset structs for the calling thread (`pid = 0`).
    if unsafe { libc::syscall(libc::SYS_capset, &raw const hdr, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(())
}

/// Install the Linux namespace, listener-handoff, and capability-drop `pre_exec`
/// hook on `cmd`, returning the parent-side [`EgressHandoff`].
pub(crate) fn install_namespace_hook(
    cmd: &mut tokio::process::Command,
) -> Result<EgressHandoff, SandboxError> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` points to writable 2-element stack storage for `socketpair(2)`.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::EgressSetup {
            reason: format!("socketpair for egress handoff failed: {err}"),
        });
    }
    // SAFETY: `socketpair` succeeded and returned two freshly opened fds.
    let parent_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: same as above.
    let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let child_raw = child_fd.as_raw_fd();

    // Pre-format uid_map, gid_map, and read cap_last_cap in the parent before fork.
    // SAFETY: `getuid` and `getgid` are always safe and return the real IDs.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = MapBuf::from_id(uid);
    let gid_map = MapBuf::from_id(gid);
    let (cap_last_cap, cap_fallback) = read_cap_last_cap();

    let hook = move || -> std::io::Result<()> {
        let res = (|| -> std::io::Result<()> {
            // 1. Enter new user and network namespaces.
            // SAFETY: `unshare` takes plain flags and is async-signal-safe.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // 2. Deny setgroups and install 1:1 gid/uid mappings.
            // A keeper is not dumpable, its child inherits that, and root then
            // owns `/proc/self`. The child is dumpable for the three writes
            // only: until `exec` it still holds the keeper's memory.
            // SAFETY: `prctl` with plain integers is async-signal-safe.
            let hidden = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } == 0;
            let set_dumpable = |on: libc::c_ulong| -> std::io::Result<()> {
                // SAFETY: As above.
                if hidden && unsafe { libc::prctl(libc::PR_SET_DUMPABLE, on, 0, 0, 0) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            };
            set_dumpable(1)?;
            write_proc_file(c"/proc/self/setgroups".as_ptr(), b"deny")?;
            write_proc_file(c"/proc/self/gid_map".as_ptr(), gid_map.as_slice())?;
            write_proc_file(c"/proc/self/uid_map".as_ptr(), uid_map.as_slice())?;
            set_dumpable(0)?;

            // 3. Bring up loopback in the new netns.
            bring_lo_up()?;

            // 4. Create, bind, and listen on 127.0.0.1:3128.
            let listener_fd = bind_loopback_listener()?;

            // 5. Send the listener to the parent via SCM_RIGHTS and close the child's
            // copy of `listener_fd`. Keep `child_raw` open until capability drop
            // finishes so any failure in step 6 can still report the `b"E"` marker.
            let send_res = send_fd(child_raw, listener_fd);
            // SAFETY: `listener_fd` is open in the child.
            let close_listener_rc = unsafe { libc::close(listener_fd) };
            send_res?;
            if close_listener_rc != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // 6. Drop all capabilities while CAP_SETPCAP is still held.
            drop_all_capabilities(cap_last_cap, cap_fallback)?;

            Ok(())
        })();
        if let Err(err) = res {
            // SAFETY: `send` with `MSG_DONTWAIT` and `close` are async-signal-safe;
            // best-effort 1-byte marker so the parent can distinguish namespace hook
            // failure (including capability drop) from unrelated `cmd.spawn()` errors.
            unsafe {
                libc::send(child_raw, b"E".as_ptr().cast(), 1, libc::MSG_DONTWAIT);
                libc::close(child_raw);
            }
            return Err(err);
        }
        // SAFETY: `child_raw` is open on the success path; close it before exec.
        if unsafe { libc::close(child_raw) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };

    // SAFETY: `hook` runs post-fork, pre-exec using only pre-formatted `Copy`
    // data and async-signal-safe syscalls, holds no locks, and allocates nothing.
    unsafe {
        cmd.pre_exec(hook);
    }

    Ok(EgressHandoff::from_linux(
        parent_fd,
        child_fd,
        LINUX_PROXY_PORT,
    ))
}

/// Receive the bound loopback `TcpListener` from the child's namespace via
/// non-blocking `recvmsg` (`MSG_DONTWAIT`).
pub(crate) fn recv_listener(parent_fd: OwnedFd) -> Result<std::net::TcpListener, SandboxError> {
    let mut byte: u8 = 0;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast::<libc::c_void>(),
        iov_len: 1,
    };
    let mut cbuf = CmsgFdBuf {
        buf: [0u8; FD_CMSG_SPACE],
    };
    // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&raw mut cbuf.buf).cast::<libc::c_void>();
    msg.msg_controllen = FD_CMSG_SPACE as _;

    let n = loop {
        // SAFETY: `parent_fd` is an open `AF_UNIX` socket and `msg` points to valid buffers.
        let rc = unsafe {
            libc::recvmsg(
                parent_fd.as_raw_fd(),
                &raw mut msg,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if rc >= 0 {
            break rc;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(SandboxError::Apply {
            reason: format!("egress listener recvmsg failed: {err}"),
        });
    };

    if n == 0 {
        return Err(SandboxError::Apply {
            reason: "egress listener recvmsg returned EOF without descriptor".into(),
        });
    }
    if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
        return Err(SandboxError::Apply {
            reason: "egress listener recvmsg truncated control message".into(),
        });
    }

    let mut received_fd: Option<OwnedFd> = None;
    // SAFETY: `CMSG_LEN` computes the header + payload byte length for a `c_int`.
    let min_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    // SAFETY: `msg` was populated by a successful `recvmsg` using `cbuf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid control header inside `cbuf`.
        let (level, ty, len, data) = unsafe {
            (
                (*cmsg).cmsg_level,
                (*cmsg).cmsg_type,
                (*cmsg).cmsg_len as usize,
                libc::CMSG_DATA(cmsg),
            )
        };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && len >= min_len {
            let mut raw_fd: libc::c_int = -1;
            // SAFETY: `len >= min_len`, so at least one `c_int` is present at `data`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    data,
                    (&raw mut raw_fd).cast::<u8>(),
                    std::mem::size_of::<libc::c_int>(),
                );
            }
            if raw_fd >= 0 {
                // SAFETY: `raw_fd` was just delivered to this process by `SCM_RIGHTS`.
                let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                if received_fd.is_none() {
                    received_fd = Some(owned);
                }
            }
        }
        // SAFETY: `msg` and `cmsg` are valid for control header traversal.
        cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
    }

    let listener_fd = received_fd.ok_or_else(|| SandboxError::Apply {
        reason: "egress listener recvmsg delivered no SCM_RIGHTS descriptor".into(),
    })?;
    let listener = std::net::TcpListener::from(listener_fd);
    listener
        .set_nonblocking(true)
        .map_err(|e| SandboxError::Apply {
            reason: format!("failed to set egress listener nonblocking: {e}"),
        })?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn securebits_constant_matches_rfc_0005() {
        assert_eq!(SANDBOX_SECUREBITS, 0xEF);
    }

    #[test]
    fn map_buf_formats_uid_gid_mapping() {
        let buf = MapBuf::from_id(1000);
        assert_eq!(buf.as_slice(), b"1000 1000 1\n");
        let max_buf = MapBuf::from_id(u32::MAX);
        assert_eq!(max_buf.as_slice(), b"4294967295 4294967295 1\n");
    }
}
