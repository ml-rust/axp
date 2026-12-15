//! Thin OS primitives for keeper links, peer verification, FD handoff, and
//! descriptor hygiene (RFC 0009 §§4, 6, 10).
//!
//! # Safety
//!
//! - Unix (`#[cfg(unix)]`): uses `libc` socket/bind/listen/getsockopt/getpeereid,
//!   `sendmsg`/`recvmsg` (`SCM_RIGHTS`), `opendir`/`readdir`/`closedir`, and
//!   `dup2`/`close` on validated descriptors and stack/aligned `cmsghdr` buffers.
//! - Windows (`#[cfg(windows)]`): uses Win32 `CreateNamedPipeW`, `CreateFileW`,
//!   `GetNamedPipeClientProcessId`, `OpenProcessToken`, and `SetEntriesInAclW`
//!   with owner-only DACLs and `PIPE_REJECT_REMOTE_CLIENTS`.

/// Return the Windows named pipe path for a keeper with random hex suffix
/// `random_hex` (RFC 0009 §6).
#[must_use]
pub fn keeper_pipe_name(random_hex: &str) -> String {
    format!(r"\\.\pipe\axp-keeper-{random_hex}")
}

#[cfg(unix)]
mod unix_imp {
    #[cfg(target_os = "linux")]
    use std::ffi::CString;
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    /// Maximum file descriptors passed in a single `SCM_RIGHTS` message (Linux `SCM_MAX_FD`).
    const MAX_SCM_RIGHTS_FDS: usize = 253;

    /// Backlog passed to `listen(2)` on the keeper rendezvous socket (RFC 0009 §6).
    const KEEPER_LISTEN_BACKLOG: libc::c_int = 128;

    #[repr(C)]
    #[derive(Clone, Copy)]
    union CmsgAlign {
        _u64: u64,
        _hdr: libc::cmsghdr,
    }

    #[cfg(target_os = "linux")]
    fn open_dir_fd(dir: &Path) -> io::Result<OwnedFd> {
        let c_dir = CString::new(dir.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;
        // SAFETY: `c_dir` is a valid NUL-terminated path; `O_DIRECTORY | O_RDONLY | O_CLOEXEC`
        // opens a directory descriptor without following a non-directory leaf.
        let fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is newly opened and owned solely by this `OwnedFd`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn build_sockaddr_un(path_bytes: &[u8]) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
        if path_bytes.is_empty() || path_bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Unix socket path",
            ));
        }
        // SAFETY: `sockaddr_un` is POD where zero-initialization is valid.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if path_bytes.len() >= addr.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Unix socket path length {} exceeds sun_path capacity {}",
                    path_bytes.len(),
                    addr.sun_path.len() - 1
                ),
            ));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        // SAFETY: `path_bytes.len() < addr.sun_path.len()`, leaving trailing NUL zeroed.
        unsafe {
            std::ptr::copy_nonoverlapping(
                path_bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().cast::<u8>(),
                path_bytes.len(),
            );
        }
        let len = offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1;
        let socklen = libc::socklen_t::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "sockaddr_un length overflow")
        })?;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            addr.sun_len = u8::try_from(len)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sun_len overflow"))?;
        }
        Ok((addr, socklen))
    }

    fn set_nonblocking_fd(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fd` is a valid open socket descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid and `flags | O_NONBLOCK` preserves existing flags.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Bind and listen on `<keeper_dir>/sock` with mode `0600`, `O_NONBLOCK`,
    /// and backlog `>= 128` (RFC 0009 §6).
    ///
    /// On Linux, opens `keeper_dir` with `O_DIRECTORY | O_RDONLY | O_CLOEXEC` and
    /// binds `/proc/self/fd/<dirfd>/sock` so long `state_dir` paths never hit
    /// the 108-byte `sun_path` limit.
    ///
    /// # Errors
    ///
    /// Returns any OS error encountered removing a stale socket, binding, setting
    /// permissions, enabling nonblocking mode, or calling `listen`.
    pub fn bind_keeper_unix_listener(keeper_dir: &Path) -> io::Result<UnixListener> {
        #[cfg(target_os = "linux")]
        {
            let dir_fd = open_dir_fd(keeper_dir)?;
            // SAFETY: `dir_fd` is an open directory fd and `c"sock"` is NUL-terminated.
            if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c"sock".as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(err);
                }
            }

            // SAFETY: creates a cloexec AF_UNIX stream socket.
            let raw_sock =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw_sock < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw_sock` is newly created and owned here.
            let sock_fd = unsafe { OwnedFd::from_raw_fd(raw_sock) };

            let proc_sock = format!("/proc/self/fd/{}/sock", dir_fd.as_raw_fd());
            let (addr, addr_len) = build_sockaddr_un(proc_sock.as_bytes())?;

            // SAFETY: `sock_fd` is valid and `addr` has length `addr_len`.
            if unsafe {
                libc::bind(
                    sock_fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `dir_fd` is an open directory fd and `c"sock"` was just bound inside it.
            if unsafe { libc::fchmodat(dir_fd.as_raw_fd(), c"sock".as_ptr(), 0o600, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }

            set_nonblocking_fd(sock_fd.as_raw_fd())?;

            // SAFETY: `sock_fd` is bound and ready to listen with backlog >= 128.
            if unsafe { libc::listen(sock_fd.as_raw_fd(), KEEPER_LISTEN_BACKLOG) } != 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(UnixListener::from(sock_fd))
        }

        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::PermissionsExt;

            let sock_path = keeper_dir.join("sock");
            match std::fs::remove_file(&sock_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }

            // SAFETY: creates an AF_UNIX stream socket.
            let raw_sock = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if raw_sock < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw_sock` is newly created and owned here.
            let sock_fd = unsafe { OwnedFd::from_raw_fd(raw_sock) };
            // SAFETY: `sock_fd` is valid; marks descriptor close-on-exec.
            if unsafe { libc::fcntl(sock_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let (addr, addr_len) = build_sockaddr_un(sock_path.as_os_str().as_encoded_bytes())?;
            // SAFETY: `sock_fd` is valid and `addr` has length `addr_len`.
            if unsafe {
                libc::bind(
                    sock_fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }

            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
            set_nonblocking_fd(sock_fd.as_raw_fd())?;

            // SAFETY: `sock_fd` is bound and ready to listen with backlog >= 128.
            if unsafe { libc::listen(sock_fd.as_raw_fd(), KEEPER_LISTEN_BACKLOG) } != 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(UnixListener::from(sock_fd))
        }
    }

    /// Connect to `<keeper_dir>/sock` (RFC 0009 §6).
    ///
    /// On Linux, connects via `/proc/self/fd/<dirfd>/sock` so long `state_dir`
    /// paths never exceed `sun_path`.
    ///
    /// # Errors
    ///
    /// Returns any OS error encountered opening `keeper_dir` or connecting.
    pub fn connect_keeper_unix_stream(keeper_dir: &Path) -> io::Result<UnixStream> {
        #[cfg(target_os = "linux")]
        {
            let dir_fd = open_dir_fd(keeper_dir)?;
            let proc_sock = format!("/proc/self/fd/{}/sock", dir_fd.as_raw_fd());
            UnixStream::connect(proc_sock)
        }
        #[cfg(not(target_os = "linux"))]
        {
            // `keeper_dir` is created with mode 0700, restricting socket access to the owner.
            UnixStream::connect(keeper_dir.join("sock"))
        }
    }

    /// Verify that the peer on `stream` runs under the current effective UID
    /// (`SO_PEERCRED` on Linux, `getpeereid` on macOS/BSD) (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns an OS error if querying peer credentials fails or the platform
    /// lacks a supported credential check.
    pub fn verify_unix_peer_same_uid(stream: &UnixStream) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `libc::ucred` is POD where zeroed bytes are valid.
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: `stream` is an open Unix socket and `cred` has `len` bytes.
            if unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut cred).cast::<libc::c_void>(),
                    &raw mut len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if len != size_of::<libc::ucred>() as libc::socklen_t {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short SO_PEERCRED payload",
                ));
            }
            // SAFETY: `geteuid` is always safe and cannot fail.
            let my_euid = unsafe { libc::geteuid() };
            Ok(cred.uid == my_euid)
        }

        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let mut peer_euid: libc::uid_t = 0;
            let mut peer_egid: libc::gid_t = 0;
            // SAFETY: `stream` is open and output pointers are valid stack storage.
            if unsafe {
                libc::getpeereid(stream.as_raw_fd(), &raw mut peer_euid, &raw mut peer_egid)
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `geteuid` is always safe and cannot fail.
            let my_euid = unsafe { libc::geteuid() };
            Ok(peer_euid == my_euid)
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        {
            let _ = stream;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer UID check is unsupported on this Unix target",
            ))
        }
    }

    /// Send file descriptors `fds` over `stream` using `SCM_RIGHTS` with a
    /// 1-byte dummy payload (RFC 0009 §10).
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if `fds.len()` exceeds 253 or any OS `sendmsg` error.
    pub fn send_fds_unix(stream: &UnixStream, fds: &[RawFd]) -> io::Result<()> {
        if fds.len() > MAX_SCM_RIGHTS_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many fds for SCM_RIGHTS: {}", fds.len()),
            ));
        }

        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&raw mut dummy).cast::<libc::c_void>(),
            iov_len: 1,
        };
        // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;

        let mut cbuf: Vec<CmsgAlign> = Vec::new();
        if !fds.is_empty() {
            let payload_bytes = u32::try_from(std::mem::size_of_val(fds))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "fd list too large"))?;
            // SAFETY: `CMSG_SPACE` and `CMSG_LEN` compute sizes for `payload_bytes`.
            let space = unsafe { libc::CMSG_SPACE(payload_bytes) } as usize;
            // SAFETY: `CMSG_LEN` returns header + payload length.
            let cmsg_len = unsafe { libc::CMSG_LEN(payload_bytes) };
            cbuf.resize(
                space.div_ceil(size_of::<CmsgAlign>()),
                CmsgAlign { _u64: 0 },
            );
            msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
            #[allow(clippy::useless_conversion)]
            {
                msg.msg_controllen = space.try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "cmsg space overflow")
                })?;
            }

            // SAFETY: `msg` has valid `msg_control` sized at least `CMSG_SPACE(payload_bytes)`.
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            if cmsg.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CMSG_FIRSTHDR returned null",
                ));
            }
            // SAFETY: `cmsg` points into aligned `cbuf` with space for `fds.len()` `c_int`s.
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                #[allow(clippy::useless_conversion)]
                {
                    (*cmsg).cmsg_len = cmsg_len.try_into().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "cmsg_len overflow")
                    })?;
                }
                let data = libc::CMSG_DATA(cmsg);
                for (idx, &fd) in fds.iter().enumerate() {
                    let raw: libc::c_int = fd;
                    std::ptr::copy_nonoverlapping(
                        (&raw const raw).cast::<u8>(),
                        data.add(idx * size_of::<libc::c_int>()),
                        size_of::<libc::c_int>(),
                    );
                }
            }
        }

        #[cfg(target_os = "linux")]
        let flags: libc::c_int = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags: libc::c_int = 0;

        loop {
            // SAFETY: `stream` is open and `msg` points to valid live buffers.
            let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, flags) };
            if rc > 0 {
                return Ok(());
            }
            if rc == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
    }

    /// Receive up to `max_fds` file descriptors via `SCM_RIGHTS` over `stream`
    /// (RFC 0009 §10).
    ///
    /// Marks every received descriptor `FD_CLOEXEC` (`MSG_CMSG_CLOEXEC` on
    /// Linux, `fcntl(FD_CLOEXEC)` on macOS/BSD).
    ///
    /// # Errors
    ///
    /// Returns `UnexpectedEof` on peer close, `InvalidData` on truncated control
    /// data or excess descriptors, or any OS `recvmsg` error.
    pub fn recv_fds_unix(stream: &UnixStream, max_fds: usize) -> io::Result<Vec<OwnedFd>> {
        let cap_fds = max_fds.min(MAX_SCM_RIGHTS_FDS);
        let payload_bytes = u32::try_from(cap_fds * size_of::<libc::c_int>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "max_fds overflow"))?;
        // SAFETY: `CMSG_SPACE` computes control buffer capacity.
        let space = unsafe { libc::CMSG_SPACE(payload_bytes) } as usize;
        let mut cbuf = vec![CmsgAlign { _u64: 0 }; space.div_ceil(size_of::<CmsgAlign>())];

        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&raw mut dummy).cast::<libc::c_void>(),
            iov_len: 1,
        };
        // SAFETY: `libc::msghdr` is POD where zeroed bytes are valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        if !cbuf.is_empty() {
            msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
            #[allow(clippy::useless_conversion)]
            {
                msg.msg_controllen = space.try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "cmsg space overflow")
                })?;
            }
        }

        #[cfg(target_os = "linux")]
        let flags: libc::c_int = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags: libc::c_int = 0;

        let n = loop {
            // SAFETY: `stream` is open and `msg` points to valid writable buffers.
            let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, flags) };
            if rc >= 0 {
                break rc;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        };

        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }

        let mut received = Vec::new();
        // SAFETY: `CMSG_LEN(0)` computes header length for zero data bytes.
        let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
        // SAFETY: `msg` was populated by `recvmsg` using `cbuf`.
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
            if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && len >= hdr_len {
                let count = (len - hdr_len) / size_of::<libc::c_int>();
                for idx in 0..count {
                    let mut raw_fd: libc::c_int = -1;
                    // SAFETY: `len >= hdr_len + count * size_of::<c_int>()`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            data.add(idx * size_of::<libc::c_int>()),
                            (&raw mut raw_fd).cast::<u8>(),
                            size_of::<libc::c_int>(),
                        );
                    }
                    if raw_fd >= 0 {
                        // SAFETY: `raw_fd` was just delivered to this process by `SCM_RIGHTS`.
                        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                        #[cfg(not(target_os = "linux"))]
                        {
                            // SAFETY: `owned` is an open descriptor owned here.
                            if unsafe {
                                libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC)
                            } < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                        }
                        received.push(owned);
                    }
                }
            }
            // SAFETY: `msg` and `cmsg` are valid for control header traversal.
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }

        if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SCM_RIGHTS message truncated",
            ));
        }
        if received.len() > max_fds {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "received {} file descriptors, exceeding max_fds {max_fds}",
                    received.len()
                ),
            ));
        }
        Ok(received)
    }

    fn redirect_stdio_to_dev_null() {
        // SAFETY: `c"/dev/null"` is a static NUL-terminated literal.
        let mut null_fd =
            unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if null_fd < 0 {
            // SAFETY: fallback read-only open if O_RDWR fails.
            null_fd =
                unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        }
        if null_fd < 0 {
            return;
        }
        for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if null_fd == target {
                continue;
            }
            loop {
                // SAFETY: `null_fd` is valid and `target` is 0, 1, or 2.
                let rc = unsafe { libc::dup2(null_fd, target) };
                if rc >= 0 {
                    break;
                }
                if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
        }
        if null_fd > 2 {
            // SAFETY: `null_fd` is an extra descriptor duplicated onto 0/1/2.
            unsafe {
                let _ = libc::close(null_fd);
            }
        }
    }

    fn parse_fd_decimal(bytes: &[u8]) -> Option<RawFd> {
        if bytes.is_empty() {
            return None;
        }
        let mut val: i32 = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
        }
        Some(val)
    }

    /// Close all open descriptors `>= 3` not listed in `keep` and redirect
    /// `stdin`/`stdout`/`stderr` to `/dev/null` (RFC 0009 §4).
    pub fn close_extra_fds_except(keep: &[RawFd]) {
        redirect_stdio_to_dev_null();

        #[cfg(target_os = "linux")]
        let fd_dir = c"/proc/self/fd";
        #[cfg(not(target_os = "linux"))]
        let fd_dir = c"/dev/fd";

        // SAFETY: `fd_dir` is a static NUL-terminated literal.
        let dir = unsafe { libc::opendir(fd_dir.as_ptr()) };
        if !dir.is_null() {
            // SAFETY: `dir` is a valid non-null `DIR *`.
            let dir_fd = unsafe { libc::dirfd(dir) };
            let mut to_close = Vec::new();
            loop {
                // SAFETY: `dir` is valid and open.
                let entry = unsafe { libc::readdir(dir) };
                if entry.is_null() {
                    break;
                }
                // SAFETY: `entry` is non-null and `d_name` is NUL-terminated.
                let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
                if let Some(fd) = parse_fd_decimal(name.to_bytes())
                    && fd >= 3
                    && fd != dir_fd
                    && !keep.contains(&fd)
                {
                    to_close.push(fd);
                }
            }
            // SAFETY: `dir` was opened by `opendir` and is closed once here.
            unsafe {
                let _ = libc::closedir(dir);
            }
            for fd in to_close {
                // SAFETY: `fd >= 3` was enumerated as open and is not in `keep`.
                unsafe {
                    let _ = libc::close(fd);
                }
            }
            return;
        }

        // Fallback when `/proc/self/fd` or `/dev/fd` is unavailable.
        // SAFETY: `sysconf(_SC_OPEN_MAX)` queries the descriptor limit.
        let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        let limit: RawFd = if open_max > 3 {
            open_max.min(4096) as RawFd
        } else {
            4096
        };
        for fd in 3..limit {
            if !keep.contains(&fd) {
                // SAFETY: closing an unused fd returns `EBADF` harmlessly.
                unsafe {
                    let _ = libc::close(fd);
                }
            }
        }
    }

    /// Return `(pid, start_time, boot_id)` for the running Unix process.
    ///
    /// Compatible with [`crate::ProcessGroupIdentity`] when the process is a
    /// session/group leader.
    ///
    /// # Errors
    ///
    /// Returns an OS error if process start time or boot id cannot be read.
    pub fn current_unix_process_identity() -> io::Result<(u32, u64, String)> {
        let pid = std::process::id();
        #[cfg(target_os = "linux")]
        if let Err(err) = std::fs::metadata("/proc/self/stat") {
            return Err(io::Error::new(
                err.kind(),
                format!(
                    "/proc filesystem is required on Linux for keeper process teardown/identity: {err}"
                ),
            ));
        }
        let boot_id = read_boot_id().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "cannot read Unix boot id")
        })?;
        let start = read_proc_start_time(pid)
            .ok_or_else(|| io::Error::other("cannot read current process start time"))?;
        Ok((pid, start, boot_id))
    }

    /// Return whether a Unix process `(pid, start_time, boot_id)` is still
    /// running in the same boot with the matching start time.
    #[must_use]
    pub fn is_unix_process_alive(pid: u32, start_time: u64, boot_id: &str) -> bool {
        if pid == 0 || boot_id.is_empty() {
            return false;
        }
        if read_boot_id().as_deref() != Some(boot_id) {
            return false;
        }
        read_proc_start_time(pid) == Some(start_time)
    }

    #[cfg(target_os = "linux")]
    fn read_boot_id() -> Option<String> {
        let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    #[cfg(target_os = "linux")]
    fn read_proc_start_time(pid: u32) -> Option<u64> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let close = stat.iter().rposition(|&b| b == b')')?;
        let rest = stat.get(close + 1..)?;
        let mut fields = rest
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty());
        let state = fields.next()?;
        if state == b"Z" || state == b"X" {
            return None;
        }
        // Field 3 (state) was index 0; field 22 (starttime) is 19 items further.
        let start_bytes = fields.nth(18)?;
        std::str::from_utf8(start_bytes).ok()?.parse::<u64>().ok()
    }

    #[cfg(target_os = "macos")]
    fn read_boot_id() -> Option<String> {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: `sysctlbyname` reads `kern.bootsessionuuid` into `buf`.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            let bytes = buf.get(..len.min(buf.len()))?;
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            if let Ok(uuid) = std::str::from_utf8(&bytes[..end]) {
                let uuid = uuid.trim();
                if !uuid.is_empty() {
                    return Some(format!("uuid:{uuid}"));
                }
            }
        }
        let mut tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut tv_len = size_of::<libc::timeval>();
        // SAFETY: `sysctlbyname` reads `kern.boottime` into `tv`.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                (&raw mut tv).cast(),
                &raw mut tv_len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && tv_len == size_of::<libc::timeval>())
            .then(|| format!("{}.{:06}", tv.tv_sec, tv.tv_usec))
    }

    #[cfg(target_os = "macos")]
    fn read_proc_start_time(pid: u32) -> Option<u64> {
        let c_pid = libc::pid_t::try_from(pid).ok()?;
        // SAFETY: `proc_bsdinfo` is POD where zeroed bytes are valid.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: `info` is valid for `size` bytes of writes.
        let n = unsafe {
            libc::proc_pidinfo(
                c_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        if n != size || info.pbi_status == 5 {
            return None;
        }
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn read_boot_id() -> Option<String> {
        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn read_proc_start_time(_pid: u32) -> Option<u64> {
        None
    }

    fn stop_unix_via_kill(
        pid: u32,
        c_pid: libc::pid_t,
        expected_start: u64,
        expected_boot: &str,
        grace: std::time::Duration,
    ) -> bool {
        if !is_unix_process_alive(pid, expected_start, expected_boot) {
            return false;
        }
        // SAFETY: `c_pid > 0` and identity was just verified.
        if unsafe { libc::kill(c_pid, libc::SIGTERM) } != 0 {
            // `ESRCH`: the process is gone. `EPERM`: it is not ours to stop.
            // Either way nothing was signaled.
            return false;
        }
        // SAFETY: `c_pid > 0`; `SIGCONT` wakes stopped jobs so `SIGTERM` is delivered.
        unsafe {
            let _ = libc::kill(c_pid, libc::SIGCONT);
        }

        let deadline = std::time::Instant::now() + grace;
        while std::time::Instant::now() < deadline {
            if !is_unix_process_alive(pid, expected_start, expected_boot) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        if is_unix_process_alive(pid, expected_start, expected_boot) {
            // SAFETY: `c_pid > 0` and identity was re-verified immediately before `SIGKILL`.
            unsafe {
                let _ = libc::kill(c_pid, libc::SIGKILL);
            }
            let kill_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < kill_deadline {
                if !is_unix_process_alive(pid, expected_start, expected_boot) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        true
    }

    /// Stop a Unix process verified by `(pid, expected_start, expected_boot)`
    /// (RFC 0009 §12).
    ///
    /// On Linux uses `pidfd_open` + `pidfd_send_signal`, re-verifying identity
    /// after opening the `pidfd` so a reused PID is never signaled. Falls back
    /// to `kill` when `pidfd_open` fails with `ENOSYS` or `EPERM`, or
    /// `pidfd_send_signal` fails with `ENOSYS`. Returns `true` only if a live
    /// matching process was signaled. A signal refused with `EPERM` returns
    /// `false`.
    pub fn stop_unix_process_by_identity(
        pid: u32,
        expected_start: u64,
        expected_boot: &str,
        grace: std::time::Duration,
    ) -> bool {
        if !is_unix_process_alive(pid, expected_start, expected_boot) {
            return false;
        }
        let Ok(c_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if c_pid <= 0 {
            return false;
        }

        #[cfg(target_os = "linux")]
        {
            // SAFETY: `SYS_pidfd_open` takes `(pid_t, flags)`.
            let raw_pidfd =
                unsafe { libc::syscall(libc::SYS_pidfd_open, c_pid, 0 as libc::c_uint) };
            if raw_pidfd >= 0 {
                // SAFETY: `raw_pidfd` is a newly opened pidfd owned here.
                let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) };
                if !is_unix_process_alive(pid, expected_start, expected_boot) {
                    return false;
                }
                // SAFETY: `pidfd` is valid and `siginfo` is null.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGTERM,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_uint,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error().raw_os_error();
                    if err == Some(libc::ENOSYS) {
                        drop(pidfd);
                        return stop_unix_via_kill(
                            pid,
                            c_pid,
                            expected_start,
                            expected_boot,
                            grace,
                        );
                    }
                    // `ESRCH`: the process is gone. `EPERM` and any other
                    // error: nothing was signaled.
                    return false;
                }
                // SAFETY: `pidfd` is valid and `siginfo` is null.
                unsafe {
                    let _ = libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGCONT,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_uint,
                    );
                }

                let deadline = std::time::Instant::now() + grace;
                while std::time::Instant::now() < deadline {
                    if !is_unix_process_alive(pid, expected_start, expected_boot) {
                        return true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }

                if is_unix_process_alive(pid, expected_start, expected_boot) {
                    // SAFETY: `pidfd` still refers to the verified process.
                    unsafe {
                        let _ = libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            pidfd.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0 as libc::c_uint,
                        );
                    }
                    let kill_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(2);
                    while std::time::Instant::now() < kill_deadline {
                        if !is_unix_process_alive(pid, expected_start, expected_boot) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
                return true;
            }

            let err = io::Error::last_os_error().raw_os_error();
            if err == Some(libc::ENOSYS) || err == Some(libc::EPERM) {
                return stop_unix_via_kill(pid, c_pid, expected_start, expected_boot, grace);
            }
            false
        }

        #[cfg(not(target_os = "linux"))]
        {
            stop_unix_via_kill(pid, c_pid, expected_start, expected_boot, grace)
        }
    }

    /// Return the set of executable paths currently referenced by `pids`
    /// (Linux `/proc/<pid>/exe`; empty on other Unix targets).
    #[must_use]
    pub fn live_exe_paths_for_pids(pids: &[u32]) -> std::collections::HashSet<std::path::PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let mut paths = std::collections::HashSet::new();
            for &pid in pids {
                if let Ok(path) = std::fs::read_link(format!("/proc/{pid}/exe")) {
                    paths.insert(path);
                }
            }
            paths
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pids;
            std::collections::HashSet::new()
        }
    }
}

#[cfg(unix)]
pub use unix_imp::{
    bind_keeper_unix_listener, close_extra_fds_except, connect_keeper_unix_stream,
    current_unix_process_identity, is_unix_process_alive, live_exe_paths_for_pids, recv_fds_unix,
    send_fds_unix, stop_unix_process_by_identity, verify_unix_peer_same_uid,
};

#[cfg(windows)]
mod win_imp {
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY,
        ERROR_SEM_TIMEOUT, FILETIME, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, CopySid, EqualSid, GetLengthSid, GetTokenInformation, InitializeSecurityDescriptor,
        IsValidSid, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        PeekNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, TerminateProcess,
    };

    use crate::windows::{WindowsJobObject, is_peer_in_job};

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `SetEntriesInAclW`.
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct RawHandleGuard(HANDLE);

    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid Win32 handle owned here.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn process_user_sid(process_handle: HANDLE) -> io::Result<Vec<u32>> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `process_handle` is a valid process handle.
        if unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token_guard = RawHandleGuard(raw_token);
        let mut needed: u32 = 0;
        // SAFETY: queries buffer size for `TokenUser`.
        unsafe {
            let _ = GetTokenInformation(raw_token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
            return Err(err);
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned with `needed` bytes.
        if unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetTokenInformation` populated `TOKEN_USER` at `buf`.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let psid = token_user.User.Sid;
        // SAFETY: `psid` points inside `buf`.
        if unsafe { psid.is_null() || IsValidSid(psid) == 0 } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid user SID",
            ));
        }
        // SAFETY: `IsValidSid` succeeded above.
        let sid_len = unsafe { GetLengthSid(psid) } as usize;
        let mut words = vec![0u32; sid_len.div_ceil(4)];
        // SAFETY: `words` is 4-byte aligned with `sid_len` bytes.
        if unsafe { CopySid(sid_len as u32, words.as_mut_ptr().cast::<c_void>(), psid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(words)
    }

    struct OwnerOnlySecurity {
        _user_sid: Vec<u32>,
        _acl: LocalMemGuard,
        sd: SECURITY_DESCRIPTOR,
    }

    impl OwnerOnlySecurity {
        fn new() -> io::Result<Self> {
            // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
            let user_sid = process_user_sid(unsafe { GetCurrentProcess() })?;
            let psid = user_sid.as_ptr() as PSID;
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS_MASK,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: ptr::null_mut(),
                    MultipleTrusteeOperation: 0,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: psid as _,
                },
            };
            let mut acl: *mut ACL = ptr::null_mut();
            // SAFETY: `user_sid` outlives `SetEntriesInAclW`.
            let err = unsafe { SetEntriesInAclW(1, &ea, ptr::null(), &mut acl) };
            if err != 0 || acl.is_null() {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            let acl_guard = LocalMemGuard(acl.cast::<c_void>());
            let mut sd = SECURITY_DESCRIPTOR::default();
            let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
            // SAFETY: `sd` is valid stack storage.
            if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `acl` stays valid for `OwnerOnlySecurity`'s lifetime.
            if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                _user_sid: user_sid,
                _acl: acl_guard,
                sd,
            })
        }

        fn security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut self.sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                bInheritHandle: 0,
            }
        }
    }

    /// Create a keeper named pipe instance with an owner-only DACL,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, and optional `FILE_FLAG_FIRST_PIPE_INSTANCE`
    /// (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns any Win32 error building the owner-only DACL or creating the pipe.
    pub fn create_keeper_named_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> io::Result<OwnedHandle> {
        let mut sec = OwnerOnlySecurity::new()?;
        let sa = sec.security_attributes();
        let name_w = to_wide_nul(pipe_name);
        let first_flag = if first_instance {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        // SAFETY: `name_w` is NUL-terminated and `sa` owns valid SD/ACL for the call.
        let raw = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first_flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly created valid pipe handle owned here.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) })
    }

    /// Create one overlapped keeper pipe instance registered with the current
    /// tokio runtime. The instance has the same security as
    /// [`create_keeper_named_pipe_server`].
    ///
    /// # Errors
    ///
    /// Returns any Win32 error creating the pipe, or an error registering it
    /// with the runtime. Call it inside a tokio runtime.
    pub fn create_keeper_pipe_server_async(
        pipe_name: &str,
        first_instance: bool,
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        use std::os::windows::io::IntoRawHandle as _;
        let handle = create_keeper_named_pipe_server(pipe_name, first_instance)?;
        // SAFETY: `handle` is an owned overlapped named-pipe server handle
        // that nothing else uses. Ownership moves to the returned server.
        unsafe {
            tokio::net::windows::named_pipe::NamedPipeServer::from_raw_handle(
                handle.into_raw_handle(),
            )
        }
    }

    /// Open the client end of keeper pipe `pipe_name` as an overlapped
    /// tokio client, retrying while every instance is busy, until `deadline`
    /// (RFC 0009 §6). The keeper may only identify the caller, not
    /// impersonate it.
    ///
    /// # Errors
    ///
    /// Returns `TimedOut` when `deadline` passes, or the Win32 open error.
    pub async fn connect_keeper_pipe_client_async(
        pipe_name: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        const BUSY_RETRY: std::time::Duration = std::time::Duration::from_millis(10);
        loop {
            match tokio::net::windows::named_pipe::ClientOptions::new()
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(pipe_name)
            {
                Ok(client) => return Ok(client),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() + BUSY_RETRY >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for keeper named pipe",
                ));
            }
            tokio::time::sleep(BUSY_RETRY).await;
        }
    }

    /// Connect to a keeper named pipe at `pipe_name` (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns any Win32 error opening the named pipe.
    pub fn connect_keeper_named_pipe(pipe_name: &str) -> io::Result<OwnedHandle> {
        connect_keeper_named_pipe_with_timeout(pipe_name, std::time::Duration::from_secs(2))
    }

    /// Connect to a keeper named pipe at `pipe_name` bounded by `timeout`
    /// using `WaitNamedPipeW` on `ERROR_PIPE_BUSY` (RFC 0009 §6).
    ///
    /// # Errors
    ///
    /// Returns `TimedOut` if `timeout` elapses before a pipe instance becomes
    /// available, or any Win32 error opening the named pipe.
    pub fn connect_keeper_named_pipe_with_timeout(
        pipe_name: &str,
        timeout: std::time::Duration,
    ) -> io::Result<OwnedHandle> {
        let name_w = to_wide_nul(pipe_name);
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // SAFETY: `name_w` is NUL-terminated UTF-16.
            let raw = unsafe {
                CreateFileW(
                    name_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
                // SAFETY: `raw` is a newly opened pipe handle owned here.
                return Ok(unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(err);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for keeper named pipe",
                ));
            }
            let wait_ms = remaining.as_millis().clamp(1, u32::MAX as u128) as u32;
            // SAFETY: `name_w` is NUL-terminated UTF-16.
            if unsafe { WaitNamedPipeW(name_w.as_ptr(), wait_ms) } == 0 {
                let wait_err = io::Error::last_os_error();
                if wait_err.raw_os_error() == Some(ERROR_SEM_TIMEOUT as i32)
                    || std::time::Instant::now() >= deadline
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for keeper named pipe",
                    ));
                }
                std::thread::sleep(
                    std::time::Duration::from_millis(5)
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
        }
    }

    /// Report whether any instance of the pipe `pipe_name` exists, busy or not.
    #[must_use]
    pub fn keeper_named_pipe_exists(pipe_name: &str) -> bool {
        let name_w = to_wide_nul(pipe_name);
        // SAFETY: `name_w` is NUL-terminated UTF-16.
        if unsafe { WaitNamedPipeW(name_w.as_ptr(), 1) } != 0 {
            return true;
        }
        // SAFETY: `GetLastError` reads the calling thread's last-error code.
        unsafe { GetLastError() != ERROR_FILE_NOT_FOUND }
    }

    /// Poll `pipe` with `PeekNamedPipe` up to `timeout` until at least 1 byte
    /// is available to read without blocking `ReadFile` indefinitely.
    /// Returns the number of bytes available.
    ///
    /// # Errors
    ///
    /// Returns `TimedOut` if no data arrives before `timeout`, or any Win32
    /// pipe error (such as `ERROR_BROKEN_PIPE`).
    pub fn wait_named_pipe_readable(
        pipe: &std::fs::File,
        timeout: std::time::Duration,
    ) -> io::Result<usize> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let mut avail: u32 = 0;
            // SAFETY: `pipe` is a valid open named pipe handle and `avail` is writable.
            if unsafe {
                PeekNamedPipe(
                    pipe.as_raw_handle() as HANDLE,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut avail,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if avail > 0 {
                return Ok(avail as usize);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for keeper named pipe data",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(5).min(remaining));
        }
    }

    /// Read at most `buf.len()` bytes from `pipe`, waiting no later than
    /// `deadline` for data. The read never blocks past `deadline`, because it
    /// asks only for bytes that `PeekNamedPipe` reports as available.
    ///
    /// # Errors
    ///
    /// Returns `TimedOut` if no data arrives before `deadline`, or any Win32
    /// pipe error (such as `ERROR_BROKEN_PIPE`).
    pub fn read_named_pipe_until(
        pipe: &std::fs::File,
        buf: &mut [u8],
        deadline: std::time::Instant,
    ) -> io::Result<usize> {
        use std::io::Read as _;
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let avail = wait_named_pipe_readable(pipe, remaining)?;
        let n = buf.len().min(avail);
        let mut reader = pipe;
        reader.read(&mut buf[..n])
    }

    /// Check that the client of a connected keeper pipe runs as the current
    /// user and, when `job` is given, is not inside `job` (RFC 0009 §6).
    ///
    /// Returns `Ok(false)` for another user, a peer inside `job`, or an
    /// `is_peer_in_job` error. The check fails closed.
    ///
    /// # Errors
    ///
    /// Returns an OS error if `GetNamedPipeClientProcessId` or reading the
    /// peer token fails.
    pub fn verify_named_pipe_peer(
        pipe_handle: RawHandle,
        job: Option<&WindowsJobObject>,
    ) -> io::Result<bool> {
        let mut client_pid: u32 = 0;
        // SAFETY: `pipe_handle` is an open server pipe handle and `client_pid` is writable.
        if unsafe { GetNamedPipeClientProcessId(pipe_handle as HANDLE, &mut client_pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if client_pid == 0 {
            return Ok(false);
        }

        // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
        let my_sid = process_user_sid(unsafe { GetCurrentProcess() })?;
        // SAFETY: opens `client_pid` solely for limited token inspection.
        let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
        if proc_raw.is_null() || proc_raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _proc_guard = RawHandleGuard(proc_raw);
        let peer_sid = process_user_sid(proc_raw)?;
        // SAFETY: both SIDs were validated by `process_user_sid`.
        if unsafe { EqualSid(my_sid.as_ptr() as PSID, peer_sid.as_ptr() as PSID) } == 0 {
            return Ok(false);
        }

        if let Some(job_obj) = job {
            match is_peer_in_job(client_pid, job_obj) {
                Ok(false) => {}
                Ok(true) | Err(_) => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Stop a Windows process verified by `(pid, expected_start_time)`
    /// (RFC 0009 §12).
    ///
    /// Returns `true` if a live matching process was terminated.
    pub fn stop_windows_process_by_identity(pid: u32, expected_start_time: u64) -> bool {
        if !crate::windows::journal::is_owner_process_alive(pid, expected_start_time) {
            return false;
        }
        // SAFETY: opens `pid` solely for identity check and termination.
        let proc_raw = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if proc_raw.is_null() || proc_raw == INVALID_HANDLE_VALUE {
            return false;
        }
        let _proc_guard = RawHandleGuard(proc_raw);

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `proc_raw` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe { GetProcessTimes(proc_raw, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return false;
        }
        let actual_start =
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        if actual_start != expected_start_time
            || exit.dwHighDateTime != 0
            || exit.dwLowDateTime != 0
        {
            return false;
        }
        // SAFETY: `proc_raw` has `PROCESS_TERMINATE` and identity matched.
        unsafe { TerminateProcess(proc_raw, 1) != 0 }
    }
}

#[cfg(windows)]
pub use win_imp::{
    connect_keeper_named_pipe, connect_keeper_named_pipe_with_timeout,
    connect_keeper_pipe_client_async, create_keeper_named_pipe_server,
    create_keeper_pipe_server_async, keeper_named_pipe_exists, read_named_pipe_until,
    stop_windows_process_by_identity, verify_named_pipe_peer,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeper_pipe_name_uses_expected_prefix() {
        assert_eq!(
            keeper_pipe_name("0123456789abcdef"),
            r"\\.\pipe\axp-keeper-0123456789abcdef"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bind_connect_and_verify_peer_uid() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let listener = bind_keeper_unix_listener(dir.path()).expect("bind");

        let mode = std::fs::metadata(dir.path().join("sock"))
            .expect("sock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let mut client = connect_keeper_unix_stream(dir.path()).expect("connect");
        let (mut server, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };

        assert!(verify_unix_peer_same_uid(&server).expect("peer uid"));
        client.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"ping");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_and_connect_work_past_108_byte_path_on_linux() {
        let root = tempfile::tempdir().expect("tempdir");
        let deep = root
            .path()
            .join("a".repeat(50))
            .join("b".repeat(50))
            .join("c".repeat(40));
        std::fs::create_dir_all(&deep).expect("create deep dir");
        assert!(
            deep.join("sock").as_os_str().as_encoded_bytes().len() > 120,
            "path must exceed sun_path limit"
        );

        let listener = bind_keeper_unix_listener(&deep).expect("bind long path");
        let _client = connect_keeper_unix_stream(&deep).expect("connect long path");
        let (_accepted, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
    }

    #[cfg(unix)]
    #[test]
    fn scm_rights_round_trips_file_descriptors() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let (tx, rx) = UnixStream::pair().expect("pair");
        let (a_side, mut b_side) = UnixStream::pair().expect("payload pair");

        send_fds_unix(&tx, &[a_side.as_raw_fd()]).expect("send_fds");
        let mut got = recv_fds_unix(&rx, 4).expect("recv_fds");
        assert_eq!(got.len(), 1);
        let received_stream = UnixStream::from(got.remove(0));
        drop(a_side);

        let mut received_stream = received_stream;
        received_stream.write_all(b"ok").expect("write dup fd");
        let mut buf = [0u8; 2];
        b_side.read_exact(&mut buf).expect("read from peer");
        assert_eq!(&buf, b"ok");

        // Also supports zero fds (1 dummy byte).
        send_fds_unix(&tx, &[]).expect("send zero fds");
        let empty = recv_fds_unix(&rx, 4).expect("recv zero fds");
        assert!(empty.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn current_unix_process_identity_is_alive() {
        let (pid, start, boot) = current_unix_process_identity().expect("own identity");
        assert!(is_unix_process_alive(pid, start, &boot));
        assert!(!is_unix_process_alive(pid, start.saturating_add(1), &boot));
        assert!(!is_unix_process_alive(pid, start, "wrong-boot-id"));
    }
}
