//! An owned descriptor registered with the tokio reactor.

use std::ops::Deref;
use std::os::fd::OwnedFd;

use tokio::io::unix::AsyncFd;

/// An [`AsyncFd`] that owns its descriptor.
///
/// It gives out shared access only. Safe code cannot replace or close the
/// descriptor while the reactor watches it.
#[derive(Debug)]
pub struct OwnedAsyncFd(AsyncFd<OwnedFd>);

impl OwnedAsyncFd {
    /// Register `fd` for read and write readiness. The caller sets `fd`
    /// nonblocking first.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the reactor refuses `fd`.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with I/O enabled.
    pub fn new(fd: OwnedFd) -> std::io::Result<Self> {
        // SAFETY: an `OwnedFd` is open until it drops, and always returns the
        // same descriptor. `AsyncFd` deregisters it before it drops it. No
        // method of this type gives out `&mut OwnedFd` or the `OwnedFd`.
        let registered = unsafe { AsyncFd::register(fd) }?;
        Ok(Self(registered))
    }
}

impl Deref for OwnedAsyncFd {
    type Target = AsyncFd<OwnedFd>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[tokio::test]
    async fn owned_fd_reports_readiness_and_closes_on_drop() {
        let (ours, mut peer) = UnixStream::pair().expect("socket pair");
        ours.set_nonblocking(true).expect("nonblocking");
        let fd = OwnedAsyncFd::new(OwnedFd::from(ours)).expect("register");
        peer.write_all(b"x").expect("write");
        drop(fd.readable().await.expect("readable"));
        drop(fd);
        assert!(peer.write_all(b"x").is_err(), "the descriptor stays open");
    }

    #[tokio::test]
    async fn a_descriptor_the_reactor_refuses_is_an_error() {
        let dir = std::fs::File::open("/").expect("open a directory");
        // Linux epoll refuses directories. kqueue accepts them.
        let registered = OwnedAsyncFd::new(OwnedFd::from(dir));
        assert_eq!(registered.is_err(), cfg!(target_os = "linux"));
    }
}
