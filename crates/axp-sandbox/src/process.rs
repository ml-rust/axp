//! Process-group termination helper for spawned sandboxed jobs.

/// Send `SIGKILL` to the Unix process group identified by `pgid`.
///
/// Rejects `pgid <= 1` and values above `libc::pid_t::MAX` with
/// [`std::io::ErrorKind::InvalidInput`] so `0` and `-1` are never passed to
/// `kill(2)`. Returns `Ok(())` when the process group no longer exists
/// (`ESRCH`). On non-Unix platforms this is a no-op returning `Ok(())`.
#[cfg(unix)]
pub fn kill_process_group(pgid: u32) -> std::io::Result<()> {
    let Ok(pid) = libc::pid_t::try_from(pgid) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid process group id",
        ));
    };
    if pid <= 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid process group id",
        ));
    }
    let neg_pgid = -pid;
    // SAFETY: `pgid` is validated in `2..=libc::pid_t::MAX`, so `neg_pgid` is
    // strictly `<= -2` (never `0` or `-1`) and targets only that process group.
    let rc = unsafe { libc::kill(neg_pgid, libc::SIGKILL) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(err)
}

/// Send `SIGKILL` to the process group identified by `pgid`.
///
/// On non-Unix platforms this is a no-op returning `Ok(())`.
#[cfg(not(unix))]
pub fn kill_process_group(_pgid: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::kill_process_group;

    #[cfg(unix)]
    #[test]
    fn rejects_zero_pgid() {
        let err = kill_process_group(0).expect_err("pgid 0 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_one_pgid() {
        let err = kill_process_group(1).expect_err("pgid 1 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_overflow_pgid() {
        let err = kill_process_group(u32::MAX).expect_err("pgid u32::MAX must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
