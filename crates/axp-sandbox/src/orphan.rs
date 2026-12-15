//! Process groups that outlive a crashed host.
//!
//! A Unix job or terminal runs in its own process group. When the host
//! crashes, nothing kills that group, so a durable host records each group's
//! identity and kills the group at its next start. The identity guards against
//! a reused id: the kill happens only in the same boot, and only when the
//! group is still the one the host started.
//!
//! The group leader writes its own identity to a [`SpawnLog`], after `fork`
//! and before `exec`. No program of the job runs before its record exists, so
//! a host crash at any moment leaves no group unrecorded. The record must only
//! outlive the host process, so it stays in the page cache: a power loss ends
//! the group as well.
//!
//! Windows needs none of this: a Job Object with `KILL_ON_JOB_CLOSE` ends the
//! tree when the host process ends.

use serde::{Deserialize, Serialize};

/// What identifies a process group the host started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessGroupIdentity {
    /// The process group id, equal to the leader's process id.
    pub pgid: u32,
    /// The session id of the leader.
    pub sid: u32,
    /// The boot the group ran in.
    pub boot: String,
    /// The leader's start time: clock ticks since boot on Linux, microseconds
    /// since the Unix epoch on macOS.
    pub leader_start: u64,
}

/// An append-only file of the process groups a host started for one job or
/// terminal. Each line is written by the group's leader itself.
#[derive(Debug, Clone)]
pub struct SpawnLog {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    file: std::sync::Arc<std::fs::File>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    boot: std::sync::Arc<[u8]>,
}

/// Longest boot id a [`SpawnLog`] line holds.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const MAX_BOOT_ID: usize = 96;

impl SpawnLog {
    /// Open or create the log at `path` with mode `0600`.
    ///
    /// # Errors
    ///
    /// Returns the open error, or `Unsupported` when the boot id cannot be
    /// read or on a platform without process groups.
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::fs::OpenOptionsExt;

            let boot = sys::boot_id()
                .filter(|b| b.len() <= MAX_BOOT_ID && !b.contains(char::is_whitespace))
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::Unsupported, "cannot read the boot id")
                })?;
            let file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC)
                .open(path)?;
            Ok(Self {
                file: std::sync::Arc::new(file),
                boot: std::sync::Arc::from(boot.into_bytes()),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = path;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "process groups are Unix only",
            ))
        }
    }

    /// Make the child of `cmd` append its identity before it runs anything.
    ///
    /// The child must lead its own process group: the hook makes it the
    /// leader when it is not one yet. Register this after a hook that starts
    /// a new session, and before any sandbox hook: the child reads
    /// `/proc/self/stat` on Linux. When the line cannot be written, the
    /// spawn fails, so no unrecorded group ever runs.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn install(&self, cmd: &mut std::process::Command) {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;

        let file = std::sync::Arc::clone(&self.file);
        let boot = std::sync::Arc::clone(&self.boot);
        let hook = move || -> std::io::Result<()> {
            // SAFETY: `getpid` and `getpgrp` are async-signal-safe and cannot
            // fail. `setpgid(0, 0)` makes this child the leader of a new group,
            // which is what the caller asked for.
            unsafe {
                if libc::getpgrp() != libc::getpid() && libc::setpgid(0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            let me = sys::own_info()?;
            // SAFETY: `getpid` is async-signal-safe and cannot fail.
            let pid = unsafe { libc::getpid() };
            if u32::try_from(pid).ok() != Some(me.pgrp) {
                // Only a group leader's record names its group.
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            let mut line = [0u8; MAX_BOOT_ID + 72];
            let len = format_line(&mut line, &boot, me.pgrp, me.sid, me.start)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
            // SAFETY: `file` stays open for the closure's life. `write(2)` is
            // async-signal-safe. One `write` to an `O_APPEND` file lands whole.
            let n = unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), len) };
            if usize::try_from(n).ok() != Some(len) {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: the closure runs between `fork` and `exec`. It allocates
        // nothing and calls only async-signal-safe functions: `getpid`,
        // `open`, `read`, `close`, `getsid`, `proc_pidinfo` and `write`.
        unsafe {
            cmd.pre_exec(hook);
        }
    }
}

/// Write `<boot> <pgid> <sid> <start>\n` into `buf` without allocating.
/// Returns the length, or `None` when `buf` is too small.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn format_line(buf: &mut [u8], boot: &[u8], pgid: u32, sid: u32, start: u64) -> Option<usize> {
    let mut at = 0;
    let mut put = |bytes: &[u8]| -> Option<()> {
        buf.get_mut(at..at + bytes.len())?.copy_from_slice(bytes);
        at += bytes.len();
        Some(())
    };
    let mut digits = [0u8; 20];
    put(boot)?;
    for n in [u64::from(pgid), u64::from(sid), start] {
        put(b" ")?;
        put(decimal(n, &mut digits))?;
    }
    put(b"\n")?;
    Some(at)
}

/// `n` in decimal, written at the end of `digits`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn decimal(mut n: u64, digits: &mut [u8; 20]) -> &[u8] {
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &digits[i..];
        }
    }
}

/// Read every group a [`SpawnLog`] at `path` holds. A missing file holds
/// none. A line that does not parse is skipped.
#[must_use]
pub fn read_spawn_log(path: &std::path::Path) -> Vec<ProcessGroupIdentity> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split(' ');
            let boot = parts.next()?.to_owned();
            let pgid = parts.next()?.parse().ok()?;
            let sid = parts.next()?.parse().ok()?;
            let leader_start = parts.next()?.parse().ok()?;
            parts.next().is_none().then_some(ProcessGroupIdentity {
                pgid,
                sid,
                boot,
                leader_start,
            })
        })
        .collect()
}

/// One process as the operating system reports it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy)]
struct ProcInfo {
    pgrp: u32,
    sid: u32,
    start: u64,
}

/// Read the identity of the process group led by `pgid`, right after the
/// leader starts. Returns `None` when the leader already exited, or on a
/// platform without process groups.
#[must_use]
pub fn process_group_identity(pgid: u32) -> Option<ProcessGroupIdentity> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let boot = sys::boot_id()?;
        let info = sys::proc_info(pgid)?;
        if info.pgrp != pgid {
            return None;
        }
        Some(ProcessGroupIdentity {
            pgid,
            sid: info.sid,
            boot,
            leader_start: info.start,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pgid;
        None
    }
}

/// Whether the recorded leader of `identity` still runs. `false` for a group
/// whose leader ended and left descendants behind.
#[must_use]
pub fn process_group_leader_runs(identity: &ProcessGroupIdentity) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        sys::boot_id().as_deref() == Some(identity.boot.as_str())
            && sys::proc_info(identity.pgid).is_some_and(|leader| {
                leader.pgrp == identity.pgid && leader.start == identity.leader_start
            })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = identity;
        false
    }
}

/// Kill the process group `identity` names, if it still runs.
///
/// The group is killed only in the boot it ran in, and only when:
/// - its leader runs with the recorded start time, or
/// - its leader exited and a member with the recorded session id started at
///   or after the leader. The kernel never issues a process id that a live
///   group still uses, so such a member belongs to the recorded group.
///
/// Returns whether a kill signal went out.
///
/// # Errors
///
/// Returns the `kill(2)` error, other than `ESRCH`.
pub fn kill_orphaned_process_group(identity: &ProcessGroupIdentity) -> std::io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if sys::boot_id().as_deref() != Some(identity.boot.as_str()) {
            return Ok(false);
        }
        let ours = match sys::proc_info(identity.pgid) {
            // The leader runs: it is ours only with the recorded start time.
            // Another process with this id means the recorded group ended
            // before the id was reused.
            Some(leader) => leader.pgrp == identity.pgid && leader.start == identity.leader_start,
            None => sys::group_members(identity.pgid)
                .into_iter()
                .any(|m| m.sid == identity.sid && m.start >= identity.leader_start),
        };
        if !ours {
            return Ok(false);
        }
        crate::kill_process_group(identity.pgid)?;
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = identity;
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use super::ProcInfo;

    pub(super) fn boot_id() -> Option<String> {
        let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let id = raw.trim();
        (!id.is_empty()).then(|| id.to_owned())
    }

    /// Parse `/proc/<pid>/stat` without allocating, so a child can run it
    /// between `fork` and `exec`. The command name in field 2 can hold
    /// spaces and parentheses, so the fields after it start at the last `)`.
    fn parse_stat(stat: &[u8]) -> Option<ProcInfo> {
        let close = stat.iter().rposition(|&b| b == b')')?;
        let rest = stat.get(close + 1..)?;
        let (mut pgrp, mut sid, mut start) = (None, None, None);
        // Field 3 (state) is index 0, so field k is index k - 3.
        for (i, field) in rest
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty())
            .enumerate()
        {
            match i {
                2 => pgrp = parse_u64(field).and_then(|n| u32::try_from(n).ok()),
                3 => sid = parse_u64(field).and_then(|n| u32::try_from(n).ok()),
                19 => {
                    start = parse_u64(field);
                    break;
                }
                _ => {}
            }
        }
        Some(ProcInfo {
            pgrp: pgrp?,
            sid: sid?,
            start: start?,
        })
    }

    fn parse_u64(digits: &[u8]) -> Option<u64> {
        if digits.is_empty() {
            return None;
        }
        digits.iter().try_fold(0u64, |n, &b| {
            b.is_ascii_digit()
                .then(|| n.checked_mul(10)?.checked_add(u64::from(b - b'0')))?
        })
    }

    pub(super) fn proc_info(pid: u32) -> Option<ProcInfo> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        parse_stat(&stat)
    }

    /// This process's own identity, read between `fork` and `exec`: only
    /// `open`, `read` and `close`, into a stack buffer.
    pub(super) fn own_info() -> std::io::Result<ProcInfo> {
        let mut buf = [0u8; 1024];
        // SAFETY: the path is a NUL-terminated literal.
        let fd = unsafe {
            libc::open(
                c"/proc/self/stat".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut len = 0usize;
        while let Some(free) = buf.get_mut(len..).filter(|f| !f.is_empty()) {
            // SAFETY: `free` is valid for `free.len()` bytes of writes.
            let n = unsafe { libc::read(fd, free.as_mut_ptr().cast(), free.len()) };
            match usize::try_from(n) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(_) => {
                    let err = std::io::Error::last_os_error();
                    // SAFETY: `fd` is open and owned here.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
            }
        }
        // SAFETY: `fd` is open and owned here.
        unsafe { libc::close(fd) };
        buf.get(..len)
            .and_then(parse_stat)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EIO))
    }

    pub(super) fn group_members(pgid: u32) -> Vec<ProcInfo> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(proc_info)
            .filter(|info| info.pgrp == pgid)
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::parse_stat;

        #[test]
        fn parses_a_command_name_with_spaces_and_parentheses() {
            let stat = b"4242 (a b) c)) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100";
            let info = parse_stat(stat).expect("parse");
            assert_eq!(info.pgrp, 4242);
            assert_eq!(info.sid, 4242);
            assert_eq!(info.start, 987_654);
        }

        #[test]
        fn rejects_a_truncated_line() {
            assert!(parse_stat(b"4242 (sh) S 1 4242").is_none());
            assert!(parse_stat(b"4242 (sh) S 1 x 4242").is_none());
        }
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use super::ProcInfo;

    /// The boot session UUID from `kern.bootsessionuuid`, which changes at
    /// every boot and never with the clock. When it cannot be read, the boot
    /// time from `kern.boottime` stands in: a clock step moves that value, and
    /// the next start then leaves every recorded group running. Neither value
    /// can make the host kill a process of another boot.
    pub(super) fn boot_id() -> Option<String> {
        boot_session_uuid().or_else(boot_time)
    }

    fn boot_session_uuid() -> Option<String> {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: the name is a NUL-terminated literal, `buf` and `len` are
        // valid for writes and `len` holds the size of `buf`. No new value is set.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        let bytes = buf.get(..len.min(buf.len()))?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let uuid = std::str::from_utf8(bytes.get(..end)?).ok()?.trim();
        (!uuid.is_empty()).then(|| format!("uuid:{uuid}"))
    }

    fn boot_time() -> Option<String> {
        let mut tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut len = std::mem::size_of::<libc::timeval>();
        // SAFETY: the name is a NUL-terminated literal, `tv` and `len` are
        // valid for writes and `len` holds the size of `tv`. No new value is set.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                (&raw mut tv).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && len == std::mem::size_of::<libc::timeval>())
            .then(|| format!("{}.{:06}", tv.tv_sec, tv.tv_usec))
    }

    pub(super) fn proc_info(pid: u32) -> Option<ProcInfo> {
        let c_pid = libc::pid_t::try_from(pid).ok()?;
        // SAFETY: `proc_bsdinfo` is plain data, so all-zero bytes are a valid value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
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
        if n != size {
            return None;
        }
        // SAFETY: `getsid` only reads the process table.
        let sid = unsafe { libc::getsid(c_pid) };
        Some(ProcInfo {
            pgrp: info.pbi_pgid,
            sid: u32::try_from(sid).ok()?,
            start: info
                .pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        })
    }

    /// This process's own identity, read between `fork` and `exec`:
    /// `proc_pidinfo` and `getsid` are system calls that allocate nothing.
    pub(super) fn own_info() -> std::io::Result<ProcInfo> {
        // SAFETY: `getpid` cannot fail.
        let pid = unsafe { libc::getpid() };
        u32::try_from(pid)
            .ok()
            .and_then(proc_info)
            .ok_or_else(std::io::Error::last_os_error)
    }

    pub(super) fn group_members(pgid: u32) -> Vec<ProcInfo> {
        let Ok(c_pgid) = libc::pid_t::try_from(pgid) else {
            return Vec::new();
        };
        // Room for the group plus headroom for processes it starts meanwhile.
        let mut pids: Vec<libc::pid_t> = vec![0; 4096];
        let Ok(bytes) = libc::c_int::try_from(pids.len() * std::mem::size_of::<libc::pid_t>())
        else {
            return Vec::new();
        };
        // SAFETY: `pids` is valid for `bytes` bytes of writes.
        let n = unsafe { libc::proc_listpgrppids(c_pgid, pids.as_mut_ptr().cast(), bytes) };
        let Ok(n) = usize::try_from(n) else {
            return Vec::new();
        };
        let count = n / std::mem::size_of::<libc::pid_t>();
        pids.truncate(count.min(pids.len()));
        pids.into_iter()
            .filter_map(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .filter_map(proc_info)
            .filter(|info| info.pgrp == pgid)
            .collect()
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn kills_a_group_that_outlived_its_host_and_spares_a_changed_one() {
        use std::os::unix::process::CommandExt;

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("spawn sleep");
        let pgid = child.id();
        let identity = process_group_identity(pgid).expect("identity of a live group");
        assert_eq!(identity.pgid, pgid);

        let mut other_boot = identity.clone();
        other_boot.boot.push('x');
        assert!(!kill_orphaned_process_group(&other_boot).expect("other boot"));

        let mut other_start = identity.clone();
        other_start.leader_start += 1;
        assert!(!kill_orphaned_process_group(&other_start).expect("other start"));
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "group spared"
        );

        assert!(kill_orphaned_process_group(&identity).expect("kill"));
        let status = child.wait().expect("wait");
        assert!(!status.success());
        assert!(!kill_orphaned_process_group(&identity).expect("gone"));
    }
    #[test]
    fn the_child_records_its_own_group_before_it_runs() {
        use std::os::unix::process::CommandExt;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("j_1");
        let log = SpawnLog::open(&path).expect("open spawn log");
        let mut children = Vec::new();
        for _ in 0..2 {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("30").process_group(0);
            log.install(&mut cmd);
            children.push(cmd.spawn().expect("spawn sleep"));
        }
        let recorded = read_spawn_log(&path);
        assert_eq!(recorded.len(), 2, "one line per group");
        for (child, identity) in children.iter().zip(&recorded) {
            let seen = process_group_identity(child.id()).expect("identity");
            assert_eq!(&seen, identity);
        }

        // A child that is no group leader is made one before it records.
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30");
        log.install(&mut cmd);
        children.push(cmd.spawn().expect("spawn sleep"));
        let recorded = read_spawn_log(&path);
        let last = children.last().expect("child");
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[2].pgid, last.id());

        for identity in &recorded {
            assert!(kill_orphaned_process_group(identity).expect("kill"));
        }
        for mut child in children {
            assert!(!child.wait().expect("wait").success());
        }
    }

    #[test]
    fn a_damaged_line_is_skipped() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("c_1");
        std::fs::write(&path, "boot 12 12 99\nboot 12\nboot x 1 2\nboot 1 2 3 4\n").expect("write");
        let read = read_spawn_log(&path);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].pgid, 12);
        assert_eq!(read[0].leader_start, 99);
        assert!(read_spawn_log(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn a_line_never_allocates_past_its_buffer() {
        let mut buf = [0u8; 8];
        assert!(format_line(&mut buf, b"boot", 1, 2, 3).is_none());
        let mut buf = [0u8; 64];
        let n = format_line(&mut buf, b"boot", 4_294_967_295, 0, u64::MAX).expect("fits");
        assert_eq!(&buf[..n], b"boot 4294967295 0 18446744073709551615\n");
    }
}
