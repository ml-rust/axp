//! Keeper OS process setup, parent-death guard, and descendant teardown (RFC 0009 §4).
//!
//! # Safety
//! - `configure_keeper_process` calls `libc::setsid` (Unix) and
//!   `libc::prctl(PR_SET_CHILD_SUBREAPER | PR_SET_DUMPABLE)` (Linux) with
//!   plain integer arguments.
//! - `install_pdeathsig_hook` installs a `pre_exec` hook on Linux calling only
//!   async-signal-safe `libc::prctl(PR_SET_PDEATHSIG, ...)`, `libc::getppid`,
//!   and `libc::_exit`, with no locks or heap allocations.
//! - `teardown_keeper_descendants` calls `libc::kill` on validated `pid_t > 1`
//!   descendants (excluding `keeper_pid`) and non-blocking `libc::waitpid(-1, WNOHANG)`.

#[cfg(target_os = "linux")]
use std::collections::HashMap;

/// Maximum number of `/proc/*/stat` scan rounds during Linux descendant teardown.
#[cfg(target_os = "linux")]
const MAX_TEARDOWN_ROUNDS: usize = 64;

/// Configure the current process as a detached keeper (RFC 0009 §4).
///
/// - Unix: calls `setsid()`, ignoring `EPERM` if already a session leader.
/// - Linux: sets `PR_SET_CHILD_SUBREAPER` (1) and `PR_SET_DUMPABLE` (0).
///   Never sets `PR_SET_NO_NEW_PRIVS` because `dev-none` children inherit it.
/// - Windows: no-op (`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`
///   are passed at spawn time).
pub fn configure_keeper_process() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: `setsid(2)` takes no pointers; `EPERM` means this process is
        // already a process group or session leader.
        if unsafe { libc::setsid() } == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(err);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Err(err) = std::fs::metadata("/proc/self/stat") {
            return Err(std::io::Error::new(
                err.kind(),
                format!(
                    "/proc filesystem is required on Linux for keeper process teardown/identity: {err}"
                ),
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_CHILD_SUBREAPER` takes integer arguments and makes
        // orphaned descendants reparent to this keeper.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `PR_SET_DUMPABLE` with `0` disables core dumps and same-user
        // ptrace attachment without setting `PR_SET_NO_NEW_PRIVS`.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Install a `pre_exec` hook setting `PR_SET_PDEATHSIG` to `SIGKILL` on Linux
/// and exiting (`_exit(137)`) if the parent already changed before `prctl`.
///
/// No-op on non-Linux platforms.
pub fn install_pdeathsig_hook(cmd: &mut std::process::Command, expected_ppid: u32) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        let hook = move || -> std::io::Result<()> {
            // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL, ...)` takes plain
            // integer arguments and is async-signal-safe.
            if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `getppid(2)` and `_exit(2)` are async-signal-safe.
            let ppid = unsafe { libc::getppid() };
            if u32::try_from(ppid).ok() != Some(expected_ppid) {
                // SAFETY: parent died between `fork` and `prctl`.
                unsafe { libc::_exit(137) };
            }
            Ok(())
        };
        // SAFETY: `hook` runs post-fork, pre-exec using only `Copy` data
        // (`expected_ppid`), holds no locks, allocates nothing, and calls only
        // async-signal-safe syscalls (`prctl`, `getppid`, `_exit`).
        unsafe {
            cmd.pre_exec(hook);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, expected_ppid);
    }
}

/// Tear down a keeper's process tree (RFC 0009 §4).
///
/// First kills `pgid` via [`crate::kill_process_group`] when `Some(pgid)`.
/// On Linux, runs a fixed-point `/proc/*/stat` walk from `keeper_pid`,
/// `SIGSTOP`ping every newly discovered descendant until no new descendant
/// appears, then sends `SIGKILL` to all discovered descendants and reaps
/// exited children with non-blocking `waitpid(-1, WNOHANG)`.
pub fn teardown_keeper_descendants(pgid: Option<u32>, keeper_pid: u32) {
    if let Some(pgid) = pgid {
        let _ = crate::kill_process_group(pgid);
    }
    #[cfg(target_os = "linux")]
    {
        teardown_linux_descendants(keeper_pid);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = keeper_pid;
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_u32(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |acc, &b| {
        b.is_ascii_digit()
            .then(|| acc.checked_mul(10)?.checked_add(u32::from(b - b'0')))?
    })
}

/// Parse `(pid, ppid)` from a Linux `/proc/<pid>/stat` line.
///
/// The process `comm` name in field 2 can contain spaces and parentheses, so
/// field 1 ends at the first `(` and field 3+ begins after the last `)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_stat_pid_ppid(stat: &[u8]) -> Option<(u32, u32)> {
    let open = stat.iter().position(|&b| b == b'(')?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    if close <= open {
        return None;
    }
    let pid = parse_u32(stat[..open].trim_ascii())?;
    let rest = stat.get(close + 1..)?;
    let ppid_bytes = rest
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty())
        .nth(1)?;
    let ppid = parse_u32(ppid_bytes)?;
    Some((pid, ppid))
}

#[cfg(target_os = "linux")]
fn scan_proc_parents_in(proc_root: &std::path::Path) -> std::io::Result<HashMap<u32, u32>> {
    let entries = std::fs::read_dir(proc_root).map_err(|err| {
        std::io::Error::new(
            err.kind(),
            format!(
                "/proc filesystem is required on Linux for keeper process teardown/identity: {err}"
            ),
        )
    })?;
    let mut parents = HashMap::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(dir_pid) = name.parse::<u32>() else {
            continue;
        };
        if dir_pid <= 1 {
            continue;
        }
        let Ok(stat) = std::fs::read(entry.path().join("stat")) else {
            continue;
        };
        if let Some((pid, ppid)) = parse_proc_stat_pid_ppid(&stat)
            && pid == dir_pid
        {
            parents.insert(pid, ppid);
        }
    }
    Ok(parents)
}

#[cfg(target_os = "linux")]
fn scan_proc_parents() -> std::io::Result<HashMap<u32, u32>> {
    scan_proc_parents_in(std::path::Path::new("/proc"))
}

#[cfg(target_os = "linux")]
fn is_proc_pid_live(pid: u32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close) = stat.iter().rposition(|&b| b == b')') else {
        return false;
    };
    let Some(rest) = stat.get(close + 1..) else {
        return false;
    };
    let Some(state) = rest
        .split(|b| b.is_ascii_whitespace())
        .find(|f| !f.is_empty())
    else {
        return false;
    };
    state != b"Z" && state != b"X"
}

#[cfg(target_os = "linux")]
fn collect_descendants(parents: &HashMap<u32, u32>, keeper_pid: u32) -> Vec<u32> {
    let mut memo: HashMap<u32, bool> = HashMap::with_capacity(parents.len());
    let mut chain: Vec<u32> = Vec::new();
    let mut descendants = Vec::new();

    for &pid in parents.keys() {
        if pid <= 1 || pid == keeper_pid {
            continue;
        }
        chain.clear();
        let mut cur = pid;
        let reaches = loop {
            if cur == keeper_pid {
                break true;
            }
            if cur <= 1 {
                break false;
            }
            if let Some(&cached) = memo.get(&cur) {
                break cached;
            }
            if chain.contains(&cur) {
                break false;
            }
            chain.push(cur);
            match parents.get(&cur) {
                Some(&ppid) => cur = ppid,
                None => break false,
            }
        };
        for &node in &chain {
            memo.insert(node, reaches);
        }
        if reaches {
            descendants.push(pid);
        }
    }
    descendants
}

#[cfg(target_os = "linux")]
fn signal_pid(pid: u32, sig: libc::c_int) {
    let Ok(c_pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if c_pid <= 1 {
        return;
    }
    // SAFETY: `c_pid > 1` targets a single non-init process.
    if unsafe { libc::kill(c_pid, sig) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            eprintln!("[axp-keeper] teardown EPERM killing pid {pid} (sig {sig}): {err}");
        }
    }
}

#[cfg(target_os = "linux")]
fn reap_nonblocking() {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `status` is valid stack storage and `WNOHANG` returns
        // immediately if no child has exited.
        let rc = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if rc > 0 {
            continue;
        }
        if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

#[cfg(target_os = "linux")]
fn teardown_linux_descendants(keeper_pid: u32) {
    let Ok(keeper_pid_t) = libc::pid_t::try_from(keeper_pid) else {
        return;
    };
    if keeper_pid_t <= 1 {
        return;
    }

    let is_self = keeper_pid == std::process::id();
    let mut hit_limit = true;
    for _ in 0..MAX_TEARDOWN_ROUNDS {
        let parents = match scan_proc_parents() {
            Ok(p) => p,
            Err(err) => {
                eprintln!("[axp-keeper] {err}");
                return;
            }
        };
        let to_kill: Vec<u32> = collect_descendants(&parents, keeper_pid)
            .into_iter()
            .filter(|&pid| pid != keeper_pid && is_proc_pid_live(pid))
            .collect();
        if to_kill.is_empty() {
            hit_limit = false;
            break;
        }
        for &pid in &to_kill {
            signal_pid(pid, libc::SIGSTOP);
        }
        for &pid in &to_kill {
            signal_pid(pid, libc::SIGKILL);
        }
        if is_self {
            reap_nonblocking();
        }
        let poll_deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        while std::time::Instant::now() < poll_deadline {
            if is_self {
                reap_nonblocking();
            }
            if to_kill.iter().all(|&pid| !is_proc_pid_live(pid)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    if hit_limit && let Ok(parents) = scan_proc_parents() {
        let remaining = collect_descendants(&parents, keeper_pid)
            .into_iter()
            .filter(|&pid| pid != keeper_pid && is_proc_pid_live(pid))
            .count();
        if remaining > 0 {
            eprintln!(
                "[axp-keeper] teardown hit {MAX_TEARDOWN_ROUNDS}-round limit with {remaining} remaining descendants"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_spaces_and_parentheses_in_comm() {
        let stat = b"12345 (foo (bar) baz) S 999 12345 12345 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0";
        assert_eq!(parse_proc_stat_pid_ppid(stat), Some((12345, 999)));

        let nested = b"42 (a b) c)) R 1 42 42 0 -1";
        assert_eq!(parse_proc_stat_pid_ppid(nested), Some((42, 1)));

        assert_eq!(parse_proc_stat_pid_ppid(b"42 (foo) S"), None);
        assert_eq!(parse_proc_stat_pid_ppid(b"bad (foo) S 1"), None);
        assert_eq!(parse_proc_stat_pid_ppid(b"42 )( S 1"), None);
        assert_eq!(parse_proc_stat_pid_ppid(b"42 (foo) S nope"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn collect_descendants_handles_chains_and_cycles() {
        let mut parents = HashMap::new();
        parents.insert(10, 1); // keeper
        parents.insert(11, 10); // direct child
        parents.insert(12, 11); // grandchild
        parents.insert(13, 12); // great-grandchild
        parents.insert(20, 1); // unrelated sibling
        parents.insert(21, 20); // unrelated child
        parents.insert(30, 31); // cycle
        parents.insert(31, 30);

        let mut got = collect_descendants(&parents, 10);
        got.sort_unstable();
        assert_eq!(got, vec![11, 12, 13]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn install_pdeathsig_hook_exits_when_expected_ppid_mismatches() {
        let mut cmd = std::process::Command::new("true");
        install_pdeathsig_hook(&mut cmd, u32::MAX);
        let status = cmd.status().expect("spawn true");
        assert_eq!(status.code(), Some(137));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configure_keeper_process_and_teardown_kills_double_forked_setsid_descendant() {
        use std::os::unix::process::CommandExt;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().expect("tempdir");
        let pidfile = dir.path().join("grandchild.pid");

        let mut keeper_cmd = std::process::Command::new("sh");
        keeper_cmd
            .arg("-c")
            .arg(
                r#"(setsid sh -c 'echo $$ > "$1.tmp" && mv "$1.tmp" "$1"; exec sleep 60' _ "$1" </dev/null >/dev/null 2>&1 &); exec sleep 60"#,
            )
            .arg("_")
            .arg(&pidfile);
        // SAFETY: `configure_keeper_process` invokes only `setsid` and `prctl`.
        unsafe {
            keeper_cmd.pre_exec(configure_keeper_process);
        }

        let mut keeper = keeper_cmd.spawn().expect("spawn keeper");
        let keeper_pid = keeper.id();

        let deadline = Instant::now() + Duration::from_secs(5);
        let grandchild_pid: u32 = loop {
            if let Ok(raw) = std::fs::read_to_string(&pidfile)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for grandchild pidfile"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_ne!(grandchild_pid, keeper_pid);

        // Wait until the intermediate subshell exits and the subreaper keeper
        // adopts the double-forked setsid grandchild.
        loop {
            if let Ok(stat) = std::fs::read(format!("/proc/{grandchild_pid}/stat"))
                && let Some((pid, ppid)) = parse_proc_stat_pid_ppid(&stat)
                && pid == grandchild_pid
                && ppid == keeper_pid
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "grandchild {grandchild_pid} was not reparented to subreaper keeper {keeper_pid}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // Confirm the grandchild lives in its own session (setsid).
        // SAFETY: `getsid` and `kill(..., 0)` only inspect process existence/session.
        let (keeper_sid, grandchild_sid, alive_rc) = unsafe {
            (
                libc::getsid(keeper_pid as libc::pid_t),
                libc::getsid(grandchild_pid as libc::pid_t),
                libc::kill(grandchild_pid as libc::pid_t, 0),
            )
        };
        assert_eq!(alive_rc, 0, "grandchild should be alive before teardown");
        assert_ne!(
            grandchild_sid, keeper_sid,
            "grandchild should be in its own session via setsid"
        );

        // Teardown with pgid=None forces the /proc/*/stat subreaper walk.
        teardown_keeper_descendants(None, keeper_pid);

        // End the mock keeper so init reaps the killed grandchild zombie.
        let _ = keeper.kill();
        let _ = keeper.wait();

        let kill_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: probing PID liveness with signal 0.
            let rc = unsafe { libc::kill(grandchild_pid as libc::pid_t, 0) };
            if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            assert!(
                Instant::now() < kill_deadline,
                "grandchild {grandchild_pid} survived teardown"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_proc_root_returns_explicit_proc_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("nonexistent-proc");
        let err = scan_proc_parents_in(&missing).expect_err("must fail on missing /proc");
        assert!(
            err.to_string()
                .contains("/proc filesystem is required on Linux"),
            "unexpected error: {err}"
        );
    }
}
