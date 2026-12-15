//! Keeper process entry, binary staging, and reattach startup checks (RFC 0009 §3, §4).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) mod deadlines;
pub(crate) mod frame_io;
pub mod job_runner;
pub mod link;
pub mod protocol;
pub mod records;
pub mod restart;
pub mod tail_reader;
pub mod terminal_runner;
#[cfg(windows)]
pub(crate) mod win_pipe;

pub use crate::job::log::JobLogAppender;

use crate::error::{Error, Result};

/// CLI flag passed to the keeper binary to verify keeper mode is wired.
pub const KEEPER_PROBE_ARG: &str = "--axp-keeper-probe";

/// CLI flag passed to the keeper binary to run a keeper event loop.
pub const KEEPER_RUN_ARG: &str = "--axp-keeper-run";

/// Maximum `--reattach-window-secs` value accepted by `axp serve` (24 hours).
pub const MAX_REATTACH_WINDOW_SECS: u64 = 86_400;

/// Default maximum number of concurrent keeper processes.
pub const DEFAULT_MAX_KEEPERS: usize = 256;

/// Maximum Unix domain socket path length in bytes on macOS (`sun_path` limit).
pub const MACOS_MAX_SOCKET_PATH_BYTES: usize = 103;

const KEEPER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPER_PROBE_OK: &str = "axp-keeper-ok";

/// Run keeper or sandbox helper mode when `argv[1]` requests it.
///
/// Must be called at the start of `main` before initializing logging or async
/// runtimes. Returns normally when the process was not invoked as a helper.
pub fn run_helper_if_requested() {
    if let Some(arg) = std::env::args_os().nth(1) {
        if arg == KEEPER_PROBE_ARG {
            println!("{KEEPER_PROBE_OK}");
            std::process::exit(0);
        }
        if arg == KEEPER_RUN_ARG {
            std::process::exit(job_runner::run_keeper_main());
        }
    }
    axp_sandbox::run_helper_if_requested();
}

/// Copy the current executable to `<state_dir>/bin/axp-<sha256>` (or `.exe` on
/// Windows) if not already present, returning its path.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] if reading the current executable or
/// staging the keeper binary fails.
pub fn ensure_keeper_binary(state_dir: &Path) -> Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        axp_sandbox::windows::profile::ensure_private_helper_exe(state_dir).map_err(|e| {
            Error::ExecutionFailed {
                reason: format!("failed to prepare keeper executable: {e}"),
            }
        })
    }

    #[cfg(unix)]
    {
        ensure_keeper_binary_unix(state_dir)
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = state_dir;
        Err(Error::ExecutionFailed {
            reason: "keeper binary staging is unsupported on this platform".to_owned(),
        })
    }
}

#[cfg(unix)]
fn ensure_keeper_binary_unix(state_dir: &Path) -> Result<PathBuf> {
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let current_exe = std::env::current_exe().map_err(|e| Error::ExecutionFailed {
        reason: format!("failed to resolve current executable: {e}"),
    })?;
    let mut src_file = File::open(&current_exe).map_err(|e| Error::ExecutionFailed {
        reason: format!(
            "failed to open current executable `{}`: {e}",
            current_exe.display()
        ),
    })?;
    let hex_hash = hash_reader_sha256_hex(&mut src_file)?;

    let bin_dir = state_dir.join("bin");
    std::fs::create_dir_all(&bin_dir).map_err(|e| Error::ExecutionFailed {
        reason: format!(
            "failed to create keeper bin directory `{}`: {e}",
            bin_dir.display()
        ),
    })?;
    std::fs::set_permissions(&bin_dir, Permissions::from_mode(0o700)).map_err(|e| {
        Error::ExecutionFailed {
            reason: format!("failed to set mode 0700 on `{}`: {e}", bin_dir.display()),
        }
    })?;

    let dest = bin_dir.join(format!("axp-{hex_hash}"));
    if dest.exists()
        && let Ok(mut existing) = File::open(&dest)
        && hash_reader_sha256_hex(&mut existing).is_ok_and(|h| h == hex_hash)
    {
        std::fs::set_permissions(&dest, Permissions::from_mode(0o700)).map_err(|e| {
            Error::ExecutionFailed {
                reason: format!("failed to set mode 0700 on `{}`: {e}", dest.display()),
            }
        })?;
        return Ok(dest);
    }

    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| Error::ExecutionFailed {
        reason: format!("failed to generate temp filename entropy: {e}"),
    })?;
    let tmp_path = bin_dir.join(format!(
        "axp-{}.{}.{:016x}.tmp",
        hex_hash,
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));

    let write_res = (|| -> Result<()> {
        src_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to seek current executable: {e}"),
            })?;
        let mut tmp_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&tmp_path)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!(
                    "failed to create temp keeper binary `{}`: {e}",
                    tmp_path.display()
                ),
            })?;
        std::io::copy(&mut src_file, &mut tmp_file).map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to copy keeper binary to `{}`: {e}",
                tmp_path.display()
            ),
        })?;
        tmp_file.sync_all().map_err(|e| Error::ExecutionFailed {
            reason: format!(
                "failed to sync temp keeper binary `{}`: {e}",
                tmp_path.display()
            ),
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = std::fs::rename(&tmp_path, &dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(Error::ExecutionFailed {
            reason: format!(
                "failed to rename keeper binary `{}` to `{}`: {e}",
                tmp_path.display(),
                dest.display()
            ),
        });
    }
    std::fs::set_permissions(&dest, Permissions::from_mode(0o700)).map_err(|e| {
        Error::ExecutionFailed {
            reason: format!("failed to set mode 0700 on `{}`: {e}", dest.display()),
        }
    })?;
    if let Ok(dir) = std::fs::File::open(dest.parent().unwrap_or(state_dir)) {
        let _ = dir.sync_all();
    }
    Ok(dest)
}

#[cfg(unix)]
fn hash_reader_sha256_hex<R: std::io::Read>(reader: &mut R) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to read executable for hashing: {e}"),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Probe `keeper_exe` with `--axp-keeper-probe` (5-second timeout) and verify
/// it exits `0` with `axp-keeper-ok` on stdout.
///
/// # Errors
///
/// Returns an error naming `run_helper_if_requested` if spawning, timing, exit
/// status, or output verification fails.
pub fn probe_keeper_binary(keeper_exe: &Path) -> std::result::Result<(), String> {
    use std::io::Read as _;

    let mut child = Command::new(keeper_exe)
        .arg(KEEPER_PROBE_ARG)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "failed to spawn keeper probe `{}` (ensure `run_helper_if_requested` is called at process entry): {e}",
                keeper_exe.display()
            )
        })?;

    let deadline = Instant::now() + KEEPER_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "keeper probe `{}` timed out after {}s (ensure `run_helper_if_requested` is called at process entry)",
                        keeper_exe.display(),
                        KEEPER_PROBE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "failed waiting for keeper probe `{}` (ensure `run_helper_if_requested` is called at process entry): {e}",
                    keeper_exe.display()
                ));
            }
        }
    };

    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_string(&mut stdout).map_err(|e| {
            format!(
                "failed reading keeper probe stdout from `{}` (ensure `run_helper_if_requested` is called at process entry): {e}",
                keeper_exe.display()
            )
        })?;
    }

    if !status.success() {
        return Err(format!(
            "keeper probe `{}` exited with {status} (ensure `run_helper_if_requested` is called at process entry)",
            keeper_exe.display()
        ));
    }

    if stdout.trim() != KEEPER_PROBE_OK {
        return Err(format!(
            "keeper probe `{}` returned unexpected output {:?} (ensure `run_helper_if_requested` is called at process entry)",
            keeper_exe.display(),
            stdout.trim()
        ));
    }

    Ok(())
}

/// Verify that the longest keeper Unix socket path under `state_dir` fits
/// within [`MACOS_MAX_SOCKET_PATH_BYTES`] (103 bytes).
///
/// # Errors
///
/// Returns an error giving the exact byte length and asking for a shorter
/// `--state-dir` when the path exceeds 103 bytes.
pub fn check_macos_socket_path_len(state_dir: &Path) -> std::result::Result<(), String> {
    let sample = state_dir
        .join("keepers")
        .join("j_18446744073709551615")
        .join("sock");
    let len = sample.as_os_str().as_encoded_bytes().len();
    if len > MACOS_MAX_SOCKET_PATH_BYTES {
        return Err(format!(
            "keeper socket path `{}` is {len} bytes, exceeding the {MACOS_MAX_SOCKET_PATH_BYTES}-byte macOS limit; use a shorter `--state-dir`",
            sample.display()
        ));
    }
    Ok(())
}

/// Run all platform reattach startup checks and stage + probe the keeper binary.
///
/// # Errors
///
/// Returns an error naming the failed check if macOS socket length, Windows Job
/// Object breakaway, binary staging, or keeper probe fails.
pub fn validate_reattach_startup(state_dir: &Path) -> std::result::Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    check_macos_socket_path_len(state_dir)?;

    axp_sandbox::check_keeper_breakaway_allowed()?;

    let exe = ensure_keeper_binary(state_dir).map_err(|e| e.to_string())?;
    probe_keeper_binary(&exe)?;
    Ok(exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ensure_keeper_binary_is_idempotent_with_0700_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let first = ensure_keeper_binary(dir.path()).expect("first ensure");
        assert!(first.exists(), "keeper binary must exist");

        let bin_mode = std::fs::metadata(dir.path().join("bin"))
            .expect("bin metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bin_mode, 0o700, "bin dir must be 0700");

        let exe_mode = std::fs::metadata(&first)
            .expect("exe metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(exe_mode, 0o700, "keeper binary must be 0700");

        let second = ensure_keeper_binary(dir.path()).expect("second ensure");
        assert_eq!(first, second);
    }

    #[test]
    fn check_macos_socket_path_len_accepts_short_and_rejects_over_103_bytes() {
        let short = Path::new("/tmp/axp");
        check_macos_socket_path_len(short).expect("short path must pass");

        let long_segment = "a".repeat(80);
        let long_dir = PathBuf::from(format!("/tmp/{long_segment}"));
        let err = check_macos_socket_path_len(&long_dir).expect_err("long path must fail");
        let expected_len = long_dir
            .join("keepers")
            .join("j_18446744073709551615")
            .join("sock")
            .as_os_str()
            .as_encoded_bytes()
            .len();
        assert!(expected_len > MACOS_MAX_SOCKET_PATH_BYTES);
        assert!(
            err.contains(&expected_len.to_string()),
            "error must contain exact byte length {expected_len}: {err}"
        );
        assert!(err.contains("--state-dir"), "err={err}");
    }

    #[test]
    fn probe_keeper_binary_failure_names_run_helper_if_requested() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        let err = probe_keeper_binary(&missing).expect_err("missing binary must fail");
        assert!(
            err.contains("run_helper_if_requested"),
            "error must name run_helper_if_requested: {err}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let bad_script = dir.path().join("bad-keeper.sh");
            std::fs::write(&bad_script, "#!/bin/sh\necho not-keeper\n").expect("write script");
            std::fs::set_permissions(&bad_script, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
            let err = probe_keeper_binary(&bad_script).expect_err("wrong output must fail");
            assert!(
                err.contains("run_helper_if_requested"),
                "error must name run_helper_if_requested: {err}"
            );

            let good_script = dir.path().join("good-keeper.sh");
            std::fs::write(
                &good_script,
                "#!/bin/sh\nif [ \"$1\" = \"--axp-keeper-probe\" ]; then echo axp-keeper-ok; fi\n",
            )
            .expect("write good script");
            std::fs::set_permissions(&good_script, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
            probe_keeper_binary(&good_script).expect("good keeper probe must pass");
        }
    }
}
