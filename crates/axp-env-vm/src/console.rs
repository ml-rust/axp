//! Rate-limited, sanitized, rotating VM serial console logger (RFC 0008 §5).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

use crate::sys::set_owner_only_file;

/// Default token-bucket rate limit for console output (64 KiB/s).
pub const CONSOLE_RATE_LIMIT_BYTES_PER_SEC: usize = 64 * 1024;
/// Default maximum size of `console.log` before rotation (1 MiB).
pub const CONSOLE_MAX_FILE_BYTES: u64 = 1024 * 1024;
const READ_BUF_SIZE: usize = 8 * 1024;

/// Configuration for [`ConsoleLogger`].
#[derive(Debug, Clone, Copy)]
pub struct ConsoleLoggerConfig {
    pub rate_bytes_per_sec: usize,
    pub max_file_bytes: u64,
}

impl Default for ConsoleLoggerConfig {
    fn default() -> Self {
        Self {
            rate_bytes_per_sec: CONSOLE_RATE_LIMIT_BYTES_PER_SEC,
            max_file_bytes: CONSOLE_MAX_FILE_BYTES,
        }
    }
}

/// Sanitize raw console bytes: replace control bytes other than `\n` and `\t` with `?`.
pub fn sanitize_console_bytes(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| {
            if (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f {
                b'?'
            } else {
                b
            }
        })
        .collect()
}

/// Background handle to a VM console pipe logger writing `<env_state_dir>/console.log`.
pub struct ConsoleLogger {
    log_path: PathBuf,
    rotated_path: PathBuf,
    task: JoinHandle<io::Result<ConsoleStats>>,
}

/// Summary statistics returned when [`ConsoleLogger::finish`] completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsoleStats {
    pub bytes_written: u64,
    pub bytes_dropped: u64,
    pub rotations: u64,
}

impl ConsoleLogger {
    /// Spawn a background task reading `reader`, sanitizing control bytes, enforcing
    /// 64 KiB/s token-bucket rate limiting, and rotating `console.log` at 1 MiB
    /// (keeping at most `console.log.1`).
    pub fn spawn<R>(env_state_dir: &Path, reader: R) -> io::Result<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        Self::spawn_with_config(env_state_dir, reader, ConsoleLoggerConfig::default())
    }

    /// Spawn a [`ConsoleLogger`] with custom rate and rotation thresholds.
    pub fn spawn_with_config<R>(
        env_state_dir: &Path,
        reader: R,
        config: ConsoleLoggerConfig,
    ) -> io::Result<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let log_path = env_state_dir.join("console.log");
        let rotated_path = env_state_dir.join("console.log.1");
        let writer = RotatingLogWriter::open(
            log_path.clone(),
            rotated_path.clone(),
            config.max_file_bytes,
        )?;
        let task = tokio::spawn(run_console_loop(reader, writer, config.rate_bytes_per_sec));
        Ok(Self {
            log_path,
            rotated_path,
            task,
        })
    }

    /// Path to the active console log (`<env_state_dir>/console.log`).
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Path to the single rotated console log (`<env_state_dir>/console.log.1`).
    pub fn rotated_path(&self) -> &Path {
        &self.rotated_path
    }

    /// Wait for the console reader to reach EOF and return written/dropped statistics.
    pub async fn finish(self) -> io::Result<ConsoleStats> {
        self.task
            .await
            .map_err(|e| io::Error::other(format!("console logger task panicked: {e}")))?
    }

    /// Abort the background logger task immediately.
    pub fn abort(&self) {
        self.task.abort();
    }
}

struct TokenBucket {
    capacity: f64,
    tokens: f64,
    rate_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bytes_per_sec: usize) -> Self {
        let cap = rate_bytes_per_sec.max(1) as f64;
        Self {
            capacity: cap,
            tokens: cap,
            rate_per_sec: cap,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn take(&mut self, wanted: usize, now: Instant) -> usize {
        self.refill(now);
        let avail = self.tokens.floor() as usize;
        let granted = wanted.min(avail);
        self.tokens -= granted as f64;
        granted
    }
}

struct RotatingLogWriter {
    log_path: PathBuf,
    rotated_path: PathBuf,
    max_file_bytes: u64,
    file: File,
    current_size: u64,
    bytes_written: u64,
    rotations: u64,
}

impl RotatingLogWriter {
    fn open(log_path: PathBuf, rotated_path: PathBuf, max_file_bytes: u64) -> io::Result<Self> {
        let file = open_log_file(&log_path, false)?;
        let current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            log_path,
            rotated_path,
            max_file_bytes: max_file_bytes.max(1),
            file,
            current_size,
            bytes_written: 0,
            rotations: 0,
        })
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            if self.current_size >= self.max_file_bytes {
                self.rotate()?;
            }
            let space = (self.max_file_bytes - self.current_size) as usize;
            let chunk_len = data.len().min(space);
            self.file.write_all(&data[..chunk_len])?;
            self.current_size += chunk_len as u64;
            self.bytes_written += chunk_len as u64;
            data = &data[chunk_len..];
            if !data.is_empty() {
                self.rotate()?;
            }
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let placeholder = open_log_file(&self.log_path, false)?;
        let old = std::mem::replace(&mut self.file, placeholder);
        drop(old);

        if self.rotated_path.exists() {
            let _ = std::fs::remove_file(&self.rotated_path);
        }
        std::fs::rename(&self.log_path, &self.rotated_path)?;
        self.file = open_log_file(&self.log_path, true)?;
        self.current_size = 0;
        self.rotations += 1;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn open_log_file(path: &Path, truncate: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    set_owner_only_file(path)?;
    Ok(f)
}

async fn run_console_loop<R>(
    mut reader: R,
    mut writer: RotatingLogWriter,
    rate_bytes_per_sec: usize,
) -> io::Result<ConsoleStats>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut bucket = TokenBucket::new(rate_bytes_per_sec);
    let mut buf = vec![0u8; READ_BUF_SIZE];
    let mut pending_dropped: u64 = 0;
    let mut total_dropped: u64 = 0;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let now = Instant::now();
        let allowed = bucket.take(n, now);
        let dropped = n - allowed;
        if dropped > 0 {
            pending_dropped = pending_dropped.saturating_add(dropped as u64);
            total_dropped = total_dropped.saturating_add(dropped as u64);
        }

        if allowed > 0 {
            if pending_dropped > 0 {
                let notice = format!(
                    "\n[axp: console rate limit exceeded; dropped {pending_dropped} bytes]\n"
                );
                writer.write_bytes(notice.as_bytes())?;
                pending_dropped = 0;
            }
            let sanitized = sanitize_console_bytes(&buf[..allowed]);
            writer.write_bytes(&sanitized)?;
            writer.flush()?;
        }
    }

    if pending_dropped > 0 {
        let notice =
            format!("\n[axp: console rate limit exceeded; dropped {pending_dropped} bytes]\n");
        writer.write_bytes(notice.as_bytes())?;
    }
    writer.flush()?;

    Ok(ConsoleStats {
        bytes_written: writer.bytes_written,
        bytes_dropped: total_dropped,
        rotations: writer.rotations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn sanitize_replaces_control_bytes_except_newline_and_tab() {
        let raw = b"ok\n\t\x00\x07\x1b[31mred\r\n\x7f!";
        let clean = sanitize_console_bytes(raw);
        assert_eq!(clean, b"ok\n\t???[31mred?\n?!");
    }

    #[tokio::test]
    async fn console_rate_limit_drops_excess_and_records_count() {
        let dir = tempdir().unwrap();
        let (mut tx, rx) = tokio::io::duplex(256 * 1024);

        let logger = ConsoleLogger::spawn(dir.path(), rx).unwrap();
        // Write 128 KiB immediately; bucket capacity is 64 KiB, so ~64 KiB should be dropped.
        let payload = vec![b'A'; 128 * 1024];
        tx.write_all(&payload).await.unwrap();
        drop(tx);

        let stats = logger.finish().await.unwrap();
        assert!(stats.bytes_dropped > 0);
        assert!(stats.bytes_written < 128 * 1024);

        let logged = std::fs::read_to_string(dir.path().join("console.log")).unwrap();
        assert!(logged.contains("dropped"));
        assert!(logged.contains("bytes]"));
    }

    #[tokio::test]
    async fn console_rotates_at_one_mib_keeping_at_most_one_backup() {
        let dir = tempdir().unwrap();
        let (mut tx, rx) = tokio::io::duplex(256 * 1024);

        // Use high rate limit so 2.5 MiB is written without dropping, exercising 1 MiB rotation.
        let cfg = ConsoleLoggerConfig {
            rate_bytes_per_sec: 16 * 1024 * 1024,
            max_file_bytes: CONSOLE_MAX_FILE_BYTES,
        };
        let logger = ConsoleLogger::spawn_with_config(dir.path(), rx, cfg).unwrap();

        let chunk = vec![b'X'; 256 * 1024];
        for _ in 0..10 {
            tx.write_all(&chunk).await.unwrap();
        }
        drop(tx);

        let stats = logger.finish().await.unwrap();
        assert_eq!(stats.bytes_dropped, 0);
        assert_eq!(stats.bytes_written, 10 * 256 * 1024);
        assert!(stats.rotations >= 2);

        let active_len = std::fs::metadata(dir.path().join("console.log"))
            .unwrap()
            .len();
        let rotated_len = std::fs::metadata(dir.path().join("console.log.1"))
            .unwrap()
            .len();
        assert!(active_len <= CONSOLE_MAX_FILE_BYTES);
        assert_eq!(rotated_len, CONSOLE_MAX_FILE_BYTES);

        // Verify at most two log files exist in env_state_dir.
        let count = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(count, 2);
    }
}
