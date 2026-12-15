//! Append-only, replayable job log for stdout/stderr output.

use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::{Error, Result};

/// Monotonic sequence number within one job's log stream (starts at 0, equals buffer index).
pub type Seq = u64;

/// Which standard stream a log chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// One ordered log chunk from a job. Raw bytes — NO line-splitting at this layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    /// Monotonic position of this event within the job's log stream.
    pub seq: Seq,
    /// Which standard stream the bytes came from.
    pub stream: LogStream,
    /// The raw bytes of this chunk.
    pub data: Bytes,
    /// Wall-clock time at which the chunk was recorded.
    pub timestamp: SystemTime,
}

/// A log event before the replay log assigns its monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendLogEvent {
    /// Which standard stream the bytes came from.
    pub stream: LogStream,
    /// The raw bytes of this chunk.
    pub data: Bytes,
    /// Wall-clock time at which the chunk was recorded.
    pub timestamp: SystemTime,
}

/// Default log-buffer byte cap: 64 MiB.
pub const DEFAULT_LOG_BYTE_CAP: usize = 64 * 1024 * 1024;

/// Fixed per-event metadata overhead charged against `byte_cap`.
pub const EVENT_OVERHEAD_BYTES: usize = 64;

pub(crate) const FILE_LOG_MAGIC: &[u8] = b"AXPJOBLOG2\n";
pub(crate) const FILE_LOG_HEADER_LEN: u64 = FILE_LOG_MAGIC.len() as u64;
pub(crate) const FRAME_KIND_LOG_CHUNK: u8 = 1;
// Frame kinds 2..=5 are reserved for future structured frames.
pub(crate) const FILE_LOG_FRAME_HEADER_LEN: usize = 1 + 8 + 8 + 4 + 8;
pub(crate) const FILE_LOG_FRAME_CRC_LEN: usize = 4;
const STREAM_STDOUT: u8 = 1;
const STREAM_STDERR: u8 = 2;
const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

pub(crate) fn crc32c_update(crc: u32, bytes: &[u8]) -> u32 {
    let mut state = !crc;
    for &byte in bytes {
        let idx = usize::from((state as u8) ^ byte);
        state = (state >> 8) ^ CRC32C_TABLE[idx];
    }
    !state
}

pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Replay result returned by a [`JobReplayLog`].
///
/// The current in-memory implementation returns a borrowed slice. Durable
/// implementations can return an owned batch without changing attach callers.
#[derive(Debug, Clone)]
pub struct LogReplay<'a> {
    events: Cow<'a, [LogEvent]>,
}

impl<'a> LogReplay<'a> {
    /// Build a replay view over borrowed events.
    pub fn borrowed(events: &'a [LogEvent]) -> Self {
        Self {
            events: Cow::Borrowed(events),
        }
    }

    /// Build a replay view over owned events.
    pub fn owned(events: Vec<LogEvent>) -> Self {
        Self {
            events: Cow::Owned(events),
        }
    }

    /// Return replayed events in sequence order.
    pub fn events(&self) -> &[LogEvent] {
        self.events.as_ref()
    }

    /// Returns `true` if no events are available from the requested cursor.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

impl<'a, 'b> IntoIterator for &'b LogReplay<'a> {
    type Item = &'b LogEvent;
    type IntoIter = std::slice::Iter<'b, LogEvent>;

    fn into_iter(self) -> Self::IntoIter {
        self.events().iter()
    }
}

/// Append/replay boundary for a job's ordered log events.
///
/// Implementations assign `seq == offset` for every successful append, preserve
/// append order for replay, and must leave existing data unchanged when an
/// append fails. Wake handles are signalled after successful appends and may also
/// be signalled by job lifecycle code when terminal state changes without a log
/// event.
pub trait JobReplayLog: std::fmt::Debug + Send + Sync {
    /// Append an event and return its assigned sequence number.
    fn append(&mut self, event: AppendLogEvent) -> Result<Seq>;

    /// Return all events with `seq >= from_seq` in ascending sequence order.
    fn replay_from(&self, from_seq: Seq) -> LogReplay<'_>;

    /// Return a handle to this log's wake signal.
    fn subscribe(&self) -> Arc<tokio::sync::Notify>;

    /// The next sequence number that will be assigned by a successful append.
    fn next_seq(&self) -> Seq;

    /// Earliest sequence number currently retained in this log.
    fn earliest_seq(&self) -> Seq {
        0
    }

    /// The number of events currently available for replay.
    fn len(&self) -> usize;

    /// Returns `true` if the log holds no events.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Flush any buffered writes to durable storage.
    fn flush_sync(&self) -> Result<()> {
        Ok(())
    }
}

/// In-memory implementation of [`JobReplayLog`].
///
/// `seq == index`, so replay is O(1) slicing and a re-attaching subscriber can
/// replay everything from any offset.
#[derive(Debug)]
pub struct InMemoryJobReplayLog {
    events: Vec<LogEvent>,
    byte_total: usize,
    byte_cap: usize,
    notify: Arc<tokio::sync::Notify>,
}

impl InMemoryJobReplayLog {
    /// Create a new in-memory replay log with the [`DEFAULT_LOG_BYTE_CAP`].
    pub fn new() -> Self {
        Self::with_cap(DEFAULT_LOG_BYTE_CAP)
    }

    /// Create a new in-memory replay log with an explicit byte cap.
    pub fn with_cap(byte_cap: usize) -> Self {
        Self {
            events: Vec::new(),
            byte_total: 0,
            byte_cap,
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Return all events with `seq >= from_seq` as a borrowed slice.
    ///
    /// If `from_seq` is past the end of the log an empty slice is returned.
    pub fn since(&self, from_seq: Seq) -> &[LogEvent] {
        events_since(&self.events, from_seq)
    }
}

impl Default for InMemoryJobReplayLog {
    fn default() -> Self {
        Self::new()
    }
}

impl JobReplayLog for InMemoryJobReplayLog {
    fn append(&mut self, event: AppendLogEvent) -> Result<Seq> {
        let new_total = checked_event_charge(self.byte_total, event.data.len(), self.byte_cap)?;
        let seq = self.next_seq();
        self.byte_total = new_total;
        self.events.push(LogEvent {
            seq,
            stream: event.stream,
            data: event.data,
            timestamp: event.timestamp,
        });
        self.notify.notify_waiters();
        Ok(seq)
    }

    fn replay_from(&self, from_seq: Seq) -> LogReplay<'_> {
        LogReplay::borrowed(self.since(from_seq))
    }

    fn subscribe(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.notify)
    }

    fn next_seq(&self) -> Seq {
        Seq::try_from(self.events.len()).unwrap_or(Seq::MAX)
    }

    fn len(&self) -> usize {
        self.events.len()
    }
}

/// The log of a finished job whose output retention released: it keeps the
/// sequence numbers and no events. Every replay from before
/// [`JobReplayLog::next_seq`] is a gap.
#[derive(Debug)]
pub(crate) struct ReleasedJobLog {
    next_seq: Seq,
    notify: Arc<tokio::sync::Notify>,
}

impl ReleasedJobLog {
    pub(crate) fn new(next_seq: Seq) -> Self {
        Self {
            next_seq,
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

impl JobReplayLog for ReleasedJobLog {
    fn append(&mut self, _event: AppendLogEvent) -> Result<Seq> {
        Err(Error::LogBufferOverflow { cap: 0 })
    }

    fn replay_from(&self, _from_seq: Seq) -> LogReplay<'_> {
        LogReplay::borrowed(&[])
    }

    fn subscribe(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.notify)
    }

    fn next_seq(&self) -> Seq {
        self.next_seq
    }

    fn earliest_seq(&self) -> Seq {
        self.next_seq
    }

    fn len(&self) -> usize {
        0
    }
}

/// File-backed implementation of [`JobReplayLog`].
///
/// The on-disk format is an append-only binary stream:
///
/// - magic header: `AXPJOBLOG2\n`
/// - repeated little-endian frames: `frame_kind:u8`, `seq:u64`,
///   `timestamp_secs:i64`, `timestamp_nanos:u32`, `payload_len:u64`,
///   `payload:[u8; payload_len]`, `crc32c:u32` (Castagnoli CRC-32C over the
///   frame header and payload).
///
/// For `frame_kind == 1` (log chunk), `payload` is `stream:u8` followed by
/// `payload_len - 1` raw bytes.
///
/// Opening a log validates every complete frame, including CRC-32C integrity and
/// sequence continuity. Any truncated frame, checksum mismatch, invalid frame
/// kind or stream tag, invalid timestamp, or sequence gap is reported as
/// corruption rather than silently ignored.
#[derive(Debug)]
pub struct FileJobReplayLog {
    path: PathBuf,
    file: File,
    file_len: u64,
    events: Vec<LogEvent>,
    byte_total: usize,
    byte_cap: usize,
    notify: Arc<tokio::sync::Notify>,
}

impl FileJobReplayLog {
    /// Open or create a file-backed replay log with the [`DEFAULT_LOG_BYTE_CAP`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::with_cap(path, DEFAULT_LOG_BYTE_CAP)
    }

    /// Open or create a file-backed replay log with an explicit byte cap.
    pub fn with_cap(path: impl AsRef<Path>, byte_cap: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut opts = OpenOptions::new();
        // Not append mode: on Windows its handle cannot cut a torn frame.
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).map_err(|source| io_err(&path, source))?;

        let mut metadata_len = file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| io_err(&path, source))?;

        if metadata_len == 0 {
            if let Err(source) = file
                .write_all(FILE_LOG_MAGIC)
                .and_then(|()| file.sync_all())
            {
                let _ = file.set_len(0);
                return Err(io_err(&path, source));
            }
            metadata_len = FILE_LOG_HEADER_LEN;
        }

        let max_file_len =
            FILE_LOG_HEADER_LEN.saturating_add(u64::try_from(byte_cap).unwrap_or(u64::MAX));
        if metadata_len > max_file_len {
            return Err(corrupt_err(
                &path,
                0,
                format!("replay log length {metadata_len} exceeds byte cap limit {max_file_len}"),
            ));
        }

        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_err(&path, source))?;
        let (events, byte_total, file_len) = {
            let mut reader = BufReader::new(&mut file);
            decode_file_log(&path, &mut reader, byte_cap)?
        };

        file.seek(SeekFrom::End(0))
            .map_err(|source| io_err(&path, source))?;

        Ok(Self {
            path,
            file,
            file_len,
            events,
            byte_total,
            byte_cap,
            notify: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// Open an existing replay log after a crash. A frame that a crash left
    /// incomplete or damaged, and every frame after it, is cut from the file. The
    /// log keeps every frame before it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`] when the file cannot be read or cut, and
    /// [`Error::ReplayLogCorrupt`] when its magic header is wrong.
    pub fn open_recovering(path: impl AsRef<Path>, byte_cap: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| io_err(&path, source))?;
        let len = file
            .metadata()
            .map_err(|source| io_err(&path, source))?
            .len();
        if len < FILE_LOG_HEADER_LEN {
            file.set_len(0)
                .and_then(|()| file.write_all(FILE_LOG_MAGIC))
                .and_then(|()| file.sync_all())
                .map_err(|source| io_err(&path, source))?;
            return Ok(Self {
                path,
                file,
                file_len: FILE_LOG_HEADER_LEN,
                events: Vec::new(),
                byte_total: 0,
                byte_cap,
                notify: Arc::new(tokio::sync::Notify::new()),
            });
        }
        let prefix = {
            let mut reader = BufReader::new(&mut file);
            decode_file_log_prefix(&path, &mut reader, byte_cap)?
        };
        match prefix.error {
            // Only damage is cut. A read error leaves the file as it is.
            Some(Error::ReplayLogCorrupt { .. }) => {
                file.set_len(prefix.end)
                    .and_then(|()| file.sync_all())
                    .map_err(|source| io_err(&path, source))?;
            }
            Some(err) => return Err(err),
            None => {}
        }
        file.seek(SeekFrom::End(0))
            .map_err(|source| io_err(&path, source))?;
        Ok(Self {
            path,
            file,
            file_len: prefix.end,
            events: prefix.events,
            byte_total: prefix.byte_total,
            byte_cap,
            notify: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// Return all events with `seq >= from_seq` as a borrowed slice.
    ///
    /// If `from_seq` is past the end of the log an empty slice is returned.
    pub fn since(&self, from_seq: Seq) -> &[LogEvent] {
        events_since(&self.events, from_seq)
    }
}

impl Drop for FileJobReplayLog {
    fn drop(&mut self) {
        let _ = self.file.sync_data();
    }
}

/// Lightweight append-only writer over `<job>.log` for keeper processes
/// (RFC 0009 §4, §7).
///
/// Uses the exact [`FileJobReplayLog`] binary frame format without holding any
/// event copy in memory. Tracks `(next_seq, total_bytes, file_len)`, enforces
/// `byte_cap`, and rolls back `set_len(prev_len)` on partial or failed writes.
const MAX_RETAINED_WRITE_BUF_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub struct JobLogAppender {
    path: PathBuf,
    file: File,
    file_len: u64,
    next_seq: Seq,
    total_bytes: usize,
    byte_cap: usize,
    cursor_at_end: bool,
    write_buf: Vec<u8>,
}

impl JobLogAppender {
    /// Open an existing `<job>.log` file (already initialized with
    /// [`FILE_LOG_MAGIC`]) for appending.
    ///
    /// Validates the header and scans any existing frames in O(1) memory to
    /// resume `next_seq`, `total_bytes`, and `file_len`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`] on I/O failure or
    /// [`Error::ReplayLogCorrupt`] if the magic header or an existing frame is
    /// invalid.
    pub fn open(path: impl AsRef<Path>, byte_cap: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| io_err(&path, source))?;
        Self::from_open_file(path, file, byte_cap)
    }

    /// Open an existing `<job>.log` file or create one with [`FILE_LOG_MAGIC`]
    /// if missing or empty.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`] or [`Error::ReplayLogCorrupt`] on
    /// failure.
    pub fn create_or_open(path: impl AsRef<Path>, byte_cap: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).map_err(|source| io_err(&path, source))?;
        let metadata_len = file
            .metadata()
            .map(|m| m.len())
            .map_err(|source| io_err(&path, source))?;
        if metadata_len == 0 {
            if let Err(source) = file
                .write_all(FILE_LOG_MAGIC)
                .and_then(|()| file.sync_all())
            {
                let _ = file.set_len(0);
                return Err(io_err(&path, source));
            }
            return Ok(Self {
                path,
                file,
                file_len: FILE_LOG_HEADER_LEN,
                next_seq: 0,
                total_bytes: 0,
                byte_cap,
                cursor_at_end: true,
                write_buf: Vec::new(),
            });
        }
        Self::from_open_file(path, file, byte_cap)
    }

    fn from_open_file(path: PathBuf, mut file: File, byte_cap: usize) -> Result<Self> {
        let metadata_len = file
            .metadata()
            .map(|m| m.len())
            .map_err(|source| io_err(&path, source))?;
        let max_file_len =
            FILE_LOG_HEADER_LEN.saturating_add(u64::try_from(byte_cap).unwrap_or(u64::MAX));
        if metadata_len > max_file_len {
            return Err(corrupt_err(
                &path,
                0,
                format!("replay log length {metadata_len} exceeds byte cap limit {max_file_len}"),
            ));
        }

        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_err(&path, source))?;
        let (next_seq, total_bytes, file_len) = {
            let mut reader = BufReader::new(&mut file);
            scan_file_log_metadata(&path, &mut reader, byte_cap)?
        };
        file.seek(SeekFrom::Start(file_len))
            .map_err(|source| io_err(&path, source))?;

        Ok(Self {
            path,
            file,
            file_len,
            next_seq,
            total_bytes,
            byte_cap,
            cursor_at_end: true,
            write_buf: Vec::new(),
        })
    }

    /// Append one log chunk, enforcing `byte_cap` before writing and rolling
    /// back the file length on write failure.
    ///
    /// Returns `(assigned_seq, new_file_len)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LogBufferOverflow`] if appending `data` exceeds
    /// `byte_cap`, leaving the file untouched; or [`Error::ReplayLogIo`] /
    /// [`Error::ReplayLogCorrupt`] on write or encoding failure.
    pub fn append(
        &mut self,
        stream: LogStream,
        data: &[u8],
        timestamp: SystemTime,
    ) -> Result<(Seq, u64)> {
        self.append_batch(std::iter::once((stream, data, timestamp)))?
            .ok_or_else(|| corrupt_err(&self.path, self.file_len, "single-chunk batch was empty"))
    }

    /// Coalesce and append multiple log chunks in a single `write_all` syscall,
    /// enforcing `byte_cap` across the whole batch before writing and rolling
    /// back `set_len` on write failure.
    ///
    /// Returns `Ok(None)` when `chunks` is empty, or `Ok(Some((last_seq, new_file_len)))`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LogBufferOverflow`] if the batch exceeds `byte_cap`,
    /// leaving the file untouched; or [`Error::ReplayLogIo`] /
    /// [`Error::ReplayLogCorrupt`] on write or encoding failure.
    pub fn append_batch<'a, I>(&mut self, chunks: I) -> Result<Option<(Seq, u64)>>
    where
        I: IntoIterator<Item = (LogStream, &'a [u8], SystemTime)>,
    {
        let mut buf = std::mem::take(&mut self.write_buf);
        buf.clear();

        let res = (|| -> Result<Option<(Seq, u64)>> {
            let mut new_total = self.total_bytes;
            let mut seq = self.next_seq;
            let mut last_seq: Option<u64> = None;

            for (stream, data, timestamp) in chunks {
                new_total = checked_event_charge(new_total, data.len(), self.byte_cap)?;
                if let Some(prev) = last_seq {
                    seq = prev.checked_add(1).ok_or_else(|| {
                        corrupt_err(
                            &self.path,
                            self.file_len,
                            "event count exceeds sequence range",
                        )
                    })?;
                }
                encode_frame_into(&mut buf, &self.path, seq, stream, data, timestamp)?;
                last_seq = Some(seq);
            }

            let Some(last_seq) = last_seq else {
                return Ok(None);
            };

            let batch_len = u64::try_from(buf.len()).map_err(|_| {
                corrupt_err(&self.path, self.file_len, "frame length exceeds file range")
            })?;
            let new_file_len = self.file_len.checked_add(batch_len).ok_or_else(|| {
                corrupt_err(&self.path, self.file_len, "file length overflows u64")
            })?;

            self.write_encoded_frame(last_seq, new_total, new_file_len, &buf, |file, bytes| {
                file.write_all(bytes)
            })
            .map(Some)
        })();

        buf.clear();
        if buf.capacity() > MAX_RETAINED_WRITE_BUF_BYTES {
            buf = Vec::new();
        }
        self.write_buf = buf;
        res
    }

    fn write_encoded_frame(
        &mut self,
        last_seq: Seq,
        new_total: usize,
        new_file_len: u64,
        frame: &[u8],
        write_fn: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    ) -> Result<(Seq, u64)> {
        let prev_len = self.file_len;
        let seek_res = if self.cursor_at_end {
            Ok(())
        } else {
            self.file.seek(SeekFrom::Start(prev_len)).map(|_| ())
        };
        if let Err(source) = seek_res.and_then(|()| write_fn(&mut self.file, frame)) {
            let _ = self.file.set_len(prev_len);
            self.cursor_at_end = self.file.seek(SeekFrom::Start(prev_len)).is_ok();
            return Err(io_err(&self.path, source));
        }

        self.cursor_at_end = true;
        self.file_len = new_file_len;
        self.total_bytes = new_total;
        self.next_seq = last_seq.saturating_add(1);
        Ok((last_seq, new_file_len))
    }

    /// Flush buffered log data to disk without forcing full metadata sync,
    /// suitable for periodic / detach checkpoints.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`] if `sync_data` fails.
    pub fn sync_data(&self) -> Result<()> {
        self.file
            .sync_data()
            .map_err(|source| io_err(&self.path, source))
    }

    /// Flush all buffered log data and metadata to disk before writing an exit
    /// record (RFC 0009 §7).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`] if `sync_all` fails.
    pub fn sync_all(&self) -> Result<()> {
        self.file
            .sync_all()
            .map_err(|source| io_err(&self.path, source))
    }

    /// Next sequence number to be assigned on append.
    #[must_use]
    pub fn next_seq(&self) -> Seq {
        self.next_seq
    }

    /// Total logical bytes charged against `byte_cap`.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Current file byte length on disk.
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Configured byte cap.
    #[must_use]
    pub fn byte_cap(&self) -> usize {
        self.byte_cap
    }

    /// Path to the underlying log file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl JobReplayLog for FileJobReplayLog {
    fn append(&mut self, event: AppendLogEvent) -> Result<Seq> {
        let new_total = checked_event_charge(self.byte_total, event.data.len(), self.byte_cap)?;

        let seq = seq_from_len(self.events.len(), &self.path, self.file_len)?;
        let frame = encode_frame(&self.path, seq, &event)?;
        let frame_len = u64::try_from(frame.len()).map_err(|_| {
            corrupt_err(&self.path, self.file_len, "frame length exceeds file range")
        })?;
        let new_file_len = self
            .file_len
            .checked_add(frame_len)
            .ok_or_else(|| corrupt_err(&self.path, self.file_len, "file length overflows u64"))?;

        let prev_len = self.file_len;
        if let Err(source) = self.file.write_all(&frame) {
            let _ = self.file.set_len(prev_len);
            let _ = self.file.seek(SeekFrom::End(0));
            return Err(io_err(&self.path, source));
        }

        self.file_len = new_file_len;
        self.byte_total = new_total;
        self.events.push(LogEvent {
            seq,
            stream: event.stream,
            data: event.data,
            timestamp: event.timestamp,
        });
        self.notify.notify_waiters();
        Ok(seq)
    }

    fn replay_from(&self, from_seq: Seq) -> LogReplay<'_> {
        LogReplay::borrowed(self.since(from_seq))
    }

    fn subscribe(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.notify)
    }

    fn next_seq(&self) -> Seq {
        Seq::try_from(self.events.len()).unwrap_or(Seq::MAX)
    }

    fn len(&self) -> usize {
        self.events.len()
    }

    fn flush_sync(&self) -> Result<()> {
        self.file
            .sync_data()
            .map_err(|source| io_err(&self.path, source))
    }
}

/// An append-only, replayable buffer of a job's log events.
///
/// This is the repo-native in-memory facade used by current callers. The
/// durable-facing abstraction is [`JobReplayLog`]; this type preserves the
/// existing `LogBuffer` API while delegating to `InMemoryJobReplayLog`.
///
/// `seq == index`, so [`since`](LogBuffer::since) is O(1) slicing and a
/// re-attaching subscriber can replay everything from any offset.
///
/// The buffer is bounded by a byte cap; exceeding it returns
/// [`Error::LogBufferOverflow`].  Output is **never** silently dropped — the
/// engine will kill the job and mark it `Failed` on overflow.
#[derive(Debug, Default)]
pub struct LogBuffer {
    inner: InMemoryJobReplayLog,
}

impl LogBuffer {
    /// Create a new buffer with the [`DEFAULT_LOG_BYTE_CAP`].
    pub fn new() -> Self {
        Self {
            inner: InMemoryJobReplayLog::new(),
        }
    }

    /// Create a new buffer with an explicit byte cap.
    pub fn with_cap(byte_cap: usize) -> Self {
        Self {
            inner: InMemoryJobReplayLog::with_cap(byte_cap),
        }
    }

    /// Append a chunk to the buffer.
    ///
    /// Returns the assigned [`Seq`] on success.  Returns
    /// [`Error::LogBufferOverflow`] if adding `data` would exceed the byte cap;
    /// in that case the buffer is left unchanged.
    pub fn push(&mut self, stream: LogStream, data: Bytes, timestamp: SystemTime) -> Result<Seq> {
        self.append(AppendLogEvent {
            stream,
            data,
            timestamp,
        })
    }

    /// Return a handle to this buffer's wake signal.
    ///
    /// The signal is fired after each successful [`push`](LogBuffer::push);
    /// subscribers await it and then re-read new events via
    /// [`since`](LogBuffer::since). All handles share the same underlying
    /// [`tokio::sync::Notify`].
    pub fn subscribe(&self) -> Arc<tokio::sync::Notify> {
        self.inner.subscribe()
    }

    /// Return all events with `seq >= from_seq`.
    ///
    /// If `from_seq` is past the end of the buffer an empty slice is returned
    /// (no panic).
    pub fn since(&self, from_seq: Seq) -> &[LogEvent] {
        self.inner.since(from_seq)
    }

    /// Return all events with `seq >= from_seq` as a replay view.
    pub fn replay_from(&self, from_seq: Seq) -> LogReplay<'_> {
        self.inner.replay_from(from_seq)
    }

    /// The number of events currently held in the buffer.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the buffer holds no events.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Flush any buffered writes to durable storage.
    pub fn flush_sync(&self) -> Result<()> {
        self.inner.flush_sync()
    }
}

impl JobReplayLog for LogBuffer {
    fn append(&mut self, event: AppendLogEvent) -> Result<Seq> {
        self.inner.append(event)
    }

    fn replay_from(&self, from_seq: Seq) -> LogReplay<'_> {
        self.inner.replay_from(from_seq)
    }

    fn subscribe(&self) -> Arc<tokio::sync::Notify> {
        self.inner.subscribe()
    }

    fn next_seq(&self) -> Seq {
        self.inner.next_seq()
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn flush_sync(&self) -> Result<()> {
        self.inner.flush_sync()
    }
}

pub(crate) fn io_err(path: &Path, source: std::io::Error) -> Error {
    Error::ReplayLogIo {
        path: path.to_path_buf(),
        source,
    }
}

pub(crate) fn corrupt_err(path: &Path, offset: u64, reason: impl Into<String>) -> Error {
    Error::ReplayLogCorrupt {
        path: path.to_path_buf(),
        offset,
        reason: reason.into(),
    }
}

fn events_since(events: &[LogEvent], from_seq: Seq) -> &[LogEvent] {
    let start = usize::try_from(from_seq).unwrap_or(events.len());
    events.get(start..).unwrap_or(&[])
}

pub(crate) fn checked_event_charge(
    byte_total: usize,
    data_len: usize,
    byte_cap: usize,
) -> Result<usize> {
    let charge = EVENT_OVERHEAD_BYTES
        .checked_add(data_len)
        .ok_or(Error::LogBufferOverflow { cap: byte_cap })?;
    let new_total = byte_total
        .checked_add(charge)
        .ok_or(Error::LogBufferOverflow { cap: byte_cap })?;
    if new_total > byte_cap {
        return Err(Error::LogBufferOverflow { cap: byte_cap });
    }
    Ok(new_total)
}

fn seq_from_len(len: usize, path: &Path, offset: u64) -> Result<Seq> {
    Seq::try_from(len).map_err(|_| corrupt_err(path, offset, "event count exceeds sequence range"))
}

fn encode_frame(path: &Path, seq: Seq, event: &AppendLogEvent) -> Result<Vec<u8>> {
    encode_frame_slice(path, seq, event.stream, &event.data, event.timestamp)
}

pub(crate) fn encode_frame_into(
    out: &mut Vec<u8>,
    path: &Path,
    seq: Seq,
    stream: LogStream,
    data: &[u8],
    timestamp: SystemTime,
) -> Result<()> {
    let (secs, nanos) = encode_timestamp(timestamp, path, 0)?;
    let payload_len_usize = 1usize.checked_add(data.len()).ok_or_else(|| {
        corrupt_err(
            path,
            0,
            "log event payload length exceeds addressable memory",
        )
    })?;
    let payload_len = u64::try_from(payload_len_usize)
        .map_err(|_| corrupt_err(path, 0, "log event payload length exceeds frame range"))?;
    let frame_cap = FILE_LOG_FRAME_HEADER_LEN
        .checked_add(payload_len_usize)
        .and_then(|len| len.checked_add(FILE_LOG_FRAME_CRC_LEN))
        .ok_or_else(|| corrupt_err(path, 0, "frame length exceeds addressable memory"))?;
    out.reserve(frame_cap);
    let start = out.len();
    out.push(FRAME_KIND_LOG_CHUNK);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&secs.to_le_bytes());
    out.extend_from_slice(&nanos.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.push(encode_stream(stream));
    out.extend_from_slice(data);
    let crc = crc32c(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(())
}

pub(crate) fn encode_frame_slice(
    path: &Path,
    seq: Seq,
    stream: LogStream,
    data: &[u8],
    timestamp: SystemTime,
) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    encode_frame_into(&mut frame, path, seq, stream, data, timestamp)?;
    Ok(frame)
}

/// Validate magic header and scan existing frames in O(1) memory, returning
/// `(next_seq, total_bytes, end_offset)`.
fn scan_file_log_metadata(
    path: &Path,
    reader: &mut impl Read,
    byte_cap: usize,
) -> Result<(Seq, usize, u64)> {
    let mut magic = [0u8; FILE_LOG_MAGIC.len()];
    read_exact_or_corrupt(
        path,
        reader,
        0,
        &mut magic,
        "missing replay log magic header",
    )?;
    if magic != *FILE_LOG_MAGIC {
        return Err(corrupt_err(path, 0, "invalid replay log magic header"));
    }

    let mut offset = FILE_LOG_HEADER_LEN;
    let mut next_seq: Seq = 0;
    let mut total_bytes = 0usize;
    let mut scratch = [0u8; 8192];

    while let Some(frame_kind) = read_frame_start(path, reader)? {
        let mut header = [0u8; FILE_LOG_FRAME_HEADER_LEN];
        header[0] = frame_kind;
        read_exact_or_corrupt(
            path,
            reader,
            offset.saturating_add(1),
            &mut header[1..],
            "truncated frame header",
        )?;
        if frame_kind != FRAME_KIND_LOG_CHUNK {
            let reason = if (2..=5).contains(&frame_kind) {
                format!("unsupported reserved frame kind {frame_kind}")
            } else {
                format!("unknown frame kind {frame_kind}")
            };
            return Err(corrupt_err(path, offset, reason));
        }

        let (seq, secs, nanos, payload_len) = parse_frame_header(&header);
        if payload_len == 0 {
            return Err(corrupt_err(path, offset, "empty log chunk payload"));
        }
        if seq != next_seq {
            return Err(corrupt_err(
                path,
                offset,
                format!("expected seq {next_seq}, found {seq}"),
            ));
        }
        let data_len = usize::try_from(payload_len - 1).map_err(|_| {
            corrupt_err(
                path,
                offset,
                "frame payload length exceeds addressable memory",
            )
        })?;
        total_bytes = checked_event_charge(total_bytes, data_len, byte_cap)?;

        let payload_offset = offset.saturating_add(FILE_LOG_FRAME_HEADER_LEN as u64);
        let mut stream_byte = 0u8;
        read_exact_or_corrupt(
            path,
            reader,
            payload_offset,
            std::slice::from_mut(&mut stream_byte),
            "truncated frame payload",
        )?;
        let _ = decode_stream(stream_byte, path, offset)?;
        let _ = decode_timestamp(secs, nanos, path, offset)?;

        let mut actual_crc = crc32c_update(0, &header);
        actual_crc = crc32c_update(actual_crc, std::slice::from_ref(&stream_byte));

        let mut remaining = data_len;
        let mut data_off = payload_offset.saturating_add(1);
        while remaining > 0 {
            let chunk = remaining.min(scratch.len());
            read_exact_or_corrupt(
                path,
                reader,
                data_off,
                &mut scratch[..chunk],
                "truncated frame payload",
            )?;
            actual_crc = crc32c_update(actual_crc, &scratch[..chunk]);
            remaining -= chunk;
            data_off = data_off.saturating_add(chunk as u64);
        }

        let mut crc_bytes = [0u8; FILE_LOG_FRAME_CRC_LEN];
        read_exact_or_corrupt(
            path,
            reader,
            payload_offset.saturating_add(payload_len),
            &mut crc_bytes,
            "truncated frame crc32c",
        )?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        if actual_crc != expected_crc {
            return Err(corrupt_err(
                path,
                offset,
                format!(
                    "frame crc32c mismatch: expected {expected_crc:#010x}, computed {actual_crc:#010x}"
                ),
            ));
        }

        offset = payload_offset
            .saturating_add(payload_len)
            .saturating_add(FILE_LOG_FRAME_CRC_LEN as u64);
        next_seq = next_seq
            .checked_add(1)
            .ok_or_else(|| corrupt_err(path, offset, "event count exceeds sequence range"))?;
    }

    Ok((next_seq, total_bytes, offset))
}

fn decode_file_log(
    path: &Path,
    reader: &mut impl Read,
    byte_cap: usize,
) -> Result<(Vec<LogEvent>, usize, u64)> {
    let prefix = decode_file_log_prefix(path, reader, byte_cap)?;
    match prefix.error {
        Some(err) => Err(err),
        None => Ok((prefix.events, prefix.byte_total, prefix.end)),
    }
}

/// The frames of a replay log up to its first bad frame.
struct LogPrefix {
    events: Vec<LogEvent>,
    byte_total: usize,
    /// The end offset of the last good frame.
    end: u64,
    /// Why decoding stopped before the end of the file, if it did.
    error: Option<Error>,
}

/// Decode every good frame of a replay log and stop at the first bad one. A bad
/// magic header is an error: then no frame of the file can be trusted.
fn decode_file_log_prefix(
    path: &Path,
    reader: &mut impl Read,
    byte_cap: usize,
) -> Result<LogPrefix> {
    let mut magic = [0u8; FILE_LOG_MAGIC.len()];
    read_exact_or_corrupt(
        path,
        reader,
        0,
        &mut magic,
        "missing replay log magic header",
    )?;
    if magic != *FILE_LOG_MAGIC {
        return Err(corrupt_err(path, 0, "invalid replay log magic header"));
    }

    let mut offset = FILE_LOG_HEADER_LEN;
    let mut events = Vec::new();
    let mut byte_total = 0usize;

    loop {
        let frame_kind = match read_frame_start(path, reader) {
            Ok(Some(kind)) => kind,
            Ok(None) => break,
            Err(err) => {
                return Ok(LogPrefix {
                    events,
                    byte_total,
                    end: offset,
                    error: Some(err),
                });
            }
        };
        match decode_frame_body(
            path,
            reader,
            offset,
            frame_kind,
            events.len(),
            byte_total,
            byte_cap,
        ) {
            Ok((event, new_total, next_offset)) => {
                byte_total = new_total;
                events.push(event);
                offset = next_offset;
            }
            Err(err) => {
                return Ok(LogPrefix {
                    events,
                    byte_total,
                    end: offset,
                    error: Some(err),
                });
            }
        }
    }

    Ok(LogPrefix {
        events,
        byte_total,
        end: offset,
        error: None,
    })
}

fn decode_frame_body(
    path: &Path,
    reader: &mut impl Read,
    frame_start: u64,
    frame_kind: u8,
    event_count: usize,
    byte_total: usize,
    byte_cap: usize,
) -> Result<(LogEvent, usize, u64)> {
    let mut header = [0u8; FILE_LOG_FRAME_HEADER_LEN];
    header[0] = frame_kind;
    read_exact_or_corrupt(
        path,
        reader,
        frame_start.saturating_add(1),
        &mut header[1..],
        "truncated frame header",
    )?;

    if frame_kind != FRAME_KIND_LOG_CHUNK {
        let reason = if (2..=5).contains(&frame_kind) {
            format!("unsupported reserved frame kind {frame_kind}")
        } else {
            format!("unknown frame kind {frame_kind}")
        };
        return Err(corrupt_err(path, frame_start, reason));
    }

    let (seq, secs, nanos, payload_len) = parse_frame_header(&header);
    if payload_len == 0 {
        return Err(corrupt_err(path, frame_start, "empty log chunk payload"));
    }

    let expected_seq = seq_from_len(event_count, path, frame_start)?;
    if seq != expected_seq {
        return Err(corrupt_err(
            path,
            frame_start,
            format!("expected seq {expected_seq}, found {seq}"),
        ));
    }

    let data_len_u64 = payload_len - 1;
    let data_len = usize::try_from(data_len_u64).map_err(|_| {
        corrupt_err(
            path,
            frame_start,
            "frame payload length exceeds addressable memory",
        )
    })?;
    let new_total = checked_event_charge(byte_total, data_len, byte_cap)?;

    let payload_offset = frame_start.saturating_add(FILE_LOG_FRAME_HEADER_LEN as u64);
    let mut stream_byte = 0u8;
    read_exact_or_corrupt(
        path,
        reader,
        payload_offset,
        std::slice::from_mut(&mut stream_byte),
        "truncated frame payload",
    )?;

    let mut data_buf = vec![0u8; data_len];
    if !data_buf.is_empty() {
        read_exact_or_corrupt(
            path,
            reader,
            payload_offset.saturating_add(1),
            &mut data_buf,
            "truncated frame payload",
        )?;
    }

    let mut crc_bytes = [0u8; FILE_LOG_FRAME_CRC_LEN];
    read_exact_or_corrupt(
        path,
        reader,
        payload_offset.saturating_add(payload_len),
        &mut crc_bytes,
        "truncated frame crc32c",
    )?;

    let expected_crc = u32::from_le_bytes(crc_bytes);
    let mut actual_crc = crc32c_update(0, &header);
    actual_crc = crc32c_update(actual_crc, std::slice::from_ref(&stream_byte));
    actual_crc = crc32c_update(actual_crc, &data_buf);
    if actual_crc != expected_crc {
        return Err(corrupt_err(
            path,
            frame_start,
            format!(
                "frame crc32c mismatch: expected {expected_crc:#010x}, computed {actual_crc:#010x}"
            ),
        ));
    }

    let stream = decode_stream(stream_byte, path, frame_start)?;
    let timestamp = decode_timestamp(secs, nanos, path, frame_start)?;
    let next_offset = payload_offset
        .saturating_add(payload_len)
        .saturating_add(FILE_LOG_FRAME_CRC_LEN as u64);

    Ok((
        LogEvent {
            seq,
            stream,
            data: Bytes::from(data_buf),
            timestamp,
        },
        new_total,
        next_offset,
    ))
}

pub(crate) fn parse_frame_header(header: &[u8; FILE_LOG_FRAME_HEADER_LEN]) -> (Seq, i64, u32, u64) {
    let [
        _,
        s0,
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7,
        t0,
        t1,
        t2,
        t3,
        t4,
        t5,
        t6,
        t7,
        n0,
        n1,
        n2,
        n3,
        p0,
        p1,
        p2,
        p3,
        p4,
        p5,
        p6,
        p7,
    ] = *header;
    let seq = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
    let secs = i64::from_le_bytes([t0, t1, t2, t3, t4, t5, t6, t7]);
    let nanos = u32::from_le_bytes([n0, n1, n2, n3]);
    let payload_len = u64::from_le_bytes([p0, p1, p2, p3, p4, p5, p6, p7]);
    (seq, secs, nanos, payload_len)
}

fn read_frame_start(path: &Path, reader: &mut impl Read) -> Result<Option<u8>> {
    let mut byte = 0u8;
    loop {
        match reader.read(std::slice::from_mut(&mut byte)) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte)),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(source) => return Err(io_err(path, source)),
        }
    }
}

fn read_exact_or_corrupt(
    path: &Path,
    reader: &mut impl Read,
    offset: u64,
    buf: &mut [u8],
    eof_reason: &str,
) -> Result<()> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(corrupt_err(path, offset, eof_reason))
        }
        Err(source) => Err(io_err(path, source)),
    }
}

fn encode_stream(stream: LogStream) -> u8 {
    match stream {
        LogStream::Stdout => STREAM_STDOUT,
        LogStream::Stderr => STREAM_STDERR,
    }
}

pub(crate) fn decode_stream(tag: u8, path: &Path, offset: u64) -> Result<LogStream> {
    match tag {
        STREAM_STDOUT => Ok(LogStream::Stdout),
        STREAM_STDERR => Ok(LogStream::Stderr),
        _ => Err(corrupt_err(
            path,
            offset,
            format!("invalid stream tag {tag}"),
        )),
    }
}

fn encode_timestamp(timestamp: SystemTime, path: &Path, offset: u64) -> Result<(i64, u32)> {
    let range_err = || corrupt_err(path, offset, "timestamp seconds exceed frame range");
    match timestamp.duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            let secs = i64::try_from(duration.as_secs()).map_err(|_| range_err())?;
            Ok((secs, duration.subsec_nanos()))
        }
        Err(err) => {
            let duration = err.duration();
            let secs = i64::try_from(duration.as_secs()).map_err(|_| range_err())?;
            if duration.subsec_nanos() == 0 {
                Ok((-secs, 0))
            } else {
                let shifted_secs = secs.checked_add(1).ok_or_else(range_err)?;
                Ok((-shifted_secs, 1_000_000_000 - duration.subsec_nanos()))
            }
        }
    }
}

pub(crate) fn decode_timestamp(
    secs: i64,
    nanos: u32,
    path: &Path,
    offset: u64,
) -> Result<SystemTime> {
    if nanos >= 1_000_000_000 {
        return Err(corrupt_err(
            path,
            offset,
            format!("invalid timestamp nanos {nanos}"),
        ));
    }

    let overflow = || corrupt_err(path, offset, "timestamp exceeds system time range");
    if secs >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::new(secs.unsigned_abs(), nanos))
            .ok_or_else(overflow)
    } else if nanos == 0 {
        UNIX_EPOCH
            .checked_sub(Duration::new(secs.unsigned_abs(), 0))
            .ok_or_else(overflow)
    } else {
        let secs_before_epoch = secs.unsigned_abs().checked_sub(1).ok_or_else(overflow)?;
        let nanos_before_epoch = 1_000_000_000 - nanos;
        UNIX_EPOCH
            .checked_sub(Duration::new(secs_before_epoch, nanos_before_epoch))
            .ok_or_else(overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> SystemTime {
        SystemTime::now()
    }

    fn push_chunk(buf: &mut LogBuffer, data: &[u8]) -> Result<Seq> {
        buf.push(LogStream::Stdout, Bytes::copy_from_slice(data), now())
    }

    fn append_chunk(log: &mut impl JobReplayLog, data: &[u8]) -> Result<Seq> {
        log.append(AppendLogEvent {
            stream: LogStream::Stdout,
            data: Bytes::copy_from_slice(data),
            timestamp: now(),
        })
    }

    #[test]
    fn push_five_events_assigns_seqs_zero_to_four() {
        let mut buf = LogBuffer::new();
        for i in 0u64..5 {
            let seq = push_chunk(&mut buf, b"x").unwrap();
            assert_eq!(seq, i);
        }
        assert_eq!(buf.len(), 5);
    }

    #[test]
    fn since_returns_suffix_slice() {
        let mut buf = LogBuffer::new();
        for _ in 0..5 {
            push_chunk(&mut buf, b"y").unwrap();
        }
        let slice = buf.since(2);
        assert_eq!(slice.len(), 3);
        assert_eq!(slice[0].seq, 2);
        assert_eq!(slice[1].seq, 3);
        assert_eq!(slice[2].seq, 4);
    }

    #[test]
    fn since_beyond_end_returns_empty_no_panic() {
        let mut buf = LogBuffer::new();
        push_chunk(&mut buf, b"z").unwrap();
        let slice = buf.since(99);
        assert!(slice.is_empty());
    }

    #[test]
    fn with_cap_small_within_cap_succeeds() {
        let cap = EVENT_OVERHEAD_BYTES + 10;
        let mut buf = LogBuffer::with_cap(cap);
        let seq = push_chunk(&mut buf, b"hello").unwrap(); // 64 + 5 = 69 <= 74
        assert_eq!(seq, 0);
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn with_cap_small_overflow_returns_error_and_does_not_append() {
        let cap = EVENT_OVERHEAD_BYTES * 2 + 4;
        let mut buf = LogBuffer::with_cap(cap);
        push_chunk(&mut buf, b"ab").unwrap(); // 64 + 2 = 66, ok
        // Next push would bring total to 66 + (64 + 3) = 133 > 132: overflow.
        let result = push_chunk(&mut buf, b"cde");
        assert!(
            matches!(result, Err(Error::LogBufferOverflow { cap: actual }) if actual == cap),
            "expected LogBufferOverflow(cap={cap}), got {result:?}"
        );
        // The failed push must NOT have been appended.
        assert_eq!(buf.len(), 1, "event must not be appended on overflow");
    }

    #[test]
    fn subscribe_returns_a_usable_handle() {
        let mut buf = LogBuffer::new();
        push_chunk(&mut buf, b"x").unwrap();
        let handle = buf.subscribe();
        // The handle is a usable Notify; a second handle points at the same one.
        let handle2 = buf.subscribe();
        assert!(Arc::ptr_eq(&handle, &handle2));
    }

    #[test]
    fn replay_log_append_assigns_offset_sequences() {
        let mut log = InMemoryJobReplayLog::new();
        assert_eq!(append_chunk(&mut log, b"a").unwrap(), 0);
        assert_eq!(append_chunk(&mut log, b"b").unwrap(), 1);

        let replay = log.replay_from(0);
        let seqs: Vec<Seq> = replay.events().iter().map(|ev| ev.seq).collect();
        assert_eq!(seqs, vec![0, 1]);
        assert_eq!(log.next_seq(), 2);
    }

    #[test]
    fn replay_log_cursor_returns_suffix_and_empty_past_end() {
        let mut log = InMemoryJobReplayLog::new();
        for data in [b"a", b"b", b"c"] {
            append_chunk(&mut log, data).unwrap();
        }

        let replay = log.replay_from(1);
        let bytes: Vec<&[u8]> = replay.events().iter().map(|ev| ev.data.as_ref()).collect();
        assert_eq!(bytes, vec![b"b".as_slice(), b"c".as_slice()]);
        assert!(log.replay_from(99).is_empty());
    }

    #[test]
    fn replay_log_overflow_is_fail_closed() {
        let cap = EVENT_OVERHEAD_BYTES * 2 + 3;
        let mut log = InMemoryJobReplayLog::with_cap(cap);
        append_chunk(&mut log, b"ab").unwrap();

        let result = append_chunk(&mut log, b"cd");
        assert!(
            matches!(result, Err(Error::LogBufferOverflow { cap: actual }) if actual == cap),
            "expected LogBufferOverflow(cap={cap}), got {result:?}"
        );

        let replay = log.replay_from(0);
        assert_eq!(replay.events().len(), 1);
        assert_eq!(replay.events()[0].data.as_ref(), b"ab");
        assert_eq!(log.next_seq(), 1);
    }

    #[test]
    fn file_replay_log_reopens_without_renumbering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.log");
        let first_timestamp = UNIX_EPOCH + Duration::new(42, 7);
        let second_timestamp = UNIX_EPOCH + Duration::new(43, 8);
        let third_timestamp = UNIX_EPOCH + Duration::new(44, 9);

        {
            let mut log = FileJobReplayLog::open(&path).unwrap();
            assert_eq!(
                log.append(AppendLogEvent {
                    stream: LogStream::Stdout,
                    data: Bytes::copy_from_slice(b"hello\0raw"),
                    timestamp: first_timestamp,
                })
                .unwrap(),
                0
            );
            assert_eq!(
                log.append(AppendLogEvent {
                    stream: LogStream::Stderr,
                    data: Bytes::copy_from_slice(b"stderr"),
                    timestamp: second_timestamp,
                })
                .unwrap(),
                1
            );
            assert_eq!(log.next_seq(), 2);
        }

        let mut reopened = FileJobReplayLog::open(&path).unwrap();
        let replay = reopened.replay_from(1);
        assert_eq!(replay.events().len(), 1);
        assert_eq!(replay.events()[0].seq, 1);
        assert_eq!(replay.events()[0].stream, LogStream::Stderr);
        assert_eq!(replay.events()[0].data.as_ref(), b"stderr");
        assert_eq!(replay.events()[0].timestamp, second_timestamp);
        assert_eq!(reopened.next_seq(), 2);

        assert_eq!(
            reopened
                .append(AppendLogEvent {
                    stream: LogStream::Stdout,
                    data: Bytes::copy_from_slice(b"after-reopen"),
                    timestamp: third_timestamp,
                })
                .unwrap(),
            2
        );

        let reopened_again = FileJobReplayLog::open(&path).unwrap();
        let replay = reopened_again.replay_from(0);
        let seqs: Vec<Seq> = replay.events().iter().map(|event| event.seq).collect();
        let bytes: Vec<&[u8]> = replay
            .events()
            .iter()
            .map(|event| event.data.as_ref())
            .collect();
        assert_eq!(seqs, vec![0, 1, 2]);
        assert_eq!(
            bytes,
            vec![
                b"hello\0raw".as_slice(),
                b"stderr".as_slice(),
                b"after-reopen".as_slice()
            ]
        );
        assert_eq!(reopened_again.next_seq(), 3);
    }

    #[test]
    fn file_replay_log_preserves_pre_epoch_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.log");
        let timestamp = UNIX_EPOCH - Duration::new(2, 250);

        {
            let mut log = FileJobReplayLog::open(&path).unwrap();
            log.append(AppendLogEvent {
                stream: LogStream::Stdout,
                data: Bytes::copy_from_slice(b"before-epoch"),
                timestamp,
            })
            .unwrap();
        }

        let reopened = FileJobReplayLog::open(&path).unwrap();
        let replay = reopened.replay_from(0);
        assert_eq!(replay.events()[0].timestamp, timestamp);
    }

    #[test]
    fn file_replay_log_detects_truncated_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.log");
        std::fs::write(&path, FILE_LOG_MAGIC).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&0u64.to_le_bytes())
            .unwrap();

        let result = FileJobReplayLog::open(&path);
        assert!(
            matches!(result, Err(Error::ReplayLogCorrupt { .. })),
            "expected ReplayLogCorrupt for truncated frame, got {result:?}"
        );
    }

    #[test]
    fn file_replay_log_overflow_is_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.log");
        let cap = EVENT_OVERHEAD_BYTES * 2 + 3;
        let mut log = FileJobReplayLog::with_cap(&path, cap).unwrap();
        append_chunk(&mut log, b"ab").unwrap();

        let result = append_chunk(&mut log, b"cd");
        assert!(
            matches!(result, Err(Error::LogBufferOverflow { cap: actual }) if actual == cap),
            "expected LogBufferOverflow(cap={cap}), got {result:?}"
        );
        assert_eq!(log.next_seq(), 1);
        drop(log);

        let reopened = FileJobReplayLog::with_cap(&path, cap).unwrap();
        let replay = reopened.replay_from(0);
        assert_eq!(replay.events().len(), 1);
        assert_eq!(replay.events()[0].seq, 0);
        assert_eq!(replay.events()[0].data.as_ref(), b"ab");
        assert_eq!(reopened.next_seq(), 1);
    }

    #[test]
    fn crc32c_matches_castagnoli_test_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn empty_chunks_hit_overflow_cap() {
        let cap = EVENT_OVERHEAD_BYTES * 2;
        let mut mem = InMemoryJobReplayLog::with_cap(cap);
        assert_eq!(
            mem.append(AppendLogEvent {
                stream: LogStream::Stdout,
                data: Bytes::new(),
                timestamp: now(),
            })
            .unwrap(),
            0
        );
        assert_eq!(
            mem.append(AppendLogEvent {
                stream: LogStream::Stdout,
                data: Bytes::new(),
                timestamp: now(),
            })
            .unwrap(),
            1
        );
        let mem_err = mem.append(AppendLogEvent {
            stream: LogStream::Stdout,
            data: Bytes::new(),
            timestamp: now(),
        });
        assert!(
            matches!(mem_err, Err(Error::LogBufferOverflow { cap: actual }) if actual == cap),
            "expected LogBufferOverflow(cap={cap}), got {mem_err:?}"
        );
        assert_eq!(mem.len(), 2);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty-chunks.log");
        let mut file_log = FileJobReplayLog::with_cap(&path, cap).unwrap();
        for expected_seq in 0..2 {
            assert_eq!(
                file_log
                    .append(AppendLogEvent {
                        stream: LogStream::Stdout,
                        data: Bytes::new(),
                        timestamp: now(),
                    })
                    .unwrap(),
                expected_seq
            );
        }
        let file_err = file_log.append(AppendLogEvent {
            stream: LogStream::Stdout,
            data: Bytes::new(),
            timestamp: now(),
        });
        assert!(
            matches!(file_err, Err(Error::LogBufferOverflow { cap: actual }) if actual == cap),
            "expected LogBufferOverflow(cap={cap}), got {file_err:?}"
        );
        assert_eq!(file_log.len(), 2);
    }

    #[test]
    fn file_replay_log_rejects_v1_or_unknown_header() {
        let dir = tempfile::tempdir().unwrap();
        for header in [b"AXPJOBLOG1\n".as_slice(), b"BADHEADER!\n".as_slice()] {
            let path = dir.path().join("bad-header.log");
            std::fs::write(&path, header).unwrap();
            let result = FileJobReplayLog::open(&path);
            assert!(
                matches!(result, Err(Error::ReplayLogCorrupt { offset: 0, .. })),
                "expected ReplayLogCorrupt at offset 0, got {result:?}"
            );
        }
    }

    #[test]
    fn file_replay_log_rejects_unknown_frame_kind_and_empty_payload() {
        let dir = tempfile::tempdir().unwrap();

        let reserved_path = dir.path().join("reserved-kind.log");
        let mut reserved_bytes = FILE_LOG_MAGIC.to_vec();
        let mut frame = Vec::new();
        frame.push(2u8);
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&0i64.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&1u64.to_le_bytes());
        frame.push(STREAM_STDOUT);
        let crc = crc32c(&frame);
        frame.extend_from_slice(&crc.to_le_bytes());
        reserved_bytes.extend_from_slice(&frame);
        std::fs::write(&reserved_path, reserved_bytes).unwrap();
        assert!(matches!(
            FileJobReplayLog::open(&reserved_path),
            Err(Error::ReplayLogCorrupt { .. })
        ));

        let empty_payload_path = dir.path().join("empty-payload.log");
        let mut empty_bytes = FILE_LOG_MAGIC.to_vec();
        let mut empty_frame = Vec::new();
        empty_frame.push(FRAME_KIND_LOG_CHUNK);
        empty_frame.extend_from_slice(&0u64.to_le_bytes());
        empty_frame.extend_from_slice(&0i64.to_le_bytes());
        empty_frame.extend_from_slice(&0u32.to_le_bytes());
        empty_frame.extend_from_slice(&0u64.to_le_bytes());
        let empty_crc = crc32c(&empty_frame);
        empty_frame.extend_from_slice(&empty_crc.to_le_bytes());
        empty_bytes.extend_from_slice(&empty_frame);
        std::fs::write(&empty_payload_path, empty_bytes).unwrap();
        assert!(matches!(
            FileJobReplayLog::open(&empty_payload_path),
            Err(Error::ReplayLogCorrupt { .. })
        ));
    }

    #[test]
    fn file_replay_log_rejects_bit_flip_in_payload_or_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bitflip.log");
        {
            let mut log = FileJobReplayLog::open(&path).unwrap();
            append_chunk(&mut log, b"payload-integrity-check").unwrap();
            log.flush_sync().unwrap();
        }
        let original = std::fs::read(&path).unwrap();

        // Flip a bit in the payload data byte.
        let mut corrupted_payload = original.clone();
        let payload_byte_idx = FILE_LOG_MAGIC.len() + FILE_LOG_FRAME_HEADER_LEN + 1;
        corrupted_payload[payload_byte_idx] ^= 0x01;
        std::fs::write(&path, &corrupted_payload).unwrap();
        assert!(matches!(
            FileJobReplayLog::open(&path),
            Err(Error::ReplayLogCorrupt { .. })
        ));

        // Flip a bit in the frame header (timestamp_secs byte).
        let mut corrupted_header = original;
        let header_byte_idx = FILE_LOG_MAGIC.len() + 9;
        corrupted_header[header_byte_idx] ^= 0x01;
        std::fs::write(&path, &corrupted_header).unwrap();
        assert!(matches!(
            FileJobReplayLog::open(&path),
            Err(Error::ReplayLogCorrupt { .. })
        ));
    }

    #[test]
    fn file_replay_log_rejects_oversized_file_before_full_allocation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized.log");
        let small_cap = EVENT_OVERHEAD_BYTES + 16;
        let large_cap = small_cap * 4;
        {
            let mut log = FileJobReplayLog::with_cap(&path, large_cap).unwrap();
            for _ in 0..4 {
                append_chunk(&mut log, b"0123456789abcdef").unwrap();
            }
            log.flush_sync().unwrap();
        }

        let result = FileJobReplayLog::with_cap(&path, small_cap);
        assert!(
            matches!(result, Err(Error::ReplayLogCorrupt { offset: 0, .. })),
            "expected ReplayLogCorrupt for oversized file, got {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_replay_log_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("perms.log");
        let _log = FileJobReplayLog::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn file_replay_log_flush_sync_persists_data_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flush.log");
        let mut log = FileJobReplayLog::open(&path).unwrap();
        append_chunk(&mut log, b"persisted-line").unwrap();
        log.flush_sync().unwrap();

        let reopened = FileJobReplayLog::open(&path).unwrap();
        let replay = reopened.replay_from(0);
        assert_eq!(replay.events().len(), 1);
        assert_eq!(replay.events()[0].data.as_ref(), b"persisted-line");
    }

    #[test]
    fn open_recovering_recovers_empty_and_truncated_header_files() {
        let dir = tempfile::tempdir().unwrap();

        // 0-byte file (crash right after file creation)
        let empty_path = dir.path().join("empty.log");
        std::fs::write(&empty_path, b"").unwrap();
        let mut log = FileJobReplayLog::open_recovering(&empty_path, 1024).unwrap();
        assert!(log.since(0).is_empty());
        append_chunk(&mut log, b"after-empty").unwrap();
        drop(log);
        let reopened = FileJobReplayLog::open(&empty_path).unwrap();
        assert_eq!(reopened.since(0).len(), 1);
        assert_eq!(reopened.since(0)[0].data.as_ref(), b"after-empty");

        // Truncated header (< FILE_LOG_MAGIC.len())
        let trunc_path = dir.path().join("trunc.log");
        std::fs::write(&trunc_path, &FILE_LOG_MAGIC[..3]).unwrap();
        let mut log = FileJobReplayLog::open_recovering(&trunc_path, 1024).unwrap();
        assert!(log.since(0).is_empty());
        append_chunk(&mut log, b"after-trunc").unwrap();
        drop(log);
        let reopened = FileJobReplayLog::open(&trunc_path).unwrap();
        assert_eq!(reopened.since(0).len(), 1);
        assert_eq!(reopened.since(0)[0].data.as_ref(), b"after-trunc");

        // Wrong full-length magic header must still fail with ReplayLogCorrupt
        let bad_path = dir.path().join("bad.log");
        std::fs::write(&bad_path, vec![b'X'; FILE_LOG_MAGIC.len()]).unwrap();
        let err = FileJobReplayLog::open_recovering(&bad_path, 1024).unwrap_err();
        assert!(matches!(err, Error::ReplayLogCorrupt { .. }));
    }

    #[test]
    fn appender_rolls_back_file_length_on_partial_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rollback.log");
        let mut appender = JobLogAppender::create_or_open(&path, 4096).unwrap();
        let (_, len0) = appender
            .append(LogStream::Stdout, b"good-frame", now())
            .unwrap();

        let seq = appender.next_seq();
        let frame =
            encode_frame_slice(&path, seq, LogStream::Stderr, b"partial-fail", now()).unwrap();
        let new_total =
            checked_event_charge(appender.total_bytes(), 12, appender.byte_cap()).unwrap();
        let new_file_len = len0 + frame.len() as u64;

        let err = appender
            .write_encoded_frame(seq, new_total, new_file_len, &frame, |file, bytes| {
                // Simulate a partial write followed by an I/O error.
                file.write_all(&bytes[..8])?;
                Err(std::io::Error::from(std::io::ErrorKind::WriteZero))
            })
            .unwrap_err();
        assert!(matches!(err, Error::ReplayLogIo { .. }));
        assert_eq!(appender.file_len(), len0);
        assert_eq!(appender.next_seq(), 1);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len0);

        // Next append still succeeds and produces a completely valid log.
        let (seq1, _) = appender
            .append(LogStream::Stdout, b"recovered", now())
            .unwrap();
        assert_eq!(seq1, 1);
        drop(appender);
        let reopened = FileJobReplayLog::open(&path).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened.since(0)[1].data.as_ref(), b"recovered");
    }

    #[test]
    fn appender_batch_coalesces_writes_and_overflow_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch.log");
        let cap = 2 * (EVENT_OVERHEAD_BYTES + 16);
        let mut appender = JobLogAppender::create_or_open(&path, cap).unwrap();

        assert_eq!(appender.append_batch(std::iter::empty()).unwrap(), None);

        let ts = now();
        let res = appender
            .append_batch([
                (LogStream::Stdout, b"chunk-one".as_slice(), ts),
                (LogStream::Stderr, b"chunk-two".as_slice(), ts),
            ])
            .unwrap()
            .expect("non-empty batch");
        assert_eq!(res.0, 1);
        assert_eq!(appender.next_seq(), 2);
        let len_before_overflow = appender.file_len();

        let err = appender
            .append_batch([
                (LogStream::Stdout, b"a".as_slice(), ts),
                (LogStream::Stderr, b"0123456789abcdef0".as_slice(), ts),
            ])
            .unwrap_err();
        assert!(matches!(err, Error::LogBufferOverflow { .. }));
        assert_eq!(appender.file_len(), len_before_overflow);
        assert_eq!(appender.next_seq(), 2);

        appender.sync_data().unwrap();
        drop(appender);

        let reopened = FileJobReplayLog::with_cap(&path, cap).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened.since(0)[0].stream, LogStream::Stdout);
        assert_eq!(reopened.since(0)[0].data.as_ref(), b"chunk-one");
        assert_eq!(reopened.since(0)[1].stream, LogStream::Stderr);
        assert_eq!(reopened.since(0)[1].data.as_ref(), b"chunk-two");
    }
}
