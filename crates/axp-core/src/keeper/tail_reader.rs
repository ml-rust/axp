//! Non-truncating job log tail reader for keeper-supervised jobs (RFC 0009 §7).

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use axp_proto::{JobEventFrame, LogStreamProto};
use base64::{Engine as _, engine::general_purpose};
use bytes::Bytes;

use crate::Result;
use crate::job::Job;
use crate::job::log::{
    AppendLogEvent, FILE_LOG_FRAME_CRC_LEN, FILE_LOG_FRAME_HEADER_LEN, FILE_LOG_HEADER_LEN,
    FILE_LOG_MAGIC, FRAME_KIND_LOG_CHUNK, JobReplayLog, LogEvent, LogStream, Seq,
    checked_event_charge, corrupt_err, crc32c_update, decode_stream, decode_timestamp, io_err,
    parse_frame_header,
};

/// Read buffer size for one [`JobLogTailReader::poll`] pass.
const TAIL_READ_BUF_BYTES: usize = 64 * 1024;

/// Non-truncating tail reader over a keeper-owned `<job>.log` file (RFC 0009 §7).
///
/// Decodes newly completed binary frames starting at its last byte offset and
/// stops cleanly at the first incomplete frame without ever truncating the file.
#[derive(Debug)]
pub struct JobLogTailReader {
    path: PathBuf,
    file: File,
    header_verified: bool,
    offset: u64,
    next_seq: Seq,
    total_bytes: usize,
    byte_cap: usize,
}

impl JobLogTailReader {
    /// Open `<job>.log` read-only at offset `0`, enforcing `byte_cap`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`](crate::Error::ReplayLogIo) if the file
    /// cannot be opened.
    pub fn open(path: impl AsRef<Path>, byte_cap: usize) -> Result<Self> {
        Self::open_at(path, byte_cap, 0, 0, 0)
    }

    /// Open `<job>.log` read-only starting from a previously known verified
    /// `(offset, next_seq, total_bytes)` cursor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`](crate::Error::ReplayLogIo) if the file
    /// cannot be opened.
    pub fn open_at(
        path: impl AsRef<Path>,
        byte_cap: usize,
        offset: u64,
        next_seq: Seq,
        total_bytes: usize,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path).map_err(|source| io_err(&path, source))?;
        Ok(Self {
            path,
            file,
            header_verified: false,
            offset,
            next_seq,
            total_bytes,
            byte_cap,
        })
    }

    /// Read all newly completed frames since the last verified offset.
    ///
    /// Stops cleanly at EOF or at the first incomplete frame without truncating
    /// or modifying the file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayLogIo`](crate::Error::ReplayLogIo) on I/O failure,
    /// [`Error::ReplayLogCorrupt`](crate::Error::ReplayLogCorrupt) if a complete
    /// frame has an invalid magic header, sequence gap, checksum mismatch, or
    /// malformed metadata, or [`Error::LogBufferOverflow`](crate::Error::LogBufferOverflow)
    /// if a complete frame exceeds `byte_cap`.
    pub fn poll(&mut self) -> Result<Vec<LogEvent>> {
        let file_len = self
            .file
            .metadata()
            .map_err(|source| io_err(&self.path, source))?
            .len();

        if !self.header_verified {
            if file_len < FILE_LOG_HEADER_LEN {
                return Ok(Vec::new());
            }
            self.file
                .seek(SeekFrom::Start(0))
                .map_err(|source| io_err(&self.path, source))?;
            let mut magic = [0u8; FILE_LOG_MAGIC.len()];
            match self.file.read_exact(&mut magic) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(Vec::new());
                }
                Err(source) => return Err(io_err(&self.path, source)),
            }
            if magic != *FILE_LOG_MAGIC {
                return Err(corrupt_err(
                    &self.path,
                    0,
                    "invalid replay log magic header",
                ));
            }
            self.header_verified = true;
            if self.offset < FILE_LOG_HEADER_LEN {
                self.offset = FILE_LOG_HEADER_LEN;
            }
        }

        let mut events = Vec::new();
        if self.offset >= file_len {
            return Ok(events);
        }

        self.file
            .seek(SeekFrom::Start(self.offset))
            .map_err(|source| io_err(&self.path, source))?;
        // One buffered pass over the new bytes. The next poll seeks back to
        // `self.offset`, so bytes read ahead past an incomplete frame are
        // read again then.
        let mut reader = BufReader::with_capacity(TAIL_READ_BUF_BYTES, &mut self.file);

        loop {
            let frame_start = self.offset;
            let avail = file_len.saturating_sub(frame_start);
            if avail < FILE_LOG_FRAME_HEADER_LEN as u64 {
                break;
            }

            let mut header = [0u8; FILE_LOG_FRAME_HEADER_LEN];
            match reader.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(source) => return Err(io_err(&self.path, source)),
            }

            let frame_kind = header[0];
            if frame_kind != FRAME_KIND_LOG_CHUNK {
                let reason = if (2..=5).contains(&frame_kind) {
                    format!("unsupported reserved frame kind {frame_kind}")
                } else {
                    format!("unknown frame kind {frame_kind}")
                };
                return Err(corrupt_err(&self.path, frame_start, reason));
            }

            let (seq, secs, nanos, payload_len) = parse_frame_header(&header);
            if payload_len == 0 {
                return Err(corrupt_err(
                    &self.path,
                    frame_start,
                    "empty log chunk payload",
                ));
            }
            if seq != self.next_seq {
                return Err(corrupt_err(
                    &self.path,
                    frame_start,
                    format!("expected seq {}, found {seq}", self.next_seq),
                ));
            }

            let payload_offset = frame_start.saturating_add(FILE_LOG_FRAME_HEADER_LEN as u64);
            let Some(frame_end) = payload_offset
                .checked_add(payload_len)
                .and_then(|end| end.checked_add(FILE_LOG_FRAME_CRC_LEN as u64))
            else {
                break;
            };
            if frame_end > file_len {
                // Frame is still being written; stop without truncating or advancing offset.
                break;
            }

            let data_len = usize::try_from(payload_len - 1).map_err(|_| {
                corrupt_err(
                    &self.path,
                    frame_start,
                    "frame payload length exceeds addressable memory",
                )
            })?;
            let new_total = checked_event_charge(self.total_bytes, data_len, self.byte_cap)?;

            let mut stream_byte = 0u8;
            match reader.read_exact(std::slice::from_mut(&mut stream_byte)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(source) => return Err(io_err(&self.path, source)),
            }

            let mut data_buf = vec![0u8; data_len];
            if !data_buf.is_empty() {
                match reader.read_exact(&mut data_buf) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(source) => return Err(io_err(&self.path, source)),
                }
            }

            let mut crc_bytes = [0u8; FILE_LOG_FRAME_CRC_LEN];
            match reader.read_exact(&mut crc_bytes) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(source) => return Err(io_err(&self.path, source)),
            }

            let expected_crc = u32::from_le_bytes(crc_bytes);
            let mut actual_crc = crc32c_update(0, &header);
            actual_crc = crc32c_update(actual_crc, std::slice::from_ref(&stream_byte));
            actual_crc = crc32c_update(actual_crc, &data_buf);
            if actual_crc != expected_crc {
                return Err(corrupt_err(
                    &self.path,
                    frame_start,
                    format!(
                        "frame crc32c mismatch: expected {expected_crc:#010x}, computed {actual_crc:#010x}"
                    ),
                ));
            }

            let stream = decode_stream(stream_byte, &self.path, frame_start)?;
            let timestamp = decode_timestamp(secs, nanos, &self.path, frame_start)?;

            self.offset = frame_end;
            self.next_seq = seq
                .checked_add(1)
                .ok_or_else(|| corrupt_err(&self.path, frame_start, "sequence overflows u64"))?;
            self.total_bytes = new_total;

            events.push(LogEvent {
                seq,
                stream,
                data: Bytes::from(data_buf),
                timestamp,
            });
        }

        Ok(events)
    }

    /// Poll newly completed frames and append any unseen events into `log`,
    /// waking subscribers via [`JobReplayLog::append`].
    ///
    /// # Errors
    ///
    /// Propagates any tail-reader decode or `JobReplayLog::append` error.
    pub fn sync_into_log(&mut self, log: &mut dyn JobReplayLog) -> Result<usize> {
        let events = self.poll()?;
        let mut appended = 0usize;
        for ev in events {
            let expected = log.next_seq();
            if ev.seq < expected {
                continue;
            }
            if ev.seq != expected {
                return Err(corrupt_err(
                    &self.path,
                    self.offset,
                    format!("tail sync seq gap: expected {expected}, found {}", ev.seq),
                ));
            }
            log.append(AppendLogEvent {
                stream: ev.stream,
                data: ev.data,
                timestamp: ev.timestamp,
            })?;
            appended += 1;
        }
        Ok(appended)
    }

    /// Poll newly completed frames and feed them into a server [`Job`]'s
    /// replay log and structured event stream without duplicating frames
    /// already loaded from `JobEventFile`.
    ///
    /// # Errors
    ///
    /// Propagates any tail-reader decode or `JobReplayLog::append` error.
    pub fn sync_into_job(&mut self, job: &mut Job) -> Result<usize> {
        let events = self.poll()?;
        if events.is_empty() {
            return Ok(0);
        }
        let mut existing_log_frames = job
            .structured_events
            .iter()
            .filter(|f| matches!(f, JobEventFrame::Log { .. }))
            .count() as u64;
        let mut appended = 0usize;
        for ev in events {
            let expected = job.replay_log.next_seq();
            if ev.seq < expected {
                continue;
            }
            if ev.seq != expected {
                return Err(corrupt_err(
                    &self.path,
                    self.offset,
                    format!("tail sync seq gap: expected {expected}, found {}", ev.seq),
                ));
            }
            let ts_millis = ev
                .timestamp
                .duration_since(UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let stream_proto = match ev.stream {
                LogStream::Stdout => LogStreamProto::Stdout,
                LogStream::Stderr => LogStreamProto::Stderr,
            };
            let raw_copy = ev.data.clone();
            job.replay_log.append(AppendLogEvent {
                stream: ev.stream,
                data: ev.data,
                timestamp: ev.timestamp,
            })?;
            if ev.seq >= existing_log_frames {
                let encoded = general_purpose::STANDARD.encode(&raw_copy);
                job.push_structured_event(|job_id, seq, _| JobEventFrame::Log {
                    job_id: job_id.clone(),
                    seq,
                    ts_millis,
                    stream: stream_proto,
                    data: encoded,
                });
                existing_log_frames = existing_log_frames.saturating_add(1);
            }
            appended += 1;
        }
        Ok(appended)
    }

    /// Last verified byte offset reached in `<job>.log`.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Next expected sequence number.
    #[must_use]
    pub fn next_seq(&self) -> Seq {
        self.next_seq
    }

    /// Total logical bytes read against `byte_cap`.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{Duration, SystemTime};

    use crate::Error;
    use crate::job::log::JobLogAppender;
    use crate::job::log::encode_frame_slice;
    use crate::job::log::{EVENT_OVERHEAD_BYTES, FileJobReplayLog, InMemoryJobReplayLog};

    use super::*;

    #[test]
    fn appender_and_tail_reader_produce_contiguous_seq_and_support_resume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("j_1.log");

        // Server initializes the log header at admission, then drops it.
        drop(FileJobReplayLog::with_cap(&path, 1024 * 1024).expect("init log"));

        let mut appender = JobLogAppender::open(&path, 1024 * 1024).expect("open appender");
        let mut reader = JobLogTailReader::open(&path, 1024 * 1024).expect("open reader");
        let mut mem = InMemoryJobReplayLog::with_cap(1024 * 1024);
        let notify = mem.subscribe();

        assert_eq!(reader.sync_into_log(&mut mem).expect("empty sync"), 0);

        let now = SystemTime::now();
        let (s0, len0) = appender
            .append(LogStream::Stdout, b"chunk-0\n", now)
            .expect("append 0");
        let (s1, len1) = appender
            .append(
                LogStream::Stderr,
                b"chunk-1\n",
                now + Duration::from_millis(1),
            )
            .expect("append 1");
        assert_eq!(s0, 0);
        assert_eq!(s1, 1);
        assert!(len1 > len0);
        assert_eq!(appender.next_seq(), 2);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let waker = notify.notified();
            tokio::pin!(waker);
            waker.as_mut().enable();
            assert_eq!(reader.sync_into_log(&mut mem).expect("sync 2"), 2);
            tokio::time::timeout(Duration::from_millis(50), waker)
                .await
                .expect("notify must fire on sync");
        });
        assert_eq!(mem.next_seq(), 2);
        assert_eq!(reader.offset(), len1);

        // Append more after reopening appender in O(1) memory.
        appender.sync_all().expect("sync_all");
        drop(appender);

        let mut reopened = JobLogAppender::open(&path, 1024 * 1024).expect("reopen appender");
        assert_eq!(reopened.next_seq(), 2);
        assert_eq!(reopened.file_len(), len1);
        let (s2, len2) = reopened
            .append(
                LogStream::Stdout,
                b"chunk-2\n",
                now + Duration::from_millis(2),
            )
            .expect("append 2");
        assert_eq!(s2, 2);

        assert_eq!(reader.sync_into_log(&mut mem).expect("sync 1"), 1);
        assert_eq!(reader.offset(), len2);

        let replay = mem.replay_from(1);
        let seqs: Vec<Seq> = replay.events().iter().map(|e| e.seq).collect();
        let chunks: Vec<&[u8]> = replay.events().iter().map(|e| e.data.as_ref()).collect();
        assert_eq!(seqs, vec![1, 2]);
        assert_eq!(
            chunks,
            vec![b"chunk-1\n".as_slice(), b"chunk-2\n".as_slice()]
        );
    }

    #[test]
    fn tail_reader_stops_at_partial_frame_without_truncating_and_resumes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("partial.log");
        drop(FileJobReplayLog::with_cap(&path, 1024 * 1024).expect("init log"));

        let mut appender = JobLogAppender::open(&path, 1024 * 1024).expect("open appender");
        let now = SystemTime::now();
        let (_, len0) = appender
            .append(LogStream::Stdout, b"complete-0", now)
            .expect("append 0");
        drop(appender);

        // Build frame 1 manually and write it in 3 partial chunks to simulate an active writer.
        let frame1 = encode_frame_slice(
            &path,
            1,
            LogStream::Stderr,
            b"large-chunk-written-in-pieces",
            now,
        )
        .expect("encode frame 1");

        let mut reader = JobLogTailReader::open(&path, 1024 * 1024).expect("open reader");
        let first = reader.poll().expect("poll complete 0");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].seq, 0);
        assert_eq!(reader.offset(), len0);

        // Part 1: partial frame header (10 bytes).
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("open append");
            f.write_all(&frame1[..10]).expect("write part 1");
        }
        let part1_len = std::fs::metadata(&path).expect("meta").len();
        assert_eq!(part1_len, len0 + 10);
        assert!(reader.poll().expect("poll partial header").is_empty());
        assert_eq!(reader.offset(), len0);
        assert_eq!(
            std::fs::metadata(&path).expect("meta after poll").len(),
            part1_len,
            "tail reader must never truncate partial header"
        );

        // Part 2: full header + partial payload (up to 2 bytes before CRC end).
        let mid = frame1.len() - 2;
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("open append");
            f.write_all(&frame1[10..mid]).expect("write part 2");
        }
        let part2_len = std::fs::metadata(&path).expect("meta").len();
        assert_eq!(part2_len, len0 + mid as u64);
        assert!(reader.poll().expect("poll partial crc").is_empty());
        assert_eq!(reader.offset(), len0);
        assert_eq!(
            std::fs::metadata(&path).expect("meta after poll 2").len(),
            part2_len,
            "tail reader must never truncate partial frame/crc"
        );

        // Part 3: final 2 CRC bytes arrive.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("open append");
            f.write_all(&frame1[mid..]).expect("write part 3");
        }
        let decoded = reader.poll().expect("poll completed frame 1");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].seq, 1);
        assert_eq!(decoded[0].stream, LogStream::Stderr);
        assert_eq!(decoded[0].data.as_ref(), b"large-chunk-written-in-pieces");
        assert_eq!(reader.offset(), len0 + frame1.len() as u64);
    }

    #[test]
    fn appender_overflow_leaves_prior_frames_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cap.log");
        let cap = EVENT_OVERHEAD_BYTES * 2 + 4;
        drop(FileJobReplayLog::with_cap(&path, cap).expect("init"));

        let mut appender = JobLogAppender::open(&path, cap).expect("open appender");
        let now = SystemTime::now();
        let (seq0, len0) = appender
            .append(LogStream::Stdout, b"ab", now)
            .expect("append 0");
        assert_eq!(seq0, 0);

        let err = appender
            .append(LogStream::Stdout, b"cde", now)
            .expect_err("must overflow");
        assert!(matches!(err, Error::LogBufferOverflow { cap: actual } if actual == cap));
        assert_eq!(appender.next_seq(), 1);
        assert_eq!(appender.file_len(), len0);
        assert_eq!(std::fs::metadata(&path).expect("meta").len(), len0);

        let mut reader = JobLogTailReader::open(&path, cap).expect("open reader");
        let events = reader.poll().expect("poll prior frames");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].seq, 0);
        assert_eq!(events[0].data.as_ref(), b"ab");
    }
}
