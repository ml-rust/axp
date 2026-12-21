//! Durable per-session append-only audit log (`<state-dir>/sessions/<session_id>.audit`).
//!
//! Each record is a single UTF-8 JSON line prefixed with an 8-digit lowercase
//! hex CRC-32C checksum over the JSON bytes (`<crc32c> <json>\n`), identical in
//! framing and torn-tail recovery discipline to [`crate::durable::JobEventFile`].
//!
//! Appends are written to the OS page cache without per-event `fsync` (so a
//! power loss may lose the tail, which is truncated cleanly on reopen). When
//! the file exceeds twice the session's retention cap, it is compacted in place
//! so disk usage stays bounded even under sustained event volume.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::session_audit::{AuditEvent, AuditEventKind};

const FILE_HEADER: &[u8] = b"AXPSESSIONAUDIT1\n";

fn file_err(path: &Path, reason: impl std::fmt::Display) -> Error {
    Error::DurableState {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

/// Maximum serialized audit line length accepted during recovery (64 KiB).
/// Guards against unbounded memory allocation on a corrupt line lacking `\n`.
const MAX_AUDIT_LINE_BYTES: u64 = 64 * 1024;

/// Summary returned by [`SessionAuditFile::open_recovering`].
#[derive(Debug)]
pub struct RecoveredAuditLog {
    /// Tail of valid audit events, capped at `max_keep`.
    pub events: VecDeque<AuditEvent>,
    /// Highest `seq` observed across all valid lines in the file.
    pub max_seq: u64,
    /// `true` if the file held more than `max_keep` valid events or contained
    /// an [`AuditEventKind::AuditTruncated`] sentinel.
    pub truncated: bool,
    /// Count of egress audit events observed across all valid lines.
    pub egress_count: usize,
    /// `true` if an [`AuditEventKind::EgressAuditTruncated`] sentinel was seen.
    pub egress_truncated: bool,
}

/// Append-only CRC-32C framed log of [`AuditEvent`] entries for one durable session.
#[derive(Debug)]
pub struct SessionAuditFile {
    path: PathBuf,
    file: File,
    line_count: usize,
    byte_len: u64,
    poisoned: bool,
    poison_logged: bool,
}

impl SessionAuditFile {
    /// Create a fresh session audit file at `path` with `0600` permissions on Unix.
    pub fn create(path: &Path) -> Result<Self> {
        let mut file = open_private_rw_create(path, true)?;
        file.write_all(FILE_HEADER)
            .map_err(|e| file_err(path, format!("write audit header: {e}")))?;
        file.sync_all()
            .map_err(|e| file_err(path, format!("sync audit header: {e}")))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            line_count: 0,
            byte_len: FILE_HEADER.len() as u64,
            poisoned: false,
            poison_logged: false,
        })
    }

    /// Open an existing session audit file (or create one if missing), streaming
    /// valid records into a bounded tail of at most `max_keep` events and
    /// truncating any torn or corrupt tail before positioning at EOF.
    pub fn open_recovering(path: &Path, max_keep: usize) -> Result<(Self, RecoveredAuditLog)> {
        let mut file = match open_private_rw_existing(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let created = Self::create(path)?;
                return Ok((
                    created,
                    RecoveredAuditLog {
                        events: VecDeque::new(),
                        max_seq: 0,
                        truncated: false,
                        egress_count: 0,
                        egress_truncated: false,
                    },
                ));
            }
            Err(e) => {
                return Err(file_err(path, format!("open audit file: {e}")));
            }
        };

        let mut header = Vec::new();
        let mut reader = BufReader::new(&mut file);
        let header_len = read_bounded_line(&mut reader, &mut header, FILE_HEADER.len() as u64 + 16)
            .map_err(|e| file_err(path, format!("read audit header: {e}")))?;
        if header_len == 0 || header != FILE_HEADER {
            // Corrupt or empty header: reinitialize cleanly.
            drop(reader);
            reinit_header(&mut file, path)?;
            return Ok((
                Self {
                    path: path.to_path_buf(),
                    file,
                    line_count: 0,
                    byte_len: FILE_HEADER.len() as u64,
                    poisoned: false,
                    poison_logged: false,
                },
                RecoveredAuditLog {
                    events: VecDeque::new(),
                    max_seq: 0,
                    truncated: false,
                    egress_count: 0,
                    egress_truncated: false,
                },
            ));
        }

        let mut valid_end: u64 = header_len as u64;
        let mut events: VecDeque<AuditEvent> = VecDeque::with_capacity(max_keep.min(1024));
        let mut line_count: usize = 0;
        let mut max_seq: u64 = 0;
        let mut truncated = false;
        let mut egress_count: usize = 0;
        let mut egress_truncated = false;
        let mut line = Vec::new();
        let mut saw_corrupt_tail = false;

        loop {
            line.clear();
            let n = read_bounded_line(&mut reader, &mut line, MAX_AUDIT_LINE_BYTES)
                .map_err(|e| file_err(path, format!("read audit line: {e}")))?;
            if n == 0 {
                break;
            }
            if !line.ends_with(b"\n") {
                saw_corrupt_tail = true;
                break;
            }
            let trimmed = &line[..line.len() - 1];
            match decode_line(trimmed) {
                Some(event) => {
                    max_seq = max_seq.max(event.seq);
                    match &event.kind {
                        AuditEventKind::AuditTruncated => truncated = true,
                        AuditEventKind::EgressDenied { .. }
                        | AuditEventKind::EgressSummary { .. } => {
                            egress_count = egress_count.saturating_add(1);
                        }
                        AuditEventKind::EgressAuditTruncated => {
                            egress_truncated = true;
                        }
                        _ => {}
                    }
                    if max_keep > 0 {
                        if events.len() >= max_keep {
                            events.pop_front();
                            truncated = true;
                        }
                        events.push_back(event);
                    } else {
                        truncated = true;
                    }
                    line_count = line_count.saturating_add(1);
                    valid_end += n as u64;
                }
                None => {
                    saw_corrupt_tail = true;
                    break;
                }
            }
        }
        drop(reader);

        if saw_corrupt_tail {
            file.set_len(valid_end)
                .map_err(|e| file_err(path, format!("truncate audit tail: {e}")))?;
            file.sync_all()
                .map_err(|e| file_err(path, format!("sync truncated audit: {e}")))?;
        }
        file.seek(SeekFrom::End(0))
            .map_err(|e| file_err(path, format!("seek audit EOF: {e}")))?;

        Ok((
            Self {
                path: path.to_path_buf(),
                file,
                line_count,
                byte_len: valid_end,
                poisoned: false,
                poison_logged: false,
            },
            RecoveredAuditLog {
                events,
                max_seq,
                truncated,
                egress_count,
                egress_truncated,
            },
        ))
    }

    /// Append one audit event to the OS page cache.
    pub fn append(&mut self, event: &AuditEvent) -> Result<()> {
        if self.poisoned {
            return Err(file_err(
                &self.path,
                "audit file is poisoned after a prior write error",
            ));
        }
        let written = match write_event_line(&mut self.file, event) {
            Ok(n) => n,
            Err(err) => {
                self.poisoned = true;
                return Err(file_err(&self.path, format!("append audit event: {err}")));
            }
        };
        self.line_count = self.line_count.saturating_add(1);
        self.byte_len = self.byte_len.saturating_add(written);
        Ok(())
    }

    /// Number of lines currently stored on disk since open/create/compaction.
    pub fn line_count(&self) -> usize {
        self.line_count
    }

    /// Approximate total byte length currently stored on disk since open/create/compaction.
    pub fn byte_len(&self) -> u64 {
        self.byte_len
    }

    /// Mark whether the poison warning has already been logged; returns `true`
    /// the first time so callers log once instead of per event.
    pub fn take_poison_log_token(&mut self) -> bool {
        if self.poison_logged {
            false
        } else {
            self.poison_logged = true;
            true
        }
    }

    /// Atomically compact the on-disk audit file so it holds only `tail`
    /// events, bounding disk usage to O(max_audit_events).
    pub fn compact(&mut self, tail: &[AuditEvent]) -> Result<()> {
        if self.poisoned {
            return Ok(());
        }
        let tmp_path = self.path.with_extension("audit.tmp");
        let mut tmp = open_private_rw_create(&tmp_path, true)?;
        let mut byte_len = FILE_HEADER.len() as u64;
        tmp.write_all(FILE_HEADER).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            file_err(&tmp_path, format!("write compacted audit header: {e}"))
        })?;
        for ev in tail {
            match write_event_line(&mut tmp, ev) {
                Ok(n) => byte_len = byte_len.saturating_add(n),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(file_err(
                        &tmp_path,
                        format!("write compacted audit event: {e}"),
                    ));
                }
            }
        }
        tmp.sync_all().map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            file_err(&tmp_path, format!("sync compacted audit file: {e}"))
        })?;
        drop(tmp);
        std::fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            file_err(&self.path, format!("rename compacted audit file: {e}"))
        })?;
        let mut reopened = open_private_rw_existing(&self.path)
            .map_err(|e| file_err(&self.path, format!("reopen compacted audit file: {e}")))?;
        reopened
            .seek(SeekFrom::End(0))
            .map_err(|e| file_err(&self.path, format!("seek compacted audit EOF: {e}")))?;
        self.file = reopened;
        self.line_count = tail.len();
        self.byte_len = byte_len;
        Ok(())
    }
}

fn write_event_line(file: &mut File, event: &AuditEvent) -> std::io::Result<u64> {
    let payload = serde_json::to_vec(event)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let crc = crate::job::log::crc32c(&payload);
    let prefix = format_crc_prefix(crc);
    file.write_all(&prefix)?;
    file.write_all(&payload)?;
    file.write_all(b"\n")?;
    Ok((prefix.len() + payload.len() + 1) as u64)
}

/// Format an 8-digit lowercase hex CRC-32C + trailing space on the stack.
#[inline]
fn format_crc_prefix(crc: u32) -> [u8; 9] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b' '; 9];
    for (i, byte) in out.iter_mut().enumerate().take(8) {
        let shift = (7 - i) * 4;
        *byte = HEX[((crc >> shift) & 0x0f) as usize];
    }
    out
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: u64,
) -> std::io::Result<usize> {
    reader.take(max_bytes).read_until(b'\n', buf)
}

fn reinit_header(file: &mut File, path: &Path) -> Result<()> {
    file.set_len(0)
        .map_err(|e| file_err(path, format!("truncate audit: {e}")))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| file_err(path, format!("seek audit: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    file.write_all(FILE_HEADER)
        .map_err(|e| file_err(path, format!("write audit header: {e}")))?;
    file.sync_all()
        .map_err(|e| file_err(path, format!("sync audit header: {e}")))?;
    Ok(())
}

#[cfg(target_os = "linux")]
const UNIX_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_os = "macos")]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn open_private_rw_create(path: &Path, truncate: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    if truncate {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| file_err(path, format!("create audit file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn open_private_rw_existing(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    opts.open(path)
}

fn decode_line(line: &[u8]) -> Option<AuditEvent> {
    if line.len() < 10 || line[8] != b' ' {
        return None;
    }
    let hex_str = std::str::from_utf8(&line[..8]).ok()?;
    let expected = u32::from_str_radix(hex_str, 16).ok()?;
    let payload = &line[9..];
    if crate::job::log::crc32c(payload) != expected {
        return None;
    }
    serde_json::from_slice(payload).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn audit_events_survive_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sess.audit");
        {
            let mut file = SessionAuditFile::create(&path).expect("create");
            file.append(&AuditEvent {
                seq: 1,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::SessionOpened,
            })
            .expect("append 1");
            file.append(&AuditEvent {
                seq: 2,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::JobDenied {
                    required: "proc.spawn".into(),
                },
            })
            .expect("append 2");
        }
        let (mut reopened, recovered) =
            SessionAuditFile::open_recovering(&path, 16).expect("reopen");
        assert_eq!(recovered.events.len(), 2);
        assert_eq!(recovered.events[0].seq, 1);
        assert_eq!(recovered.events[1].seq, 2);
        assert_eq!(recovered.max_seq, 2);
        assert!(!recovered.truncated);
        reopened
            .append(&AuditEvent {
                seq: 3,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::SessionRestored,
            })
            .expect("append 3");
        let (_, recovered2) = SessionAuditFile::open_recovering(&path, 16).expect("reopen 2");
        assert_eq!(recovered2.events.len(), 3);
        assert_eq!(recovered2.events[2].seq, 3);
    }

    #[test]
    fn torn_audit_tail_is_cut_and_appends_continue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sess.audit");
        {
            let mut file = SessionAuditFile::create(&path).expect("create");
            file.append(&AuditEvent {
                seq: 1,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::SessionOpened,
            })
            .expect("append 1");
        }
        {
            let mut raw = OpenOptions::new().append(true).open(&path).expect("open");
            raw.write_all(b"deadbeef {\"seq\":2").expect("write torn");
        }
        let (mut reopened, recovered) =
            SessionAuditFile::open_recovering(&path, 16).expect("reopen");
        assert_eq!(recovered.events.len(), 1);
        assert_eq!(recovered.events[0].seq, 1);
        reopened
            .append(&AuditEvent {
                seq: 2,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::SessionRestored,
            })
            .expect("append after cut");
        let (_, recovered2) = SessionAuditFile::open_recovering(&path, 16).expect("reopen 2");
        assert_eq!(recovered2.events.len(), 2);
        assert_eq!(recovered2.events[1].seq, 2);
    }

    #[test]
    fn open_recovering_bounds_tail_and_compaction_shrinks_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sess.audit");
        let mut file = SessionAuditFile::create(&path).expect("create");
        for seq in 1..=20 {
            file.append(&AuditEvent {
                seq,
                timestamp: SystemTime::now(),
                kind: AuditEventKind::JobDenied {
                    required: format!("tool:t{seq}"),
                },
            })
            .expect("append");
        }
        let (mut reopened, recovered) =
            SessionAuditFile::open_recovering(&path, 5).expect("reopen bounded");
        assert_eq!(recovered.events.len(), 5);
        assert_eq!(recovered.events.front().unwrap().seq, 16);
        assert_eq!(recovered.events.back().unwrap().seq, 20);
        assert_eq!(recovered.max_seq, 20);
        assert!(recovered.truncated);

        let tail: Vec<AuditEvent> = recovered.events.into_iter().collect();
        reopened.compact(&tail).expect("compact");
        assert_eq!(reopened.line_count(), 5);
        let disk_len = std::fs::metadata(&path).expect("metadata").len();
        assert_eq!(reopened.byte_len(), disk_len);
        let (_, after) = SessionAuditFile::open_recovering(&path, 16).expect("reopen compacted");
        assert_eq!(after.events.len(), 5);
        assert_eq!(after.events[0].seq, 16);
    }
}
