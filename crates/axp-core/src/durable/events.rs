//! A job's structured event file: every `JobEventFrame`, one per line.
//!
//! Format: the line `AXPJOBEVENTS1`, then one line per frame:
//! 8 lowercase hex digits of the CRC-32C of the JSON text, a space, the JSON
//! text of the frame, and `\n`. A line that a crash left incomplete or damaged
//! is cut at reopen, with every line after it.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use axp_proto::JobEventFrame;

use crate::{Error, Result};

const MAGIC: &[u8] = b"AXPJOBEVENTS1\n";

fn file_err(path: &Path, reason: impl std::fmt::Display) -> Error {
    Error::DurableState {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

/// An open, append-only job event file.
#[derive(Debug)]
pub struct JobEventFile {
    path: PathBuf,
    file: File,
    /// The length of the frames written whole. A failed write is cut back
    /// to it, so the next frame never joins a torn one.
    len: u64,
    /// Set when a torn write could not be cut back. Later appends are refused,
    /// so the frames on disk stay a valid prefix.
    poisoned: bool,
}

impl JobEventFile {
    /// Create a new, empty event file. An existing file at `path` is replaced.
    pub(crate) fn create(path: &Path) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path).map_err(|e| file_err(path, e))?;
        file.write_all(MAGIC).map_err(|e| file_err(path, e))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            len: MAGIC.len() as u64,
            poisoned: false,
        })
    }

    /// Reopen an event file after a restart and read its frames. A missing
    /// file reads as no frames.
    pub(crate) fn open_recovering(path: &Path) -> Result<(Self, Vec<JobEventFrame>)> {
        if !path.exists() {
            return Ok((Self::create(path)?, Vec::new()));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| file_err(path, e))?;
        let mut frames = Vec::new();
        let mut good_end = 0u64;
        let mut damaged = false;
        {
            let mut reader = BufReader::new(&mut file);
            let mut line = Vec::new();
            let n = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| file_err(path, e))?;
            if n == 0 || line != MAGIC {
                damaged = true;
            } else {
                good_end = MAGIC.len() as u64;
                loop {
                    line.clear();
                    let n = reader
                        .read_until(b'\n', &mut line)
                        .map_err(|e| file_err(path, e))?;
                    if n == 0 {
                        break;
                    }
                    match decode_line(&line) {
                        Some(frame) => {
                            frames.push(frame);
                            good_end += n as u64;
                        }
                        None => {
                            damaged = true;
                            break;
                        }
                    }
                }
            }
        }
        if good_end == 0 {
            drop(file);
            return Ok((Self::create(path)?, Vec::new()));
        }
        if damaged {
            file.set_len(good_end)
                .and_then(|()| file.sync_all())
                .map_err(|e| file_err(path, e))?;
        }
        file.seek(SeekFrom::End(0)).map_err(|e| file_err(path, e))?;
        Ok((
            Self {
                path: path.to_path_buf(),
                file,
                len: good_end,
                poisoned: false,
            },
            frames,
        ))
    }

    /// Append one frame. The write reaches the operating system before the
    /// call returns. [`sync`](Self::sync) makes it reach the disk.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the write fails. The file is cut
    /// back to its last whole frame, or refuses every later append when the
    /// cut fails too.
    pub(crate) fn append(&mut self, frame: &JobEventFrame) -> Result<()> {
        if self.poisoned {
            return Err(file_err(
                &self.path,
                "an earlier write tore the file; later frames are not stored",
            ));
        }
        let json = serde_json::to_vec(frame).map_err(|e| file_err(&self.path, e))?;
        let crc = crate::job::log::crc32c(&json);
        let mut line = Vec::with_capacity(json.len() + 10);
        line.extend_from_slice(format!("{crc:08x} ").as_bytes());
        line.extend_from_slice(&json);
        line.push(b'\n');
        match self.file.write_all(&line) {
            Ok(()) => {
                self.len += line.len() as u64;
                Ok(())
            }
            Err(write_err) => {
                let cut = self
                    .file
                    .set_len(self.len)
                    .and_then(|()| self.file.seek(SeekFrom::Start(self.len)).map(|_| ()));
                if cut.is_err() {
                    self.poisoned = true;
                }
                Err(file_err(&self.path, write_err))
            }
        }
    }

    /// Flush the file to disk.
    pub(crate) fn sync(&self) -> Result<()> {
        self.file.sync_data().map_err(|e| file_err(&self.path, e))
    }
}

fn decode_line(line: &[u8]) -> Option<JobEventFrame> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() < 10 || line[8] != b' ' {
        return None;
    }
    let crc = u32::from_str_radix(std::str::from_utf8(&line[..8]).ok()?, 16).ok()?;
    let json = &line[9..];
    if crate::job::log::crc32c(json) != crc {
        return None;
    }
    serde_json::from_slice(json).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_proto::{JobId, JobStatusProto};

    fn terminal(seq: u64) -> JobEventFrame {
        JobEventFrame::Terminal {
            job_id: JobId("j_1".into()),
            seq,
            ts_millis: 7,
            status: JobStatusProto::Exited { code: 0 },
        }
    }

    #[test]
    fn frames_survive_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("j_1.events");
        let mut file = JobEventFile::create(&path).expect("create");
        file.append(&terminal(1)).expect("append");
        file.append(&terminal(2)).expect("append");
        drop(file);
        let (_, frames) = JobEventFile::open_recovering(&path).expect("reopen");
        assert_eq!(frames, vec![terminal(1), terminal(2)]);
    }

    #[test]
    fn torn_tail_is_cut_and_appends_continue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("j_1.events");
        let mut file = JobEventFile::create(&path).expect("create");
        file.append(&terminal(1)).expect("append");
        drop(file);
        let mut raw = std::fs::read(&path).expect("read");
        let good_len = raw.len();
        raw.extend_from_slice(b"0000abcd {\"kind\":\"term");
        std::fs::write(&path, &raw).expect("write torn tail");

        let (mut file, frames) = JobEventFile::open_recovering(&path).expect("reopen");
        assert_eq!(frames, vec![terminal(1)]);
        assert_eq!(
            std::fs::metadata(&path).expect("meta").len(),
            good_len as u64
        );
        file.append(&terminal(2)).expect("append after cut");
        drop(file);
        let (_, frames) = JobEventFile::open_recovering(&path).expect("reopen");
        assert_eq!(frames, vec![terminal(1), terminal(2)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_write_that_cannot_be_cut_back_refuses_later_appends() {
        // Every write to `/dev/full` fails, and a device cannot be truncated.
        let path = PathBuf::from("/dev/full");
        let file = OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open /dev/full");
        let mut events = JobEventFile {
            path,
            file,
            len: 0,
            poisoned: false,
        };
        let first = events.append(&terminal(1)).expect_err("the write fails");
        assert!(!first.to_string().contains("tore"), "{first}");
        assert!(events.poisoned, "the cut failed too");
        let later = events.append(&terminal(2)).expect_err("later appends");
        assert!(later.to_string().contains("tore"), "{later}");
    }

    #[test]
    fn damaged_line_cuts_the_rest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("j_1.events");
        let mut file = JobEventFile::create(&path).expect("create");
        file.append(&terminal(1)).expect("append");
        file.append(&terminal(2)).expect("append");
        drop(file);
        let mut raw = std::fs::read(&path).expect("read");
        // Flip one byte inside the second frame's JSON text.
        let last = raw.len() - 3;
        raw[last] ^= 0x01;
        std::fs::write(&path, &raw).expect("write");
        let (_, frames) = JobEventFile::open_recovering(&path).expect("reopen");
        assert_eq!(frames, vec![terminal(1)]);
    }
}
