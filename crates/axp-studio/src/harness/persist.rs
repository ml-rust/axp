//! Versioned `rkyv` session archives with atomic private writes and quarantine
//! of incompatible files.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsutil::{read_file_bounded, write_private_file_atomic};
use crate::harness::memory::{NarrativeMemory, PersistedTurn, PinnedFacts};

/// Schema version stored in [`PersistedSession::version`].
pub const PERSISTED_SESSION_VERSION: u32 = 2;

/// Versioned session archive: pinned facts, narrative, turns, and token accounting.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
pub struct PersistedSession {
    /// Archive format version ([`PERSISTED_SESSION_VERSION`]).
    pub version: u32,
    /// Deterministic pinned facts.
    pub pinned: PinnedFacts,
    /// Narrative memory.
    pub narrative: NarrativeMemory,
    /// Retained turns.
    pub turns: Vec<PersistedTurn>,
    /// Last provider-reported prompt tokens (`0` when unknown).
    pub last_prompt_tokens: u32,
    /// Compactions performed in this session.
    pub compacted_count: u32,
}

/// Writes `session` to `path` as `magic` followed by the `rkyv` payload.
///
/// The write is atomic and the file is owner-only on Unix.
///
/// # Errors
///
/// Returns [`Error::Filesystem`] when encoding or writing fails.
pub fn save_persisted_session_rkyv(
    session: &PersistedSession,
    magic: &[u8; 8],
    path: &Path,
) -> Result<()> {
    let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(session)
        .map_err(|err| Error::Filesystem(format!("failed to encode rkyv session: {err}")))?;
    let mut payload = Vec::with_capacity(magic.len().saturating_add(encoded.len()));
    payload.extend_from_slice(magic);
    payload.extend_from_slice(encoded.as_slice());
    write_private_file_atomic(path, &payload)
}

fn quarantine(path: &Path, reason: String) -> Error {
    let mut os = path.as_os_str().to_os_string();
    os.push(".quarantine");
    let target = PathBuf::from(os);
    #[cfg(not(unix))]
    let _ = std::fs::remove_file(&target);
    match std::fs::rename(path, &target) {
        Ok(()) => Error::IncompatibleSession {
            path: path.display().to_string(),
            quarantined_to: target.display().to_string(),
            reason,
        },
        Err(err) => Error::Filesystem(format!(
            "failed to quarantine incompatible session `{}` to `{}`: {err}",
            path.display(),
            target.display()
        )),
    }
}

/// Largest session archive [`load_persisted_session_rkyv`] will read.
pub const MAX_SESSION_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Reads and `bytecheck`-validates a session archive written with `magic`.
///
/// A file whose header shares the first seven bytes of `magic` but differs in
/// the last (an older or newer format), or whose stored version differs from
/// [`PERSISTED_SESSION_VERSION`], is renamed to `<path>.quarantine`.
///
/// # Errors
///
/// Returns [`Error::IncompatibleSession`] after a quarantine,
/// [`Error::InvalidInput`] for a corrupt, foreign, or oversized file
/// (above [`MAX_SESSION_FILE_BYTES`]), and
/// [`Error::Filesystem`] when the file cannot be read or renamed.
pub fn load_persisted_session_rkyv(magic: &[u8; 8], path: &Path) -> Result<PersistedSession> {
    let raw = read_file_bounded(path, MAX_SESSION_FILE_BYTES)?;
    let Some((header, payload)) = raw.split_at_checked(magic.len()) else {
        return Err(Error::InvalidInput(format!(
            "corrupt or truncated session header in `{}`",
            path.display()
        )));
    };
    if header != magic {
        if header.get(..7) == magic.get(..7) {
            return Err(quarantine(
                path,
                format!(
                    "session header `{}` does not match `{}`",
                    String::from_utf8_lossy(header),
                    String::from_utf8_lossy(magic)
                ),
            ));
        }
        return Err(Error::InvalidInput(format!(
            "corrupt or unrecognized session magic header in `{}`",
            path.display()
        )));
    }

    let mut aligned: rkyv::util::AlignedVec<16> =
        rkyv::util::AlignedVec::with_capacity(payload.len());
    aligned.extend_from_slice(payload);
    let session = rkyv::from_bytes::<PersistedSession, rkyv::rancor::Error>(aligned.as_slice())
        .map_err(|err| {
            Error::InvalidInput(format!(
                "rkyv bytecheck validation failed for `{}`: {err}",
                path.display()
            ))
        })?;

    if session.version != PERSISTED_SESSION_VERSION {
        return Err(quarantine(
            path,
            format!(
                "session version {} (expected {PERSISTED_SESSION_VERSION})",
                session.version
            ),
        ));
    }
    Ok(session)
}
