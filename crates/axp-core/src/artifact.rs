//! Content-addressed, bounded in-memory artifact store.
//!
//! Artifacts are keyed by their lowercase SHA-256 hex digest and backed by
//! [`bytes::Bytes`] for zero-copy reads and range slicing.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bytes::Bytes;

use crate::{Error, Result};

/// Default maximum total payload bytes retained across all stored artifacts (256 MiB).
pub const DEFAULT_ARTIFACT_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Metadata describing a stored artifact without its payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArtifactMeta {
    /// Content-addressed lowercase 64-character SHA-256 hex digest.
    pub id: String,
    /// Caller-supplied MIME / media type (e.g. `"application/octet-stream"`).
    pub media_type: String,
    /// Exact length of the artifact payload in bytes.
    pub byte_len: u64,
}

/// Stored artifact pairing [`ArtifactMeta`] with zero-copy [`Bytes`] data.
#[derive(Debug, Clone)]
pub struct Artifact {
    /// Artifact metadata.
    pub meta: ArtifactMeta,
    /// Reference-counted immutable payload bytes.
    pub data: Bytes,
}

#[derive(Debug)]
struct StoreInner {
    entries: HashMap<String, Artifact>,
    order: VecDeque<String>,
    total_bytes: usize,
}

/// Thread-safe, content-addressed, byte-bounded in-memory artifact store.
///
/// Cheap to clone — all clones share the same underlying store via [`Arc`].
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    max_total_bytes: usize,
    inner: Arc<RwLock<StoreInner>>,
}

impl ArtifactStore {
    /// Create an empty store bounded by [`DEFAULT_ARTIFACT_MAX_BYTES`].
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_ARTIFACT_MAX_BYTES)
    }

    /// Create an empty store that retains at most `max_total_bytes` of payloads.
    pub fn with_max_bytes(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            inner: Arc::new(RwLock::new(StoreInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                total_bytes: 0,
            })),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, StoreInner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, StoreInner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Store `data` under its SHA-256 digest and return its metadata.
    ///
    /// Deduplicates identical content without double-counting retained bytes,
    /// and evicts the oldest entries in FIFO order when storing a new artifact
    /// would exceed the store's byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LogBufferOverflow`] if `data.len()` exceeds the store's
    /// maximum byte capacity on its own.
    pub fn put(&self, media_type: impl Into<String>, data: Bytes) -> Result<ArtifactMeta> {
        if data.len() > self.max_total_bytes {
            return Err(Error::LogBufferOverflow {
                cap: self.max_total_bytes,
            });
        }

        // Compute digest outside the write lock so hashing does not block readers/writers.
        let id = sha256_hex(&data);
        let byte_len = u64::try_from(data.len()).unwrap_or(u64::MAX);

        let mut inner = self.write();
        if let Some(existing) = inner.entries.get(&id) {
            return Ok(existing.meta.clone());
        }

        let media_type = media_type.into();

        let limit = self.max_total_bytes - data.len();
        while inner.total_bytes > limit {
            let Some(oldest_id) = inner.order.pop_front() else {
                break;
            };
            if let Some(evicted) = inner.entries.remove(&oldest_id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(evicted.data.len());
            }
        }

        let meta = ArtifactMeta {
            id: id.clone(),
            media_type,
            byte_len,
        };
        let added_bytes = data.len();
        let artifact = Artifact {
            meta: meta.clone(),
            data,
        };
        inner.entries.insert(id.clone(), artifact);
        inner.order.push_back(id);
        inner.total_bytes += added_bytes;
        Ok(meta)
    }

    /// Fetch an artifact by id via a zero-copy [`Bytes::clone`].
    pub fn get(&self, id: &str) -> Option<Artifact> {
        self.read().entries.get(id).cloned()
    }

    /// Fetch a byte range `[start, end_exclusive)` via a zero-copy [`Bytes::slice`].
    ///
    /// Returns `None` if `id` is missing or if the requested range is inverted or
    /// exceeds the artifact's byte length.
    pub fn get_range(&self, id: &str, start: u64, end_exclusive: u64) -> Option<Bytes> {
        if start > end_exclusive {
            return None;
        }
        let start_idx = usize::try_from(start).ok()?;
        let end_idx = usize::try_from(end_exclusive).ok()?;
        let inner = self.read();
        let artifact = inner.entries.get(id)?;
        if end_idx > artifact.data.len() {
            return None;
        }
        Some(artifact.data.slice(start_idx..end_idx))
    }

    /// Remove an artifact by id, returning `true` if an entry was removed.
    pub fn remove(&self, id: &str) -> bool {
        let mut inner = self.write();
        let Some(removed) = inner.entries.remove(id) else {
            return false;
        };
        inner.total_bytes = inner.total_bytes.saturating_sub(removed.data.len());
        inner.order.retain(|existing| existing != id);
        true
    }

    /// Total payload bytes currently retained across all stored artifacts.
    pub fn total_bytes(&self) -> usize {
        self.read().total_bytes
    }

    /// Number of artifacts currently retained in the store.
    pub fn len(&self) -> usize {
        self.read().entries.len()
    }

    /// Returns `true` if no artifacts are currently retained.
    pub fn is_empty(&self) -> bool {
        self.read().entries.is_empty()
    }
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::new()
    }
}

// ── Pure-Rust FIPS 180-4 SHA-256 ──────────────────────────────────────────────

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (dst, chunk) in w[..16].iter_mut().zip(block.chunks_exact(4)) {
        if let [b0, b1, b2, b3] = *chunk {
            *dst = u32::from_be_bytes([b0, b1, b2, b3]);
        }
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&k, &w_i) in SHA256_K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(w_i);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute the lowercase 64-character FIPS 180-4 SHA-256 hex digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut state = SHA256_INIT;
    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        if let Ok(block) = <&[u8; 64]>::try_from(chunk) {
            compress_block(&mut state, block);
        }
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress_block(&mut state, &tail);
        tail = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_block(&mut state, &tail);

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn put_get_and_content_addressed_dedup() {
        let store = ArtifactStore::new();
        assert!(store.is_empty());

        let payload = Bytes::from_static(b"hello artifact");
        let meta1 = store
            .put("text/plain", payload.clone())
            .expect("first put succeeds");
        assert_eq!(meta1.id, sha256_hex(b"hello artifact"));
        assert_eq!(meta1.media_type, "text/plain");
        assert_eq!(meta1.byte_len, 14);
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_bytes(), 14);

        let meta2 = store
            .put("application/octet-stream", payload)
            .expect("duplicate put succeeds");
        assert_eq!(meta2, meta1);
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_bytes(), 14);

        let fetched = store.get(&meta1.id).expect("artifact present");
        assert_eq!(fetched.meta, meta1);
        assert_eq!(fetched.data.as_ref(), b"hello artifact");
    }

    #[test]
    fn fifo_eviction_respects_max_total_bytes() {
        let store = ArtifactStore::with_max_bytes(10);
        let m1 = store
            .put("application/octet-stream", Bytes::from_static(b"aaaa"))
            .expect("put 1");
        let m2 = store
            .put("application/octet-stream", Bytes::from_static(b"bbbb"))
            .expect("put 2");
        assert_eq!(store.total_bytes(), 8);
        assert_eq!(store.len(), 2);

        // Re-putting an already-present artifact when near capacity must not evict.
        let m1_dup = store
            .put("application/octet-stream", Bytes::from_static(b"aaaa"))
            .expect("dup put");
        assert_eq!(m1_dup, m1);
        assert_eq!(store.len(), 2);
        assert!(store.get(&m2.id).is_some());

        // Adding 4 more bytes (total 12 > 10) must evict the oldest entry (`m1`).
        let m3 = store
            .put("application/octet-stream", Bytes::from_static(b"cccc"))
            .expect("put 3");
        assert_eq!(store.len(), 2);
        assert_eq!(store.total_bytes(), 8);
        assert!(store.get(&m1.id).is_none());
        assert!(store.get(&m2.id).is_some());
        assert!(store.get(&m3.id).is_some());
    }

    #[test]
    fn oversized_artifact_returns_log_buffer_overflow() {
        let store = ArtifactStore::with_max_bytes(4);
        let err = store
            .put("application/octet-stream", Bytes::from_static(b"12345"))
            .expect_err("oversized artifact must fail");
        assert!(matches!(err, Error::LogBufferOverflow { cap: 4 }));
        assert!(store.is_empty());
        assert_eq!(store.total_bytes(), 0);
    }

    #[test]
    fn get_range_valid_and_out_of_bounds() {
        let store = ArtifactStore::new();
        let meta = store
            .put("text/plain", Bytes::from_static(b"abcdef"))
            .expect("put");

        assert_eq!(
            store.get_range(&meta.id, 1, 4).as_deref(),
            Some(b"bcd".as_slice())
        );
        assert_eq!(
            store.get_range(&meta.id, 0, 6).as_deref(),
            Some(b"abcdef".as_slice())
        );
        assert_eq!(
            store.get_range(&meta.id, 3, 3).as_deref(),
            Some(b"".as_slice())
        );
        assert_eq!(
            store.get_range(&meta.id, 6, 6).as_deref(),
            Some(b"".as_slice())
        );

        assert!(store.get_range("missing", 0, 1).is_none());
        assert!(store.get_range(&meta.id, 4, 2).is_none());
        assert!(store.get_range(&meta.id, 0, 7).is_none());
        assert!(store.get_range(&meta.id, 7, 7).is_none());
    }

    #[test]
    fn remove_updates_counts_and_clears_entry() {
        let store = ArtifactStore::new();
        let clone = store.clone();
        let meta = store
            .put("text/plain", Bytes::from_static(b"remove-me"))
            .expect("put");

        assert!(clone.remove(&meta.id));
        assert!(!store.remove(&meta.id));
        assert!(store.get(&meta.id).is_none());
        assert_eq!(store.len(), 0);
        assert_eq!(store.total_bytes(), 0);
        assert!(store.is_empty());
    }
}
