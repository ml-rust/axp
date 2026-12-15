//! Byte-bounded replay ring buffer for downstream channel frames (RFC 0003 §2, §5).

use std::collections::VecDeque;

use bytes::Bytes;

/// A single sequenced downstream frame stored in [`ChannelRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownFrame {
    /// Monotonically increasing sequence number starting at `0`.
    pub seq: u64,
    /// Raw frame payload bytes.
    pub payload: Bytes,
}

/// Byte-bounded FIFO ring buffer retaining the most recent `down` frames.
///
/// # Invariants
///
/// - `earliest_seq <= next_seq` always holds.
/// - `frames` holds the exact contiguous range `[earliest_seq, next_seq)`, so
///   `frames.len() as u64 == next_seq - earliest_seq` and
///   `frames[i].seq == earliest_seq + i as u64`.
/// - `byte_total` equals the sum of `payload.len()` across all retained frames.
#[derive(Debug)]
pub struct ChannelRingBuffer {
    frames: VecDeque<DownFrame>,
    earliest_seq: u64,
    next_seq: u64,
    byte_total: usize,
    byte_cap: usize,
    retention_freed: bool,
}

impl ChannelRingBuffer {
    /// Create an empty ring buffer bounded by `byte_cap` bytes.
    #[must_use]
    pub fn new(byte_cap: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            earliest_seq: 0,
            next_seq: 0,
            byte_total: 0,
            byte_cap,
            retention_freed: false,
        }
    }

    /// An empty buffer for a channel restored after a restart: the next `seq`
    /// is `next_seq`, and no earlier frame can be replayed.
    #[must_use]
    pub(crate) fn restored(next_seq: u64) -> Self {
        Self {
            frames: VecDeque::new(),
            earliest_seq: next_seq,
            next_seq,
            byte_total: 0,
            byte_cap: 0,
            retention_freed: true,
        }
    }

    /// Earliest sequence number still retained in the buffer.
    #[must_use]
    pub fn earliest_seq(&self) -> u64 {
        self.earliest_seq
    }

    /// Next sequence number that will be assigned to the next pushed frame.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Highest sequence number emitted so far (`next_seq.saturating_sub(1)`).
    #[must_use]
    pub fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Total payload bytes currently retained in the buffer.
    #[must_use]
    pub fn byte_total(&self) -> usize {
        self.byte_total
    }

    /// Configured byte capacity of the buffer.
    #[must_use]
    pub fn byte_cap(&self) -> usize {
        self.byte_cap
    }

    /// Number of retained frames.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` when no frames are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Returns `true` if retention was explicitly freed via [`Self::free_retention`].
    #[must_use]
    pub fn is_retention_freed(&self) -> bool {
        self.retention_freed
    }

    /// Append a new downstream frame, evicting the oldest frames as needed to stay
    /// within `byte_cap`, and return its assigned sequence number.
    ///
    /// If `byte_cap == 0`, no frames are retained and `earliest_seq` advances to
    /// `next_seq`. If `byte_cap > 0` and a single frame exceeds `byte_cap`, all
    /// older frames are evicted and that single frame is retained so an active
    /// attachment at the live edge can still read it; the next push evicts it.
    pub fn push(&mut self, payload: Bytes) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let len = payload.len();

        if self.byte_cap == 0 {
            self.frames.clear();
            self.byte_total = 0;
            self.earliest_seq = self.next_seq;
            return seq;
        }

        while let Some(front) = self.frames.front() {
            if self.byte_total.saturating_add(len) <= self.byte_cap {
                break;
            }
            let front_len = front.payload.len();
            self.frames.pop_front();
            self.byte_total = self.byte_total.saturating_sub(front_len);
            self.earliest_seq = self.earliest_seq.saturating_add(1);
        }

        if self.frames.is_empty() {
            self.earliest_seq = seq;
        }

        self.byte_total = self.byte_total.saturating_add(len);
        self.frames.push_back(DownFrame { seq, payload });
        seq
    }

    /// Advance `next_seq` forward when `next_seq > self.next_seq`, clearing any
    /// stale older entries so the next [`Self::push`] assigns `next_seq`.
    pub fn advance_to(&mut self, next_seq: u64) {
        if next_seq <= self.next_seq {
            return;
        }
        self.frames.clear();
        self.byte_total = 0;
        self.earliest_seq = next_seq;
        self.next_seq = next_seq;
    }

    /// Release all retained frames and advance `earliest_seq` to `next_seq`.
    ///
    /// Subsequent replay requests against freed history fail with `replay_gap`.
    pub fn free_retention(&mut self) {
        self.frames.clear();
        self.byte_total = 0;
        self.earliest_seq = self.next_seq;
        self.retention_freed = true;
    }

    /// Total payload bytes across retained frames with `seq >= cursor`.
    #[must_use]
    pub fn unread_bytes_from(&self, cursor: u64) -> u64 {
        if cursor >= self.next_seq {
            return 0;
        }
        let start_idx = if cursor <= self.earliest_seq {
            0
        } else {
            usize::try_from(cursor - self.earliest_seq).unwrap_or(self.frames.len())
        };
        self.frames
            .iter()
            .skip(start_idx)
            .fold(0u64, |acc, f| acc.saturating_add(f.payload.len() as u64))
    }

    /// Validate that `from_seq` falls within the retained replay window
    /// `[earliest_seq, next_seq]`.
    ///
    /// Returns `Err((earliest_seq, latest_seq))` if `from_seq` is outside retention.
    pub fn check_replay_start(&self, from_seq: u64) -> std::result::Result<(), (u64, u64)> {
        if self.retention_freed || from_seq < self.earliest_seq || from_seq > self.next_seq {
            return Err((self.earliest_seq, self.latest_seq()));
        }
        Ok(())
    }

    /// Read retained frames starting at `cursor` up to `max_bytes`.
    ///
    /// - Returns `Err((earliest_seq, latest_seq))` (`slow_consumer`) if
    ///   `cursor < earliest_seq`.
    /// - Returns an empty `Vec` if `cursor >= next_seq` or `max_bytes == 0`.
    /// - Otherwise returns at least one frame (even if that single frame is larger
    ///   than `max_bytes`) plus as many subsequent frames as fit within `max_bytes`.
    pub fn read_from(
        &self,
        cursor: u64,
        max_bytes: usize,
    ) -> std::result::Result<Vec<DownFrame>, (u64, u64)> {
        if cursor < self.earliest_seq {
            return Err((self.earliest_seq, self.latest_seq()));
        }
        if cursor >= self.next_seq || max_bytes == 0 {
            return Ok(Vec::new());
        }

        let start_idx = usize::try_from(cursor - self.earliest_seq).unwrap_or(self.frames.len());
        let mut out = Vec::new();
        let mut total = 0usize;
        for frame in self.frames.iter().skip(start_idx) {
            let frame_len = frame.payload.len();
            if !out.is_empty() && total.saturating_add(frame_len) > max_bytes {
                break;
            }
            total = total.saturating_add(frame_len);
            out.push(frame.clone());
        }
        Ok(out)
    }

    /// Read a single retained frame at `cursor` without allocating a `Vec`.
    ///
    /// - Returns `Err((earliest_seq, latest_seq))` (`slow_consumer`) if
    ///   `cursor < earliest_seq`.
    /// - Returns `Ok(None)` if `cursor >= next_seq`.
    /// - Otherwise returns `Ok(Some(frame))`.
    pub fn read_one_from(&self, cursor: u64) -> std::result::Result<Option<DownFrame>, (u64, u64)> {
        if cursor < self.earliest_seq {
            return Err((self.earliest_seq, self.latest_seq()));
        }
        if cursor >= self.next_seq {
            return Ok(None);
        }
        let idx = usize::try_from(cursor - self.earliest_seq).unwrap_or(self.frames.len());
        Ok(self.frames.get(idx).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_buffer_invariants_and_replay_check() {
        let ring = ChannelRingBuffer::new(64);
        assert_eq!(ring.earliest_seq(), 0);
        assert_eq!(ring.next_seq(), 0);
        assert_eq!(ring.latest_seq(), 0);
        assert_eq!(ring.byte_total(), 0);
        assert!(ring.is_empty());

        assert_eq!(ring.check_replay_start(0), Ok(()));
        assert_eq!(ring.check_replay_start(1), Err((0, 0)));
        assert_eq!(ring.read_from(0, 64), Ok(Vec::new()));
    }

    #[test]
    fn push_and_eviction_updates_earliest_and_latest_seq() {
        let mut ring = ChannelRingBuffer::new(10);
        assert_eq!(ring.push(Bytes::from_static(b"1234")), 0);
        assert_eq!(ring.push(Bytes::from_static(b"5678")), 1);
        assert_eq!(ring.earliest_seq(), 0);
        assert_eq!(ring.next_seq(), 2);
        assert_eq!(ring.latest_seq(), 1);
        assert_eq!(ring.byte_total(), 8);

        // Pushing 4 more bytes (8 + 4 = 12 > 10) evicts seq 0.
        assert_eq!(ring.push(Bytes::from_static(b"abcd")), 2);
        assert_eq!(ring.earliest_seq(), 1);
        assert_eq!(ring.next_seq(), 3);
        assert_eq!(ring.latest_seq(), 2);
        assert_eq!(ring.byte_total(), 8);

        // Replay checks: seq 0 is evicted, 1..=3 valid, 4 out of range.
        assert_eq!(ring.check_replay_start(0), Err((1, 2)));
        assert_eq!(ring.check_replay_start(1), Ok(()));
        assert_eq!(ring.check_replay_start(2), Ok(()));
        assert_eq!(ring.check_replay_start(3), Ok(()));
        assert_eq!(ring.check_replay_start(4), Err((1, 2)));

        // Slow consumer check: cursor 0 < earliest_seq 1.
        assert_eq!(ring.read_from(0, 100), Err((1, 2)));

        // Read bounded by max_bytes returns at least 1 frame.
        let one = ring.read_from(1, 2).expect("read one");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].seq, 1);
        assert_eq!(one[0].payload, Bytes::from_static(b"5678"));

        // Read with enough room returns both retained frames.
        let both = ring.read_from(1, 10).expect("read both");
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].seq, 1);
        assert_eq!(both[1].seq, 2);

        // Live edge returns empty vec.
        assert_eq!(ring.read_from(3, 10), Ok(Vec::new()));
    }

    #[test]
    fn oversized_single_frame_evicts_older_frames_and_keeps_invariant() {
        let mut ring = ChannelRingBuffer::new(4);
        assert_eq!(ring.push(Bytes::from_static(b"aa")), 0);
        assert_eq!(ring.push(Bytes::from_static(b"bb")), 1);
        assert_eq!(ring.push(Bytes::from_static(b"123456")), 2);

        assert_eq!(ring.earliest_seq(), 2);
        assert_eq!(ring.next_seq(), 3);
        assert_eq!(ring.latest_seq(), 2);
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.read_from(1, 10), Err((2, 2)));

        let frames = ring.read_from(2, 10).expect("live edge can read oversized");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, Bytes::from_static(b"123456"));

        // Next small frame evicts the oversized frame.
        assert_eq!(ring.push(Bytes::from_static(b"ok")), 3);
        assert_eq!(ring.earliest_seq(), 3);
        assert_eq!(ring.next_seq(), 4);
        assert_eq!(ring.byte_total(), 2);
    }

    #[test]
    fn zero_capacity_and_free_retention() {
        let mut zero = ChannelRingBuffer::new(0);
        assert_eq!(zero.push(Bytes::from_static(b"hello")), 0);
        assert_eq!(zero.earliest_seq(), 1);
        assert_eq!(zero.next_seq(), 1);
        assert_eq!(zero.latest_seq(), 0);
        assert_eq!(zero.read_from(0, 10), Err((1, 0)));

        let mut ring = ChannelRingBuffer::new(32);
        ring.push(Bytes::from_static(b"hello"));
        ring.push(Bytes::from_static(b"world"));
        ring.free_retention();
        assert!(ring.is_retention_freed());
        assert!(ring.is_empty());
        assert_eq!(ring.byte_total(), 0);
        assert_eq!(ring.earliest_seq(), 2);
        assert_eq!(ring.next_seq(), 2);
        assert_eq!(ring.check_replay_start(0), Err((2, 1)));
        assert_eq!(ring.check_replay_start(2), Err((2, 1)));
    }

    #[test]
    fn advance_to_sets_next_push_seq_and_earliest_seq() {
        let mut ring = ChannelRingBuffer::new(64);
        ring.advance_to(10);
        assert_eq!(ring.earliest_seq(), 10);
        assert_eq!(ring.next_seq(), 10);
        let seq = ring.push(Bytes::from_static(b"hello"));
        assert_eq!(seq, 10);
        assert_eq!(ring.earliest_seq(), 10);
        assert_eq!(ring.next_seq(), 11);
    }
}
