//! Async keeper frame I/O over any byte stream (RFC 0009 §6).
//!
//! The same functions serve the Unix socket link and the Windows named-pipe
//! link.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::{Error, Result};
use crate::keeper::protocol::{
    FRAME_HEADER_BYTES, FrameKind, KeeperControl, MAX_AUTH_FRAME_BYTES, MAX_FRAME_BYTES,
    decode_control_frame, decode_frame_from_buf, encode_control_frame, encode_frame,
};

/// Read one frame without reading past its end.
///
/// The Unix link relies on this: an `SCM_RIGHTS` byte can follow a frame.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on I/O error, EOF, an unknown kind, or
/// an oversized length.
pub(crate) async fn recv_frame_exact<R>(stream: &mut R) -> Result<(FrameKind, Vec<u8>)>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut header = [0u8; FRAME_HEADER_BYTES];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed reading keeper frame header: {e}"),
        })?;
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let kind = FrameKind::from_byte(header[4])?;
    if len > MAX_FRAME_BYTES || (kind == FrameKind::Auth && len > MAX_AUTH_FRAME_BYTES) {
        return Err(Error::ExecutionFailed {
            reason: format!("keeper frame length {len} exceeds maximum"),
        });
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed reading keeper frame payload: {e}"),
        })?;
    Ok((kind, payload))
}

/// Write one raw frame and flush.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on a bounds or I/O error.
pub(crate) async fn send_frame_async<W>(
    stream: &mut W,
    kind: FrameKind,
    payload: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let frame = encode_frame(kind, payload)?;
    stream
        .write_all(&frame)
        .await
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed writing keeper frame: {e}"),
        })?;
    stream.flush().await.map_err(|e| Error::ExecutionFailed {
        reason: format!("failed flushing keeper frame: {e}"),
    })
}

/// Encode `msg` and write it as one frame.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on an encode or I/O error.
pub(crate) async fn send_control_async<W>(stream: &mut W, msg: &KeeperControl) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let (kind, payload) = encode_control_frame(msg)?;
    send_frame_async(stream, kind, &payload).await
}

/// Read and decode one control frame.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on an I/O, framing or decode error.
pub(crate) async fn recv_control_async<R>(stream: &mut R) -> Result<KeeperControl>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let (kind, payload) = recv_frame_exact(stream).await?;
    decode_control_frame(kind, &payload)
}

/// Read one control frame. Safe to cancel inside `tokio::select!`: bytes
/// already read stay in `read_buf`.
///
/// # Errors
///
/// Returns [`Error::ExecutionFailed`] on an I/O, framing or decode error, or
/// when the stream closes.
pub(crate) async fn recv_control_buffered<R>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
) -> Result<KeeperControl>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut tmp = [0u8; 8192];
    loop {
        if let Some((kind, payload, consumed)) = decode_frame_from_buf(read_buf)? {
            let res = decode_control_frame(kind, payload);
            read_buf.drain(..consumed);
            return res;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed reading from keeper link: {e}"),
            })?;
        if n == 0 {
            return Err(Error::ExecutionFailed {
                reason: "keeper link closed".to_owned(),
            });
        }
        // `decode_frame_from_buf` rejects an oversized frame by its header, so
        // the buffer holds at most one frame and one read.
        read_buf.extend_from_slice(&tmp[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn buffered_read_accepts_a_largest_frame_with_the_next_one_behind_it() {
        let msg = KeeperControl::StatusReq;
        let (kind, payload) = encode_control_frame(&msg).expect("encode");
        // JSON allows trailing spaces, so the padded frame stays valid.
        let mut largest = payload.clone();
        largest.resize(MAX_FRAME_BYTES, b' ');
        let mut wire = encode_frame(kind, &largest).expect("largest frame");
        wire.extend(encode_frame(kind, &payload).expect("next frame"));

        let mut stream = wire.as_slice();
        let mut read_buf = Vec::new();
        for _ in 0..2 {
            let got = recv_control_buffered(&mut stream, &mut read_buf)
                .await
                .expect("frame");
            assert!(matches!(got, KeeperControl::StatusReq));
        }
    }

    #[tokio::test]
    async fn buffered_reader_survives_partial_frames_and_rejects_oversize() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let msg = KeeperControl::StatusReq;
        let (kind, payload) = encode_control_frame(&msg).expect("encode");
        let frame = encode_frame(kind, &payload).expect("frame");
        let writer = tokio::spawn(async move {
            for byte in frame {
                a.write_all(&[byte]).await.expect("write");
            }
            let mut oversized = Vec::new();
            let len = u32::try_from(MAX_FRAME_BYTES + 1).expect("len");
            oversized.extend_from_slice(&len.to_be_bytes());
            oversized.push(FrameKind::Control.as_byte());
            a.write_all(&oversized).await.expect("write");
            a
        });
        let mut buf = Vec::new();
        let got = recv_control_buffered(&mut b, &mut buf)
            .await
            .expect("decode");
        assert!(matches!(got, KeeperControl::StatusReq));
        assert!(recv_control_buffered(&mut b, &mut buf).await.is_err());
        drop(writer.await.expect("join"));
    }
}
