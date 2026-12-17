//! Plain HTTP values and the SSE reader.

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde_json::Value;

use crate::schemas::clip;

/// Most bytes that the suite reads from one response body or one stream. A
/// server under test must not be able to fill the memory of the suite.
pub(crate) const MAX_READ_BYTES: usize = 16 * 1024 * 1024;

/// A finished HTTP response with its body in memory.
pub(crate) struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub(crate) fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| {
            format!(
                "HTTP {}: the body is not JSON ({e}): {}",
                self.status,
                clip(&self.text(), 200)
            )
        })
    }

    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
}

/// A JSON-RPC answer.
pub(crate) struct Rpc {
    pub status: u16,
    pub body: Value,
}

impl Rpc {
    pub(crate) fn result(&self) -> Option<&Value> {
        self.body.get("result")
    }

    pub(crate) fn error(&self) -> Option<&Value> {
        self.body.get("error")
    }

    /// The `data.details` of the error, if any.
    pub(crate) fn details(&self) -> Option<&Value> {
        self.error().and_then(crate::check::details_of)
    }
}

/// One event of an SSE stream.
#[derive(Debug, Clone)]
pub(crate) struct SseEvent {
    pub id: Option<String>,
    pub data: String,
}

impl SseEvent {
    pub(crate) fn json(&self) -> Result<Value, String> {
        serde_json::from_str(&self.data)
            .map_err(|e| format!("SSE data is not JSON ({e}): {}", clip(&self.data, 200)))
    }

    /// The `seq` of the frame, which the SSE `id` must repeat.
    pub(crate) fn seq(&self) -> Result<u64, String> {
        let frame = self.json()?;
        let seq = frame
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("frame has no numeric seq: {frame}"))?;
        if self.id.as_deref() != Some(seq.to_string().as_str()) {
            return Err(format!(
                "SSE id {:?} does not equal the frame seq {seq}",
                self.id
            ));
        }
        Ok(seq)
    }
}

/// Splits a byte stream into complete SSE events.
#[derive(Default)]
pub(crate) struct SseParser {
    buf: Vec<u8>,
}

impl SseParser {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some((start, len)) = find_boundary(&self.buf) {
            let block: Vec<u8> = self.buf.drain(..start + len).collect();
            let text = String::from_utf8_lossy(&block[..start]);
            if let Some(event) = parse_block(&text) {
                events.push(event);
            }
        }
        events
    }

    /// Events left in the buffer when the stream ends.
    pub(crate) fn finish(&mut self) -> Vec<SseEvent> {
        let rest = std::mem::take(&mut self.buf);
        parse_block(&String::from_utf8_lossy(&rest))
            .into_iter()
            .collect()
    }
}

fn find_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn parse_block(block: &str) -> Option<SseEvent> {
    let mut id = None;
    let mut data: Vec<&str> = Vec::new();
    for raw in block.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "id" => id = Some(value.to_owned()),
            "data" => data.push(value),
            _ => {}
        }
    }
    if data.is_empty() {
        None
    } else {
        Some(SseEvent {
            id,
            data: data.join("\n"),
        })
    }
}

/// Events read from a stream.
pub(crate) struct Stream {
    pub events: Vec<SseEvent>,
    /// The server closed the stream.
    pub ended: bool,
}

/// Read events until the stream ends, `stop` returns `true`, or `limit` passes.
pub(crate) async fn read_sse(
    resp: &mut reqwest::Response,
    limit: Duration,
    stop: &dyn Fn(&[SseEvent]) -> bool,
) -> Result<Stream, String> {
    let deadline = tokio::time::Instant::now() + limit;
    let mut parser = SseParser::default();
    let mut events: Vec<SseEvent> = Vec::new();
    let mut total = 0usize;
    loop {
        if stop(&events) {
            return Ok(Stream {
                events,
                ended: false,
            });
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Ok(Stream {
                events,
                ended: false,
            });
        }
        match tokio::time::timeout(left, resp.chunk()).await {
            Err(_) => {
                return Ok(Stream {
                    events,
                    ended: false,
                });
            }
            Ok(Err(e)) => return Err(format!("stream read failed: {e}")),
            Ok(Ok(None)) => {
                events.extend(parser.finish());
                return Ok(Stream {
                    events,
                    ended: true,
                });
            }
            Ok(Ok(Some(chunk))) => {
                total += chunk.len();
                if total > MAX_READ_BYTES {
                    return Err(format!(
                        "the stream is larger than {} MiB",
                        MAX_READ_BYTES / (1024 * 1024)
                    ));
                }
                events.extend(parser.push(&chunk));
            }
        }
    }
}

/// Percent-encode a value for a query string.
pub(crate) fn pct(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_splits_events_across_chunks() {
        let mut parser = SseParser::default();
        let mut out = parser.push(b"id: 1\ndata: {\"a\"");
        assert!(out.is_empty());
        out.extend(parser.push(b":1}\n\n: keep-alive\n\nid: 2\ndata: {\"b\":2}\r\n\r\n"));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].id.as_deref(), Some("1"));
        assert_eq!(out[1].data, "{\"b\":2}");
        assert!(parser.finish().is_empty());
    }

    #[test]
    fn pct_keeps_unreserved_and_encodes_the_rest() {
        assert_eq!(pct("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(pct("a b/c"), "a%20b%2Fc");
    }
}
