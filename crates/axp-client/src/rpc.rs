//! JSON-RPC and SSE wire helpers.

use axp_proto::LogEventFrame;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{Error, Result, RpcError};

const MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const SSE_PUSH_SLICE_BYTES: usize = 64 * 1024;
const DEFAULT_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);

#[derive(Debug, Serialize)]
struct RpcRequest<'a, T: ?Sized> {
    jsonrpc: &'static str,
    id: u64,
    method: &'static str,
    params: &'a T,
}

#[derive(Debug, Deserialize)]
#[serde(bound(deserialize = "T: DeserializeOwned"))]
struct RpcResponse<T> {
    jsonrpc: String,
    id: serde_json::Value,
    #[serde(default)]
    result: Option<T>,
    #[serde(default)]
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct HttpErrorBody {
    error: RpcError,
}

/// Send `request` and refuse a redirect answer.
///
/// The HTTP client follows no redirects (see `ClientBuilder::build`), so a
/// redirect arrives here as a plain response.
pub(crate) async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    let response = request.send().await.map_err(Error::from_reqwest)?;
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Ok(response);
    }
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| response.url().join(value).ok())
        .and_then(|mut url| {
            url.set_query(None);
            url.set_fragment(None);
            url.set_username("").ok()?;
            url.set_password(None).ok()?;
            Some(url.to_string())
        });
    Err(Error::RedirectRefused {
        status: response.status().as_u16(),
        location,
    })
}

pub(crate) async fn call<T, R>(
    http: &reqwest::Client,
    base_url: &reqwest::Url,
    method: &'static str,
    params: &T,
    timeout: Option<std::time::Duration>,
) -> Result<R>
where
    T: Serialize + ?Sized,
    R: DeserializeOwned,
{
    call_with_bearer(http, base_url, method, params, None, timeout).await
}

pub(crate) async fn call_with_bearer<P, R>(
    http: &reqwest::Client,
    base_url: &reqwest::Url,
    method: &'static str,
    params: &P,
    bearer: Option<&str>,
    timeout: Option<std::time::Duration>,
) -> Result<R>
where
    P: Serialize + ?Sized,
    R: DeserializeOwned,
{
    let body = RpcRequest {
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
    };
    let mut request = http
        .post(base_url.clone())
        .timeout(timeout.unwrap_or(DEFAULT_RPC_TIMEOUT))
        .json(&body);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let response = send(request).await?;
    if !response.status().is_success() {
        return Err(decode_non_success(response).await);
    }
    let bytes = response.bytes().await.map_err(Error::from_reqwest)?;
    let rpc: RpcResponse<R> = serde_json::from_slice(&bytes)?;
    decode_rpc_response(rpc)
}

fn decode_rpc_response<T>(response: RpcResponse<T>) -> Result<T> {
    if response.jsonrpc != "2.0" {
        return Err(Error::InvalidRpcResponse(format!(
            "unexpected jsonrpc version {}",
            response.jsonrpc
        )));
    }
    let valid_id = response.id == 1
        || (response.id.is_null() && response.error.is_some() && response.result.is_none());
    if !valid_id {
        return Err(Error::InvalidRpcResponse(format!(
            "unexpected response id {}",
            response.id
        )));
    }

    match (response.result, response.error) {
        (Some(result), None) => Ok(result),
        (None, Some(error)) => Err(error.into()),
        (Some(_), Some(_)) => Err(Error::InvalidRpcResponse(
            "response contained both result and error".to_owned(),
        )),
        (None, None) => Err(Error::InvalidRpcResponse(
            "response contained neither result nor error".to_owned(),
        )),
    }
}

pub(crate) async fn decode_non_success(mut response: reqwest::Response) -> Error {
    let status = response.status().as_u16();
    let mut buf = Vec::new();
    while let Some(chunk) = match response.chunk().await {
        Ok(chunk) => chunk,
        Err(err) => return Error::from_reqwest(err),
    } {
        if buf.len().saturating_add(chunk.len()) > MAX_ERROR_BODY_BYTES {
            return Error::HttpStatus(status);
        }
        buf.extend_from_slice(&chunk);
    }
    match decode_http_error(&buf) {
        Some(error) => error.into(),
        None => Error::HttpStatus(status),
    }
}

pub(crate) fn decode_http_error(body: &[u8]) -> Option<RpcError> {
    serde_json::from_slice::<HttpErrorBody>(body)
        .map(|body| body.error)
        .ok()
}

pub(crate) fn parse_sse_frames<T: DeserializeOwned>(body: &[u8]) -> Result<Vec<T>> {
    let mut decoder = SseFrameDecoder::<T>::default();
    let mut frames = decoder.push(body)?;
    frames.extend(decoder.finish()?);
    Ok(frames)
}

#[derive(Debug)]
pub(crate) struct SseFrameDecoder<T = LogEventFrame> {
    pending: Vec<u8>,
    scan_offset: usize,
    current: Vec<u8>,
    _marker: std::marker::PhantomData<fn() -> T>,
}

impl<T> Default for SseFrameDecoder<T> {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            scan_offset: 0,
            current: Vec::new(),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T: DeserializeOwned> SseFrameDecoder<T> {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<T>> {
        let mut frames = Vec::new();
        for slice in bytes.chunks(SSE_PUSH_SLICE_BYTES) {
            if self.pending.len().saturating_add(slice.len()) > MAX_SSE_BUFFER_BYTES {
                self.pending.clear();
                self.scan_offset = 0;
                self.current.clear();
                return Err(Error::InvalidRpcResponse(format!(
                    "SSE pending buffer exceeded {MAX_SSE_BUFFER_BYTES} bytes"
                )));
            }
            self.pending.extend_from_slice(slice);
            self.drain_lines(false, &mut frames)?;
        }
        Ok(frames)
    }

    pub(crate) fn finish(mut self) -> Result<Vec<T>> {
        let mut frames = Vec::new();
        self.drain_lines(true, &mut frames)?;
        if !self.pending.is_empty() {
            if self.current.len().saturating_add(self.pending.len()) > MAX_SSE_BUFFER_BYTES {
                return Err(Error::InvalidRpcResponse(format!(
                    "SSE event buffer exceeded {MAX_SSE_BUFFER_BYTES} bytes"
                )));
            }
            self.current.extend_from_slice(&self.pending);
            self.pending.clear();
            self.scan_offset = 0;
        }
        if !self.current.is_empty() {
            let event = std::mem::take(&mut self.current);
            decode_sse_event(&event, &mut frames)?;
        }
        Ok(frames)
    }

    fn drain_lines(&mut self, flush_trailing_cr: bool, frames: &mut Vec<T>) -> Result<()> {
        let mut cursor = 0usize;
        let mut search_from = self.scan_offset;
        let res = loop {
            let search_start = search_from.max(cursor);
            let Some(offset) = self.pending[search_start..]
                .iter()
                .position(|byte| *byte == b'\n' || *byte == b'\r')
            else {
                self.scan_offset = self.pending.len();
                break Ok(());
            };
            let nl = search_start + offset;
            let rel_pos = nl - cursor;
            let consume_len = if self.pending[nl] == b'\n' {
                rel_pos + 1
            } else if nl + 1 < self.pending.len() {
                if self.pending[nl + 1] == b'\n' {
                    rel_pos + 2
                } else {
                    rel_pos + 1
                }
            } else if flush_trailing_cr {
                rel_pos + 1
            } else {
                self.scan_offset = nl;
                break Ok(());
            };

            if rel_pos == 0 {
                cursor += consume_len;
                search_from = cursor;
                if !self.current.is_empty() {
                    let event = std::mem::take(&mut self.current);
                    if let Err(err) = decode_sse_event(&event, frames) {
                        break Err(err);
                    }
                }
                continue;
            }

            let needed = rel_pos.saturating_add(1);
            if self.current.len().saturating_add(needed) > MAX_SSE_BUFFER_BYTES {
                self.current.clear();
                break Err(Error::InvalidRpcResponse(format!(
                    "SSE event buffer exceeded {MAX_SSE_BUFFER_BYTES} bytes"
                )));
            }
            self.current.extend_from_slice(&self.pending[cursor..nl]);
            self.current.push(b'\n');
            cursor += consume_len;
            search_from = cursor;
        };
        if cursor > 0 {
            self.pending.drain(..cursor);
            self.scan_offset = self.scan_offset.saturating_sub(cursor);
        }
        res
    }
}

fn decode_sse_event<T: DeserializeOwned>(event: &[u8], frames: &mut Vec<T>) -> Result<()> {
    let mut data = Vec::new();
    let mut saw_data = false;

    for line in event.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);

        if let Some(line_data) = line.strip_prefix(b"data:") {
            let line_data = line_data.strip_prefix(b" ").unwrap_or(line_data);
            if saw_data {
                data.push(b'\n');
            } else {
                data.reserve(event.len());
                saw_data = true;
            }
            data.extend_from_slice(line_data);
        }
    }

    if saw_data {
        let frame = serde_json::from_slice::<T>(&data)?;
        frames.push(frame);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use axp_proto::{JobId, LogStreamProto};
    use serde_json::json;

    use super::*;

    #[test]
    fn success_response_decodes_result() {
        let response = RpcResponse {
            jsonrpc: "2.0".to_owned(),
            id: json!(1),
            result: Some(json!({"ok": true})),
            error: None,
        };
        let result: serde_json::Value = decode_rpc_response(response).expect("success");
        assert_eq!(result, json!({"ok": true}));
    }

    #[test]
    fn error_response_decodes_rpc_error() {
        let response: RpcResponse<serde_json::Value> = RpcResponse {
            jsonrpc: "2.0".to_owned(),
            id: json!(1),
            result: None,
            error: Some(RpcError {
                code: -32601,
                message: "method not found".to_owned(),
                data: None,
            }),
        };
        let err = decode_rpc_response(response).expect_err("rpc error");
        assert!(matches!(err, Error::Rpc { code: -32601, .. }));
    }

    #[test]
    fn error_response_with_null_id_decodes_rpc_error() {
        let response: RpcResponse<serde_json::Value> = RpcResponse {
            jsonrpc: "2.0".to_owned(),
            id: serde_json::Value::Null,
            result: None,
            error: Some(RpcError {
                code: -32700,
                message: "parse error".to_owned(),
                data: None,
            }),
        };
        let err = decode_rpc_response(response).expect_err("rpc error");
        assert!(matches!(err, Error::Rpc { code: -32700, .. }));
    }

    fn rpc_response(
        jsonrpc: &str,
        id: serde_json::Value,
        result: Option<serde_json::Value>,
        error: Option<RpcError>,
    ) -> RpcResponse<serde_json::Value> {
        RpcResponse {
            jsonrpc: jsonrpc.to_owned(),
            id,
            result,
            error,
        }
    }

    fn assert_invalid_rpc_response(response: RpcResponse<serde_json::Value>, expected: &str) {
        let err = decode_rpc_response(response).expect_err("invalid response");
        assert!(matches!(err, Error::InvalidRpcResponse(message) if message == expected));
    }

    #[test]
    fn response_rejects_malformed_envelopes() {
        for (response, expected) in [
            (
                rpc_response("1.0", json!(1), Some(json!({"ok": true})), None),
                "unexpected jsonrpc version 1.0",
            ),
            (
                rpc_response("2.0", json!(2), Some(json!({"ok": true})), None),
                "unexpected response id 2",
            ),
            (
                rpc_response(
                    "2.0",
                    json!(1),
                    Some(json!({"ok": true})),
                    Some(RpcError {
                        code: -32603,
                        message: "internal error".to_owned(),
                        data: None,
                    }),
                ),
                "response contained both result and error",
            ),
            (
                rpc_response("2.0", json!(1), None, None),
                "response contained neither result nor error",
            ),
            (
                rpc_response(
                    "2.0",
                    serde_json::Value::Null,
                    Some(json!({"ok": true})),
                    None,
                ),
                "unexpected response id null",
            ),
        ] {
            assert_invalid_rpc_response(response, expected);
        }
    }

    #[test]
    fn sse_data_lines_decode_frames() {
        let frame = LogEventFrame::new(
            JobId("j_1".to_owned()),
            0,
            LogStreamProto::Stdout,
            b"hello\n".to_vec(),
            10,
        );
        let body = format!(
            "id:0\ndata:{}\n\n",
            serde_json::to_string(&frame).expect("json")
        );
        let frames = parse_sse_frames::<LogEventFrame>(body.as_bytes()).expect("frames");
        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn sse_multiple_data_lines_decode_one_frame() {
        let frame = LogEventFrame::new(
            JobId("j_2".to_owned()),
            2,
            LogStreamProto::Stderr,
            b"hello\nworld\n".to_vec(),
            12,
        );
        let json = serde_json::to_string(&frame).expect("json");
        let split = json.find(',').expect("comma") + 1;
        let body = format!("id:2\ndata:{}\ndata:{}\n\n", &json[..split], &json[split..]);

        let frames = parse_sse_frames::<LogEventFrame>(body.as_bytes()).expect("frames");

        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn sse_decoder_handles_split_utf8_and_crlf_boundaries() {
        let frame = LogEventFrame::new(
            JobId("héllo".to_owned()),
            7,
            LogStreamProto::Stdout,
            b"hello\n".to_vec(),
            11,
        );
        let body =
            "id:7\r\ndata:{\"job_id\":\"héllo\",\"seq\":7,\"stream\":\"stdout\",\"data\":[104,101,108,108,111,10],\"ts_millis\":11}\r\n\r\n"
                .to_owned();
        let bytes = body.into_bytes();
        let split = bytes
            .iter()
            .position(|byte| *byte == 0xC3)
            .expect("utf8 byte")
            + 1;

        let mut decoder = SseFrameDecoder::<LogEventFrame>::default();
        let mut frames = decoder.push(&bytes[..split]).expect("first chunk");
        frames.extend(decoder.push(&bytes[split..]).expect("second chunk"));
        frames.extend(decoder.finish().expect("finish"));

        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn sse_data_strips_single_optional_leading_space() {
        let frame = LogEventFrame::new(
            JobId("j_space".to_owned()),
            4,
            LogStreamProto::Stdout,
            b"ok\n".to_vec(),
            21,
        );
        let json = serde_json::to_string(&frame).expect("json");
        let split = json.find(',').expect("comma") + 1;
        let body = format!(
            "id: 4\ndata: {}\ndata:  {}\n\n",
            &json[..split],
            &json[split..]
        );
        let frames = parse_sse_frames::<LogEventFrame>(body.as_bytes()).expect("frames");
        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn sse_decoder_handles_bare_cr_and_split_cr_lf() {
        let frame0 = LogEventFrame::new(
            JobId("j_cr".to_owned()),
            0,
            LogStreamProto::Stdout,
            b"zero\n".to_vec(),
            1,
        );
        let frame1 = LogEventFrame::new(
            JobId("j_cr".to_owned()),
            1,
            LogStreamProto::Stdout,
            b"one\n".to_vec(),
            2,
        );
        let frame2 = LogEventFrame::new(
            JobId("j_cr".to_owned()),
            2,
            LogStreamProto::Stderr,
            b"two\n".to_vec(),
            3,
        );

        let bare_cr = format!(
            "id:0\rdata:{}\r\rid:1\rdata:{}\r\r",
            serde_json::to_string(&frame0).expect("json"),
            serde_json::to_string(&frame1).expect("json"),
        );
        let mut bare_decoder = SseFrameDecoder::<LogEventFrame>::default();
        let mut bare_frames = bare_decoder.push(bare_cr.as_bytes()).expect("push bare cr");
        bare_frames.extend(bare_decoder.finish().expect("finish bare cr"));
        assert_eq!(bare_frames, vec![frame0.clone(), frame1.clone()]);

        let mut split_decoder = SseFrameDecoder::<LogEventFrame>::default();
        let mut split_frames = Vec::new();
        split_frames.extend(
            split_decoder
                .push(
                    format!(
                        "id:0\rdata:{}\r",
                        serde_json::to_string(&frame0).expect("json")
                    )
                    .as_bytes(),
                )
                .expect("chunk 1"),
        );
        split_frames.extend(split_decoder.push(b"\n\r").expect("chunk 2"));
        split_frames.extend(
            split_decoder
                .push(
                    format!(
                        "\nid:1\rdata:{}\r",
                        serde_json::to_string(&frame1).expect("json")
                    )
                    .as_bytes(),
                )
                .expect("chunk 3"),
        );
        split_frames.extend(
            split_decoder
                .push(
                    format!(
                        "\rid:2\rdata:{}\r",
                        serde_json::to_string(&frame2).expect("json")
                    )
                    .as_bytes(),
                )
                .expect("chunk 4"),
        );
        split_frames.extend(split_decoder.finish().expect("finish split"));
        assert_eq!(split_frames, vec![frame0, frame1, frame2]);
    }

    #[test]
    fn sse_decoder_rejects_pending_and_current_buffer_overflow() {
        let mut pending_decoder = SseFrameDecoder::<LogEventFrame>::default();
        let chunk = vec![b'a'; 1024 * 1024];
        let mut pending_err = None;
        for _ in 0..17 {
            if let Err(err) = pending_decoder.push(&chunk) {
                pending_err = Some(err);
                break;
            }
        }
        assert!(matches!(pending_err, Some(Error::InvalidRpcResponse(_))));

        let mut current_decoder = SseFrameDecoder::<LogEventFrame>::default();
        let mut line = Vec::with_capacity(64 * 1024);
        line.extend_from_slice(b"data:");
        line.resize(64 * 1024 - 1, b'b');
        line.push(b'\n');
        let mut current_err = None;
        for _ in 0..260 {
            if let Err(err) = current_decoder.push(&line) {
                current_err = Some(err);
                break;
            }
        }
        assert!(matches!(current_err, Some(Error::InvalidRpcResponse(_))));
    }

    #[test]
    fn sse_decoder_recovers_after_decode_error() {
        let valid = LogEventFrame::new(
            JobId("j_recover".to_owned()),
            1,
            LogStreamProto::Stdout,
            b"ok\n".to_vec(),
            9,
        );
        let valid_sse = format!(
            "id:1\ndata: {}\n\n",
            serde_json::to_string(&valid).expect("json")
        );

        let mut decoder = SseFrameDecoder::<LogEventFrame>::default();
        let err = decoder
            .push(b"id:0\ndata: {not-json\n\n")
            .expect_err("corrupt frame must error");
        assert!(matches!(err, Error::Json(_)));

        let mut recovered = decoder
            .push(valid_sse.as_bytes())
            .expect("next valid chunk");
        recovered.extend(decoder.finish().expect("finish"));
        assert_eq!(recovered, vec![valid.clone()]);

        let combined = format!("id:0\ndata: {{bad\n\n{valid_sse}");
        let mut combined_decoder = SseFrameDecoder::<LogEventFrame>::default();
        let err2 = combined_decoder
            .push(combined.as_bytes())
            .expect_err("first event errors");
        assert!(matches!(err2, Error::Json(_)));
        let remaining = combined_decoder.finish().expect("remaining valid event");
        assert_eq!(remaining, vec![valid]);
    }

    #[test]
    fn default_rpc_timeout_provides_margin_above_server_wait_clamp() {
        assert_eq!(DEFAULT_RPC_TIMEOUT, std::time::Duration::from_secs(35));
    }

    #[test]
    fn sse_decoder_decodes_job_event_frames() {
        use axp_proto::{JobEventFrame, JobStatusProto};

        let frames = [
            JobEventFrame::Progress {
                job_id: JobId("j_evt".to_owned()),
                seq: 1,
                ts_millis: 10,
                percent: 50.0,
                message: "halfway".to_owned(),
                metrics: None,
            },
            JobEventFrame::AwaitingApproval {
                job_id: JobId("j_evt".to_owned()),
                seq: 2,
                ts_millis: 20,
                approval_id: "apr_1".to_owned(),
                summary: "Apply".to_owned(),
                impact: "Writes output".to_owned(),
                input_schema: None,
            },
            JobEventFrame::Result {
                job_id: JobId("j_evt".to_owned()),
                seq: 3,
                ts_millis: 30,
                value: json!({"ok": true}),
                revision: Some("rev_1".to_owned()),
                undo_token: None,
            },
            JobEventFrame::Terminal {
                job_id: JobId("j_evt".to_owned()),
                seq: 4,
                ts_millis: 40,
                status: JobStatusProto::Exited { code: 0 },
            },
        ];

        let mut body = String::new();
        for frame in &frames {
            body.push_str(&format!(
                "id:{}\ndata:{}\n\n",
                frame.seq(),
                serde_json::to_string(frame).expect("json")
            ));
        }

        let decoded: Vec<JobEventFrame> =
            parse_sse_frames(body.as_bytes()).expect("decoded frames");
        assert_eq!(decoded, frames);
    }
}
