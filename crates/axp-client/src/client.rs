//! Async HTTP client and SSE stream wrapper for the AXP JSON-RPC API.

use std::collections::VecDeque;

use axp_proto::{
    DescribeBatchRequest, DescribeBatchResponse, DescribeRequest, DescribeResponse, IndexRequest,
    IndexResponse, JobAttachRequest, JobCancelRequest, JobCancelResponse, JobStartRequest,
    JobStartResponse, JobStatusRequest, JobStatusResponse, LogEventFrame, SessionAuditRequest,
    SessionAuditResponse, SessionCloseRequest, SessionCloseResponse, SessionDelegateRequest,
    SessionDelegateResponse, SessionId, SessionOpenRequest, SessionOpenResponse, StateListRequest,
    StateListResponse, StateReadBatchRequest, StateReadBatchResponse, StateReadRequest,
    StateReadResponse,
};

use crate::{Error, Result, rpc};

/// Async HTTP client for an AXP runtime server.
#[derive(Debug, Clone)]
pub struct Client {
    base_url: reqwest::Url,
    http: reqwest::Client,
}

/// Options for opening a resumable `job.attach` SSE stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttachJobOptions {
    /// Optional `Last-Event-ID` cursor sent as an SSE resume header.
    ///
    /// When this is set, servers that follow the AXP transport contract use it
    /// instead of the request's `from_offset` query parameter.
    pub last_event_id: Option<u64>,
}

impl AttachJobOptions {
    /// Create default attach options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Send a `Last-Event-ID` resume cursor with the attach request.
    pub fn with_last_event_id(mut self, last_event_id: u64) -> Self {
        self.last_event_id = Some(last_event_id);
        self
    }
}

/// Open `job.attach` SSE response.
///
/// Use [`AttachedJob::next_frame`] to read log frames until the stream ends.
#[derive(Debug)]
pub struct AttachedJob {
    response: reqwest::Response,
    decoder: rpc::SseFrameDecoder,
    pending: VecDeque<LogEventFrame>,
}

impl AttachedJob {
    /// Return the next log frame from the attached stream.
    ///
    /// A return value of `Ok(None)` means the server closed the SSE stream.
    pub async fn next_frame(&mut self) -> Result<Option<LogEventFrame>> {
        if let Some(frame) = self.pending.pop_front() {
            return Ok(Some(frame));
        }

        while let Some(chunk) = self.response.chunk().await? {
            self.pending.extend(self.decoder.push(&chunk)?);
            if let Some(frame) = self.pending.pop_front() {
                return Ok(Some(frame));
            }
        }

        self.pending
            .extend(std::mem::take(&mut self.decoder).finish()?);
        Ok(self.pending.pop_front())
    }
}

fn parse_base_url(base_url: &str) -> Result<reqwest::Url> {
    let mut base_url = reqwest::Url::parse(base_url).map_err(|e| Error::Url(e.to_string()))?;
    match base_url.scheme() {
        "http" => {}
        scheme => {
            return Err(Error::InvalidBaseUrl(format!(
                "unsupported scheme {scheme}"
            )));
        }
    }
    if base_url.host_str().is_none() {
        return Err(Error::InvalidBaseUrl("missing host".to_owned()));
    }
    if !base_url.username().is_empty() || base_url.password().is_some() {
        return Err(Error::InvalidBaseUrl(
            "base URL must not include credentials".to_owned(),
        ));
    }
    if base_url.query().is_some() {
        return Err(Error::InvalidBaseUrl(
            "base URL must not include a query string".to_owned(),
        ));
    }
    if base_url.fragment().is_some() {
        return Err(Error::InvalidBaseUrl(
            "base URL must not include a fragment".to_owned(),
        ));
    }
    if !base_url.path().ends_with('/') {
        let path = format!("{}/", base_url.path());
        base_url.set_path(&path);
    }
    Ok(base_url)
}

impl Client {
    /// Create a client for an AXP server base URL.
    ///
    /// The URL must be absolute, use `http`, include a host, and omit
    /// credentials, query strings, and fragments.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        let base_url = parse_base_url(base_url.as_ref())?;
        // Keep connect bounded while leaving SSE attach streams untimed.
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self { base_url, http })
    }

    /// Create a client with a caller-supplied [`reqwest::Client`].
    ///
    /// Applies the same base URL checks as [`Client::new`].
    pub fn with_http_client(base_url: impl AsRef<str>, http: reqwest::Client) -> Result<Self> {
        let base_url = parse_base_url(base_url.as_ref())?;
        Ok(Self { base_url, http })
    }

    /// Open a workspace session.
    pub async fn open_session(&self, request: &SessionOpenRequest) -> Result<SessionOpenResponse> {
        self.rpc("session.open", request).await
    }

    /// Delegate an attenuated child session from a live parent session.
    pub async fn delegate_session(
        &self,
        request: &SessionDelegateRequest,
    ) -> Result<SessionDelegateResponse> {
        self.rpc("session.delegate", request).await
    }

    /// Close a live workspace session.
    pub async fn close_session(
        &self,
        request: &SessionCloseRequest,
    ) -> Result<SessionCloseResponse> {
        self.rpc("session.close", request).await
    }

    /// Return audit events for a live workspace session.
    pub async fn session_audit(
        &self,
        request: &SessionAuditRequest,
    ) -> Result<SessionAuditResponse> {
        self.rpc("session.audit", request).await
    }

    /// Return the session capability catalog.
    pub async fn index(&self, request: &IndexRequest) -> Result<IndexResponse> {
        self.rpc("axp.index", request).await
    }

    /// Return full detail for one capability.
    pub async fn describe(&self, request: &DescribeRequest) -> Result<DescribeResponse> {
        self.rpc("axp.describe", request).await
    }

    /// Return full detail for multiple capabilities in one batch.
    pub async fn describe_batch(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        names: Vec<String>,
    ) -> Result<DescribeBatchResponse> {
        let request = DescribeBatchRequest {
            session_id: session_id.clone(),
            cap_token: cap_token.to_owned(),
            names,
        };
        self.rpc("axp.describe_batch", &request).await
    }

    /// List read-only host state summaries, optionally filtered by URI prefix.
    pub async fn list_state(&self, request: &StateListRequest) -> Result<StateListResponse> {
        self.rpc("state.list", request).await
    }

    /// Read a single host state entry by URI.
    pub async fn read_state(&self, request: &StateReadRequest) -> Result<StateReadResponse> {
        self.rpc("state.read", request).await
    }

    /// Read multiple host state entries by URI in one batch.
    pub async fn read_state_batch(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        uris: Vec<String>,
    ) -> Result<StateReadBatchResponse> {
        let request = StateReadBatchRequest {
            session_id: session_id.clone(),
            cap_token: cap_token.to_owned(),
            uris,
        };
        self.rpc("state.read_batch", &request).await
    }

    /// Start a job.
    pub async fn start_job(&self, request: &JobStartRequest) -> Result<JobStartResponse> {
        self.rpc("job.start", request).await
    }

    /// Return current job status.
    pub async fn job_status(&self, request: &JobStatusRequest) -> Result<JobStatusResponse> {
        self.rpc("job.status", request).await
    }

    /// Cancel a running job.
    pub async fn cancel_job(&self, request: &JobCancelRequest) -> Result<JobCancelResponse> {
        self.rpc("job.cancel", request).await
    }

    /// Replay a finite `job.attach` SSE stream into log frames.
    ///
    /// This helper is intended for already-terminal jobs or otherwise finite
    /// streams. It waits for the HTTP response body to complete.
    pub async fn attach_job(&self, request: &JobAttachRequest) -> Result<Vec<LogEventFrame>> {
        let response = self
            .send_attach_request(request, AttachJobOptions::default())
            .await?;

        let body = response.bytes().await?;
        rpc::parse_sse_frames(&body)
    }

    /// Open a resumable `job.attach` SSE stream.
    ///
    /// The request's `from_offset` is sent as the explicit resume cursor. Use
    /// [`Client::attach_job_stream_with_options`] to send a `Last-Event-ID`
    /// header when resuming an SSE connection.
    pub async fn attach_job_stream(&self, request: &JobAttachRequest) -> Result<AttachedJob> {
        self.attach_job_stream_with_options(request, AttachJobOptions::default())
            .await
    }

    /// Open a resumable `job.attach` SSE stream with attach options.
    ///
    /// `options.last_event_id`, when present, is sent as the `Last-Event-ID`
    /// header. The server may use that header instead of `request.from_offset`.
    pub async fn attach_job_stream_with_options(
        &self,
        request: &JobAttachRequest,
        options: AttachJobOptions,
    ) -> Result<AttachedJob> {
        let response = self.send_attach_request(request, options).await?;
        Ok(AttachedJob {
            response,
            decoder: rpc::SseFrameDecoder::default(),
            pending: VecDeque::new(),
        })
    }

    async fn rpc<T, R>(&self, method: &'static str, params: &T) -> Result<R>
    where
        T: serde::Serialize + ?Sized,
        R: serde::de::DeserializeOwned,
    {
        rpc::call(&self.http, self.base_url.clone(), method, params).await
    }

    async fn send_attach_request(
        &self,
        request: &JobAttachRequest,
        options: AttachJobOptions,
    ) -> Result<reqwest::Response> {
        let mut url = self
            .base_url
            .join("job/attach")
            .map_err(|e| Error::Url(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("session_id", request.session_id.as_str())
            .append_pair("job_id", request.job_id.as_str())
            .append_pair("from_offset", &request.from_offset.to_string());

        let mut builder = self.http.get(url).bearer_auth(&request.cap_token);
        if let Some(last_event_id) = options.last_event_id {
            builder = builder.header("Last-Event-ID", last_event_id.to_string());
        }

        let response = builder.send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.bytes().await?;
            if let Some(error) = rpc::decode_http_error(&body) {
                return Err(error.into());
            }
            return Err(Error::HttpStatus(status.as_u16()));
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let media_type = content_type.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("text/event-stream") {
            return Err(Error::InvalidRpcResponse(format!(
                "expected text/event-stream content-type, got {content_type:?}"
            )));
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(input: &str) -> Client {
        Client::new(input).expect("client")
    }

    #[test]
    fn new_normalizes_http_base_url() {
        for (input, expected) in [
            ("http://example.test:8080", "http://example.test:8080/"),
            ("http://example.test/api", "http://example.test/api/"),
        ] {
            assert_eq!(client(input).base_url.as_str(), expected);
        }
    }

    #[test]
    fn new_rejects_unsupported_scheme() {
        let err = Client::new("https://example.test").expect_err("invalid base URL");
        assert!(
            matches!(err, Error::InvalidBaseUrl(message) if message.contains("unsupported scheme"))
        );
    }

    #[test]
    fn new_and_with_http_client_reject_query_fragment_and_credentials() {
        for bad in [
            "http://example.test?token=abc",
            "http://example.test#fragment",
            "http://user@example.test",
            "http://user:pass@example.test",
            "http://:pass@example.test",
        ] {
            let err_new = Client::new(bad).expect_err("Client::new must reject");
            assert!(
                matches!(err_new, Error::InvalidBaseUrl(_)),
                "unexpected error for {bad}: {err_new:?}"
            );
            let err_custom =
                Client::with_http_client(bad, reqwest::Client::new()).expect_err("must reject");
            assert!(
                matches!(err_custom, Error::InvalidBaseUrl(_)),
                "unexpected error for {bad}: {err_custom:?}"
            );
        }

        let custom = Client::with_http_client("http://example.test/api", reqwest::Client::new())
            .expect("valid base url");
        assert_eq!(custom.base_url.as_str(), "http://example.test/api/");
    }
}
