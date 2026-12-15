//! Async HTTP client and SSE stream wrapper for the AXP JSON-RPC API.

use std::collections::VecDeque;
use std::path::PathBuf;

use axp_proto::{
    ArtifactMeta, ArtifactRef, ChannelAttachTicketRequest, ChannelAttachTicketResponse,
    ChannelCloseRequest, ChannelCloseResponse, ChannelId, ChannelListRequest, ChannelListResponse,
    ChannelOpenRequest, ChannelOpenResponse, ChannelRole, ChannelStatusRequest,
    ChannelStatusResponse, DescribeBatchRequest, DescribeBatchResponse, DescribeRequest,
    DescribeResponse, DiscoveryDocument, IndexRequest, IndexResponse, JobAttachRequest,
    JobAttachTicketRequest, JobAttachTicketResponse, JobCancelRequest, JobCancelResponse,
    JobEventFrame, JobPayload, JobRespondRequest, JobRespondResponse, JobStartRequest,
    JobStartResponse, JobStatusProto, JobStatusRequest, JobStatusResponse, LeaseAcquireRequest,
    LeaseAcquireResponse, LeaseReleaseRequest, LeaseReleaseResponse, LeaseRenewRequest,
    LeaseRenewResponse, LogEventFrame, SessionAuditRequest, SessionAuditResponse,
    SessionCloseRequest, SessionCloseResponse, SessionDelegateRequest, SessionDelegateResponse,
    SessionId, SessionOpenRequest, SessionOpenResponse, StateChangeEvent, StateListRequest,
    StateListResponse, StateReadBatchRequest, StateReadBatchResponse, StateReadRequest,
    StateReadResponse, StateSubscribeRequest,
};

use crate::{ChannelConnection, Error, Result, channel, rpc};

/// Async HTTP client for an AXP runtime server.
#[derive(Debug, Clone)]
pub struct Client {
    base_url: reqwest::Url,
    http: reqwest::Client,
    unix_socket: Option<PathBuf>,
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

#[derive(Debug)]
struct SseFrameStream<T> {
    response: reqwest::Response,
    decoder: rpc::SseFrameDecoder<T>,
    pending: VecDeque<T>,
}

impl<T: serde::de::DeserializeOwned> SseFrameStream<T> {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            decoder: rpc::SseFrameDecoder::default(),
            pending: VecDeque::new(),
        }
    }

    async fn next(&mut self) -> Result<Option<T>> {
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

/// Open `job.attach` SSE response.
///
/// Use [`AttachedJob::next_frame`] to read log frames until the stream ends.
#[derive(Debug)]
pub struct AttachedJob {
    stream: SseFrameStream<LogEventFrame>,
}

impl AttachedJob {
    /// Return the next log frame from the attached stream.
    ///
    /// A return value of `Ok(None)` means the server closed the SSE stream.
    pub async fn next_frame(&mut self) -> Result<Option<LogEventFrame>> {
        self.stream.next().await
    }
}

/// Open structured `job.attach` SSE response (`format=structured`).
///
/// Use [`AttachedJobEvents::next_event`] to read structured job event frames until the stream ends.
#[derive(Debug)]
pub struct AttachedJobEvents {
    stream: SseFrameStream<JobEventFrame>,
}

impl AttachedJobEvents {
    /// Return the next structured job event frame from the attached stream.
    ///
    /// A return value of `Ok(None)` means the server closed the SSE stream.
    pub async fn next_event(&mut self) -> Result<Option<JobEventFrame>> {
        self.stream.next().await
    }
}

/// Open `state.subscribe` SSE response.
///
/// Use [`StateSubscription::next_event`] to read [`StateChangeEvent`] notifications until the
/// stream ends.
#[derive(Debug)]
pub struct StateSubscription {
    stream: SseFrameStream<StateChangeEvent>,
}

impl StateSubscription {
    /// Return the next [`StateChangeEvent`] from the state subscription stream.
    ///
    /// A return value of `Ok(None)` means the server closed the SSE stream.
    pub async fn next_event(&mut self) -> Result<Option<StateChangeEvent>> {
        self.stream.next().await
    }
}

fn parse_base_url(base_url: &str) -> Result<reqwest::Url> {
    let mut base_url = reqwest::Url::parse(base_url).map_err(|e| Error::Url(e.to_string()))?;
    match base_url.scheme() {
        "http" | "https" => {}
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
    /// The URL must be absolute, use `http`, `https`, or (on Unix) `unix://`,
    /// include a host (for HTTP/HTTPS), and omit credentials, query strings,
    /// and fragments.
    ///
    /// `axp-client` builds with plain HTTP by default (`reqwest`
    /// `default-features = false`). Enable a `reqwest` TLS feature or pass a
    /// TLS-enabled [`reqwest::Client`] via [`Client::with_http_client`] to
    /// connect to `https://` URLs.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        if let Some(raw_path) = base_url.as_ref().strip_prefix("unix://") {
            #[cfg(unix)]
            {
                if raw_path.is_empty() {
                    return Err(Error::InvalidBaseUrl(
                        "unix:// URL must include a socket path".to_owned(),
                    ));
                }
                if raw_path.contains('?') || raw_path.contains('#') {
                    return Err(Error::InvalidBaseUrl(
                        "unix:// URL must not include a query string or fragment".to_owned(),
                    ));
                }
                return Self::new_unix(raw_path);
            }
            #[cfg(not(unix))]
            {
                let _ = raw_path;
                return Err(Error::InvalidBaseUrl(
                    "unix:// URLs are only supported on Unix platforms".to_owned(),
                ));
            }
        }
        let base_url = parse_base_url(base_url.as_ref())?;
        // Keep connect bounded while leaving SSE attach streams untimed.
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .tcp_nodelay(true)
            .build()?;
        Ok(Self {
            base_url,
            http,
            unix_socket: None,
        })
    }

    /// Create a client connected to an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    pub fn new_unix(socket_path: impl AsRef<std::path::Path>) -> Result<Self> {
        let socket_path = socket_path.as_ref();
        if socket_path.as_os_str().is_empty() {
            return Err(Error::InvalidBaseUrl(
                "Unix socket path must not be empty".to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .unix_socket(socket_path)
            .build()?;
        let base_url = reqwest::Url::parse("http://localhost/").expect("static URL");
        Ok(Self {
            base_url,
            http,
            unix_socket: Some(socket_path.to_path_buf()),
        })
    }

    /// Create a client with a caller-supplied [`reqwest::Client`].
    ///
    /// Applies the same base URL checks as [`Client::new`]. Pass a TLS-enabled
    /// [`reqwest::Client`] here to connect to `https://` URLs when `axp-client`
    /// builds with plain HTTP (`reqwest` `default-features = false`).
    pub fn with_http_client(base_url: impl AsRef<str>, http: reqwest::Client) -> Result<Self> {
        let base_url = parse_base_url(base_url.as_ref())?;
        Ok(Self {
            base_url,
            http,
            unix_socket: None,
        })
    }

    /// Discover and connect to a running local AXP instance for `app` under
    /// [`crate::default_local_run_dir`].
    pub fn connect_local(app: &str) -> Result<crate::LocalConnection> {
        let manifest = crate::discover_local(app)?;
        let client = Self::new(&manifest.url)?;
        Ok(crate::LocalConnection { client, manifest })
    }

    /// Discover and connect to a running local AXP instance for `app` inside an explicit `run_dir`.
    pub fn connect_local_in(
        run_dir: &std::path::Path,
        app: &str,
    ) -> Result<crate::LocalConnection> {
        let manifest = crate::discover_local_in(run_dir, app)?;
        let client = Self::new(&manifest.url)?;
        Ok(crate::LocalConnection { client, manifest })
    }

    /// Fetch unauthenticated L0 endpoint discovery metadata (`GET <base_url>`).
    ///
    /// Requests `Accept: application/json`, verifies `protocol == "axp"`, and returns
    /// the typed [`DiscoveryDocument`].
    pub async fn discover(&self) -> Result<DiscoveryDocument> {
        let response = self
            .http
            .get(self.base_url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let bytes = response.bytes().await?;
        let doc: DiscoveryDocument = serde_json::from_slice(&bytes)?;
        if doc.protocol != "axp" {
            return Err(Error::InvalidRpcResponse(format!(
                "expected discovery protocol \"axp\", got {:?}",
                doc.protocol
            )));
        }
        Ok(doc)
    }

    /// Open a workspace session.
    pub async fn open_session(&self, request: &SessionOpenRequest) -> Result<SessionOpenResponse> {
        self.rpc("session.open", request).await
    }

    /// Open a workspace session using a bootstrap bearer token.
    pub async fn open_session_with_token(
        &self,
        request: &SessionOpenRequest,
        bootstrap_token: &str,
    ) -> Result<SessionOpenResponse> {
        rpc::call_with_bearer(
            &self.http,
            self.base_url.as_str(),
            "session.open",
            request,
            Some(bootstrap_token),
        )
        .await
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

    /// Open a resumable `state.subscribe` SSE stream for host state changes.
    pub async fn subscribe_state(
        &self,
        request: &StateSubscribeRequest,
    ) -> Result<StateSubscription> {
        self.subscribe_state_with_options(request, AttachJobOptions::default())
            .await
    }

    /// Open a resumable `state.subscribe` SSE stream with optional `Last-Event-ID` resume header.
    pub async fn subscribe_state_with_options(
        &self,
        request: &StateSubscribeRequest,
        options: AttachJobOptions,
    ) -> Result<StateSubscription> {
        let url = self
            .base_url
            .join("state/subscribe")
            .map_err(|e| Error::Url(e.to_string()))?;

        let body = serde_json::json!({
            "prefix": request.prefix,
            "from_seq": request.from_seq,
        });

        let mut builder = self
            .http
            .post(url)
            .bearer_auth(&request.cap_token)
            .header("x-axp-session-id", request.session_id.as_str())
            .json(&body);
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

        Ok(StateSubscription {
            stream: SseFrameStream::new(response),
        })
    }

    /// Start a job.
    pub async fn start_job(&self, request: &JobStartRequest) -> Result<JobStartResponse> {
        self.rpc("job.start", request).await
    }

    /// Mint a short-lived, single-use SSE attach ticket (`job.attach_ticket`).
    pub async fn attach_ticket(
        &self,
        request: &JobAttachTicketRequest,
    ) -> Result<JobAttachTicketResponse> {
        self.rpc("job.attach_ticket", request).await
    }

    /// Open a session-scoped bidirectional channel (`channel.open`).
    pub async fn channel_open(&self, request: &ChannelOpenRequest) -> Result<ChannelOpenResponse> {
        self.rpc("channel.open", request).await
    }

    /// Return current status for a channel (`channel.status`).
    pub async fn channel_status(
        &self,
        request: &ChannelStatusRequest,
    ) -> Result<ChannelStatusResponse> {
        self.rpc("channel.status", request).await
    }

    /// List channels visible to a session (`channel.list`).
    pub async fn channel_list(&self, request: &ChannelListRequest) -> Result<ChannelListResponse> {
        self.rpc("channel.list", request).await
    }

    /// Close a channel (`channel.close`).
    pub async fn channel_close(
        &self,
        request: &ChannelCloseRequest,
    ) -> Result<ChannelCloseResponse> {
        self.rpc("channel.close", request).await
    }

    /// Mint a short-lived, single-use WebSocket attach ticket (`channel.attach_ticket`).
    pub async fn channel_attach_ticket(
        &self,
        request: &ChannelAttachTicketRequest,
    ) -> Result<ChannelAttachTicketResponse> {
        self.rpc("channel.attach_ticket", request).await
    }

    /// Acquire, request, or take over a control lease on a channel (`lease.acquire`).
    pub async fn lease_acquire(
        &self,
        request: &LeaseAcquireRequest,
    ) -> Result<LeaseAcquireResponse> {
        self.rpc("lease.acquire", request).await
    }

    /// Renew a held control lease (`lease.renew`).
    pub async fn lease_renew(&self, request: &LeaseRenewRequest) -> Result<LeaseRenewResponse> {
        self.rpc("lease.renew", request).await
    }

    /// Release a held control lease or cancel a pending lease request (`lease.release`).
    pub async fn lease_release(
        &self,
        request: &LeaseReleaseRequest,
    ) -> Result<LeaseReleaseResponse> {
        self.rpc("lease.release", request).await
    }

    /// Create a new host-managed environment from a template (`environment.create`).
    pub async fn environment_create(
        &self,
        request: &axp_proto::EnvironmentCreateRequest,
    ) -> Result<axp_proto::EnvironmentCreateResponse> {
        self.rpc("environment.create", request).await
    }

    /// Query the status of a reachable environment (`environment.status`).
    pub async fn environment_status(
        &self,
        request: &axp_proto::EnvironmentStatusRequest,
    ) -> Result<axp_proto::EnvironmentStatusResponse> {
        self.rpc("environment.status", request).await
    }

    /// List reachable environments and templates (`environment.list`).
    pub async fn environment_list(
        &self,
        request: &axp_proto::EnvironmentListRequest,
    ) -> Result<axp_proto::EnvironmentListResponse> {
        self.rpc("environment.list", request).await
    }

    /// Remove a dynamically created environment (`environment.remove`).
    pub async fn environment_remove(
        &self,
        request: &axp_proto::EnvironmentRemoveRequest,
    ) -> Result<axp_proto::EnvironmentRemoveResponse> {
        self.rpc("environment.remove", request).await
    }

    /// Attach to a channel's WebSocket data plane using bearer authentication (`session_id` + `cap_token`).
    pub async fn channel_attach(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
    ) -> Result<ChannelConnection> {
        self.channel_attach_with_epoch(session_id, cap_token, channel_id, role, from_seq, None)
            .await
    }

    /// Attach to a channel's WebSocket data plane using bearer authentication and an optional
    /// prior `control_epoch` for RFC 0004 §4 unacknowledged frame settlement.
    pub async fn channel_attach_with_epoch(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        channel_id: &ChannelId,
        role: ChannelRole,
        from_seq: Option<u64>,
        control_epoch: Option<u64>,
    ) -> Result<ChannelConnection> {
        channel::connect(
            &self.base_url,
            self.unix_socket.as_deref(),
            channel_id,
            role,
            channel::ChannelAttachAuth::Bearer {
                session_id,
                cap_token,
            },
            from_seq,
            control_epoch,
        )
        .await
    }

    /// Attach to a channel's WebSocket data plane using a single-use attach ticket.
    pub async fn channel_attach_with_ticket(
        &self,
        channel_id: &ChannelId,
        role: ChannelRole,
        ticket: &str,
        from_seq: Option<u64>,
    ) -> Result<ChannelConnection> {
        self.channel_attach_ticket_with_epoch(channel_id, role, ticket, from_seq, None)
            .await
    }

    /// Attach to a channel's WebSocket data plane using a single-use attach ticket and an
    /// optional prior `control_epoch` for RFC 0004 §4 unacknowledged frame settlement.
    pub async fn channel_attach_ticket_with_epoch(
        &self,
        channel_id: &ChannelId,
        role: ChannelRole,
        ticket: &str,
        from_seq: Option<u64>,
        control_epoch: Option<u64>,
    ) -> Result<ChannelConnection> {
        channel::connect(
            &self.base_url,
            self.unix_socket.as_deref(),
            channel_id,
            role,
            channel::ChannelAttachAuth::Ticket { ticket },
            from_seq,
            control_epoch,
        )
        .await
    }

    /// Start a job and wait for it to reach a terminal state or pause on `AwaitingApproval`.
    ///
    /// Fast path: when `request.wait_ms` is set and the server returns a terminal status or
    /// `AwaitingApproval` inline, this completes in a single HTTP round trip. Otherwise it
    /// attaches to the structured event stream (`format=structured`) until `AwaitingApproval`
    /// or `Terminal`, collecting any emitted `Result` fields and `ArtifactRef` entries into the
    /// returned [`JobStartResponse`].
    pub async fn start_job_wait(&self, request: &JobStartRequest) -> Result<JobStartResponse> {
        let mut resp = self.start_job(request).await?;
        if is_settled_status(resp.status.as_ref()) {
            return Ok(resp);
        }
        let mut stream = self
            .attach_job_events_stream(&JobAttachRequest {
                session_id: request.session_id.clone(),
                cap_token: request.cap_token.clone(),
                job_id: resp.job_id.clone(),
                from_offset: 0,
            })
            .await?;
        while let Some(frame) = stream.next_event().await? {
            match frame {
                JobEventFrame::Result {
                    value,
                    revision,
                    undo_token,
                    ..
                } => {
                    resp.result = Some(value);
                    resp.revision = revision;
                    resp.undo_token = undo_token;
                }
                JobEventFrame::Artifact {
                    artifact_id,
                    media_type,
                    byte_len,
                    ..
                } => {
                    if !resp.artifacts.iter().any(|a| a.artifact_id == artifact_id) {
                        resp.artifacts.push(ArtifactRef {
                            artifact_id,
                            media_type,
                            byte_len,
                            filename: None,
                        });
                    }
                }
                JobEventFrame::AwaitingApproval {
                    approval_id,
                    summary,
                    ..
                } => {
                    resp.status = Some(JobStatusProto::AwaitingApproval {
                        approval_id,
                        summary,
                    });
                    return Ok(resp);
                }
                JobEventFrame::Terminal { status, .. } => {
                    resp.status = Some(status);
                    return Ok(resp);
                }
                JobEventFrame::Log { .. } | JobEventFrame::Progress { .. } => {}
            }
        }

        let st = self
            .job_status(&JobStatusRequest {
                session_id: request.session_id.clone(),
                cap_token: request.cap_token.clone(),
                job_id: resp.job_id.clone(),
            })
            .await?;
        resp.status = Some(st.status);
        if !is_settled_status(resp.status.as_ref()) {
            return Err(Error::InvalidRpcResponse(format!(
                "structured event stream for job {} closed before terminal status (current: {:?})",
                resp.job_id.0, resp.status
            )));
        }
        Ok(resp)
    }

    /// Invoke a named capability and wait for completion (or `AwaitingApproval`),
    /// using a 1-RTT `job.start(wait_ms)` fast path before falling back to structured SSE.
    pub async fn run_tool_sync(
        &self,
        session_id: &SessionId,
        cap_token: impl Into<String>,
        name: impl Into<String>,
        params: serde_json::Value,
        wait_ms: u64,
    ) -> Result<JobStartResponse> {
        let req = JobStartRequest {
            session_id: session_id.clone(),
            cap_token: cap_token.into(),
            payload: JobPayload::Capability {
                name: name.into(),
                params,
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: Some(wait_ms),
        };
        self.start_job_wait(&req).await
    }

    /// Return current job status.
    pub async fn job_status(&self, request: &JobStatusRequest) -> Result<JobStatusResponse> {
        self.rpc("job.status", request).await
    }

    /// Cancel a running job.
    pub async fn cancel_job(&self, request: &JobCancelRequest) -> Result<JobCancelResponse> {
        self.rpc("job.cancel", request).await
    }

    /// Resolve a pending approval prompt for a paused job.
    pub async fn respond_job(&self, request: &JobRespondRequest) -> Result<JobRespondResponse> {
        self.rpc("job.respond", request).await
    }

    /// Replay a finite `job.attach` SSE stream into log frames.
    ///
    /// This helper is intended for already-terminal jobs or otherwise finite
    /// streams. It waits for the HTTP response body to complete.
    pub async fn attach_job(&self, request: &JobAttachRequest) -> Result<Vec<LogEventFrame>> {
        let response = self
            .send_attach_request(request, AttachJobOptions::default(), None)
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
        let response = self.send_attach_request(request, options, None).await?;
        Ok(AttachedJob {
            stream: SseFrameStream::new(response),
        })
    }

    /// Open a resumable structured `job.attach` SSE stream (`format=structured`).
    pub async fn attach_job_events_stream(
        &self,
        request: &JobAttachRequest,
    ) -> Result<AttachedJobEvents> {
        self.attach_job_events_stream_with_options(request, &AttachJobOptions::default())
            .await
    }

    /// Open a resumable structured `job.attach` SSE stream (`format=structured`) with attach options.
    pub async fn attach_job_events_stream_with_options(
        &self,
        request: &JobAttachRequest,
        options: &AttachJobOptions,
    ) -> Result<AttachedJobEvents> {
        let response = self
            .send_attach_request(request, *options, Some("structured"))
            .await?;
        Ok(AttachedJobEvents {
            stream: SseFrameStream::new(response),
        })
    }

    /// Store raw artifact bytes under a session and return its metadata.
    pub async fn put_artifact(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        media_type: &str,
        data: Vec<u8>,
    ) -> Result<ArtifactMeta> {
        self.put_artifact_with_filename(session_id, cap_token, media_type, None, data)
            .await
    }

    /// Store raw artifact bytes with an optional suggested filename (`x-axp-filename`).
    pub async fn put_artifact_with_filename(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        media_type: &str,
        filename: Option<&str>,
        data: Vec<u8>,
    ) -> Result<ArtifactMeta> {
        let url = self
            .base_url
            .join("artifacts")
            .map_err(|e| Error::Url(e.to_string()))?;
        let mut req = self
            .http
            .put(url)
            .bearer_auth(cap_token)
            .header("x-axp-session-id", session_id.as_str())
            .header(reqwest::header::CONTENT_TYPE, media_type);
        if let Some(name) = filename {
            req = req.header("x-axp-filename", name);
        }
        let response = req.body(data).send().await?;
        let status = response.status();
        if status != reqwest::StatusCode::OK && status != reqwest::StatusCode::CREATED {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        Ok(response.json::<ArtifactMeta>().await?)
    }

    /// Fetch an artifact's media type and full payload bytes.
    pub async fn get_artifact(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        artifact_id: &str,
    ) -> Result<(String, Vec<u8>)> {
        self.fetch_artifact(session_id, cap_token, artifact_id, None)
            .await
    }

    /// Fetch a byte range of an artifact using an HTTP `Range` header.
    pub async fn get_artifact_range(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        artifact_id: &str,
        range: &str,
    ) -> Result<(String, Vec<u8>)> {
        self.fetch_artifact(session_id, cap_token, artifact_id, Some(range))
            .await
    }

    /// Stream an artifact directly into `writer` while verifying its SHA-256 digest matches
    /// `artifact_id` without buffering the full payload in memory.
    ///
    /// Returns `(content_type, bytes_written)`.
    pub async fn download_artifact_to_writer<W: std::io::Write>(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        artifact_id: &str,
        writer: &mut W,
    ) -> Result<(String, u64)> {
        if !crate::sha256::is_valid_artifact_id(artifact_id) {
            return Err(Error::InvalidRpcResponse(format!(
                "invalid artifact id `{artifact_id}`: expected 64 lowercase hex characters"
            )));
        }
        let mut url = self
            .base_url
            .join("artifacts")
            .map_err(|e| Error::Url(e.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| Error::InvalidBaseUrl("base URL cannot be a base".to_owned()))?
            .push(artifact_id);

        let mut response = self
            .http
            .get(url)
            .bearer_auth(cap_token)
            .header("x-axp-session-id", session_id.as_str())
            .send()
            .await?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();

        let mut hasher = crate::sha256::Sha256Hasher::new();
        let mut written: u64 = 0;
        while let Some(chunk) = response.chunk().await? {
            writer
                .write_all(&chunk)
                .map_err(|e| Error::InvalidRpcResponse(format!("write artifact: {e}")))?;
            hasher.update(&chunk);
            written = written.saturating_add(chunk.len() as u64);
        }
        writer
            .flush()
            .map_err(|e| Error::InvalidRpcResponse(format!("flush artifact: {e}")))?;

        let digest = hasher.finish_hex();
        if digest != artifact_id {
            return Err(Error::InvalidRpcResponse(format!(
                "artifact digest mismatch: expected {artifact_id}, got {digest}"
            )));
        }
        Ok((content_type, written))
    }

    async fn fetch_artifact(
        &self,
        session_id: &SessionId,
        cap_token: &str,
        artifact_id: &str,
        range: Option<&str>,
    ) -> Result<(String, Vec<u8>)> {
        if !crate::sha256::is_valid_artifact_id(artifact_id) {
            return Err(Error::InvalidRpcResponse(format!(
                "invalid artifact id `{artifact_id}`: expected 64 lowercase hex characters"
            )));
        }
        let mut url = self
            .base_url
            .join("artifacts")
            .map_err(|e| Error::Url(e.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| Error::InvalidBaseUrl("base URL cannot be a base".to_owned()))?
            .push(artifact_id);
        let mut request = self
            .http
            .get(url)
            .bearer_auth(cap_token)
            .header("x-axp-session-id", session_id.as_str());
        if let Some(range) = range {
            request = request.header(reqwest::header::RANGE, range);
        }

        let response = request.send().await?;
        let status = response.status();
        let accepted = match range {
            Some(_) => {
                status == reqwest::StatusCode::OK || status == reqwest::StatusCode::PARTIAL_CONTENT
            }
            None => status == reqwest::StatusCode::OK,
        };
        if !accepted {
            return Err(Error::HttpStatus(status.as_u16()));
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let bytes = response.bytes().await?.to_vec();
        Ok((content_type, bytes))
    }

    async fn rpc<T, R>(&self, method: &'static str, params: &T) -> Result<R>
    where
        T: serde::Serialize + ?Sized,
        R: serde::de::DeserializeOwned,
    {
        rpc::call(&self.http, self.base_url.as_str(), method, params).await
    }

    async fn send_attach_request(
        &self,
        request: &JobAttachRequest,
        options: AttachJobOptions,
        format: Option<&str>,
    ) -> Result<reqwest::Response> {
        let url = self
            .base_url
            .join("job/attach")
            .map_err(|e| Error::Url(e.to_string()))?;

        let body = serde_json::json!({
            "job_id": request.job_id,
            "from_offset": request.from_offset,
            "format": format,
        });

        let mut builder = self
            .http
            .post(url)
            .bearer_auth(&request.cap_token)
            .header("x-axp-session-id", request.session_id.as_str())
            .json(&body);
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

fn is_settled_status(status: Option<&JobStatusProto>) -> bool {
    matches!(
        status,
        Some(
            JobStatusProto::Exited { .. }
                | JobStatusProto::Failed { .. }
                | JobStatusProto::Killed
                | JobStatusProto::Interrupted
                | JobStatusProto::AwaitingApproval { .. }
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(input: &str) -> Client {
        Client::new(input).expect("client")
    }

    #[test]
    fn new_normalizes_http_and_https_base_urls() {
        for (input, expected) in [
            ("http://example.test:8080", "http://example.test:8080/"),
            ("http://example.test/api", "http://example.test/api/"),
            ("https://example.test", "https://example.test/"),
            ("https://example.test/api", "https://example.test/api/"),
        ] {
            assert_eq!(client(input).base_url.as_str(), expected);
        }
    }

    #[test]
    fn new_rejects_unsupported_scheme() {
        let err = Client::new("ftp://example.test").expect_err("invalid base URL");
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

    #[cfg(unix)]
    #[test]
    fn new_unix_and_unix_url_scheme_work_and_reject_invalid_paths() {
        let direct = Client::new_unix("/tmp/axp.sock").expect("new_unix");
        assert_eq!(direct.base_url.as_str(), "http://localhost/");
        assert_eq!(
            direct.unix_socket.as_deref(),
            Some(std::path::Path::new("/tmp/axp.sock"))
        );

        let via_url = Client::new("unix:///tmp/axp.sock").expect("unix:// URL");
        assert_eq!(via_url.base_url.as_str(), "http://localhost/");
        assert_eq!(
            via_url.unix_socket.as_deref(),
            Some(std::path::Path::new("/tmp/axp.sock"))
        );

        assert!(matches!(
            Client::new_unix(""),
            Err(Error::InvalidBaseUrl(_))
        ));

        for bad in [
            "unix://",
            "unix:///tmp/axp.sock?token=abc",
            "unix:///tmp/axp.sock#frag",
        ] {
            let err = Client::new(bad).expect_err("invalid unix:// URL must fail");
            assert!(
                matches!(err, Error::InvalidBaseUrl(_)),
                "unexpected error for {bad}: {err:?}"
            );
        }
    }
}
