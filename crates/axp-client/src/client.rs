//! Async HTTP client and SSE stream wrapper for the AXP JSON-RPC API.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axp_proto::{
    ArtifactMeta, ArtifactRef, Capability, DescribeBatchRequest, DescribeBatchResponse,
    DescribeRequest, DescribeResponse, DiscoveryDocument, IndexRequest, IndexResponse,
    JobAttachRequest, JobAttachTicketRequest, JobAttachTicketResponse, JobCancelRequest,
    JobCancelResponse, JobEventFrame, JobPayload, JobRespondRequest, JobRespondResponse,
    JobStartRequest, JobStartResponse, JobStatusProto, JobStatusRequest, JobStatusResponse,
    LogEventFrame, SessionAuditRequest, SessionAuditResponse, SessionCloseRequest,
    SessionCloseResponse, SessionDelegateRequest, SessionDelegateResponse, SessionId,
    SessionOpenRequest, SessionOpenResponse, StateChangeEvent, StateListRequest, StateListResponse,
    StateReadBatchRequest, StateReadBatchResponse, StateReadRequest, StateReadResponse,
    StateSubscribeRequest,
};
#[cfg(feature = "preview")]
use axp_proto::{
    ChannelAttachTicketRequest, ChannelAttachTicketResponse, ChannelCloseRequest,
    ChannelCloseResponse, ChannelId, ChannelListRequest, ChannelListResponse, ChannelOpenRequest,
    ChannelOpenResponse, ChannelRole, ChannelStatusRequest, ChannelStatusResponse,
    LeaseAcquireRequest, LeaseAcquireResponse, LeaseReleaseRequest, LeaseReleaseResponse,
    LeaseRenewRequest, LeaseRenewResponse,
};

#[cfg(feature = "preview")]
use crate::{ChannelConnection, channel};
use crate::{Error, Result, rpc};

/// Async HTTP client for an AXP runtime server.
#[derive(Debug, Clone)]
pub struct Client {
    base_url: reqwest::Url,
    http: reqwest::Client,
    #[cfg_attr(not(feature = "preview"), allow(dead_code))]
    unix_socket: Option<PathBuf>,
    rpc_timeout: Option<std::time::Duration>,
    session_versions: Arc<RwLock<HashMap<SessionId, String>>>,
}

/// Builder for configuring and constructing a [`Client`].
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    base_url: reqwest::Url,
    unix_socket: Option<PathBuf>,
    connect_timeout: Option<std::time::Duration>,
    timeout: Option<std::time::Duration>,
    tcp_nodelay: bool,
    user_agent: Option<String>,
}

impl ClientBuilder {
    /// Create a builder targeting an AXP server base URL (`http://`, `https://`, or `unix://` on Unix).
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
        Ok(Self {
            base_url,
            unix_socket: None,
            connect_timeout: Some(std::time::Duration::from_secs(10)),
            timeout: None,
            tcp_nodelay: true,
            user_agent: None,
        })
    }

    /// Create a builder targeting an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    pub fn new_unix(socket_path: impl AsRef<std::path::Path>) -> Result<Self> {
        let socket_path = socket_path.as_ref();
        if socket_path.as_os_str().is_empty() {
            return Err(Error::InvalidBaseUrl(
                "Unix socket path must not be empty".to_owned(),
            ));
        }
        let base_url = reqwest::Url::parse("http://localhost/").expect("static URL");
        Ok(Self {
            base_url,
            unix_socket: Some(socket_path.to_path_buf()),
            connect_timeout: Some(std::time::Duration::from_secs(10)),
            timeout: None,
            tcp_nodelay: true,
            user_agent: None,
        })
    }

    /// Configure a Unix domain socket path for transporting HTTP/WebSocket requests.
    #[cfg(unix)]
    pub fn unix_socket(mut self, socket_path: impl AsRef<std::path::Path>) -> Result<Self> {
        let socket_path = socket_path.as_ref();
        if socket_path.as_os_str().is_empty() {
            return Err(Error::InvalidBaseUrl(
                "Unix socket path must not be empty".to_owned(),
            ));
        }
        self.unix_socket = Some(socket_path.to_path_buf());
        Ok(self)
    }

    /// Set the TCP/socket connection timeout (default: 10 seconds).
    #[must_use]
    pub fn connect_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Set an overall per-request timeout.
    ///
    /// When omitted, unary JSON-RPC calls use the 35-second default timeout while
    /// SSE streams remain untimed.
    #[must_use]
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Configure `TCP_NODELAY` for TCP connections (default: `true`).
    #[must_use]
    pub fn tcp_nodelay(mut self, enabled: bool) -> Self {
        self.tcp_nodelay = enabled;
        self
    }

    /// Set a custom HTTP `User-Agent` header.
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Build the configured [`Client`].
    pub fn build(self) -> Result<Client> {
        let mut builder = reqwest::Client::builder().tcp_nodelay(self.tcp_nodelay);
        if let Some(connect_timeout) = self.connect_timeout {
            builder = builder.connect_timeout(connect_timeout);
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(user_agent) = &self.user_agent {
            builder = builder.user_agent(user_agent);
        }
        #[cfg(unix)]
        if let Some(socket_path) = &self.unix_socket {
            builder = builder.unix_socket(socket_path.as_path());
        }
        let http = builder.build().map_err(Error::from_reqwest)?;
        Ok(Client {
            base_url: self.base_url,
            http,
            unix_socket: self.unix_socket,
            rpc_timeout: self.timeout,
            session_versions: Arc::new(RwLock::new(HashMap::new())),
        })
    }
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

        while let Some(chunk) = self.response.chunk().await.map_err(Error::from_reqwest)? {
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

/// Open structured `job.attach` SSE response.
///
/// Use [`AttachedJobEvents::next_event`] to read structured job event frames until the stream ends.
#[derive(Debug)]
pub struct AttachedJobEvents {
    stream: SseFrameStream<JobEventFrame>,
    last_seq: Option<u64>,
}

impl AttachedJobEvents {
    /// Return the sequence number of the most recently observed frame (including
    /// skipped [`JobEventFrame::Unknown`] frames), if any.
    #[must_use]
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// Return the next structured job event frame from the attached stream.
    ///
    /// Unknown frame kinds from newer protocol versions are skipped while
    /// advancing [`Self::last_seq`]. A return value of `Ok(None)` means the
    /// server closed the SSE stream.
    pub async fn next_event(&mut self) -> Result<Option<JobEventFrame>> {
        while let Some(frame) = self.stream.next().await? {
            self.last_seq = Some(frame.seq());
            if matches!(frame, JobEventFrame::Unknown { .. }) {
                continue;
            }
            return Ok(Some(frame));
        }
        Ok(None)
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

/// Select the highest AXP protocol version supported by both this client and
/// the endpoint described by `doc`.
///
/// - If `doc.supported_versions` is non-empty, picks the highest version
///   this client implements (`"1.0.0"` > `"0.2.0"`).
/// - If `doc.supported_versions` is empty (pre-1.0 endpoint), selects
///   `"0.2.0"` only when `doc.protocol_version == "0.2.0"`, and never
///   blindly copies `doc.protocol_version`.
#[must_use]
pub fn select_protocol_version_from_discovery(doc: &DiscoveryDocument) -> Option<String> {
    select_supported_protocol_version(&doc.supported_versions, &doc.protocol_version)
}

#[allow(clippy::absurd_extreme_comparisons)]
pub(crate) fn select_supported_protocol_version(
    supported_versions: &[String],
    protocol_version: &str,
) -> Option<String> {
    if !supported_versions.is_empty() {
        let mut best_v1: Option<u32> = None;
        let mut has_v0_2 = false;
        for v in supported_versions {
            if let Some(m) = axp_proto::parse_v1_minor(v)
                && m <= axp_proto::MAX_V1_MINOR
            {
                best_v1 = Some(best_v1.map_or(m, |prev| prev.max(m)));
            } else if v == axp_proto::PROTOCOL_VERSION_0_2 {
                has_v0_2 = true;
            }
        }
        if let Some(m) = best_v1 {
            return Some(format!("1.{m}.0"));
        }
        if has_v0_2 {
            return Some(axp_proto::PROTOCOL_VERSION_0_2.to_owned());
        }
        return None;
    }

    if protocol_version == axp_proto::PROTOCOL_VERSION_0_2 {
        Some(axp_proto::PROTOCOL_VERSION_0_2.to_owned())
    } else {
        None
    }
}

impl Client {
    /// Create a [`ClientBuilder`] for an AXP server base URL.
    pub fn builder(base_url: impl AsRef<str>) -> Result<ClientBuilder> {
        ClientBuilder::new(base_url)
    }

    /// Create a client for an AXP server base URL.
    ///
    /// The URL must be absolute, use `http`, `https`, or (on Unix) `unix://`,
    /// include a host (for HTTP/HTTPS), and omit credentials, query strings,
    /// and fragments.
    ///
    /// `axp-client` builds with plain HTTP by default (`reqwest`
    /// `default-features = false`). Enable the `tls` feature to connect to
    /// `https://` URLs.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        ClientBuilder::new(base_url)?.build()
    }

    /// Create a client connected to an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    pub fn new_unix(socket_path: impl AsRef<std::path::Path>) -> Result<Self> {
        ClientBuilder::new_unix(socket_path)?.build()
    }

    /// Record the negotiated protocol version for an externally opened session
    /// (for example, a persisted CLI profile across processes).
    pub fn register_session_version(&self, id: &SessionId, version: impl Into<String>) {
        self.session_versions
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), version.into());
    }

    /// Return the negotiated protocol version recorded for `id`, if known.
    #[must_use]
    pub fn session_version(&self, id: &SessionId) -> Option<String> {
        self.session_versions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
    }

    /// Discover and connect to a running local AXP instance for `app` under
    /// [`crate::default_local_run_dir`].
    pub fn connect_local(app: &str) -> Result<crate::LocalConnection> {
        let manifest = crate::discover_local(app)?;
        let client = Self::new(&manifest.url)?;
        Ok(crate::LocalConnection::new(client, manifest))
    }

    /// Discover and connect to a running local AXP instance for `app` inside an explicit `run_dir`.
    pub fn connect_local_in(
        run_dir: &std::path::Path,
        app: &str,
    ) -> Result<crate::LocalConnection> {
        let manifest = crate::discover_local_in(run_dir, app)?;
        let client = Self::new(&manifest.url)?;
        Ok(crate::LocalConnection::new(client, manifest))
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
            .await
            .map_err(Error::from_reqwest)?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let bytes = response.bytes().await.map_err(Error::from_reqwest)?;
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
        self.open_session_with_optional_token(request, None).await
    }

    /// Open a workspace session using a bootstrap bearer token.
    pub async fn open_session_with_token(
        &self,
        request: &SessionOpenRequest,
        bootstrap_token: &str,
    ) -> Result<SessionOpenResponse> {
        self.open_session_with_optional_token(request, Some(bootstrap_token))
            .await
    }

    async fn open_session_with_optional_token(
        &self,
        request: &SessionOpenRequest,
        bootstrap_token: Option<&str>,
    ) -> Result<SessionOpenResponse> {
        let mut effective_req = request.clone();
        let target_version = match effective_req.protocol_version.as_deref() {
            Some(v) => v.to_owned(),
            None => {
                effective_req.protocol_version = Some(axp_proto::PROTOCOL_VERSION_1_0.to_owned());
                axp_proto::PROTOCOL_VERSION_1_0.to_owned()
            }
        };

        if target_version == axp_proto::PROTOCOL_VERSION_0_2 {
            effective_req = prepare_v0_2_open_request(&effective_req, false)?;
        }

        let resp: SessionOpenResponse = match rpc::call_with_bearer(
            &self.http,
            &self.base_url,
            "session.open",
            &effective_req,
            bootstrap_token,
            self.rpc_timeout,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err)
                if axp_proto::is_v1_version(&target_version)
                    && is_pre_v1_unsupported_protocol_error(&err) =>
            {
                let fallback_req = prepare_v0_2_open_request(request, true)?;
                rpc::call_with_bearer(
                    &self.http,
                    &self.base_url,
                    "session.open",
                    &fallback_req,
                    bootstrap_token,
                    self.rpc_timeout,
                )
                .await?
            }
            Err(err) => return Err(err),
        };

        if let Some(required) = &request.required_profiles {
            for profile_name in required {
                let present = resp
                    .profiles
                    .as_ref()
                    .is_some_and(|profiles| profiles.contains_key(profile_name));
                if !present {
                    return Err(Error::UnsupportedByServer(format!(
                        "server did not negotiate required profile `{profile_name}`"
                    )));
                }
            }
        }

        if let Some(version) = &resp.protocol_version {
            self.register_session_version(&resp.session_id, version);
        }

        Ok(resp)
    }

    /// Delegate an attenuated child session from a live parent session.
    pub async fn delegate_session(
        &self,
        request: &SessionDelegateRequest,
    ) -> Result<SessionDelegateResponse> {
        let parent_version = self.session_version(&request.session_id);
        if parent_version.as_deref() == Some(axp_proto::PROTOCOL_VERSION_0_2) {
            validate_strict_capabilities_slice(&request.capabilities, "/capabilities")?;
        }
        let resp: SessionDelegateResponse = self.rpc("session.delegate", request).await?;
        if let Some(version) = parent_version {
            self.register_session_version(&resp.session_id, version);
        }
        Ok(resp)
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
        let request = DescribeBatchRequest::new(session_id.clone(), cap_token, names);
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
        let request = StateReadBatchRequest::new(session_id.clone(), cap_token, uris);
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

        let response = builder.send().await.map_err(Error::from_reqwest)?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.bytes().await.map_err(Error::from_reqwest)?;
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
        if self.session_version(&request.session_id).as_deref()
            == Some(axp_proto::PROTOCOL_VERSION_0_2)
        {
            validate_strict_capabilities_slice(&request.capabilities, "/capabilities")?;
        }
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
    #[cfg(feature = "preview")]
    pub async fn channel_open(&self, request: &ChannelOpenRequest) -> Result<ChannelOpenResponse> {
        self.rpc("channel.open", request).await
    }

    /// Return current status for a channel (`channel.status`).
    #[cfg(feature = "preview")]
    pub async fn channel_status(
        &self,
        request: &ChannelStatusRequest,
    ) -> Result<ChannelStatusResponse> {
        self.rpc("channel.status", request).await
    }

    /// List channels visible to a session (`channel.list`).
    #[cfg(feature = "preview")]
    pub async fn channel_list(&self, request: &ChannelListRequest) -> Result<ChannelListResponse> {
        self.rpc("channel.list", request).await
    }

    /// Close a channel (`channel.close`).
    #[cfg(feature = "preview")]
    pub async fn channel_close(
        &self,
        request: &ChannelCloseRequest,
    ) -> Result<ChannelCloseResponse> {
        self.rpc("channel.close", request).await
    }

    /// Mint a short-lived, single-use WebSocket attach ticket (`channel.attach_ticket`).
    #[cfg(feature = "preview")]
    pub async fn channel_attach_ticket(
        &self,
        request: &ChannelAttachTicketRequest,
    ) -> Result<ChannelAttachTicketResponse> {
        self.rpc("channel.attach_ticket", request).await
    }

    /// Acquire, request, or take over a control lease on a channel (`lease.acquire`).
    #[cfg(feature = "preview")]
    pub async fn lease_acquire(
        &self,
        request: &LeaseAcquireRequest,
    ) -> Result<LeaseAcquireResponse> {
        self.rpc("lease.acquire", request).await
    }

    /// Renew a held control lease (`lease.renew`).
    #[cfg(feature = "preview")]
    pub async fn lease_renew(&self, request: &LeaseRenewRequest) -> Result<LeaseRenewResponse> {
        self.rpc("lease.renew", request).await
    }

    /// Release a held control lease or cancel a pending lease request (`lease.release`).
    #[cfg(feature = "preview")]
    pub async fn lease_release(
        &self,
        request: &LeaseReleaseRequest,
    ) -> Result<LeaseReleaseResponse> {
        self.rpc("lease.release", request).await
    }

    /// Create a new host-managed environment from a template (`environment.create`).
    #[cfg(feature = "preview")]
    pub async fn environment_create(
        &self,
        request: &axp_proto::EnvironmentCreateRequest,
    ) -> Result<axp_proto::EnvironmentCreateResponse> {
        if self.session_version(&request.session_id).as_deref()
            == Some(axp_proto::PROTOCOL_VERSION_0_2)
        {
            validate_strict_capabilities_slice(&request.capabilities, "/capabilities")?;
        }
        self.rpc("environment.create", request).await
    }

    /// Query the status of a reachable environment (`environment.status`).
    #[cfg(feature = "preview")]
    pub async fn environment_status(
        &self,
        request: &axp_proto::EnvironmentStatusRequest,
    ) -> Result<axp_proto::EnvironmentStatusResponse> {
        self.rpc("environment.status", request).await
    }

    /// List reachable environments and templates (`environment.list`).
    #[cfg(feature = "preview")]
    pub async fn environment_list(
        &self,
        request: &axp_proto::EnvironmentListRequest,
    ) -> Result<axp_proto::EnvironmentListResponse> {
        self.rpc("environment.list", request).await
    }

    /// Remove a dynamically created environment (`environment.remove`).
    #[cfg(feature = "preview")]
    pub async fn environment_remove(
        &self,
        request: &axp_proto::EnvironmentRemoveRequest,
    ) -> Result<axp_proto::EnvironmentRemoveResponse> {
        self.rpc("environment.remove", request).await
    }

    /// Attach to a channel's WebSocket data plane using bearer authentication (`session_id` + `cap_token`).
    #[cfg(feature = "preview")]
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
    #[cfg(feature = "preview")]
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
    #[cfg(feature = "preview")]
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
    #[cfg(feature = "preview")]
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
            .attach_job_events_stream(
                &JobAttachRequest::new(
                    request.session_id.clone(),
                    request.cap_token.clone(),
                    resp.job_id.clone(),
                )
                .with_from_offset(0),
            )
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
                        resp.artifacts
                            .push(ArtifactRef::new(artifact_id, media_type, byte_len));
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
                _ => {}
            }
        }

        let st = self
            .job_status(&JobStatusRequest::new(
                request.session_id.clone(),
                request.cap_token.clone(),
                resp.job_id.clone(),
            ))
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
        let req = JobStartRequest::new(
            session_id.clone(),
            cap_token,
            JobPayload::Capability {
                name: name.into(),
                params,
            },
        )
        .with_wait_ms(wait_ms);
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

    /// Replay a finite `job.attach` SSE stream into log frames (`0.2.0` only).
    ///
    /// This helper is intended for already-terminal jobs or otherwise finite
    /// streams. It waits for the HTTP response body to complete.
    pub async fn attach_job(&self, request: &JobAttachRequest) -> Result<Vec<LogEventFrame>> {
        if self
            .session_version(&request.session_id)
            .as_deref()
            .is_some_and(axp_proto::is_v1_version)
        {
            return Err(Error::UnsupportedByServer(
                "format=log is removed in AXP 1.x; use attach_job_events_stream".into(),
            ));
        }
        let response = self
            .send_attach_request(request, AttachJobOptions::default(), None)
            .await?;

        let body = response.bytes().await.map_err(Error::from_reqwest)?;
        rpc::parse_sse_frames(&body)
    }

    /// Open a resumable `job.attach` SSE stream (`0.2.0` only).
    ///
    /// The request's `from_offset` is sent as the explicit resume cursor. Use
    /// [`Client::attach_job_stream_with_options`] to send a `Last-Event-ID`
    /// header when resuming an SSE connection.
    pub async fn attach_job_stream(&self, request: &JobAttachRequest) -> Result<AttachedJob> {
        self.attach_job_stream_with_options(request, AttachJobOptions::default())
            .await
    }

    /// Open a resumable `job.attach` SSE stream with attach options (`0.2.0` only).
    ///
    /// `options.last_event_id`, when present, is sent as the `Last-Event-ID`
    /// header. The server may use that header instead of `request.from_offset`.
    pub async fn attach_job_stream_with_options(
        &self,
        request: &JobAttachRequest,
        options: AttachJobOptions,
    ) -> Result<AttachedJob> {
        if self
            .session_version(&request.session_id)
            .as_deref()
            .is_some_and(axp_proto::is_v1_version)
        {
            return Err(Error::UnsupportedByServer(
                "format=log is removed in AXP 1.x; use attach_job_events_stream".into(),
            ));
        }
        let response = self.send_attach_request(request, options, None).await?;
        Ok(AttachedJob {
            stream: SseFrameStream::new(response),
        })
    }

    /// Open a resumable structured `job.attach` SSE stream.
    pub async fn attach_job_events_stream(
        &self,
        request: &JobAttachRequest,
    ) -> Result<AttachedJobEvents> {
        self.attach_job_events_stream_with_options(request, &AttachJobOptions::default())
            .await
    }

    /// Open a resumable structured `job.attach` SSE stream with attach options.
    pub async fn attach_job_events_stream_with_options(
        &self,
        request: &JobAttachRequest,
        options: &AttachJobOptions,
    ) -> Result<AttachedJobEvents> {
        let format = match self.session_version(&request.session_id).as_deref() {
            Some(axp_proto::PROTOCOL_VERSION_0_2) => Some("structured"),
            _ => None,
        };
        let response = self.send_attach_request(request, *options, format).await?;
        Ok(AttachedJobEvents {
            stream: SseFrameStream::new(response),
            last_seq: None,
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
        let response = req.body(data).send().await.map_err(Error::from_reqwest)?;
        let status = response.status();
        if status != reqwest::StatusCode::OK && status != reqwest::StatusCode::CREATED {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        response
            .json::<ArtifactMeta>()
            .await
            .map_err(Error::from_reqwest)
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
            .await
            .map_err(Error::from_reqwest)?;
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
        while let Some(chunk) = response.chunk().await.map_err(Error::from_reqwest)? {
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

        let response = request.send().await.map_err(Error::from_reqwest)?;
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
        let bytes = response
            .bytes()
            .await
            .map_err(Error::from_reqwest)?
            .to_vec();
        Ok((content_type, bytes))
    }

    async fn rpc<T, R>(&self, method: &'static str, params: &T) -> Result<R>
    where
        T: serde::Serialize + ?Sized,
        R: serde::de::DeserializeOwned,
    {
        rpc::call(&self.http, &self.base_url, method, params, self.rpc_timeout).await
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

        let mut body = serde_json::Map::new();
        body.insert("job_id".to_owned(), serde_json::json!(request.job_id));
        body.insert(
            "from_offset".to_owned(),
            serde_json::json!(request.from_offset),
        );
        if let Some(fmt) = format {
            body.insert(
                "format".to_owned(),
                serde_json::Value::String(fmt.to_owned()),
            );
        }

        let mut builder = self
            .http
            .post(url)
            .bearer_auth(&request.cap_token)
            .header("x-axp-session-id", request.session_id.as_str())
            .json(&serde_json::Value::Object(body));
        if let Some(last_event_id) = options.last_event_id {
            builder = builder.header("Last-Event-ID", last_event_id.to_string());
        }

        let response = builder.send().await.map_err(Error::from_reqwest)?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.bytes().await.map_err(Error::from_reqwest)?;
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

fn is_pre_v1_unsupported_protocol_error(err: &Error) -> bool {
    let Error::Rpc {
        code: -32602, data, ..
    } = err
    else {
        return false;
    };
    let Some(details) = data.as_ref().and_then(|d| d.get("details")) else {
        return false;
    };
    let is_unsupported =
        details.get("reason").and_then(|r| r.as_str()) == Some("unsupported_protocol_version");
    let has_supported_versions = details
        .get("supported_versions")
        .and_then(|v| v.as_array())
        .is_some();
    is_unsupported && !has_supported_versions
}

fn prepare_v0_2_open_request(
    request: &SessionOpenRequest,
    translate_stable_profiles: bool,
) -> Result<SessionOpenRequest> {
    if let Some(caps) = &request.capabilities {
        validate_strict_capabilities_slice(caps, "/capabilities")?;
    }
    if let Some(required) = &request.required_profiles
        && required.iter().any(|p| p == axp_proto::PROFILE_CODE)
    {
        return Err(Error::UnsupportedByServer(
            "protocol 0.2.0 does not support required profile `axp.code`".to_owned(),
        ));
    }

    let mut prepared = request.clone();
    prepared.protocol_version = Some(axp_proto::PROTOCOL_VERSION_0_2.to_owned());

    if translate_stable_profiles && let Some(profiles) = &mut prepared.profiles {
        for (name, versions) in profiles.iter_mut() {
            if axp_proto::is_stable_profile(name)
                && axp_proto::matches_stable_profile_request(versions)
            {
                let mut translated = Vec::with_capacity(versions.len());
                for v in versions.iter() {
                    let mapped = if is_single_stable_profile_version(v) {
                        "0.2".to_owned()
                    } else {
                        v.clone()
                    };
                    if !translated.contains(&mapped) {
                        translated.push(mapped);
                    }
                }
                *versions = translated;
            }
        }
    }

    Ok(prepared)
}

fn is_single_stable_profile_version(version: &str) -> bool {
    let Some(minor_str) = version.strip_prefix("1.") else {
        return false;
    };
    if minor_str.is_empty() || !minor_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(minor_str.len() > 1 && minor_str.starts_with('0'))
}

fn validate_strict_capabilities_slice(caps: &[Capability], base_path: &str) -> Result<()> {
    for (idx, cap) in caps.iter().enumerate() {
        let field_path = format!("{base_path}/{idx}");
        validate_strict_grant(cap.as_str(), &field_path)?;
    }
    Ok(())
}

fn validate_strict_grant(s: &str, field_path: &str) -> Result<()> {
    let invalid = |reason: &str| {
        Error::UnsupportedByServer(format!(
            "invalid capability grant `{s}` at `{field_path}`: {reason}"
        ))
    };

    if s.is_empty() {
        return Err(invalid("empty capability string"));
    }
    if s.chars().any(char::is_whitespace) {
        return Err(invalid("capability grant must not contain whitespace"));
    }

    const PARAM_VERBS: &[&str] = &[
        "fs.read",
        "fs.write",
        "net.connect",
        "artifact.read",
        "channel.open",
        "channel.control",
        "channel.observe",
        "channel.takeover",
        "environment.create",
        "environment.observe",
        "environment.bind",
        "environment.remove",
    ];
    for verb in PARAM_VERBS {
        if s == *verb {
            return Err(invalid(&format!(
                "`{verb}` requires parenthesized argument"
            )));
        }
        if let Some(after_verb) = s.strip_prefix(verb)
            && after_verb.starts_with('(')
        {
            let Some(inner) = after_verb
                .strip_prefix('(')
                .and_then(|rest| rest.strip_suffix(')'))
            else {
                return Err(invalid(&format!("expected closing `)` for {verb}(...)")));
            };
            return match *verb {
                "fs.read" | "fs.write" => validate_strict_fs_path(inner, s, field_path),
                "net.connect" => validate_strict_net_connect(inner, s, field_path),
                "artifact.read" => {
                    if inner == "*" {
                        Ok(())
                    } else {
                        let hex = inner.strip_prefix("sha256:").unwrap_or(inner);
                        if hex.len() == 64
                            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        {
                            Ok(())
                        } else {
                            Err(invalid(
                                "artifact.read(...) requires `*` or a 64-character lowercase SHA-256 hex digest",
                            ))
                        }
                    }
                }
                "channel.open" => {
                    if inner.is_empty() || inner.contains(',') {
                        Err(invalid(
                            "channel.open(...) requires exactly one non-empty kind",
                        ))
                    } else {
                        Ok(())
                    }
                }
                "channel.control" | "channel.observe" | "channel.takeover" => {
                    let mut parts = inner.split(',');
                    let kind = parts.next().unwrap_or("");
                    if kind.is_empty() {
                        return Err(invalid(&format!("{verb}(...) requires a non-empty kind")));
                    }
                    if let Some(id) = parts.next()
                        && (id.is_empty() || parts.next().is_some())
                    {
                        return Err(invalid(&format!(
                            "{verb}(...) accepts 1 or 2 non-empty arguments"
                        )));
                    }
                    Ok(())
                }
                "environment.create"
                | "environment.observe"
                | "environment.bind"
                | "environment.remove" => {
                    if is_valid_environment_token(inner) {
                        Ok(())
                    } else {
                        Err(invalid(&format!("invalid environment token `{inner}`")))
                    }
                }
                _ => unreachable!(),
            };
        }
    }

    for verb in ["proc.spawn", "pty.open"] {
        if s == verb {
            return Ok(());
        }
        if s.starts_with(verb) && s.as_bytes().get(verb.len()) == Some(&b'(') {
            return Err(invalid(&format!("`{verb}` does not take arguments")));
        }
    }

    if let Some(name) = s.strip_prefix("tool:") {
        if name.is_empty() {
            return Err(invalid("tool name must not be empty after `tool:`"));
        }
        return Ok(());
    }

    Err(Error::UnsupportedByServer(format!(
        "unknown capability grant `{s}` at `{field_path}` (use `tool:<name>` for tool grants)"
    )))
}

fn is_valid_environment_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    })
}

fn validate_strict_fs_path(inner: &str, original: &str, field_path: &str) -> Result<()> {
    let invalid = |reason: &str| {
        Error::UnsupportedByServer(format!(
            "invalid capability grant `{original}` at `{field_path}`: {reason}"
        ))
    };

    if inner == "$workspace" {
        return Ok(());
    }
    if let Some(rel) = inner.strip_prefix("$workspace/") {
        if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') {
            return Err(invalid("invalid `$workspace/<path>` relative path"));
        }
        if rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(invalid(
                "workspace-relative path must not contain empty, `.`, or `..` segments",
            ));
        }
        return Ok(());
    }

    let b = inner.as_bytes();
    let is_abs = inner.starts_with(['/', '\\'])
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
    if !is_abs {
        return Err(invalid("path must be absolute or `$workspace[/<path>]`"));
    }
    if inner.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(invalid("path must not contain `..` components"));
    }
    Ok(())
}

fn validate_strict_net_connect(inner: &str, original: &str, field_path: &str) -> Result<()> {
    let invalid = |reason: &str| {
        Error::UnsupportedByServer(format!(
            "invalid capability grant `{original}` at `{field_path}`: {reason}"
        ))
    };

    if inner.is_empty() {
        return Err(invalid("target must not be empty"));
    }
    if inner.contains("://") || inner.contains('/') || inner.contains('@') {
        return Err(invalid(
            "target must be a host/IP (with optional `:port`), not a URL",
        ));
    }

    let parse_port = |port_str: &str| -> Result<()> {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("port must be an integer in 1..=65535"));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| invalid("port must be in range 1..=65535"))?;
        if port == 0 {
            return Err(invalid("port 0 is not allowed"));
        }
        Ok(())
    };

    if inner.starts_with('[') {
        let Some(close_idx) = inner.find(']') else {
            return Err(invalid("unclosed `[` in IPv6 literal"));
        };
        let addr_str = &inner[1..close_idx];
        let rest = &inner[close_idx + 1..];
        if addr_str.contains('%') || addr_str.parse::<Ipv6Addr>().is_err() {
            return Err(invalid("invalid IPv6 literal"));
        }
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(invalid("unexpected characters after `]`"));
            };
            parse_port(port_str)?;
        }
        return Ok(());
    }

    if inner.contains('[') || inner.contains(']') {
        return Err(invalid("invalid bracket placement in net.connect target"));
    }

    let host_part = inner.strip_prefix('=').unwrap_or(inner);
    let host_only = if let Some((h, p)) = host_part.split_once(':') {
        if p.contains(':') {
            return Err(invalid("invalid `:port` syntax"));
        }
        parse_port(p)?;
        h
    } else {
        host_part
    };

    if host_only.is_empty()
        || host_only.starts_with('.')
        || host_only.ends_with('.')
        || host_only.contains("..")
    {
        return Err(invalid("invalid host name"));
    }
    if host_only.parse::<IpAddr>().is_ok() {
        if host_only.parse::<Ipv4Addr>().is_err() {
            return Err(invalid("IPv6 addresses must be bracketed"));
        }
        return Ok(());
    }

    Ok(())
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
    fn new_and_builder_reject_query_fragment_and_credentials() {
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
            let err_builder = ClientBuilder::new(bad).expect_err("ClientBuilder::new must reject");
            assert!(
                matches!(err_builder, Error::InvalidBaseUrl(_)),
                "unexpected error for {bad}: {err_builder:?}"
            );
        }

        let custom = Client::builder("http://example.test/api")
            .expect("builder")
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(20))
            .tcp_nodelay(false)
            .user_agent("axp-test/1.0")
            .build()
            .expect("valid base url");
        assert_eq!(custom.base_url.as_str(), "http://example.test/api/");
        assert_eq!(custom.rpc_timeout, Some(std::time::Duration::from_secs(20)));
    }

    #[test]
    fn discovery_and_manifest_version_selection_follow_rfc_0010() {
        use axp_proto::{DiscoveryEndpoints, LocalEndpointManifest};

        let doc_both = DiscoveryDocument::new(
            "axp",
            "1.0.0",
            "AXP",
            "summary",
            "https://example.test/spec",
            "https://example.test/docs",
            DiscoveryEndpoints::new("/", "/job/attach", "/state/subscribe", "/artifacts"),
            vec![],
        )
        .with_supported_versions(vec!["0.2.0".to_owned(), "1.0.0".to_owned()]);
        assert_eq!(
            select_protocol_version_from_discovery(&doc_both).as_deref(),
            Some("1.0.0")
        );

        let doc_newer_minor = doc_both
            .clone()
            .with_supported_versions(vec!["1.0.0".to_owned(), "1.2.0".to_owned()]);
        assert_eq!(
            select_protocol_version_from_discovery(&doc_newer_minor).as_deref(),
            Some("1.0.0")
        );

        let doc_no_overlap = doc_both
            .clone()
            .with_supported_versions(vec!["1.1.0".to_owned(), "1.2.0".to_owned()]);
        assert_eq!(
            select_protocol_version_from_discovery(&doc_no_overlap),
            None
        );

        let doc_legacy_0_2 = DiscoveryDocument::new(
            "axp",
            "0.2.0",
            "AXP",
            "summary",
            "https://example.test/spec",
            "https://example.test/docs",
            DiscoveryEndpoints::new("/", "/job/attach", "/state/subscribe", "/artifacts"),
            vec![],
        );
        assert_eq!(
            select_protocol_version_from_discovery(&doc_legacy_0_2).as_deref(),
            Some("0.2.0")
        );

        let doc_legacy_0_1 = DiscoveryDocument::new(
            "axp",
            "0.1.0",
            "AXP",
            "summary",
            "https://example.test/spec",
            "https://example.test/docs",
            DiscoveryEndpoints::new("/", "/job/attach", "/state/subscribe", "/artifacts"),
            vec![],
        );
        assert_eq!(
            select_protocol_version_from_discovery(&doc_legacy_0_1),
            None
        );

        let doc_faulty_no_supported = DiscoveryDocument::new(
            "axp",
            "1.0.0",
            "AXP",
            "summary",
            "https://example.test/spec",
            "https://example.test/docs",
            DiscoveryEndpoints::new("/", "/job/attach", "/state/subscribe", "/artifacts"),
            vec![],
        );
        assert_eq!(
            select_protocol_version_from_discovery(&doc_faulty_no_supported),
            None
        );

        let manifest_v1 =
            LocalEndpointManifest::new("axp", "1.0.0", "acme", 123, 1, "http://127.0.0.1:8080/")
                .with_supported_versions(vec!["0.2.0".to_owned(), "1.0.0".to_owned()]);
        assert_eq!(
            crate::select_protocol_version_from_manifest(&manifest_v1).as_deref(),
            Some("1.0.0")
        );

        let manifest_legacy =
            LocalEndpointManifest::new("axp", "0.2.0", "acme", 123, 1, "http://127.0.0.1:8080/");
        assert_eq!(
            crate::select_protocol_version_from_manifest(&manifest_legacy).as_deref(),
            Some("0.2.0")
        );

        let manifest_faulty =
            LocalEndpointManifest::new("axp", "1.0.0", "acme", 123, 1, "http://127.0.0.1:8080/");
        assert_eq!(
            crate::select_protocol_version_from_manifest(&manifest_faulty),
            None
        );
    }

    async fn read_one_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await.expect("read headers");
            assert!(n > 0, "unexpected EOF");
            buf.extend_from_slice(&chunk[..n]);
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "unexpected EOF");
            buf.extend_from_slice(&chunk[..n]);
        }
        (headers, buf[header_end..header_end + content_len].to_vec())
    }

    async fn write_http_json(stream: &mut tokio::net::TcpStream, status: &str, body: &[u8]) {
        use tokio::io::AsyncWriteExt;

        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.expect("header");
        stream.write_all(body).await.expect("body");
        stream.flush().await.expect("flush");
    }

    #[tokio::test]
    async fn attached_job_events_skips_unknown_frames_and_preserves_seq() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (_headers, body) = read_one_http_request(&mut stream).await;
            let body_val: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert!(
                body_val.get("format").is_none(),
                "1.x job/attach must omit format key, got {body_val}"
            );

            let sse = concat!(
                "id:1\ndata:{\"kind\":\"future_telemetry\",\"job_id\":\"j_1\",\"seq\":1,\"ts_millis\":10,\"extra\":123}\n\n",
                "id:2\ndata:{\"kind\":\"progress\",\"job_id\":\"j_1\",\"seq\":2,\"ts_millis\":20,\"percent\":50.0,\"message\":\"ok\"}\n\n",
                "id:3\ndata:{\"kind\":\"future_trailing\",\"job_id\":\"j_1\",\"seq\":3,\"ts_millis\":30}\n\n",
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");
        });

        let client = Client::new(format!("http://{addr}")).expect("client");
        let sid = SessionId("s_v1".to_owned());
        client.register_session_version(&sid, "1.0.0");

        let err = client
            .attach_job(&JobAttachRequest::new(
                sid.clone(),
                "ct_1",
                axp_proto::JobId("j_1".to_owned()),
            ))
            .await
            .expect_err("attach_job must fail on 1.x");
        assert!(matches!(err, Error::UnsupportedByServer(_)));

        let err_stream = client
            .attach_job_stream(&JobAttachRequest::new(
                sid.clone(),
                "ct_1",
                axp_proto::JobId("j_1".to_owned()),
            ))
            .await
            .expect_err("attach_job_stream must fail on 1.x");
        assert!(matches!(err_stream, Error::UnsupportedByServer(_)));

        let mut events = client
            .attach_job_events_stream(&JobAttachRequest::new(
                sid,
                "ct_1",
                axp_proto::JobId("j_1".to_owned()),
            ))
            .await
            .expect("attach_job_events_stream");

        let first = events
            .next_event()
            .await
            .expect("next_event")
            .expect("frame");
        assert!(matches!(first, JobEventFrame::Progress { seq: 2, .. }));
        assert_eq!(events.last_seq(), Some(2));

        assert!(events.next_event().await.expect("eof").is_none());
        assert_eq!(events.last_seq(), Some(3));

        server.await.expect("server");
    }

    #[tokio::test]
    async fn attach_job_events_sends_structured_format_only_on_v0_2() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (_headers, body) = read_one_http_request(&mut stream).await;
            let body_val: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(
                body_val.get("format").and_then(|v| v.as_str()),
                Some("structured")
            );
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");
        });

        let client = Client::new(format!("http://{addr}")).expect("client");
        let sid = SessionId("s_v02".to_owned());
        client.register_session_version(&sid, "0.2.0");
        let mut events = client
            .attach_job_events_stream(&JobAttachRequest::new(
                sid,
                "ct_1",
                axp_proto::JobId("j_1".to_owned()),
            ))
            .await
            .expect("attach");
        assert!(events.next_event().await.expect("eof").is_none());
        server.await.expect("server");
    }

    #[tokio::test]
    async fn open_session_falls_back_to_v0_2_once_and_enforces_strict_checks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let mut seen_versions = Vec::new();
            for i in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let (_headers, body) = read_one_http_request(&mut stream).await;
                let rpc: serde_json::Value = serde_json::from_slice(&body).expect("json");
                let params = &rpc["params"];
                let ver = params["protocol_version"].as_str().unwrap_or("").to_owned();
                seen_versions.push(ver.clone());
                if i == 0 {
                    assert_eq!(ver, "1.0.0");
                    let err_body = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32602,
                            "message": "unsupported protocol_version",
                            "data": {
                                "kind": "invalid_params",
                                "retryable": false,
                                "details": { "reason": "unsupported_protocol_version" }
                            }
                        }
                    });
                    write_http_json(&mut stream, "200 OK", err_body.to_string().as_bytes()).await;
                } else {
                    assert_eq!(ver, "0.2.0");
                    assert_eq!(
                        params["profiles"][axp_proto::PROFILE_CORE],
                        serde_json::json!(["0.2"])
                    );
                    assert_eq!(
                        params["resources"],
                        serde_json::json!([{ "kind": "workspace", "id": "/tmp/ws" }])
                    );
                    let ok_body = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "session_id": "s_fb",
                            "granted_tier": "dev-none",
                            "cap_token": "ct_fb",
                            "protocol_version": "0.2.0",
                            "profiles": {
                                "axp.core": { "version": "0.2" }
                            }
                        }
                    });
                    write_http_json(&mut stream, "200 OK", ok_body.to_string().as_bytes()).await;
                }
            }
            seen_versions
        });

        let client = Client::new(format!("http://{addr}")).expect("client");
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(axp_proto::PROFILE_CORE.to_owned(), vec!["1.0".to_owned()]);
        let req = SessionOpenRequest::default()
            .with_workspace_resource("/tmp/ws")
            .with_capabilities(vec![Capability("tool:read_file".to_owned())])
            .with_profiles(profiles)
            .with_required_profiles(vec![axp_proto::PROFILE_CORE.to_owned()]);

        let resp = client.open_session(&req).await.expect("fallback succeeds");
        assert_eq!(resp.protocol_version.as_deref(), Some("0.2.0"));
        assert_eq!(
            client.session_version(&resp.session_id).as_deref(),
            Some("0.2.0")
        );
        let seen = server.await.expect("server");
        assert_eq!(seen, vec!["1.0.0", "0.2.0"]);
    }

    #[tokio::test]
    async fn open_session_v0_2_fallback_rejects_bare_tool_name_and_missing_required_profile() {
        // 1. Direct 0.2.0 request rejects bare tool name without making any HTTP call.
        let unused_client = Client::new("http://127.0.0.1:1").expect("client");
        let bad_direct =
            SessionOpenRequest::v0_2().with_capabilities(vec![Capability("read_file".to_owned())]);
        let err = unused_client
            .open_session(&bad_direct)
            .await
            .expect_err("bare tool word must be rejected client-side on 0.2.0");
        assert!(matches!(err, Error::UnsupportedByServer(_)));

        // 2. Pre-1.0 fallback rejects bare tool name before retrying with 0.2.0.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (_headers, body) = read_one_http_request(&mut stream).await;
            let rpc: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(rpc["params"]["protocol_version"], "1.0.0");
            let err_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32602,
                    "message": "unsupported protocol_version",
                    "data": {
                        "kind": "invalid_params",
                        "retryable": false,
                        "details": { "reason": "unsupported_protocol_version" }
                    }
                }
            });
            write_http_json(&mut stream, "200 OK", err_body.to_string().as_bytes()).await;
        });

        let client = Client::new(format!("http://{addr}")).expect("client");
        let err_fb = client
            .open_session(
                &SessionOpenRequest::default()
                    .with_capabilities(vec![Capability("read_file".to_owned())]),
            )
            .await
            .expect_err("bare tool word must prevent 0.2.0 retry");
        assert!(matches!(err_fb, Error::UnsupportedByServer(_)));
        server.await.expect("only 1 request expected");

        // 3. Missing non-optional required_profile in response fails with UnsupportedByServer.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr2 = listener2.local_addr().expect("addr");
        let server2 = tokio::spawn(async move {
            let (mut stream, _) = listener2.accept().await.expect("accept");
            let _ = read_one_http_request(&mut stream).await;
            let ok_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "session_id": "s_missing_prof",
                    "granted_tier": "dev-none",
                    "cap_token": "ct_1",
                    "protocol_version": "1.0.0",
                    "profiles": {
                        "axp.core": { "version": "1.0" }
                    }
                }
            });
            write_http_json(&mut stream, "200 OK", ok_body.to_string().as_bytes()).await;
        });

        let client2 = Client::new(format!("http://{addr2}")).expect("client");
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(axp_proto::PROFILE_STATE.to_owned(), vec!["1.0".to_owned()]);
        let err_prof = client2
            .open_session(
                &SessionOpenRequest::v1_0()
                    .with_profiles(profiles)
                    .with_required_profiles(vec![axp_proto::PROFILE_STATE.to_owned()]),
            )
            .await
            .expect_err("missing required profile must fail");
        assert!(matches!(err_prof, Error::UnsupportedByServer(_)));
        server2.await.expect("server2");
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
