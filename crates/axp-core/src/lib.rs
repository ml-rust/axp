//! `axp-core` — AXP runtime core.
//!
//! This crate provides the runtime machinery that drives agent execution.
//! It depends on `axp-proto` for protocol types and provides:
//!
//! - [`Artifact`] / [`ArtifactMeta`] / [`ArtifactStore`] — bounded content-addressed artifact store.
//! - [`AxpRuntime`] — embeddable runtime owning session, job, provider, and artifact state.
//! - [`Workspace`] — canonical, absolute workspace root.
//! - [`CapToken`] — unforgeable sparse-capability session credential.
//! - [`RuntimeCapability`] / [`CapabilitySet`] — structured, attenuable capability grants.
//! - [`Session`] / [`SessionStore`] — runtime session lifecycle and in-memory store.
//! - [`Provider`] / [`NativeProvider`] — runtime capability provider trait and in-memory impl.
//! - [`McpToolProvider`] — static MCP tool adapter for the provider layer.
//! - [`McpStdioClientProvider`] — live MCP stdio client adapter for the provider layer.
//! - [`ProviderRegistry`] — aggregates providers and serves the unified discovery catalog.
//! - [`builtin_registry`] — constructs the default registry pre-populated with built-in providers.
//! - [`Job`] / [`JobStore`] — runtime job model, log buffering, and in-memory job store.
//! - [`AppendLogEvent`] / [`JobReplayLog`] / [`FileJobReplayLog`] / [`LogBuffer`] / [`LogEvent`] /
//!   [`LogStream`] / [`Seq`] — append/replay log types for job output.
//!
//! # Security note
//!
//! Capability attenuation is a security-sensitive operation: a child grant can
//! only narrow (never broaden) authority, and verbs are strictly orthogonal.
//! See the `capability` module for the full contract.

mod artifact;
mod auth;
mod builtins;
mod capability;
pub mod channel;
pub mod durable;
pub mod egress;
pub mod environment;
mod error;
mod job;
pub mod keeper;
mod mcp;
mod mcp_client;
mod provider;
mod registry;
mod runtime;
mod schema;
mod session;
mod session_audit;
mod state_store;
mod windows_host;
mod workspace;

pub use artifact::{
    Artifact, ArtifactBackend, ArtifactMeta, ArtifactStore, DEFAULT_ARTIFACT_MAX_BYTES,
    DiskArtifactBackend, InMemoryArtifactBackend, is_valid_artifact_id, sha256_hex,
};
pub use auth::{CapToken, TokenDigest};
pub use axp_sandbox::ResourceLimits;
#[cfg(target_os = "windows")]
pub use axp_sandbox::windows::journal::ensure_protected_owner_system_dacl;
#[cfg(target_os = "windows")]
pub use axp_sandbox::windows::profile::{delete_tree_safe, set_helper_exe_for_tests};
pub use axp_sandbox::{WindowsAppContainerMode, WindowsProbeMode, windows_probe_mode};
pub use builtins::builtin_registry;
pub use capability::{
    BoundEnvironmentContext, CapabilitySet, EgressAvailability, NetConnectHost, NetConnectTarget,
    RuntimeCapability, check_grants_against_state_dir, evaluate_grants,
    evaluate_grants_with_context, evaluate_grants_with_egress, expand_channel_capabilities,
    host_can_run_tier, is_valid_environment_token, path_overlaps_reserved, wire_capability_for,
};
pub use channel::{
    AttachmentCommand, CHANNEL_STATE_URI_PREFIX, Channel, ChannelAttachment, ChannelCloseHook,
    ChannelDetachReason, ChannelLimitsPolicy, ChannelOpenHook, ChannelRegistry, ChannelRingBuffer,
    ChannelUpWriter, DEFAULT_CLOSE_GRACE_MS, DEFAULT_CONTROLLER_STALL_MS,
    DEFAULT_LEASE_REQUEST_TIMEOUT_MS, DEFAULT_MAX_BUFFERED_BYTES_PER_SESSION,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_FRAMES_PER_SEC, DEFAULT_MAX_LEASE_DEPTH,
    DEFAULT_MAX_LEASE_REQUESTS, DEFAULT_MAX_LEASE_TTL_MS, DEFAULT_MAX_OBSERVERS,
    DEFAULT_MAX_OPEN_CHANNELS_PER_SESSION, DEFAULT_MAX_TAKEOVERS_PER_MINUTE, DEFAULT_MAX_UP_FRAMES,
    DEFAULT_PING_INTERVAL_MS, DEFAULT_REPLAY_BYTES, DEFAULT_TERM, DEFAULT_TERMINAL_COLS,
    DEFAULT_TERMINAL_ROWS, DEFAULT_WINDOW_BYTES, DEFAULT_WS_BINDING_PATH, DownChunkHook, DownEvent,
    DownFrame, HelloSnapshot, TerminalControl, TerminalResizeHook, TerminalScreenStore,
    UpApplyOutcome, UpEnqueueOutcome, UpFrameError, is_session_reachable, lease_uri,
    parse_channel_state_uri, parse_lease_uri, screen_uri,
};
pub use egress::{
    ClientHelloOutcome, DEFAULT_EGRESS_CONNECT_RATE_PER_SECOND, DEFAULT_EGRESS_CONNECT_TIMEOUT_MS,
    DEFAULT_EGRESS_IDLE_TIMEOUT_MS, DEFAULT_EGRESS_REQUEST_TIMEOUT_MS,
    DEFAULT_EGRESS_RESOLVE_TIMEOUT_MS,
    DEFAULT_MAX_EGRESS_AUDIT_EVENTS as EGRESS_DEFAULT_MAX_AUDIT_EVENTS,
    DEFAULT_MAX_EGRESS_CONNECTIONS, DEFAULT_MAX_EGRESS_CONNECTIONS_PER_SESSION,
    DEFAULT_MAX_EGRESS_CONNECTIONS_TOTAL, DEFAULT_MAX_EGRESS_HANDSHAKES,
    DEFAULT_MAX_EGRESS_LOOKUPS, DEFAULT_MAX_EGRESS_LOOKUPS_TOTAL, DnsResolver, EgressOwner,
    EgressPolicy, EgressProxyHandle, EgressRuntimeState, EnvironmentTreeGuard, FdBudgetGuard,
    HttpMethod, HttpParseError, MAX_HTTP_HEAD_BYTES, MAX_TLS_CLIENT_HELLO_BYTES, NormalizedHost,
    ParsedHttpRequest, ProxyAuthMode, RegisteredTree, SessionConnectionGuard, SingleTreeAuth,
    Socks5Auth, Socks5Greeting, Socks5ParseError, Socks5Request, Socks5Target, SystemDnsResolver,
    TokenBucket, TotalConnectionGuard, TreeLimits, detect_soft_nofile,
    effective_max_connections_total, generate_proxy_password, inspect_tls_client_hello,
    is_public_ip, normalize_request_host, parse_http_head, parse_socks5_auth,
    parse_socks5_greeting, parse_socks5_request, proxy_env_vars, socks5_reply, verify_basic_auth,
    verify_socks5_auth,
};
pub use environment::{
    BoundEnvironmentInfo, BoxFuture, ENVIRONMENT_STATE_URI_PREFIX, EnvironmentChannelsHook,
    EnvironmentConfigFile, EnvironmentExec, EnvironmentHandle, EnvironmentHostLogHook,
    EnvironmentJobStopMode, EnvironmentJobsHook, EnvironmentLoss, EnvironmentPolicy,
    EnvironmentProcess, EnvironmentProvider, EnvironmentRecord, EnvironmentRegistry,
    EnvironmentSpec, EnvironmentStateProvider, EnvironmentTemplate, EnvironmentTemplateConfig,
    ExitStatus, HostEnvironmentConfig, ImagePullPolicy, InstanceValidation, PinnedShares,
    ProbeReport, ProcessOutput, ProcessSignal, ResolvedEnvGrant, RootfsMode, ShareSpec,
    ShareVerification, TerminalSize, check_grants_cover_environment,
    check_reserved_path_by_identity, compute_config_hash, environment_uri, parse_environment_uri,
    resolve_and_pin_shares, resolve_and_pin_shares_with_policy, resolve_environment_cwd,
    validate_create_grants, validate_environment_share_path,
};
pub use error::{EnvironmentFailureCause, Error, Result};
pub use job::{
    AppendLogEvent, DEFAULT_APPROVAL_TIMEOUT, DEFAULT_IN_PROCESS_CONCURRENCY, DEFAULT_JOB_TIMEOUT,
    DEFAULT_LOG_BYTE_CAP, DEFAULT_MAX_RETAINED_JOBS_PER_SESSION, FileJobReplayLog, Job, JobEngine,
    JobEventStream, JobLogStream, JobReplayLog, JobStatus, JobStore, LogBuffer, LogEvent,
    LogStream, MAX_CAPABILITY_NAME_BYTES, MAX_WIRE_CAPABILITY_BYTES, Seq, resolve_cwd,
};
pub use keeper::run_helper_if_requested;
pub use mcp::{McpBridgeCommand, McpToolDescriptor, McpToolProvider};
pub use mcp_client::McpStdioClientProvider;
pub use provider::{
    ApprovalResponse, CancellationToken, CapabilityArg, CapabilityDescriptor, CapabilityListing,
    ExecutionSpec, ExecutionTrust, InProcessFuture, InProcessOutput, InProcessProvider,
    InProcessProviderBuilder, InvocationContext, JobEmitter, NativeProvider, Provider,
    ResolvedCommand,
};
pub use registry::ProviderRegistry;
pub use runtime::{
    AxpRuntime, DEFAULT_MAX_IDEMPOTENCY_KEYS_PER_SESSION, DelegatedSession,
    MAX_IDEMPOTENCY_KEY_BYTES, MAX_STATE_READ_BATCH_URIS, RestorePolicy, RestoredState,
};
pub use schema::{SchemaValidationError, check_schema, validate_schema};
pub use session::{
    AuditEvent, AuditEventKind, DEFAULT_MAX_AUDIT_EVENTS, DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
    DEFAULT_MAX_SESSIONS, Session, SessionOptions, SessionStore, empty_session_extensions,
    stable_session_profiles,
};
pub use session_audit::{DEFAULT_MAX_AUDIT_BYTES, MAX_AUDIT_FIELD_BYTES};
pub use state_store::{
    DEFAULT_STATE_EVENT_CAPACITY, HostStateStore, StateEventStream, StateProvider, StateUriFilter,
};
pub use windows_host::{
    WindowsHostConfig, configure_windows_host, set_windows_reserved_extra_dirs,
    update_windows_host_config, windows_host_config,
};
pub use workspace::Workspace;
