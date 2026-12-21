//! `axp.index` and `axp.describe` request and response types.
use serde::{Deserialize, Serialize};

use crate::SessionId;

/// Minimum allowed length (in UTF-8 bytes) for a capability description.
pub const MIN_CAPABILITY_DESC_LEN: usize = 10;

/// Maximum allowed length (in UTF-8 bytes) for a capability description.
pub const MAX_CAPABILITY_DESC_LEN: usize = 120;

/// One entry in the cheap breadth catalog returned by `axp.index`: name + one-line description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct IndexEntry {
    /// The capability name.
    pub name: String,
    /// A one-line human-readable description.
    pub desc: String,
}

impl IndexEntry {
    #[must_use]
    pub fn new(name: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            desc: desc.into(),
        }
    }
}

/// Safety and behavioral annotations for a capability returned by `axp.describe`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct CapabilityAnnotations {
    /// Whether the capability only reads state without mutating it.
    #[serde(default)]
    pub read_only: bool,
    /// Whether the capability can destructively modify or delete state.
    #[serde(default)]
    pub destructive: bool,
    /// Whether repeated invocations with the same parameters produce the same effect.
    #[serde(default)]
    pub idempotent: bool,
    /// Whether invoking the capability requires explicit approval.
    #[serde(default)]
    pub requires_approval: bool,
}

impl CapabilityAnnotations {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    #[must_use]
    pub fn with_destructive(mut self, destructive: bool) -> Self {
        self.destructive = destructive;
        self
    }

    #[must_use]
    pub fn with_idempotent(mut self, idempotent: bool) -> Self {
        self.idempotent = idempotent;
        self
    }

    #[must_use]
    pub fn with_requires_approval(mut self, requires_approval: bool) -> Self {
        self.requires_approval = requires_approval;
        self
    }
}

/// Full on-demand detail for one capability, returned by `axp.describe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CapabilityDetail {
    /// TypeScript-style signature string, e.g. `git_diff(): string`.
    pub signature: String,
    /// JSON Schema (2020-12) for the capability's parameters, carried verbatim.
    pub schema: serde_json::Value,
    /// Optional JSON Schema (2020-12) describing the capability's result payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<serde_json::Value>,
    /// Optional behavioral and safety annotations for the capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<CapabilityAnnotations>,
}

impl CapabilityDetail {
    #[must_use]
    pub fn new(signature: impl Into<String>, schema: serde_json::Value) -> Self {
        Self {
            signature: signature.into(),
            schema,
            output_schema: None,
            annotations: None,
        }
    }

    #[must_use]
    pub fn with_output_schema(mut self, output_schema: serde_json::Value) -> Self {
        self.output_schema = Some(output_schema);
        self
    }

    #[must_use]
    pub fn with_annotations(mut self, annotations: CapabilityAnnotations) -> Self {
        self.annotations = Some(annotations);
        self
    }
}

/// `axp.index` request — session-scoped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct IndexRequest {
    /// The session to query capabilities for.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// Optional provider namespace filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Optional case-insensitive substring filter applied to capability name and description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Optional maximum number of entries to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Optional opaque pagination cursor from a previous `axp.index` response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl IndexRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            namespace: None,
            query: None,
            limit: None,
            cursor: None,
        }
    }

    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    #[must_use]
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }
}

impl std::fmt::Debug for IndexRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("namespace", &self.namespace)
            .field("query", &self.query)
            .field("limit", &self.limit)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// `axp.index` response — the catalog as name+description pairs, optionally paginated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct IndexResponse {
    /// Available capabilities in the session's catalog.
    pub entries: Vec<IndexEntry>,
    /// Opaque cursor for fetching the next page when more entries remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

impl IndexResponse {
    #[must_use]
    pub fn new(entries: Vec<IndexEntry>) -> Self {
        Self {
            entries,
            next_cursor: None,
        }
    }

    #[must_use]
    pub fn with_next_cursor(mut self, next_cursor: impl Into<String>) -> Self {
        self.next_cursor = Some(next_cursor.into());
        self
    }
}

/// `axp.describe` request — fetch full detail for one capability within a session's catalog.
/// `session_id` is REQUIRED: describe resolves a name within the same session-scoped catalog
/// that `index` returns.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct DescribeRequest {
    /// The session whose catalog to query.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The name of the capability to describe.
    pub name: String,
}

impl DescribeRequest {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        cap_token: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            name: name.into(),
        }
    }
}

impl std::fmt::Debug for DescribeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DescribeRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("name", &self.name)
            .finish()
    }
}

/// `axp.describe` response is the capability detail itself (flat `{signature, schema}` on the wire).
pub type DescribeResponse = CapabilityDetail;

/// `axp.describe_batch` request — fetch full detail for multiple capabilities within a session's catalog.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct DescribeBatchRequest {
    /// The session whose catalog to query.
    pub session_id: SessionId,
    /// Opaque capability token proving authority over the session (from session.open).
    pub cap_token: String,
    /// The names of the capabilities to describe.
    pub names: Vec<String>,
}

impl DescribeBatchRequest {
    #[must_use]
    pub fn new(session_id: SessionId, cap_token: impl Into<String>, names: Vec<String>) -> Self {
        Self {
            session_id,
            cap_token: cap_token.into(),
            names,
        }
    }
}

impl std::fmt::Debug for DescribeBatchRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DescribeBatchRequest")
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("names", &self.names)
            .finish()
    }
}

/// `axp.describe_batch` response — capability details keyed by exposed capability name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DescribeBatchResponse {
    /// Full capability details keyed by capability name.
    pub capabilities: std::collections::BTreeMap<String, CapabilityDetail>,
}

impl DescribeBatchResponse {
    #[must_use]
    pub fn new(capabilities: std::collections::BTreeMap<String, CapabilityDetail>) -> Self {
        Self { capabilities }
    }
}

/// Origin-relative HTTP endpoint paths advertised by L0 endpoint discovery (`GET <base>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct DiscoveryEndpoints {
    /// JSON-RPC 2.0 `POST` endpoint path (e.g. `"/"` or `"/axp"`).
    pub rpc: String,
    /// Resumable SSE job-attach endpoint path (e.g. `"/job/attach"` or `"/axp/job/attach"`).
    pub attach: String,
    /// Content-addressed artifact upload `PUT` path (e.g. `"/artifacts"` or `"/axp/artifacts"`), omitted when `axp.artifact` is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<String>,
    /// Content-addressed artifact download `GET` template (e.g. `"/artifacts/{id}"`), omitted when `axp.artifact` is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    /// Resumable SSE host-state change stream path (e.g. `"/state/subscribe"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_subscribe: Option<String>,
    /// WebSocket channel attach path (e.g. `"/channel/attach"`), omitted when `axp.channel` is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_attach: Option<String>,
    /// Optional inbound MCP Streamable HTTP `POST` path; omitted when the MCP edge is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<String>,
}

impl DiscoveryEndpoints {
    #[must_use]
    pub fn new(
        rpc: impl Into<String>,
        attach: impl Into<String>,
        artifacts: impl Into<String>,
        artifact: impl Into<String>,
    ) -> Self {
        Self {
            rpc: rpc.into(),
            attach: attach.into(),
            artifacts: Some(artifacts.into()),
            artifact: Some(artifact.into()),
            state_subscribe: None,
            channel_attach: None,
            mcp: None,
        }
    }

    #[must_use]
    pub fn without_artifacts(rpc: impl Into<String>, attach: impl Into<String>) -> Self {
        Self {
            rpc: rpc.into(),
            attach: attach.into(),
            artifacts: None,
            artifact: None,
            state_subscribe: None,
            channel_attach: None,
            mcp: None,
        }
    }

    #[must_use]
    pub fn with_artifacts(
        mut self,
        artifacts: impl Into<String>,
        artifact: impl Into<String>,
    ) -> Self {
        self.artifacts = Some(artifacts.into());
        self.artifact = Some(artifact.into());
        self
    }

    #[must_use]
    pub fn with_state_subscribe(mut self, state_subscribe: impl Into<String>) -> Self {
        self.state_subscribe = Some(state_subscribe.into());
        self
    }

    #[must_use]
    pub fn with_channel_attach(mut self, channel_attach: impl Into<String>) -> Self {
        self.channel_attach = Some(channel_attach.into());
        self
    }

    #[must_use]
    pub fn with_mcp(mut self, mcp: impl Into<String>) -> Self {
        self.mcp = Some(mcp.into());
        self
    }
}

/// Unauthenticated Layer 0 (L0) endpoint discovery document served on `GET <base>`.
///
/// Exposes strictly basic AXP protocol metadata so humans and unfamiliar AI agents can
/// identify the protocol version, specification link, mounted paths, and bootstrap workflow
/// without leaking user capabilities, runtime features, sandbox policy, or host state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct DiscoveryDocument {
    /// Protocol identifier; always `"axp"`.
    pub protocol: String,
    /// AXP wire protocol version (matches [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: String,
    /// Supported AXP wire protocol versions in ascending order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_versions: Vec<String>,
    /// Public display title (defaults to `"AXP Runtime"`).
    pub title: String,
    /// Concise public summary of the endpoint.
    pub summary: String,
    /// Canonical AXP protocol specification / repository URL.
    pub spec_url: String,
    /// Canonical AXP Runtime API documentation URL.
    pub docs_url: String,
    /// Origin-relative paths mounted by this server.
    pub endpoints: DiscoveryEndpoints,
    /// Minimal ordered bootstrap instructions for unfamiliar AI agents.
    pub quickstart: Vec<String>,
}

impl DiscoveryDocument {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol: impl Into<String>,
        protocol_version: impl Into<String>,
        title: impl Into<String>,
        summary: impl Into<String>,
        spec_url: impl Into<String>,
        docs_url: impl Into<String>,
        endpoints: DiscoveryEndpoints,
        quickstart: Vec<String>,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            protocol_version: protocol_version.into(),
            supported_versions: Vec::new(),
            title: title.into(),
            summary: summary.into(),
            spec_url: spec_url.into(),
            docs_url: docs_url.into(),
            endpoints,
            quickstart,
        }
    }

    #[must_use]
    pub fn with_supported_versions(mut self, supported_versions: Vec<String>) -> Self {
        self.supported_versions = supported_versions;
        self
    }
}

/// Local run-directory endpoint discovery manifest written to
/// `<run_dir>/<app>/<pid>.json` (and `latest.json`) with `0600` permissions.
///
/// Allows local CLI tools and agents to discover ephemeral-port desktop or
/// background AXP runtimes (e.g. `127.0.0.1:0`) without hardcoding ports.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "rkyv", allow(unsafe_code))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[non_exhaustive]
pub struct LocalEndpointManifest {
    /// Protocol identifier; always `"axp"`.
    pub protocol: String,
    /// AXP wire protocol version (matches [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: String,
    /// Supported AXP wire protocol versions in ascending order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_versions: Vec<String>,
    /// Validated application identifier (ASCII `[A-Za-z0-9._-]`, 1..=64 bytes).
    pub app: String,
    /// OS process ID of the hosting runtime.
    pub pid: u32,
    /// Milliseconds since the Unix epoch when the endpoint started.
    pub started_at_millis: u64,
    /// Loopback HTTP base URL for the endpoint (e.g. `"http://127.0.0.1:54321/"`).
    pub url: String,
    /// Optional bootstrap bearer token required for `session.open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_token: Option<String>,
    /// Optional public display title of the host instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

impl LocalEndpointManifest {
    #[must_use]
    pub fn new(
        protocol: impl Into<String>,
        protocol_version: impl Into<String>,
        app: impl Into<String>,
        pid: u32,
        started_at_millis: u64,
        url: impl Into<String>,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            protocol_version: protocol_version.into(),
            supported_versions: Vec::new(),
            app: app.into(),
            pid,
            started_at_millis,
            url: url.into(),
            bootstrap_token: None,
            title: None,
        }
    }

    #[must_use]
    pub fn with_supported_versions(mut self, supported_versions: Vec<String>) -> Self {
        self.supported_versions = supported_versions;
        self
    }

    #[must_use]
    pub fn with_bootstrap_token(mut self, bootstrap_token: impl Into<String>) -> Self {
        self.bootstrap_token = Some(bootstrap_token.into());
        self
    }

    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }
}

impl std::fmt::Debug for LocalEndpointManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEndpointManifest")
            .field("protocol", &self.protocol)
            .field("protocol_version", &self.protocol_version)
            .field("app", &self.app)
            .field("pid", &self.pid)
            .field("started_at_millis", &self.started_at_millis)
            .field("url", &self.url)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("title", &self.title)
            .finish()
    }
}

/// Validate a local run-directory application slug (`[A-Za-z0-9._-]`, 1..=64 bytes,
/// not `.` or `..`, starting with ASCII alphanumeric).
pub fn validate_local_app_name(app: &str) -> Result<(), &'static str> {
    if app.is_empty() || app.len() > 64 {
        return Err("app name must be 1..=64 ASCII bytes");
    }
    let bytes = app.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("app name must start with an ASCII alphanumeric character");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("app name may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_response_round_trips() {
        let resp = IndexResponse {
            entries: vec![IndexEntry {
                name: "git_diff".into(),
                desc: "Show uncommitted changes".into(),
            }],
            next_cursor: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: IndexResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, resp2);

        let paged = IndexResponse {
            entries: vec![IndexEntry {
                name: "git_diff".into(),
                desc: "Show uncommitted changes".into(),
            }],
            next_cursor: Some("1".into()),
        };
        let paged_val = serde_json::to_value(&paged).unwrap();
        assert_eq!(paged_val["next_cursor"], "1");
        let paged2: IndexResponse = serde_json::from_value(paged_val).unwrap();
        assert_eq!(paged, paged2);
    }

    #[test]
    fn index_response_json_shape() {
        let resp = IndexResponse {
            entries: vec![IndexEntry {
                name: "git_diff".into(),
                desc: "Show uncommitted changes".into(),
            }],
            next_cursor: None,
        };
        let value = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "entries": [{"name": "git_diff", "desc": "Show uncommitted changes"}]
            })
        );
    }

    #[test]
    fn capability_detail_round_trips() {
        let detail = CapabilityDetail {
            signature: "git_diff(): string".into(),
            schema: serde_json::json!({"type": "object"}),
            output_schema: None,
            annotations: None,
        };
        let json = serde_json::to_string(&detail).unwrap();
        let detail2: CapabilityDetail = serde_json::from_str(&json).unwrap();
        assert_eq!(detail, detail2);

        let annotated = CapabilityDetail {
            signature: "solve(): object".into(),
            schema: serde_json::json!({"type": "object"}),
            output_schema: Some(serde_json::json!({"type": "object"})),
            annotations: Some(CapabilityAnnotations {
                read_only: false,
                destructive: true,
                idempotent: false,
                requires_approval: true,
            }),
        };
        let json2 = serde_json::to_string(&annotated).unwrap();
        let annotated2: CapabilityDetail = serde_json::from_str(&json2).unwrap();
        assert_eq!(annotated, annotated2);
    }

    #[test]
    fn capability_annotations_default_false_when_omitted() {
        let parsed: CapabilityAnnotations = serde_json::from_value(serde_json::json!({
            "read_only": true
        }))
        .unwrap();
        assert_eq!(
            parsed,
            CapabilityAnnotations {
                read_only: true,
                destructive: false,
                idempotent: false,
                requires_approval: false,
            }
        );
    }

    #[test]
    fn discovery_document_round_trips_with_and_without_mcp() {
        let doc = DiscoveryDocument {
            protocol: "axp".into(),
            protocol_version: crate::PROTOCOL_VERSION.into(),
            supported_versions: Vec::new(),
            title: "AXP Runtime".into(),
            summary: "Agent Execution Protocol endpoint.".into(),
            spec_url: "https://github.com/ml-rust/axp".into(),
            docs_url: "https://github.com/ml-rust/axp/blob/main/docs/RUNTIME-API.md".into(),
            endpoints: DiscoveryEndpoints {
                rpc: "/axp".into(),
                attach: "/axp/job/attach".into(),
                artifacts: Some("/axp/artifacts".into()),
                artifact: Some("/axp/artifacts/{id}".into()),
                state_subscribe: Some("/axp/state/subscribe".into()),
                channel_attach: Some("/axp/channel/attach".into()),
                mcp: Some("/axp/mcp".into()),
            },
            quickstart: vec!["POST /axp 'session.open'".into()],
        };
        let value = serde_json::to_value(&doc).unwrap();
        assert_eq!(value["endpoints"]["artifacts"], "/axp/artifacts");
        assert_eq!(value["endpoints"]["artifact"], "/axp/artifacts/{id}");
        assert_eq!(value["endpoints"]["channel_attach"], "/axp/channel/attach");
        assert_eq!(value["endpoints"]["mcp"], "/axp/mcp");
        let back: DiscoveryDocument = serde_json::from_value(value).unwrap();
        assert_eq!(doc, back);

        let mut no_mcp = doc;
        no_mcp.endpoints.mcp = None;
        no_mcp.endpoints.channel_attach = None;
        no_mcp.endpoints.artifacts = None;
        no_mcp.endpoints.artifact = None;
        let no_mcp_val = serde_json::to_value(&no_mcp).unwrap();
        assert!(no_mcp_val["endpoints"].get("mcp").is_none());
        assert!(no_mcp_val["endpoints"].get("channel_attach").is_none());
        assert!(no_mcp_val["endpoints"].get("artifacts").is_none());
        assert!(no_mcp_val["endpoints"].get("artifact").is_none());
        let no_mcp_back: DiscoveryDocument = serde_json::from_value(no_mcp_val).unwrap();
        assert_eq!(no_mcp, no_mcp_back);

        let minimal = DiscoveryEndpoints::without_artifacts("/", "/job/attach");
        assert_eq!(minimal.artifacts, None);
        assert_eq!(minimal.artifact, None);
        let with_art = minimal.with_artifacts("/artifacts", "/artifacts/{id}");
        assert_eq!(with_art.artifacts.as_deref(), Some("/artifacts"));
        assert_eq!(with_art.artifact.as_deref(), Some("/artifacts/{id}"));
    }

    #[test]
    fn local_endpoint_manifest_round_trips_and_redacts_token() {
        let m = LocalEndpointManifest {
            protocol: "axp".into(),
            protocol_version: crate::PROTOCOL_VERSION.into(),
            supported_versions: Vec::new(),
            app: "acme".into(),
            pid: 4242,
            started_at_millis: 1_733_520_000_000,
            url: "http://127.0.0.1:54321/".into(),
            bootstrap_token: Some("boot-secret-xyz".into()),
            title: Some("Acme CAD".into()),
        };
        let dbg = format!("{m:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("boot-secret-xyz"));
        let back: LocalEndpointManifest =
            serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
        assert_eq!(m, back);

        assert!(validate_local_app_name("acme").is_ok());
        assert!(validate_local_app_name("my.app_v1-beta").is_ok());
        for bad in ["", ".", "..", "../acme", "a/b", "-lead", "bad space"] {
            assert!(validate_local_app_name(bad).is_err(), "bad={bad:?}");
        }
    }

    #[test]
    fn capability_detail_json_shape() {
        let detail: DescribeResponse = CapabilityDetail {
            signature: "git_diff(): string".into(),
            schema: serde_json::json!({"type": "object"}),
            output_schema: None,
            annotations: None,
        };
        let value = serde_json::to_value(&detail).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "signature": "git_diff(): string",
                "schema": {"type": "object"}
            })
        );
    }

    #[test]
    fn index_request_pagination_fields_round_trip() {
        let req = IndexRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_tok".into(),
            namespace: Some("native".into()),
            query: Some("diff".into()),
            limit: Some(10),
            cursor: Some("2".into()),
        };
        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["namespace"], "native");
        assert_eq!(val["query"], "diff");
        assert_eq!(val["limit"], 10);
        assert_eq!(val["cursor"], "2");
        let req2: IndexRequest = serde_json::from_value(val).unwrap();
        assert_eq!(req, req2);

        let minimal: IndexRequest = serde_json::from_value(serde_json::json!({
            "session_id": "s_1",
            "cap_token": "ct_tok"
        }))
        .unwrap();
        assert_eq!(minimal.namespace, None);
        assert_eq!(minimal.query, None);
        assert_eq!(minimal.limit, None);
        assert_eq!(minimal.cursor, None);
    }

    #[test]
    fn describe_batch_round_trips() {
        let req = DescribeBatchRequest {
            session_id: SessionId("s_1".into()),
            cap_token: "ct_tok".into(),
            names: vec!["git_diff".into(), "read_file".into()],
        };
        let req_val = serde_json::to_value(&req).unwrap();
        let req2: DescribeBatchRequest = serde_json::from_value(req_val).unwrap();
        assert_eq!(req, req2);

        let mut capabilities = std::collections::BTreeMap::new();
        capabilities.insert(
            "git_diff".into(),
            CapabilityDetail {
                signature: "git_diff(): string".into(),
                schema: serde_json::json!({"type": "object"}),
                output_schema: None,
                annotations: None,
            },
        );
        let resp = DescribeBatchResponse { capabilities };
        let resp_val = serde_json::to_value(&resp).unwrap();
        let resp2: DescribeBatchResponse = serde_json::from_value(resp_val).unwrap();
        assert_eq!(resp, resp2);
    }

    fn assert_debug_redacts_token<T: std::fmt::Debug>(val: &T, raw_token: &str) {
        let dbg = format!("{val:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED] in: {dbg}");
        assert!(!dbg.contains(raw_token), "raw token leaked in: {dbg}");
    }

    #[test]
    fn discovery_cap_tokens_are_redacted_in_debug() {
        let secret = "ct_secret_discovery_token";
        assert_debug_redacts_token(
            &IndexRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                namespace: Some("native".into()),
                query: Some("diff".into()),
                limit: Some(5),
                cursor: Some("0".into()),
            },
            secret,
        );
        assert_debug_redacts_token(
            &DescribeRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                name: "git_diff".into(),
            },
            secret,
        );
        assert_debug_redacts_token(
            &DescribeBatchRequest {
                session_id: SessionId("s_1".into()),
                cap_token: secret.into(),
                names: vec!["git_diff".into()],
            },
            secret,
        );
    }
}
