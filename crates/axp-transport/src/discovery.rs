//! Layer 0 (L0) endpoint discovery, base-path mounting, and browser-friendly
//! self-description for AXP and its inbound MCP edge.
//!
//! Exposes strictly basic AXP protocol metadata on `GET`/`HEAD` of the AXP
//! endpoint (and a browser-only HTML notice on `GET`/`HEAD` of the MCP edge)
//! without leaking user capabilities, runtime features, sandbox tiers,
//! workspace paths, auth posture, or host state.

use std::fmt::Write as _;

use axp_proto::{DiscoveryDocument, DiscoveryEndpoints, PROTOCOL_VERSION};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::{DefaultWorkspace, ServerPolicy, TransportError, mcp_edge::MCP_PROTOCOL_VERSION};

/// Default public display title for L0 discovery.
pub const DEFAULT_DISCOVERY_TITLE: &str = "AXP Runtime";

/// Default public summary for L0 discovery.
pub const DEFAULT_DISCOVERY_SUMMARY: &str =
    "Agent Execution Protocol (AXP) JSON-RPC 2.0 endpoint for AI agents and programmatic clients.";

/// Canonical AXP protocol repository / specification URL.
pub const AXP_SPEC_URL: &str = "https://github.com/ml-rust/axp";

/// Canonical AXP Runtime API documentation URL.
pub const AXP_DOCS_URL: &str = "https://github.com/ml-rust/axp/blob/main/docs/RUNTIME-API.md";

/// Canonical MCP specification URL referenced on the MCP edge browser notice.
pub const MCP_SPEC_URL: &str = "https://modelcontextprotocol.io/specification";

/// Maximum UTF-8 byte length for an operator-supplied discovery `title`.
pub const MAX_DISCOVERY_TITLE_BYTES: usize = 80;

/// Maximum UTF-8 byte length for an operator-supplied discovery `summary`.
pub const MAX_DISCOVERY_SUMMARY_BYTES: usize = 240;

const HEADER_AXP_PROTOCOL_VERSION: HeaderName = HeaderName::from_static("axp-protocol-version");
const HTML_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";
const DISCOVERY_CACHE_CONTROL: &str = "public, max-age=300";

/// Validated, normalized HTTP mount prefix shared across route registration,
/// security middleware, and L0 [`DiscoveryEndpoints`].
///
/// Root mount is represented as `"/"`; non-root mounts store the prefix with a
/// leading `'/'` and no trailing `'/'` (e.g. `"/axp"` or `"/v1/axp"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasePath {
    /// Empty string for `"/"`, or `"/segment..."` without a trailing slash.
    prefix: String,
}

impl Default for BasePath {
    fn default() -> Self {
        Self::root()
    }
}

impl BasePath {
    /// The default root mount (`"/"`).
    #[must_use]
    pub fn root() -> Self {
        Self {
            prefix: String::new(),
        }
    }

    /// Validate and normalize a configured HTTP mount path.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::InvalidParams`] if `raw` does not start with `'/'`,
    /// contains query/fragment/backslash/percent/whitespace/control characters, or
    /// contains empty or dot path segments (`//`, `.`, `..`).
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(TransportError::InvalidParams(
                "base_path must start with '/'".to_owned(),
            ));
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'?' | b'#' | b'\\' | b'%' | b' ' | b'\t'))
        {
            return Err(TransportError::InvalidParams(
                "base_path contains forbidden characters".to_owned(),
            ));
        }
        if raw == "/" {
            return Ok(Self::root());
        }
        let trimmed = raw.strip_suffix('/').unwrap_or(raw);
        if trimmed.is_empty() {
            return Err(TransportError::InvalidParams(
                "base_path must not contain empty segments".to_owned(),
            ));
        }
        for segment in trimmed[1..].split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(TransportError::InvalidParams(
                    "base_path must not contain empty or dot segments".to_owned(),
                ));
            }
            if segment.chars().any(char::is_whitespace) {
                return Err(TransportError::InvalidParams(
                    "base_path must not contain whitespace".to_owned(),
                ));
            }
        }
        Ok(Self {
            prefix: trimmed.to_owned(),
        })
    }

    /// Returns `true` when mounted at root `"/"`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.prefix.is_empty()
    }

    /// Canonical RPC endpoint path (`"/"` or `"/axp"`).
    #[must_use]
    pub fn rpc_path(&self) -> &str {
        if self.prefix.is_empty() {
            "/"
        } else {
            &self.prefix
        }
    }

    /// Trailing-slash RPC alias for non-root mounts (`Some("/axp/")`), or `None` at root.
    #[must_use]
    pub fn rpc_slash_path(&self) -> Option<String> {
        if self.prefix.is_empty() {
            None
        } else {
            Some(format!("{}/", self.prefix))
        }
    }

    /// SSE job attach path (`"/job/attach"` or `"/axp/job/attach"`).
    #[must_use]
    pub fn attach_path(&self) -> String {
        format!("{}/job/attach", self.prefix)
    }

    /// Artifact upload path (`"/artifacts"` or `"/axp/artifacts"`).
    #[must_use]
    pub fn artifacts_path(&self) -> String {
        format!("{}/artifacts", self.prefix)
    }

    /// Artifact download path template (`"/artifacts/{id}"` or `"/axp/artifacts/{id}"`).
    #[must_use]
    pub fn artifact_item_path(&self) -> String {
        format!("{}/artifacts/{{id}}", self.prefix)
    }

    /// SSE host-state subscription path (`"/state/subscribe"` or `"/axp/state/subscribe"`).
    #[must_use]
    pub fn state_subscribe_path(&self) -> String {
        format!("{}/state/subscribe", self.prefix)
    }

    /// WebSocket channel attach path (`"/channel/attach"` or `"/axp/channel/attach"`).
    #[must_use]
    pub fn channel_attach_path(&self) -> String {
        format!("{}/channel/attach", self.prefix)
    }

    /// Inbound MCP edge path (`"/mcp"` or `"/axp/mcp"`).
    #[must_use]
    pub fn mcp_path(&self) -> String {
        format!("{}/mcp", self.prefix)
    }

    /// Returns `true` if `path` is a JSON-RPC `POST` route that requires
    /// `Content-Type: application/json`.
    #[must_use]
    pub fn is_json_rpc_post_path(&self, path: &str, mcp_enabled: bool) -> bool {
        if path == self.rpc_path() {
            return true;
        }
        if !self.prefix.is_empty()
            && path.len() == self.prefix.len() + 1
            && path.starts_with(&self.prefix)
            && path.ends_with('/')
        {
            return true;
        }
        if mcp_enabled
            && path.len() == self.prefix.len() + 4
            && path.starts_with(&self.prefix)
            && path.ends_with("/mcp")
        {
            return true;
        }
        false
    }

    /// Build [`DiscoveryEndpoints`] from this base path and MCP edge toggle.
    #[must_use]
    pub fn endpoints(&self, mcp_enabled: bool) -> DiscoveryEndpoints {
        self.endpoints_with_channel(mcp_enabled, true)
    }

    /// Build [`DiscoveryEndpoints`] from this base path, MCP edge toggle, and channel profile toggle.
    #[must_use]
    pub fn endpoints_with_channel(
        &self,
        mcp_enabled: bool,
        channel_enabled: bool,
    ) -> DiscoveryEndpoints {
        self.endpoints_for_policy(mcp_enabled, channel_enabled, true)
    }

    /// Build [`DiscoveryEndpoints`] from this base path and policy feature toggles.
    #[must_use]
    pub fn endpoints_for_policy(
        &self,
        mcp_enabled: bool,
        channel_enabled: bool,
        artifacts_enabled: bool,
    ) -> DiscoveryEndpoints {
        let mut endpoints = if artifacts_enabled {
            DiscoveryEndpoints::new(
                self.rpc_path(),
                self.attach_path(),
                self.artifacts_path(),
                self.artifact_item_path(),
            )
        } else {
            DiscoveryEndpoints::without_artifacts(self.rpc_path(), self.attach_path())
        }
        .with_state_subscribe(self.state_subscribe_path());
        endpoints.channel_attach = channel_enabled.then(|| self.channel_attach_path());
        endpoints.mcp = mcp_enabled.then(|| self.mcp_path());
        endpoints
    }
}

impl std::fmt::Display for BasePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.rpc_path())
    }
}

/// Validate a single-line public discovery text field (`title` or `summary`).
pub(crate) fn validate_discovery_text(
    field: &str,
    value: &str,
    max_bytes: usize,
) -> Result<String, TransportError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TransportError::InvalidParams(format!(
            "{field} must not be empty"
        )));
    }
    if trimmed.len() > max_bytes {
        return Err(TransportError::InvalidParams(format!(
            "{field} must be at most {max_bytes} bytes, got {}",
            trimmed.len()
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(TransportError::InvalidParams(format!(
            "{field} must be single-line without control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryFormat {
    Json,
    Markdown,
    Plain,
    Html,
}

#[derive(Debug, Clone)]
struct RenderedPayload {
    content_type: &'static str,
    etag: String,
    body: Bytes,
    is_html: bool,
}

/// Pre-rendered static L0 discovery payloads owned by the router.
///
/// Built once from [`ServerPolicy`] when constructing the router so `GET`/`HEAD`
/// discovery requests perform zero formatting, serialization, or hashing.
#[derive(Debug, Clone)]
pub(crate) struct PreparedDiscovery {
    json: RenderedPayload,
    markdown: RenderedPayload,
    plain: RenderedPayload,
    html: RenderedPayload,
    mcp_html: Option<RenderedPayload>,
}

impl PreparedDiscovery {
    pub(crate) fn from_policy(policy: &ServerPolicy) -> Self {
        let channel_enabled = policy
            .enabled_profiles
            .iter()
            .any(|p| p == axp_proto::PROFILE_CHANNEL);
        let artifacts_enabled = policy
            .enabled_profiles
            .iter()
            .any(|p| p == axp_proto::PROFILE_ARTIFACT);
        let endpoints = policy.base_path.endpoints_for_policy(
            policy.mcp_enabled,
            channel_enabled,
            artifacts_enabled,
        );
        let rpc = endpoints.rpc.clone();
        let attach = endpoints.attach.clone();
        let channel_attach = endpoints.channel_attach.clone();
        let quickstart = if let Some(custom_steps) = &policy.quickstart {
            custom_steps.clone()
        } else {
            let open_params = session_open_example_params(policy, "<path>", &["tool:<name>"]);
            let mut steps = vec![
                format!(
                    "POST {rpc} {{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session.open\",\"params\":{open_params}}} (omit resources/sandbox_tier/capabilities if server defaults apply)"
                ),
                format!(
                    "POST {rpc} {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"axp.index\",\"params\":{{}}}} (headers: Authorization: Bearer <cap_token>, x-axp-session-id: <session_id>)"
                ),
                format!(
                    "POST {rpc} {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"axp.describe\",\"params\":{{\"name\":\"<capability>\"}}}}"
                ),
                format!(
                    "POST {rpc} {{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"job.start\",\"params\":{{\"kind\":\"capability\",\"name\":\"<capability>\",\"params\":{{}},\"wait_ms\":10000}}}} (stream SSE via GET {attach})"
                ),
            ];
            if let Some(ch) = channel_attach {
                steps.push(format!(
                    "POST {rpc} {{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"channel.open\",\"params\":{{\"kind\":\"terminal\"}}}} (attach WebSocket via GET {ch}; profiles: axp.channel, axp.terminal)"
                ));
            }
            steps
        };
        let supported_versions = axp_proto::supported_versions_for_min(
            &policy.min_protocol_version,
            axp_proto::MAX_V1_MINOR,
        );
        let doc = DiscoveryDocument::new(
            "axp",
            PROTOCOL_VERSION,
            policy.title.clone(),
            policy.summary.clone(),
            AXP_SPEC_URL,
            AXP_DOCS_URL,
            endpoints,
            quickstart,
        )
        .with_supported_versions(supported_versions);

        let json_bytes = Bytes::from(
            serde_json::to_vec(&doc).expect("DiscoveryDocument JSON serialization is infallible"),
        );
        let md_string = render_markdown(&doc);
        let md_bytes = Bytes::from(md_string.into_bytes());
        let html_bytes = Bytes::from(render_axp_html(&doc, policy).into_bytes());

        let json = RenderedPayload {
            content_type: "application/json; charset=utf-8",
            etag: make_etag("json", &json_bytes),
            body: json_bytes,
            is_html: false,
        };
        let markdown = RenderedPayload {
            content_type: "text/markdown; charset=utf-8",
            etag: make_etag("md", &md_bytes),
            body: md_bytes.clone(),
            is_html: false,
        };
        let plain = RenderedPayload {
            content_type: "text/plain; charset=utf-8",
            etag: make_etag("txt", &md_bytes),
            body: md_bytes,
            is_html: false,
        };
        let html = RenderedPayload {
            content_type: "text/html; charset=utf-8",
            etag: make_etag("html", &html_bytes),
            body: html_bytes,
            is_html: true,
        };
        let mcp_html = doc.endpoints.mcp.as_deref().map(|mcp_path| {
            let bytes = Bytes::from(render_mcp_html(&doc, mcp_path).into_bytes());
            RenderedPayload {
                content_type: "text/html; charset=utf-8",
                etag: make_etag("mcp-html", &bytes),
                body: bytes,
                is_html: true,
            }
        });

        Self {
            json,
            markdown,
            plain,
            html,
            mcp_html,
        }
    }

    pub(crate) fn serve_axp(&self, method: &Method, headers: &HeaderMap) -> Response {
        let Some(format) = negotiate_axp_format(headers) else {
            return not_acceptable_response();
        };
        let payload = match format {
            DiscoveryFormat::Json => &self.json,
            DiscoveryFormat::Markdown => &self.markdown,
            DiscoveryFormat::Plain => &self.plain,
            DiscoveryFormat::Html => &self.html,
        };
        build_payload_response(method, headers, payload, true)
    }

    pub(crate) fn serve_mcp_get(&self, method: &Method, headers: &HeaderMap) -> Response {
        let Some(payload) = &self.mcp_html else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if !should_serve_mcp_browser_html(headers) {
            return mcp_method_not_allowed_response();
        }
        build_payload_response(method, headers, payload, false)
    }
}

fn make_etag(format_tag: &str, body: &[u8]) -> String {
    let digest = axp_core::sha256_hex(body);
    format!("\"{format_tag}-{}\"", &digest[..16])
}

fn build_payload_response(
    method: &Method,
    req_headers: &HeaderMap,
    payload: &RenderedPayload,
    include_service_doc_link: bool,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    headers.insert(
        HEADER_AXP_PROTOCOL_VERSION,
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(DISCOVERY_CACHE_CONTROL),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(etag_val) = HeaderValue::from_str(&payload.etag) {
        headers.insert(header::ETAG, etag_val);
    }
    if include_service_doc_link {
        headers.insert(
            header::LINK,
            HeaderValue::from_static("<https://github.com/ml-rust/axp>; rel=\"service-doc\""),
        );
    }
    if payload.is_html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(HTML_CSP),
        );
    }

    if if_none_match_matches(req_headers, &payload.etag) {
        return (StatusCode::NOT_MODIFIED, headers, Body::empty()).into_response();
    }

    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(payload.content_type),
    );
    if let Ok(len_val) = HeaderValue::from_str(&payload.body.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }

    if *method == Method::HEAD {
        (StatusCode::OK, headers, Body::empty()).into_response()
    } else {
        (StatusCode::OK, headers, payload.body.clone()).into_response()
    }
}

fn not_acceptable_response() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    headers.insert(
        HEADER_AXP_PROTOCOL_VERSION,
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (StatusCode::NOT_ACCEPTABLE, headers, Body::empty()).into_response()
}

fn mcp_method_not_allowed_response() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    headers.insert(header::VARY, HeaderValue::from_static("Accept"));
    headers.insert(
        HEADER_AXP_PROTOCOL_VERSION,
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    (StatusCode::METHOD_NOT_ALLOWED, headers, Body::empty()).into_response()
}

// ── RFC 9110 Accept negotiation ────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct MediaRange<'a> {
    ty: &'a str,
    subtype: &'a str,
    /// Quality value scaled to `0..=1000` (RFC 9110 supports up to 3 decimal places).
    q: u16,
}

fn parse_qvalue(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(frac) = s.strip_prefix("1.") {
        if frac.len() > 3 || !frac.bytes().all(|b| b == b'0') {
            return None;
        }
        return Some(1000);
    }
    if s == "1" {
        return Some(1000);
    }
    if s == "0" {
        return Some(0);
    }
    if let Some(frac) = s.strip_prefix("0.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut val: u16 = 0;
        let mut mult = 100;
        for b in frac.bytes() {
            val += u16::from(b - b'0') * mult;
            mult /= 10;
        }
        return Some(val);
    }
    None
}

fn parse_accept_ranges(headers: &HeaderMap) -> Option<Vec<MediaRange<'_>>> {
    let mut saw_any = false;
    let mut ranges = Vec::new();

    for value in headers.get_all(header::ACCEPT) {
        saw_any = true;
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let mut parts = item.split(';');
            let Some(media_type) = parts.next().map(str::trim) else {
                continue;
            };
            let Some((ty, subtype)) = media_type.split_once('/') else {
                continue;
            };
            let ty = ty.trim();
            let subtype = subtype.trim();
            if ty.is_empty() || subtype.is_empty() || subtype.contains('/') {
                continue;
            }
            let mut q = 1000u16;
            let mut valid = true;
            for param in parts {
                let param = param.trim();
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    match parse_qvalue(v) {
                        Some(parsed) => q = parsed,
                        None => {
                            valid = false;
                            break;
                        }
                    }
                }
            }
            if valid {
                ranges.push(MediaRange { ty, subtype, q });
            }
        }
    }

    saw_any.then_some(ranges)
}

/// Match `(cand_ty, cand_sub)` against parsed `Accept` ranges using RFC 9110
/// specificity precedence: exact `type/subtype` (2) > `type/*` (1) > `*/*` (0).
/// Returns `Some((q, specificity))` if matched, or `None` if no range applies.
fn match_candidate(ranges: &[MediaRange<'_>], cand_ty: &str, cand_sub: &str) -> Option<(u16, u8)> {
    let mut best: Option<(u8, u16)> = None;
    for r in ranges {
        let spec = if r.ty.eq_ignore_ascii_case(cand_ty) && r.subtype.eq_ignore_ascii_case(cand_sub)
        {
            2
        } else if r.ty.eq_ignore_ascii_case(cand_ty) && r.subtype == "*" {
            1
        } else if r.ty == "*" && r.subtype == "*" {
            0
        } else {
            continue;
        };
        best = match best {
            Some((prev_spec, prev_q)) if prev_spec > spec => Some((prev_spec, prev_q)),
            Some((prev_spec, prev_q)) if prev_spec == spec => Some((spec, prev_q.max(r.q))),
            _ => Some((spec, r.q)),
        };
    }
    best.map(|(spec, q)| (q, spec))
}

fn negotiate_axp_format(headers: &HeaderMap) -> Option<DiscoveryFormat> {
    let Some(ranges) = parse_accept_ranges(headers) else {
        return Some(DiscoveryFormat::Json);
    };
    if ranges.is_empty() {
        return Some(DiscoveryFormat::Json);
    }

    let candidates: [(DiscoveryFormat, &str, &str, u8); 4] = [
        (DiscoveryFormat::Json, "application", "json", 3),
        (DiscoveryFormat::Markdown, "text", "markdown", 2),
        (DiscoveryFormat::Plain, "text", "plain", 1),
        (DiscoveryFormat::Html, "text", "html", 0),
    ];

    let mut winner: Option<(u16, u8, u8, DiscoveryFormat)> = None;
    for (fmt, ty, sub, tie_rank) in candidates {
        let Some((q, spec)) = match_candidate(&ranges, ty, sub) else {
            continue;
        };
        if q == 0 {
            continue;
        }
        let score = (q, spec, tie_rank);
        if winner.is_none_or(|(wq, wspec, wrank, _)| score > (wq, wspec, wrank)) {
            winner = Some((q, spec, tie_rank, fmt));
        }
    }

    winner.map(|(_, _, _, fmt)| fmt)
}

/// Returns `true` only when `Accept` explicitly requests `text/html` (with
/// `q > 0`), does NOT explicitly request `text/event-stream` (`q > 0`), and
/// prefers `text/html` at least as much as `application/json` and `*/*`.
fn should_serve_mcp_browser_html(headers: &HeaderMap) -> bool {
    let Some(ranges) = parse_accept_ranges(headers) else {
        return false;
    };

    let mut html_q: Option<u16> = None;
    let mut sse_q: u16 = 0;
    let mut json_q: u16 = 0;
    let mut wildcard_q: u16 = 0;

    for r in &ranges {
        if r.ty.eq_ignore_ascii_case("text") && r.subtype.eq_ignore_ascii_case("html") {
            html_q = Some(html_q.map_or(r.q, |prev| prev.max(r.q)));
        } else if r.ty.eq_ignore_ascii_case("text")
            && r.subtype.eq_ignore_ascii_case("event-stream")
        {
            sse_q = sse_q.max(r.q);
        } else if r.ty.eq_ignore_ascii_case("application") && r.subtype.eq_ignore_ascii_case("json")
        {
            json_q = json_q.max(r.q);
        } else if r.ty == "*" && r.subtype == "*" {
            wildcard_q = wildcard_q.max(r.q);
        }
    }

    if sse_q > 0 {
        return false;
    }
    let Some(html_q) = html_q else {
        return false;
    };
    html_q > 0 && html_q >= json_q && html_q >= wildcard_q
}

// ── RFC 9110 §13.1.2 If-None-Match (weak comparison) ───────────────────────────

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let current_opaque = strip_weak_prefix(current_etag.trim());

    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b',' | b' ' | b'\t') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'*' {
                let end = bytes[i + 1..]
                    .iter()
                    .position(|&b| b == b',')
                    .map_or(bytes.len(), |pos| i + 1 + pos);
                if raw[i..end].trim() == "*" {
                    return true;
                }
                i = end;
                continue;
            }
            let start = i;
            let mut in_quotes = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                    b'\\' if in_quotes && i + 1 < bytes.len() => {
                        i += 2;
                    }
                    b',' if !in_quotes => break,
                    _ => i += 1,
                }
            }
            let token = raw[start..i].trim();
            if !token.is_empty() && strip_weak_prefix(token) == current_opaque {
                return true;
            }
        }
    }

    false
}

// ── Renderers (single-source-of-truth from DiscoveryDocument) ──────────────────

fn render_markdown(doc: &DiscoveryDocument) -> String {
    let mut out = String::with_capacity(640);
    let _ = writeln!(out, "# {} (AXP {})", doc.title, doc.protocol_version);
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", doc.summary);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Protocol: `{}` `{}`",
        doc.protocol, doc.protocol_version
    );
    let _ = writeln!(out, "- Spec: {}", doc.spec_url);
    let _ = writeln!(out, "- Runtime API: {}", doc.docs_url);
    let _ = writeln!(out);
    let _ = writeln!(out, "## Endpoints");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- `POST {}` — JSON-RPC 2.0 (`Content-Type: application/json`)",
        doc.endpoints.rpc
    );
    let _ = writeln!(
        out,
        "- `GET {}` — resumable SSE job stream",
        doc.endpoints.attach
    );
    if let (Some(artifacts), Some(artifact)) = (&doc.endpoints.artifacts, &doc.endpoints.artifact) {
        let _ = writeln!(
            out,
            "- `PUT {artifacts}` / `GET {artifact}` — content-addressed artifacts"
        );
    }
    if let Some(sub) = &doc.endpoints.state_subscribe {
        let _ = writeln!(
            out,
            "- `GET {sub}` — resumable SSE host-state change stream"
        );
    }
    if let Some(ch) = &doc.endpoints.channel_attach {
        let _ = writeln!(
            out,
            "- `GET {ch}` — WebSocket channel data plane (`axp.channel`, `axp.terminal`)"
        );
    }
    if let Some(mcp) = &doc.endpoints.mcp {
        let _ = writeln!(out, "- `POST {mcp}` — inbound MCP Streamable HTTP edge");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Quickstart");
    let _ = writeln!(out);
    for (idx, step) in doc.quickstart.iter().enumerate() {
        let _ = writeln!(out, "{}. {step}", idx + 1);
    }
    out
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn session_open_example_params(
    policy: &ServerPolicy,
    workspace_id: &str,
    capabilities: &[&str],
) -> String {
    let include_workspace = policy.allow_workspace_resources
        && !matches!(policy.default_workspace, Some(DefaultWorkspace::Empty));
    let sandbox_tier = match policy.default_sandbox_tier {
        Some(tier) => tier.as_str(),
        None if policy.allow_dev_none => "dev-none",
        None => "kernel-lsm",
    };
    let mut params = serde_json::Map::new();
    params.insert(
        "protocol_version".to_owned(),
        serde_json::Value::String("1.0.0".to_owned()),
    );
    if include_workspace {
        params.insert(
            "resources".to_owned(),
            serde_json::json!([{"kind": "workspace", "id": workspace_id}]),
        );
    }
    params.insert(
        "sandbox_tier".to_owned(),
        serde_json::Value::String(sandbox_tier.to_owned()),
    );
    params.insert("capabilities".to_owned(), serde_json::json!(capabilities));
    serde_json::to_string(&serde_json::Value::Object(params))
        .expect("session.open example JSON serialization is infallible")
}

fn render_axp_html(doc: &DiscoveryDocument, policy: &ServerPolicy) -> String {
    let title = escape_html(&doc.title);
    let curl_params = session_open_example_params(policy, "/path", &[]);
    let summary = escape_html(&doc.summary);
    let version = escape_html(&doc.protocol_version);
    let spec_url = escape_html(&doc.spec_url);
    let docs_url = escape_html(&doc.docs_url);
    let rpc = escape_html(&doc.endpoints.rpc);
    let attach = escape_html(&doc.endpoints.attach);
    let artifacts_row = match (
        doc.endpoints.artifacts.as_deref(),
        doc.endpoints.artifact.as_deref(),
    ) {
        (Some(artifacts), Some(artifact)) => {
            let artifacts = escape_html(artifacts);
            let artifact = escape_html(artifact);
            format!(
                "<tr><td><code>PUT / GET</code></td><td><code>{artifacts}</code> / <code>{artifact}</code></td><td>Content-addressed artifacts</td></tr>"
            )
        }
        _ => String::new(),
    };
    let state_sub_row = doc
        .endpoints
        .state_subscribe
        .as_deref()
        .map_or_else(String::new, |sub| {
            let sub = escape_html(sub);
            format!(
                "<tr><td><code>GET</code></td><td><code>{sub}</code></td><td>Resumable SSE host-state change stream</td></tr>"
            )
        });

    let channel_attach_row = doc
        .endpoints
        .channel_attach
        .as_deref()
        .map_or_else(String::new, |ch| {
            let ch = escape_html(ch);
            format!(
                "<tr><td><code>GET</code></td><td><code>{ch}</code></td><td>WebSocket channel data plane (<code>axp.channel</code>, <code>axp.terminal</code>)</td></tr>"
            )
        });

    let mcp_row = doc.endpoints.mcp.as_deref().map_or_else(String::new, |mcp| {
        let mcp = escape_html(mcp);
        format!(
            "<tr><td><code>POST</code></td><td><code>{mcp}</code></td><td>Inbound MCP Streamable HTTP edge</td></tr>"
        )
    });

    let mut steps = String::new();
    for step in &doc.quickstart {
        let _ = write!(steps, "<li>{}</li>", escape_html(step));
    }

    format!(
        "<!doctype html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{title} — AXP {version}</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;max-width:46rem;margin:2.5rem auto;padding:0 1.25rem;line-height:1.55;color:#111;background:#fff}}\
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:999px;background:#eef2ff;color:#1e3a8a;font-size:.85rem;font-weight:600}}\
code,pre{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f4f4f5;border-radius:4px}}\
code{{padding:.1rem .3rem}}pre{{padding:.85rem 1rem;overflow-x:auto}}\
table{{width:100%;border-collapse:collapse;margin:1rem 0}}th,td{{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #e4e4e7}}\
a{{color:#1d4ed8}}\
</style>\
</head>\
<body>\
<p><span class=\"badge\">AXP {version}</span></p>\
<h1>{title}</h1>\
<p>{summary}</p>\
<p><strong>For AI agents and programmatic clients</strong> — this URL is an Agent Execution Protocol (AXP) JSON-RPC 2.0 endpoint, not an interactive web application.</p>\
<p>Protocol specification: <a href=\"{spec_url}\">{spec_url}</a> &middot; Runtime API: <a href=\"{docs_url}\">RUNTIME-API.md</a></p>\
<h2>Endpoints</h2>\
<table>\
<thead><tr><th>Method</th><th>Path</th><th>Purpose</th></tr></thead>\
<tbody>\
<tr><td><code>POST</code></td><td><code>{rpc}</code></td><td>AXP JSON-RPC 2.0 (<code>Content-Type: application/json</code>)</td></tr>\
<tr><td><code>GET</code></td><td><code>{attach}</code></td><td>Resumable SSE job event stream</td></tr>\
{artifacts_row}\
{state_sub_row}\
{channel_attach_row}\
{mcp_row}\
</tbody>\
</table>\
<h2>Agent Quickstart</h2>\
<ol>{steps}</ol>\
<pre>curl -s -X POST '{rpc}' \\\n  -H 'Content-Type: application/json' \\\n  -d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session.open\",\"params\":{curl_params}}}'</pre>\
</body>\
</html>"
    )
}

fn render_mcp_html(doc: &DiscoveryDocument, mcp_path: &str) -> String {
    let title = escape_html(&doc.title);
    let version = escape_html(&doc.protocol_version);
    let mcp_version = escape_html(MCP_PROTOCOL_VERSION);
    let spec_url = escape_html(&doc.spec_url);
    let mcp_spec_url = escape_html(MCP_SPEC_URL);
    let rpc = escape_html(&doc.endpoints.rpc);
    let mcp_path = escape_html(mcp_path);

    format!(
        "<!doctype html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{title} — MCP Edge (AXP {version})</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;max-width:46rem;margin:2.5rem auto;padding:0 1.25rem;line-height:1.55;color:#111;background:#fff}}\
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:999px;background:#eef2ff;color:#1e3a8a;font-size:.85rem;font-weight:600}}\
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f4f4f5;padding:.1rem .3rem;border-radius:4px}}\
a{{color:#1d4ed8}}\
</style>\
</head>\
<body>\
<p><span class=\"badge\">MCP {mcp_version}</span> <span class=\"badge\">Served under AXP {version}</span></p>\
<h1>MCP Endpoint ({title})</h1>\
<p>This URL (<code>POST {mcp_path}</code>) is a <strong>Model Context Protocol (MCP)</strong> Streamable HTTP endpoint for AI clients, not a web page.</p>\
<p>This MCP edge is hosted by an <strong>AXP ({version})</strong> runtime. Authenticate <code>POST {mcp_path}</code> with <code>Content-Type: application/json</code>, <code>Authorization: Bearer &lt;cap_token&gt;</code>, and <code>x-axp-session-id</code> obtained from AXP <code>session.open</code>.</p>\
<ul>\
<li>AXP endpoint: <a href=\"{rpc}\"><code>{rpc}</code></a></li>\
<li>AXP protocol specification: <a href=\"{spec_url}\">{spec_url}</a></li>\
<li>MCP specification: <a href=\"{mcp_spec_url}\">{mcp_spec_url}</a></li>\
</ul>\
</body>\
</html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_path_validates_normalizes_and_matches() {
        let root = BasePath::parse("/").expect("root");
        assert!(root.is_root());
        assert_eq!(root.rpc_path(), "/");
        assert_eq!(root.rpc_slash_path(), None);
        assert_eq!(root.attach_path(), "/job/attach");
        assert_eq!(root.channel_attach_path(), "/channel/attach");
        assert_eq!(root.artifacts_path(), "/artifacts");
        assert_eq!(root.artifact_item_path(), "/artifacts/{id}");
        assert_eq!(root.mcp_path(), "/mcp");
        assert!(root.is_json_rpc_post_path("/", true));
        assert!(root.is_json_rpc_post_path("/mcp", true));
        assert!(!root.is_json_rpc_post_path("/mcp", false));

        let nested = BasePath::parse("/axp/").expect("nested with trailing slash");
        assert!(!nested.is_root());
        assert_eq!(nested.rpc_path(), "/axp");
        assert_eq!(nested.rpc_slash_path().as_deref(), Some("/axp/"));
        assert_eq!(nested.attach_path(), "/axp/job/attach");
        assert_eq!(nested.channel_attach_path(), "/axp/channel/attach");
        assert_eq!(nested.artifacts_path(), "/axp/artifacts");
        assert_eq!(nested.artifact_item_path(), "/axp/artifacts/{id}");
        assert_eq!(nested.mcp_path(), "/axp/mcp");
        assert!(nested.is_json_rpc_post_path("/axp", true));
        assert!(nested.is_json_rpc_post_path("/axp/", true));
        assert!(nested.is_json_rpc_post_path("/axp/mcp", true));
        assert!(!nested.is_json_rpc_post_path("/axp/mcp", false));
        assert!(!nested.is_json_rpc_post_path("/", true));

        for bad in [
            "",
            "axp",
            "//axp",
            "/axp//v1",
            "/.",
            "/..",
            "/axp/..",
            "/axp?x=1",
            "/axp#frag",
            "/axp%2f..",
            "/axp\\foo",
            "/axp foo",
            "/axp\n",
        ] {
            assert!(BasePath::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn accept_negotiation_handles_rfc9110_precedence() {
        let check = |accept: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(a) = accept {
                h.insert(header::ACCEPT, HeaderValue::from_str(a).unwrap());
            }
            negotiate_axp_format(&h)
        };

        assert_eq!(check(None), Some(DiscoveryFormat::Json));
        assert_eq!(check(Some("*/*")), Some(DiscoveryFormat::Json));
        assert_eq!(
            check(Some(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            )),
            Some(DiscoveryFormat::Html)
        );
        assert_eq!(
            check(Some("text/markdown, text/html;q=0.8, */*;q=0.5")),
            Some(DiscoveryFormat::Markdown)
        );
        assert_eq!(check(Some("text/plain")), Some(DiscoveryFormat::Plain));
        assert_eq!(check(Some("text/*")), Some(DiscoveryFormat::Markdown));
        assert_eq!(
            check(Some("application/json, text/html")),
            Some(DiscoveryFormat::Json)
        );
        assert_eq!(check(Some("image/png")), None);
        assert_eq!(
            check(Some(
                "application/json;q=0, text/markdown;q=0, text/plain;q=0, text/html;q=0, */*"
            )),
            None
        );
    }

    #[test]
    fn mcp_browser_accept_preserves_sse_and_programmatic_405() {
        let check = |accept: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(a) = accept {
                h.insert(header::ACCEPT, HeaderValue::from_str(a).unwrap());
            }
            should_serve_mcp_browser_html(&h)
        };

        assert!(!check(None));
        assert!(!check(Some("*/*")));
        assert!(!check(Some("application/json")));
        assert!(!check(Some("text/event-stream")));
        assert!(!check(Some("application/json, text/event-stream")));
        assert!(!check(Some("text/html, text/event-stream")));
        assert!(!check(Some("text/html;q=0")));
        assert!(check(Some("text/html")));
        assert!(check(Some(
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )));
    }

    #[test]
    fn if_none_match_handles_wildcard_lists_and_weak_tags() {
        let current = "\"json-0123456789abcdef\"";
        let check = |raw: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(raw).unwrap());
            if_none_match_matches(&h, current)
        };

        assert!(check("*"));
        assert!(check(current));
        assert!(check("W/\"json-0123456789abcdef\""));
        assert!(check("\"html-deadbeef\", W/\"json-0123456789abcdef\""));
        assert!(!check("\"md-0123456789abcdef\""));
        assert!(!check("\"json-0000000000000000\""));
    }

    #[test]
    fn prepared_discovery_lists_supported_versions_for_the_minimum_version() {
        for (min, expected) in [("0.2.0", vec!["0.2.0", "1.0.0"]), ("1.0.0", vec!["1.0.0"])] {
            let policy = ServerPolicy::default().with_min_protocol_version(min);
            let prepared = PreparedDiscovery::from_policy(&policy);
            let doc: serde_json::Value =
                serde_json::from_slice(&prepared.json.body).expect("json discovery");
            assert_eq!(doc["supported_versions"], serde_json::json!(expected));
        }
    }

    #[test]
    fn prepared_discovery_uses_distinct_etags_per_format_and_escapes_html() {
        let policy = ServerPolicy::default()
            .with_base_path("/axp")
            .expect("base_path")
            .with_title("<script>alert(1)</script>")
            .expect("title")
            .with_summary("Safe & \"quoted\" summary")
            .expect("summary");
        let prepared = PreparedDiscovery::from_policy(&policy);

        assert_ne!(prepared.json.etag, prepared.markdown.etag);
        assert_ne!(prepared.markdown.etag, prepared.plain.etag);
        assert_ne!(prepared.plain.etag, prepared.html.etag);
        assert!(prepared.json.etag.starts_with("\"json-"));
        assert!(prepared.markdown.etag.starts_with("\"md-"));
        assert!(prepared.plain.etag.starts_with("\"txt-"));
        assert!(prepared.html.etag.starts_with("\"html-"));
        assert!(
            prepared
                .mcp_html
                .as_ref()
                .expect("mcp enabled")
                .etag
                .starts_with("\"mcp-html-")
        );

        let html = std::str::from_utf8(&prepared.html.body).expect("utf8");
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Safe &amp; &quot;quoted&quot; summary"));
        assert!(html.contains("/axp/channel/attach"));

        let json_doc: DiscoveryDocument =
            serde_json::from_slice(&prepared.json.body).expect("json discovery");
        assert_eq!(
            json_doc.endpoints.channel_attach.as_deref(),
            Some("/axp/channel/attach")
        );

        let no_channel_policy = ServerPolicy::default()
            .with_base_path("/axp")
            .expect("base_path")
            .with_enabled_profiles(["axp.core", "axp.execution"]);
        let no_channel_prepared = PreparedDiscovery::from_policy(&no_channel_policy);
        let no_channel_doc: DiscoveryDocument =
            serde_json::from_slice(&no_channel_prepared.json.body).expect("json discovery");
        assert_eq!(no_channel_doc.endpoints.channel_attach, None);
    }

    fn extract_html_curl_payload(html: &str) -> serde_json::Value {
        let marker = "-d '";
        let start = html.find(marker).expect("curl -d marker") + marker.len();
        let rest = &html[start..];
        let end = rest.find("'</pre>").expect("closing pre quote");
        serde_json::from_str(&rest[..end]).expect("valid JSON curl payload")
    }

    #[test]
    fn html_curl_payload_is_valid_v1_for_workspace_and_tool_only_hosts() {
        let workspace_policy = ServerPolicy::default();
        let workspace_prepared = PreparedDiscovery::from_policy(&workspace_policy);
        let ws_html = std::str::from_utf8(&workspace_prepared.html.body).expect("utf8");
        let ws_payload = extract_html_curl_payload(ws_html);
        assert_eq!(ws_payload["jsonrpc"], "2.0");
        assert_eq!(ws_payload["method"], "session.open");
        assert_eq!(ws_payload["params"]["protocol_version"], "1.0.0");
        assert_eq!(
            ws_payload["params"]["resources"],
            serde_json::json!([{"kind": "workspace", "id": "/path"}])
        );
        assert_eq!(ws_payload["params"]["sandbox_tier"], "kernel-lsm");
        assert_eq!(ws_payload["params"]["capabilities"], serde_json::json!([]));
        assert!(ws_payload["params"].get("workspace").is_none());

        let tool_only_policy = ServerPolicy::default()
            .with_allow_workspace_resources(false)
            .with_default_workspace_empty()
            .with_default_sandbox_tier(axp_proto::EnforcementTier::ProcessToken);
        let tool_only_prepared = PreparedDiscovery::from_policy(&tool_only_policy);
        let tool_html = std::str::from_utf8(&tool_only_prepared.html.body).expect("utf8");
        let tool_payload = extract_html_curl_payload(tool_html);
        assert_eq!(tool_payload["params"]["protocol_version"], "1.0.0");
        assert!(tool_payload["params"].get("resources").is_none());
        assert_eq!(tool_payload["params"]["sandbox_tier"], "process-token");
        assert_eq!(
            tool_payload["params"]["capabilities"],
            serde_json::json!([])
        );
    }

    #[test]
    fn prepared_discovery_adapts_default_quickstart_and_respects_override() {
        let dev_none_policy = ServerPolicy::default().with_allow_dev_none(true);
        let dev_none_doc: DiscoveryDocument =
            serde_json::from_slice(&PreparedDiscovery::from_policy(&dev_none_policy).json.body)
                .expect("json");
        assert!(dev_none_doc.quickstart[0].contains("\"protocol_version\":\"1.0.0\""));
        assert!(dev_none_doc.quickstart[0].contains("\"sandbox_tier\":\"dev-none\""));
        assert!(dev_none_doc.quickstart[0].contains("\"resources\":["));

        let empty_ws_policy = ServerPolicy::default()
            .with_default_workspace_empty()
            .with_default_sandbox_tier(axp_proto::EnforcementTier::Container);
        let empty_ws_doc: DiscoveryDocument =
            serde_json::from_slice(&PreparedDiscovery::from_policy(&empty_ws_policy).json.body)
                .expect("json");
        assert!(!empty_ws_doc.quickstart[0].contains("\"resources\""));
        assert!(empty_ws_doc.quickstart[0].contains("\"sandbox_tier\":\"container\""));

        let no_ws_policy = ServerPolicy::default().with_allow_workspace_resources(false);
        let no_ws_doc: DiscoveryDocument =
            serde_json::from_slice(&PreparedDiscovery::from_policy(&no_ws_policy).json.body)
                .expect("json");
        assert!(!no_ws_doc.quickstart[0].contains("\"resources\""));
        assert!(no_ws_doc.quickstart[0].contains("\"sandbox_tier\":\"kernel-lsm\""));

        let custom_policy = ServerPolicy::default()
            .with_quickstart(["POST / custom step 1", "POST / custom step 2"])
            .expect("custom quickstart");
        let custom_prepared = PreparedDiscovery::from_policy(&custom_policy);
        let custom_doc: DiscoveryDocument =
            serde_json::from_slice(&custom_prepared.json.body).expect("json");
        assert_eq!(
            custom_doc.quickstart,
            vec!["POST / custom step 1", "POST / custom step 2"]
        );
        let custom_html = std::str::from_utf8(&custom_prepared.html.body).expect("utf8");
        assert!(custom_html.contains("<li>POST / custom step 1</li>"));
        assert!(custom_html.contains("<li>POST / custom step 2</li>"));
    }

    #[test]
    fn prepared_discovery_omits_artifacts_when_profile_disabled() {
        let enabled_policy = ServerPolicy::default()
            .with_base_path("/axp")
            .expect("base_path");
        let enabled = PreparedDiscovery::from_policy(&enabled_policy);
        let enabled_json: serde_json::Value =
            serde_json::from_slice(&enabled.json.body).expect("json");
        assert_eq!(enabled_json["endpoints"]["artifacts"], "/axp/artifacts");
        assert_eq!(enabled_json["endpoints"]["artifact"], "/axp/artifacts/{id}");
        let enabled_md = std::str::from_utf8(&enabled.markdown.body).expect("utf8");
        assert!(enabled_md.contains("/axp/artifacts"));
        assert!(enabled_md.contains("/axp/artifacts/{id}"));
        let enabled_html = std::str::from_utf8(&enabled.html.body).expect("utf8");
        assert!(enabled_html.contains("/axp/artifacts"));
        assert!(enabled_html.contains("/axp/artifacts/{id}"));

        let disabled_policy = ServerPolicy::default()
            .with_base_path("/axp")
            .expect("base_path")
            .with_enabled_profiles(["axp.core", "axp.execution"]);
        let disabled = PreparedDiscovery::from_policy(&disabled_policy);
        let disabled_json: serde_json::Value =
            serde_json::from_slice(&disabled.json.body).expect("json");
        assert!(disabled_json["endpoints"].get("artifacts").is_none());
        assert!(disabled_json["endpoints"].get("artifact").is_none());
        let disabled_doc: DiscoveryDocument =
            serde_json::from_slice(&disabled.json.body).expect("doc");
        assert_eq!(disabled_doc.endpoints.artifacts, None);
        assert_eq!(disabled_doc.endpoints.artifact, None);

        let disabled_md = std::str::from_utf8(&disabled.markdown.body).expect("utf8");
        assert!(!disabled_md.contains("/axp/artifacts"));
        assert!(!disabled_md.contains("content-addressed artifacts"));

        let disabled_html = std::str::from_utf8(&disabled.html.body).expect("utf8");
        assert!(!disabled_html.contains("/axp/artifacts"));
        assert!(!disabled_html.contains("Content-addressed artifacts"));
    }
}
