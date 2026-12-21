//! MCP JSON-RPC 2.0 HTTP edge adapter (`POST /mcp`).
//!
//! Translates authenticated MCP requests (`initialize`, `notifications/*`,
//! `tools/list`, `tools/call`, `resources/list`, `resources/read`) onto an
//! authorized AXP session via [`AppState::runtime`].

use std::time::Instant;

use axp_proto::{
    JobEventFrame, JobPayload, JobStartRequest, JobStatusProto, PROTOCOL_VERSION, SessionId,
    SessionOpenRequest,
};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::{
    TransportError,
    handlers::{
        artifact_error_response, artifact_error_response_with_detail, open_session_with_durability,
        require_header_session,
    },
    jsonrpc::{
        DENIED, INVALID_PARAMS, INVALID_REQUEST, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
        METHOD_NOT_FOUND, NOT_FOUND, PARSE_ERROR, UNAUTHORIZED,
    },
    state::{AppState, McpSessionBinding},
};

pub(crate) const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_MCP_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpToolAnnotations {
    read_only_hint: bool,
    destructive_hint: bool,
    idempotent_hint: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpTool {
    name: String,
    description: String,
    input_schema: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<McpToolAnnotations>,
}

#[derive(Serialize)]
struct McpListToolsResult {
    tools: Vec<McpTool>,
}

#[derive(Deserialize)]
struct CallToolParams {
    name: String,
    #[serde(default)]
    arguments: Option<serde_json::Value>,
}

const MAX_MCP_IMAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_IMAGE_BASE64_BYTES: usize = MAX_MCP_IMAGE_BYTES.div_ceil(3) * 4;

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum CallToolContent {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CallToolResult {
    content: Vec<CallToolContent>,
    is_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    structured_content: Option<serde_json::Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpResource {
    uri: String,
    name: String,
    mime_type: String,
}

#[derive(Serialize)]
struct McpListResourcesResult {
    resources: Vec<McpResource>,
}

#[derive(Deserialize)]
struct ReadResourceParams {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct McpResourceContent {
    uri: String,
    mime_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<String>,
}

#[derive(Serialize)]
struct McpReadResourceResult {
    contents: Vec<McpResourceContent>,
}

/// Axum handler for `POST <base>/mcp`.
///
/// Supports two strictly disjoint authentication modes:
/// 1. Explicit AXP mode (`x-axp-session-id` + `Authorization: Bearer <cap_token>`).
/// 2. MCP auto-session mode (`Authorization: Bearer <bootstrap_token>` + `Mcp-Session-Id`
///    minted as a 256-bit CSPRNG token on `initialize` when server defaults are configured).
pub(crate) async fn mcp_handler(
    State(state): State<AppState>,
    crate::router::PeerLocality(peer_local): crate::router::PeerLocality,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    crate::router::run_to_end(handle_mcp_post(state, headers, peer_local, body)).await
}

async fn handle_mcp_post(
    state: AppState,
    headers: HeaderMap,
    peer_local: bool,
    body: axum::body::Bytes,
) -> Response {
    if !accept_allows_json(&headers) {
        return (
            StatusCode::NOT_ACCEPTABLE,
            [(header::VARY, HeaderValue::from_static("Accept"))],
        )
            .into_response();
    }

    let has_axp_session = headers.contains_key("x-axp-session-id");
    let has_mcp_session = headers.contains_key("mcp-session-id");
    if has_axp_session && has_mcp_session {
        return artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_REQUEST,
            "cannot combine x-axp-session-id and Mcp-Session-Id",
        );
    }

    if let Some(err_resp) = validate_mcp_protocol_version_header(&headers) {
        return err_resp;
    }

    // Authenticate BEFORE parsing body or looking up Mcp-Session-Id (zero existence oracle).
    enum McpAuthMode {
        ExplicitAxp(SessionId),
        AutoExisting(SessionId),
        AutoInitPending,
    }

    let auth_mode = if has_axp_session {
        match require_header_session(&state, &headers) {
            Ok(id) => McpAuthMode::ExplicitAxp(id),
            Err(status) => return artifact_error_response(status, UNAUTHORIZED, "unauthorized"),
        }
    } else {
        if let Err(resp) = verify_mcp_bootstrap_auth(&state, &headers, peer_local) {
            return *resp;
        }
        if has_mcp_session {
            let Some(mcp_id) = extract_single_header(&headers, "mcp-session-id") else {
                return artifact_error_response(
                    StatusCode::BAD_REQUEST,
                    INVALID_PARAMS,
                    "invalid or duplicate Mcp-Session-Id header",
                );
            };
            state.sweep_expired_mcp_sessions().await;
            match lookup_and_touch_mcp_session(&state, mcp_id) {
                Some(axp_sid) => McpAuthMode::AutoExisting(axp_sid),
                None => {
                    return artifact_error_response(
                        StatusCode::NOT_FOUND,
                        NOT_FOUND,
                        "unknown or expired MCP session",
                    );
                }
            }
        } else {
            McpAuthMode::AutoInitPending
        }
    };

    let value: serde_json::Value = match crate::codec::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            let resp = JsonRpcResponse::error(
                serde_json::Value::Null,
                JsonRpcError {
                    code: PARSE_ERROR,
                    message: format!("parse error: {e}"),
                    data: None,
                },
            );
            return crate::codec::json_response(StatusCode::OK, &resp);
        }
    };

    let req = match JsonRpcRequest::from_value(value) {
        Ok(r) => r,
        Err((id, err)) => {
            return crate::codec::json_response(StatusCode::OK, &JsonRpcResponse::error(id, err));
        }
    };

    if req.jsonrpc != "2.0" {
        let id = req.id.unwrap_or(serde_json::Value::Null);
        return crate::codec::json_response(
            StatusCode::OK,
            &JsonRpcResponse::error(
                id,
                JsonRpcError {
                    code: INVALID_REQUEST,
                    message: format!("unsupported jsonrpc version: {:?}", req.jsonrpc),
                    data: None,
                },
            ),
        );
    }
    if !matches!(
        req.id,
        None | Some(
            serde_json::Value::Null | serde_json::Value::Number(_) | serde_json::Value::String(_)
        )
    ) {
        return crate::codec::json_response(
            StatusCode::OK,
            &JsonRpcResponse::error(
                serde_json::Value::Null,
                JsonRpcError {
                    code: INVALID_REQUEST,
                    message: "id must be a string, number, or null".into(),
                    data: None,
                },
            ),
        );
    }

    let (session_id, minted_mcp_session_id) = match auth_mode {
        McpAuthMode::ExplicitAxp(sid) => (sid, None),
        McpAuthMode::AutoExisting(axp_session_id) => (axp_session_id, None),
        McpAuthMode::AutoInitPending => {
            if req.method != "initialize" {
                return artifact_error_response(
                    StatusCode::BAD_REQUEST,
                    INVALID_REQUEST,
                    "Mcp-Session-Id header is required for non-initialize requests",
                );
            }
            match open_mcp_auto_session(&state).await {
                Ok((sid, mcp_id)) => (sid, Some(mcp_id)),
                Err(resp) => return *resp,
            }
        }
    };

    if req.id.is_none() && req.method.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }

    let id = req.id.unwrap_or(serde_json::Value::Null);
    let result = match req.method.as_str() {
        "initialize" => Ok(handle_initialize(&state, &req.params)),
        "tools/list" => handle_tools_list(&state, &session_id),
        "tools/call" => handle_tools_call(&state, &session_id, req.params).await,
        "resources/list" => handle_resources_list(&state, &session_id),
        "resources/read" => handle_resources_read(&state, &session_id, req.params).await,
        _ => {
            return crate::codec::json_response(
                StatusCode::OK,
                &JsonRpcResponse::error(
                    id,
                    JsonRpcError {
                        code: METHOD_NOT_FOUND,
                        message: format!("method not found: {}", req.method),
                        data: None,
                    },
                ),
            );
        }
    };

    let rpc_resp = match result {
        Ok(v) => JsonRpcResponse::success(id, v),
        Err(te) => JsonRpcResponse::error(id, te.to_jsonrpc_error()),
    };
    let mut resp = crate::codec::json_response(StatusCode::OK, &rpc_resp);
    if let Some(mcp_id) = minted_mcp_session_id
        && let Ok(val) = HeaderValue::from_str(&mcp_id)
    {
        resp.headers_mut().insert("mcp-session-id", val);
    }
    resp
}

/// Axum handler for `DELETE <base>/mcp`: terminate an auto-opened MCP session.
pub(crate) async fn mcp_delete_handler(
    State(state): State<AppState>,
    crate::router::PeerLocality(peer_local): crate::router::PeerLocality,
    headers: HeaderMap,
) -> Response {
    crate::router::run_to_end(handle_mcp_delete(state, headers, peer_local)).await
}

async fn handle_mcp_delete(state: AppState, headers: HeaderMap, peer_local: bool) -> Response {
    if headers.contains_key("x-axp-session-id") {
        return artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_REQUEST,
            "DELETE /mcp manages Mcp-Session-Id sessions; use session.close for x-axp-session-id",
        );
    }
    if let Err(resp) = verify_mcp_bootstrap_auth(&state, &headers, peer_local) {
        return *resp;
    }
    let Some(mcp_id) = extract_single_header(&headers, "mcp-session-id") else {
        return artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_PARAMS,
            "missing or duplicate Mcp-Session-Id header",
        );
    };

    state.sweep_expired_mcp_sessions().await;
    let binding = {
        let mut map = state
            .mcp_sessions
            .write()
            .unwrap_or_else(|p| p.into_inner());
        map.remove(mcp_id)
    };
    let Some(binding) = binding else {
        return artifact_error_response(
            StatusCode::NOT_FOUND,
            NOT_FOUND,
            "unknown or expired MCP session",
        );
    };
    let _ = state
        .runtime
        .close_session_async(&binding.axp_session_id)
        .await;
    state.cleanup_ephemeral_workspace(&binding.axp_session_id);
    StatusCode::NO_CONTENT.into_response()
}

fn verify_mcp_bootstrap_auth(
    state: &AppState,
    headers: &HeaderMap,
    peer_local: bool,
) -> Result<(), Box<Response>> {
    if let Some(expected) = &state.policy.bootstrap_token {
        let bearer = crate::router::extract_bearer_token(headers);
        if !bearer.is_some_and(|token| expected.verify(token)) {
            return Err(Box::new(artifact_error_response(
                StatusCode::UNAUTHORIZED,
                UNAUTHORIZED,
                "unauthorized",
            )));
        }
        Ok(())
    } else if state.policy.allow_unauthenticated_mcp_auto_session {
        let is_loopback_host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_loopback_host_header);
        if !peer_local || !is_loopback_host {
            return Err(Box::new(artifact_error_response(
                StatusCode::UNAUTHORIZED,
                UNAUTHORIZED,
                "unauthorized",
            )));
        }
        Ok(())
    } else {
        Err(Box::new(artifact_error_response(
            StatusCode::UNAUTHORIZED,
            UNAUTHORIZED,
            "unauthorized",
        )))
    }
}

fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, _)) = rest.split_once(']') else {
            return false;
        };
        ipv6
    } else if let Some((h, _)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn extract_single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let trimmed = first.to_str().ok()?.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn validate_mcp_protocol_version_header(headers: &HeaderMap) -> Option<Response> {
    let mut values = headers.get_all("mcp-protocol-version").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return Some(artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_PARAMS,
            "duplicate MCP-Protocol-Version header",
        ));
    }
    let Ok(ver) = first.to_str().map(str::trim) else {
        return Some(artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_PARAMS,
            "invalid MCP-Protocol-Version header",
        ));
    };
    if !SUPPORTED_MCP_VERSIONS.contains(&ver) {
        return Some(artifact_error_response(
            StatusCode::BAD_REQUEST,
            INVALID_PARAMS,
            &format!("unsupported MCP-Protocol-Version: {ver}"),
        ));
    }
    None
}

fn accept_allows_json(headers: &HeaderMap) -> bool {
    let mut saw_any = false;
    let mut explicit_json_q: Option<f32> = None;
    let mut app_wild_q: Option<f32> = None;
    let mut any_wild_q: Option<f32> = None;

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
            let Some(media) = parts.next().map(str::trim) else {
                continue;
            };
            let Some((ty, sub)) = media.split_once('/') else {
                continue;
            };
            let ty = ty.trim();
            let sub = sub.trim();
            let mut q = 1.0_f32;
            for param in parts {
                if let Some((k, v)) = param.trim().split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(parsed) = v.trim().parse::<f32>()
                {
                    q = parsed;
                }
            }
            if ty.eq_ignore_ascii_case("application") && sub.eq_ignore_ascii_case("json") {
                explicit_json_q = Some(explicit_json_q.map_or(q, |p| p.max(q)));
            } else if ty.eq_ignore_ascii_case("application") && sub == "*" {
                app_wild_q = Some(app_wild_q.map_or(q, |p| p.max(q)));
            } else if ty == "*" && sub == "*" {
                any_wild_q = Some(any_wild_q.map_or(q, |p| p.max(q)));
            }
        }
    }
    if !saw_any {
        return true;
    }
    explicit_json_q
        .or(app_wild_q)
        .or(any_wild_q)
        .is_some_and(|q| q > 0.0)
}

fn lookup_and_touch_mcp_session(state: &AppState, mcp_id: &str) -> Option<SessionId> {
    let now = Instant::now();
    let idle_ttl = state.policy.mcp_session_idle_ttl;
    let mut map = state
        .mcp_sessions
        .write()
        .unwrap_or_else(|p| p.into_inner());
    let binding = map.get_mut(mcp_id)?;
    if now >= binding.expires_at
        || now.saturating_duration_since(binding.last_active) >= idle_ttl
        || state.sessions.get(&binding.axp_session_id).is_none()
    {
        return None;
    }
    binding.last_active = now;
    Some(binding.axp_session_id.clone())
}

async fn open_mcp_auto_session(state: &AppState) -> Result<(SessionId, String), Box<Response>> {
    if state.policy.default_workspace.is_none()
        || state.policy.default_capabilities.is_none()
        || state.policy.default_sandbox_tier.is_none()
    {
        return Err(Box::new(artifact_error_response(
            StatusCode::FORBIDDEN,
            DENIED,
            "MCP auto-session requires default_workspace, default_capabilities, and default_sandbox_tier",
        )));
    }

    state.sweep_expired_mcp_sessions().await;
    {
        let map = state.mcp_sessions.read().unwrap_or_else(|p| p.into_inner());
        if map.len() >= state.policy.max_mcp_sessions {
            return Err(Box::new(artifact_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                DENIED,
                "maximum concurrent MCP sessions reached",
            )));
        }
    }

    let mut open_req = SessionOpenRequest::v1_0();
    let mut profiles = std::collections::BTreeMap::new();
    for profile in state.policy.effective_enabled_profiles() {
        if axp_proto::is_stable_profile(&profile) {
            profiles.insert(profile, vec!["1.0".to_owned()]);
        }
    }
    if !profiles.is_empty() {
        open_req.profiles = Some(profiles);
    }
    // An MCP session lives with its MCP connection, which a restart ends.
    let opened = open_session_with_durability(state, &open_req, false)
        .await
        .map_err(|err| {
            let rpc = err.to_jsonrpc_error();
            let status = match rpc.code {
                UNAUTHORIZED => StatusCode::UNAUTHORIZED,
                DENIED => StatusCode::FORBIDDEN,
                INVALID_PARAMS => StatusCode::BAD_REQUEST,
                crate::jsonrpc::CONFLICT => StatusCode::CONFLICT,
                crate::jsonrpc::NOT_IMPLEMENTED => StatusCode::NOT_IMPLEMENTED,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Box::new(artifact_error_response_with_detail(
                status,
                rpc.code,
                &rpc.message,
                Some(err.to_error_detail()),
            ))
        })?;

    // Mint a 256-bit CSPRNG Mcp-Session-Id (never expose monotonic s_N IDs).
    let token = axp_core::CapToken::generate().map_err(|e| {
        let _ = state.runtime.close_session(&opened.session_id);
        state.cleanup_ephemeral_workspace(&opened.session_id);
        Box::new(artifact_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::jsonrpc::INTERNAL_ERROR,
            &e.to_string(),
        ))
    })?;
    let mcp_id = format!("mcp_{}", token.expose());
    let now = Instant::now();
    let binding = McpSessionBinding {
        axp_session_id: opened.session_id.clone(),
        last_active: now,
        expires_at: now + state.policy.mcp_session_max_ttl,
    };
    let inserted = {
        let mut map = state
            .mcp_sessions
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if map.len() >= state.policy.max_mcp_sessions {
            false
        } else {
            map.insert(mcp_id.clone(), binding);
            true
        }
    };
    if !inserted {
        let _ = state.runtime.close_session_async(&opened.session_id).await;
        state.cleanup_ephemeral_workspace(&opened.session_id);
        return Err(Box::new(artifact_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            DENIED,
            "maximum concurrent MCP sessions reached",
        )));
    }
    Ok((opened.session_id, mcp_id))
}

fn handle_initialize(state: &AppState, params: &serde_json::Value) -> serde_json::Value {
    let requested = params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .filter(|v| SUPPORTED_MCP_VERSIONS.contains(v))
        .unwrap_or(MCP_PROTOCOL_VERSION);
    let capabilities = if state.policy.mcp_expose_resources {
        serde_json::json!({ "tools": {}, "resources": {} })
    } else {
        serde_json::json!({ "tools": {} })
    };
    let server_name = state
        .policy
        .mcp_server_name
        .as_deref()
        .or_else(|| {
            (state.policy.title != crate::discovery::DEFAULT_DISCOVERY_TITLE)
                .then_some(state.policy.title.as_str())
        })
        .unwrap_or("axp");
    serde_json::json!({
        "protocolVersion": requested,
        "capabilities": capabilities,
        "serverInfo": {
            "name": server_name,
            "version": PROTOCOL_VERSION
        }
    })
}

fn handle_tools_list(
    state: &AppState,
    session_id: &SessionId,
) -> Result<serde_json::Value, TransportError> {
    let index = state.runtime.index(session_id)?;
    let mut tools = Vec::with_capacity(index.entries.len());
    for entry in index.entries {
        let detail = state.runtime.describe(session_id, &entry.name)?;
        let annotations = detail.annotations.map(|ann| McpToolAnnotations {
            read_only_hint: ann.read_only,
            destructive_hint: ann.destructive,
            idempotent_hint: ann.idempotent,
        });
        tools.push(McpTool {
            name: entry.name,
            description: entry.desc,
            input_schema: detail.schema,
            annotations,
        });
    }
    to_json_value(McpListToolsResult { tools })
}

fn to_json_value(value: impl Serialize) -> Result<serde_json::Value, TransportError> {
    serde_json::to_value(value).map_err(|e| TransportError::Internal(e.to_string()))
}

async fn handle_tools_call(
    state: &AppState,
    session_id: &SessionId,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    let call_params: CallToolParams =
        serde_json::from_value(params).map_err(|e| TransportError::InvalidParams(e.to_string()))?;
    let arguments = match call_params.arguments {
        Some(serde_json::Value::Null) | None => serde_json::json!({}),
        Some(v) => v,
    };

    let job_req = JobStartRequest::new(
        session_id.clone(),
        "",
        JobPayload::Capability {
            name: call_params.name,
            params: arguments,
        },
    );

    let job_id = state.runtime.start_job(&job_req).await?;
    let mut stream = state.runtime.attach_job_events(session_id, &job_id, 0)?;

    let mut log_bytes = Vec::new();
    let mut image_contents = Vec::new();
    let mut structured_content = None;
    let mut terminal_status = None;

    while let Some(frame) = stream.next().await {
        match frame {
            JobEventFrame::Log { data, .. } => {
                let chunk = decode_base64(&data)?;
                log_bytes.extend_from_slice(&chunk);
            }
            JobEventFrame::Result { value, .. } => {
                structured_content = Some(value);
            }
            JobEventFrame::Artifact {
                artifact_id,
                media_type,
                byte_len,
                inline_base64,
                ..
            } => {
                if let Some(image) = artifact_frame_to_image(
                    state,
                    session_id,
                    &artifact_id,
                    &media_type,
                    byte_len,
                    inline_base64,
                ) {
                    image_contents.push(image);
                }
            }
            JobEventFrame::Terminal { status, .. } => {
                terminal_status = Some(status);
                break;
            }
            JobEventFrame::AwaitingApproval {
                approval_id,
                summary,
                ..
            } => {
                let _ = state.runtime.cancel_job(session_id, &job_id);
                return to_json_value(CallToolResult {
                    content: vec![CallToolContent::Text {
                        text: format!(
                            "tool requires interactive approval (approval_id={approval_id}): {summary}"
                        ),
                    }],
                    is_error: true,
                    structured_content: None,
                });
            }
            JobEventFrame::Progress { .. } | _ => {}
        }
    }

    if let Some(image) = extract_inline_image(&mut structured_content) {
        image_contents.push(image);
    }

    let is_error = !matches!(terminal_status, Some(JobStatusProto::Exited { code: 0 }));
    let mut text = String::from_utf8_lossy(&log_bytes).into_owned();
    if text.is_empty() {
        match (&terminal_status, structured_content.as_ref()) {
            (Some(JobStatusProto::Failed { reason, .. }), _) => {
                text = reason.clone();
            }
            (Some(JobStatusProto::Killed), _) => {
                text = "job killed".to_owned();
            }
            (Some(JobStatusProto::Interrupted), _) => {
                text = "job interrupted; outcome is unknown".to_owned();
            }
            (_, Some(sc)) if !is_error => {
                text = crate::codec::to_string(sc).map_err(TransportError::Internal)?;
            }
            _ => {}
        }
    }

    let mut content = Vec::with_capacity(1 + image_contents.len());
    if !text.is_empty() || image_contents.is_empty() {
        content.push(CallToolContent::Text { text });
    }
    content.extend(image_contents);

    to_json_value(CallToolResult {
        content,
        is_error,
        structured_content,
    })
}

fn normalize_image_mime(raw: &str) -> Option<String> {
    let base = raw.split(';').next()?.trim();
    let (kind, subtype) = base.split_once('/')?;
    let subtype = subtype.trim();
    let valid_subtype = !subtype.is_empty()
        && subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_'));
    if !kind.eq_ignore_ascii_case("image") || !valid_subtype {
        return None;
    }
    Some(format!("image/{}", subtype.to_ascii_lowercase()))
}

fn session_permits_artifact_read(
    state: &AppState,
    session_id: &SessionId,
    artifact_id: &str,
) -> bool {
    state.sessions.get(session_id).is_some_and(|handle| {
        let session = handle.read().unwrap_or_else(|p| p.into_inner());
        session
            .capabilities
            .permits(&axp_core::RuntimeCapability::ArtifactRead(None))
            || (axp_core::is_valid_artifact_id(artifact_id)
                && session
                    .capabilities
                    .permits(&axp_core::RuntimeCapability::ArtifactRead(Some(
                        artifact_id.to_owned(),
                    ))))
    })
}

fn b64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn check_mcp_image_base64(b64: &str) -> Result<(), &'static str> {
    let bytes = b64.as_bytes();
    if bytes.is_empty() {
        return Err("empty_image");
    }
    if bytes.len() > MAX_MCP_IMAGE_BASE64_BYTES {
        return Err("exceeds_max_size");
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid_base64");
    }
    let chunk_count = bytes.len() / 4;
    let mut padding = 0usize;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let Some(_v0) = b64_sextet(chunk[0]) else {
            return Err("invalid_base64");
        };
        let Some(v1) = b64_sextet(chunk[1]) else {
            return Err("invalid_base64");
        };
        if idx + 1 < chunk_count {
            if b64_sextet(chunk[2]).is_none() || b64_sextet(chunk[3]).is_none() {
                return Err("invalid_base64");
            }
            continue;
        }
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if v1 & 0x0F != 0 {
                    return Err("invalid_base64");
                }
                padding = 2;
            }
            (c2, b'=') => {
                let Some(v2) = b64_sextet(c2) else {
                    return Err("invalid_base64");
                };
                if v2 & 0x03 != 0 {
                    return Err("invalid_base64");
                }
                padding = 1;
            }
            (c2, c3) => {
                if b64_sextet(c2).is_none() || b64_sextet(c3).is_none() {
                    return Err("invalid_base64");
                }
            }
        }
    }
    let decoded_len = chunk_count * 3 - padding;
    if decoded_len > MAX_MCP_IMAGE_BYTES {
        return Err("exceeds_max_size");
    }
    Ok(())
}

fn validate_mcp_image_base64(b64: &str) -> bool {
    check_mcp_image_base64(b64).is_ok()
}

fn artifact_frame_to_image(
    state: &AppState,
    session_id: &SessionId,
    artifact_id: &str,
    media_type: &str,
    byte_len: u64,
    inline_base64: Option<String>,
) -> Option<CallToolContent> {
    let mime_type = normalize_image_mime(media_type)?;
    if byte_len == 0 || byte_len > MAX_MCP_IMAGE_BYTES as u64 {
        return None;
    }
    if !axp_core::is_valid_artifact_id(artifact_id) {
        return None;
    }
    if state.policy.enforce_artifact_read_grant
        && !session_permits_artifact_read(state, session_id, artifact_id)
    {
        return None;
    }
    if let Some(data) = inline_base64 {
        if !validate_mcp_image_base64(&data) {
            return None;
        }
        return Some(CallToolContent::Image { data, mime_type });
    }
    let artifact = state.runtime.artifacts().get(artifact_id)?;
    if artifact.data.is_empty() || artifact.data.len() > MAX_MCP_IMAGE_BYTES {
        return None;
    }
    Some(CallToolContent::Image {
        data: STANDARD.encode(&artifact.data),
        mime_type,
    })
}

fn mark_inline_image_omitted(
    map: &mut serde_json::Map<String, serde_json::Value>,
    reason: &'static str,
) {
    map.insert("image_omitted".to_owned(), serde_json::Value::Bool(true));
    map.insert(
        "image_omitted_reason".to_owned(),
        serde_json::Value::String(reason.to_owned()),
    );
}

fn extract_inline_image(
    structured_content: &mut Option<serde_json::Value>,
) -> Option<CallToolContent> {
    let serde_json::Value::Object(map) = structured_content.as_mut()? else {
        return None;
    };
    let raw_b64 = map.remove("image_base64")?;
    let Some(mime_type) = map
        .get("mime_type")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_image_mime)
    else {
        mark_inline_image_omitted(map, "invalid_mime_type");
        return None;
    };
    let serde_json::Value::String(data) = raw_b64 else {
        mark_inline_image_omitted(map, "invalid_base64");
        return None;
    };
    if let Err(reason) = check_mcp_image_base64(&data) {
        mark_inline_image_omitted(map, reason);
        return None;
    }
    Some(CallToolContent::Image { data, mime_type })
}

fn handle_resources_list(
    state: &AppState,
    session_id: &SessionId,
) -> Result<serde_json::Value, TransportError> {
    if !state.policy.mcp_expose_resources {
        return Err(TransportError::PolicyDenied(
            "MCP resources are disabled by server policy".into(),
        ));
    }
    let resp = state.runtime.list_state(session_id, None)?;
    let resources = resp
        .entries
        .into_iter()
        .map(|entry| McpResource {
            name: entry.uri.clone(),
            uri: entry.uri,
            mime_type: entry.content_type,
        })
        .collect();
    to_json_value(McpListResourcesResult { resources })
}

async fn handle_resources_read(
    state: &AppState,
    session_id: &SessionId,
    params: serde_json::Value,
) -> Result<serde_json::Value, TransportError> {
    if !state.policy.mcp_expose_resources {
        return Err(TransportError::PolicyDenied(
            "MCP resources are disabled by server policy".into(),
        ));
    }
    let read_params: ReadResourceParams =
        serde_json::from_value(params).map_err(|e| TransportError::InvalidParams(e.to_string()))?;
    if let Some(artifact_id) = read_params.uri.strip_prefix("artifact://") {
        if state.policy.enforce_artifact_read_grant
            && !session_permits_artifact_read(state, session_id, artifact_id)
        {
            return Err(TransportError::PolicyDenied(format!(
                "capability denied: requires `artifact.read({artifact_id})`"
            )));
        }
        if !axp_core::is_valid_artifact_id(artifact_id) {
            return Err(TransportError::Runtime(axp_core::Error::StateNotFound {
                uri: read_params.uri,
            }));
        }
        let Some(artifact) = state.runtime.artifacts().get(artifact_id) else {
            return Err(TransportError::Runtime(axp_core::Error::StateNotFound {
                uri: read_params.uri,
            }));
        };
        let (text, blob) = match std::str::from_utf8(&artifact.data) {
            Ok(s) => (Some(s.to_owned()), None),
            Err(_) => (None, Some(STANDARD.encode(&artifact.data))),
        };
        return to_json_value(McpReadResourceResult {
            contents: vec![McpResourceContent {
                uri: read_params.uri,
                mime_type: artifact.meta.media_type,
                text,
                blob,
            }],
        });
    }

    let entry = state
        .runtime
        .read_state_when_known(session_id, &read_params.uri)
        .await?;
    let is_json = entry.content_type.eq_ignore_ascii_case("application/json");
    let text = match entry.value {
        serde_json::Value::String(s) if !is_json => s,
        other => crate::codec::to_string(&other).map_err(TransportError::Internal)?,
    };
    to_json_value(McpReadResourceResult {
        contents: vec![McpResourceContent {
            uri: entry.uri,
            mime_type: entry.content_type,
            text: Some(text),
            blob: None,
        }],
    })
}

fn decode_base64(input: &str) -> Result<Vec<u8>, TransportError> {
    STANDARD
        .decode(input)
        .map_err(|e| TransportError::Internal(format!("invalid base64 data in job log frame: {e}")))
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use std::sync::Arc;

    use axp_core::{
        CapabilityListing, CapabilitySet, Error, ExecutionTrust, InProcessFuture, InProcessOutput,
        InvocationContext, Provider, ProviderRegistry, ResolvedCommand, Result as CoreResult,
        RuntimeCapability, SessionOptions, builtin_registry,
    };
    use axp_proto::{CapabilityAnnotations, CapabilityDetail, EnforcementTier, SessionId};
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        AppState,
        jsonrpc::{METHOD_NOT_FOUND, NOT_FOUND},
        router::build_router,
    };

    struct TestToolProvider;

    impl Provider for TestToolProvider {
        fn id(&self) -> &str {
            "test_mcp"
        }

        fn trust(&self) -> ExecutionTrust {
            ExecutionTrust::TrustedInProcess
        }

        fn index(&self) -> CoreResult<Vec<CapabilityListing>> {
            Ok(vec![
                CapabilityListing {
                    name: "succeed_tool".to_owned(),
                    desc: "Return structured output from the test tool".to_owned(),
                },
                CapabilityListing {
                    name: "json_only_tool".to_owned(),
                    desc: "Return JSON result without stdout bytes".to_owned(),
                },
                CapabilityListing {
                    name: "fail_tool".to_owned(),
                    desc: "Fail execution cleanly for error testing".to_owned(),
                },
                CapabilityListing {
                    name: "hidden_tool".to_owned(),
                    desc: "Hidden capability not granted to test session".to_owned(),
                },
                CapabilityListing {
                    name: "emit_png_tool".to_owned(),
                    desc: "Emit a small PNG image artifact".to_owned(),
                },
                CapabilityListing {
                    name: "emit_skipped_artifacts_tool".to_owned(),
                    desc: "Emit a non-image artifact and an oversized image artifact".to_owned(),
                },
                CapabilityListing {
                    name: "inline_image_tool".to_owned(),
                    desc: "Return structured JSON parameters as the tool result".to_owned(),
                },
            ])
        }

        fn describe(&self, local_name: &str) -> CoreResult<CapabilityDetail> {
            let schema = json!({
                "type": "object",
                "properties": { "input": { "type": "string" } },
                "additionalProperties": true
            });
            match local_name {
                "succeed_tool" => Ok(CapabilityDetail::new(
                    "succeed_tool(input: object): object",
                    schema,
                )
                .with_annotations(
                    CapabilityAnnotations::new()
                        .with_read_only(true)
                        .with_idempotent(true),
                )),
                "json_only_tool" => Ok(CapabilityDetail::new(
                    "json_only_tool(input: object): object",
                    schema,
                )),
                "fail_tool" => Ok(CapabilityDetail::new(
                    "fail_tool(input: object): object",
                    schema,
                )
                .with_annotations(CapabilityAnnotations::new().with_destructive(true))),
                "hidden_tool" => Ok(CapabilityDetail::new(
                    "hidden_tool(input: object): string",
                    schema,
                )),
                "emit_png_tool" => Ok(CapabilityDetail::new(
                    "emit_png_tool(input: object): string",
                    schema,
                )),
                "emit_skipped_artifacts_tool" => Ok(CapabilityDetail::new(
                    "emit_skipped_artifacts_tool(input: object): string",
                    schema,
                )),
                "inline_image_tool" => Ok(CapabilityDetail::new(
                    "inline_image_tool(input: object): object",
                    schema,
                )),
                _ => Err(Error::CapabilityNotFound {
                    name: local_name.to_owned(),
                }),
            }
        }

        fn resolve(&self, _local_name: &str, _params: &Value) -> CoreResult<ResolvedCommand> {
            Err(Error::NotImplemented("TestToolProvider::resolve"))
        }

        fn invoke_in_process<'a>(
            &'a self,
            local_name: &'a str,
            params: &'a Value,
            ctx: InvocationContext,
        ) -> InProcessFuture<'a> {
            match local_name {
                "succeed_tool" => Box::pin(async move {
                    Ok(InProcessOutput::text("hello world").with_result(json!({"answer": 42})))
                }),
                "json_only_tool" => {
                    Box::pin(async move { InProcessOutput::json(&json!({"computed": 99})) })
                }
                "fail_tool" => Box::pin(async move {
                    Err(Error::JobSpawn {
                        reason: "tool blew up".to_owned(),
                    })
                }),
                "hidden_tool" => Box::pin(async move { Ok(InProcessOutput::text("hidden")) }),
                "emit_png_tool" => Box::pin(async move {
                    let emitter = ctx.emitter.expect("job emitter");
                    let png: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
                    emitter.emit_artifact("image/png", axum::body::Bytes::from_static(png))?;
                    Ok(InProcessOutput::text("rendered"))
                }),
                "emit_skipped_artifacts_tool" => Box::pin(async move {
                    let emitter = ctx.emitter.expect("job emitter");
                    emitter
                        .emit_artifact("text/csv", axum::body::Bytes::from_static(b"a,b\n1,2\n"))?;
                    emitter.emit_artifact(
                        "image/png",
                        axum::body::Bytes::from(vec![0u8; MAX_MCP_IMAGE_BYTES + 1]),
                    )?;
                    Ok(InProcessOutput::text("skipped"))
                }),
                "inline_image_tool" => {
                    let payload = params.clone();
                    Box::pin(async move { InProcessOutput::json(&payload) })
                }
                _ => {
                    let name = local_name.to_owned();
                    Box::pin(async move { Err(Error::CapabilityNotFound { name }) })
                }
            }
        }
    }

    fn test_state_and_session(
        grants: Vec<RuntimeCapability>,
    ) -> (AppState, SessionId, String, tempfile::TempDir) {
        let mut registry: ProviderRegistry = builtin_registry();
        registry
            .register(Arc::new(TestToolProvider))
            .expect("register test provider");
        let state = AppState::with_registry(registry);
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
                EnforcementTier::DevNone,
                CapabilitySet::new(grants),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open session");
        (state, sid, token.expose().to_owned(), dir)
    }

    async fn post_mcp(
        router: &axum::Router,
        sid: &SessionId,
        token: &str,
        payload: Value,
    ) -> (StatusCode, Value) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(payload.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json response")
        };
        (status, body)
    }

    #[test]
    fn base64_decoder_round_trips_and_rejects_malformed_input() {
        assert_eq!(decode_base64("").expect("empty"), b"");
        assert_eq!(decode_base64("YQ==").expect("1 byte"), b"a");
        assert_eq!(decode_base64("YWI=").expect("2 bytes"), b"ab");
        assert_eq!(decode_base64("YWJj").expect("3 bytes"), b"abc");
        assert_eq!(decode_base64("AQID").expect("binary"), &[1, 2, 3]);

        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("YQ=a").is_err());
        assert!(decode_base64("YQ==AAAA").is_err());
        assert!(decode_base64("YW!j").is_err());
    }

    #[tokio::test]
    async fn mcp_enforces_origin_and_content_type_middleware() {
        let (state, sid, token, _dir) = test_state_and_session(vec![]);
        let router = build_router(state);
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).to_string();

        let origin_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::ORIGIN, "https://evil.test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);

        let missing_ct = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let wrong_ct = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(wrong_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn mcp_requires_valid_bearer_and_session_header_returning_401() {
        let (state, sid, token, _dir) = test_state_and_session(vec![]);
        let router = build_router(state.clone());
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).to_string();

        let missing_auth = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing_auth.status(), StatusCode::UNAUTHORIZED);

        let missing_sid = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(body.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(missing_sid.status(), StatusCode::UNAUTHORIZED);

        let dup_sid = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("x-axp-session-id", &sid.0)
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body.clone()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(dup_sid.status(), StatusCode::UNAUTHORIZED);

        let bad_token = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer ct_wrong")
                    .header("x-axp-session-id", &sid.0)
                    .body(Body::from(body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(bad_token.status(), StatusCode::UNAUTHORIZED);

        state.runtime.close_session(&sid).expect("close session");
        let (closed_status, _) = post_mcp(
            &router,
            &sid,
            &token,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        )
        .await;
        assert_eq!(closed_status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_initialize_notifications_and_unknown_method() {
        let (state, sid, token, _dir) = test_state_and_session(vec![]);
        let router = build_router(state);

        let (init_status, init_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
        )
        .await;
        assert_eq!(init_status, StatusCode::OK);
        assert_eq!(init_body["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(
            init_body["result"]["capabilities"],
            json!({"tools": {}, "resources": {}})
        );
        assert_eq!(
            init_body["result"]["serverInfo"],
            json!({"name": "axp", "version": PROTOCOL_VERSION})
        );

        let (notif_status, notif_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
        )
        .await;
        assert_eq!(notif_status, StatusCode::ACCEPTED);
        assert_eq!(notif_body, Value::Null);

        let (other_notif_status, _) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled"
            }),
        )
        .await;
        assert_eq!(other_notif_status, StatusCode::ACCEPTED);

        let (unknown_status, unknown_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/list"
            }),
        )
        .await;
        assert_eq!(unknown_status, StatusCode::OK);
        assert_eq!(unknown_body["error"]["code"], METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_tools_list_filters_by_session_grants_and_maps_annotations() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("succeed_tool".into())]);
        let router = build_router(state);

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let tools = body["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "succeed_tool");
        assert_eq!(
            tools[0]["description"],
            "Return structured output from the test tool"
        );
        assert_eq!(
            tools[0]["inputSchema"],
            json!({
                "type": "object",
                "properties": { "input": { "type": "string" } },
                "additionalProperties": true
            })
        );
        assert_eq!(
            tools[0]["annotations"],
            json!({
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            })
        );
    }

    #[tokio::test]
    async fn mcp_tools_call_returns_structured_content_and_is_error() {
        let (state, sid, token, _dir) = test_state_and_session(vec![
            RuntimeCapability::Tool("succeed_tool".into()),
            RuntimeCapability::Tool("fail_tool".into()),
        ]);
        let router = build_router(state);

        let (ok_status, ok_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "succeed_tool"
                }
            }),
        )
        .await;
        assert_eq!(ok_status, StatusCode::OK);
        assert_eq!(
            ok_body["result"],
            json!({
                "content": [{ "type": "text", "text": "hello world" }],
                "isError": false,
                "structuredContent": { "answer": 42 }
            })
        );

        let (err_status, err_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "fail_tool",
                    "arguments": {}
                }
            }),
        )
        .await;
        assert_eq!(err_status, StatusCode::OK);
        assert_eq!(err_body["result"]["isError"], true);
        let text = err_body["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            text.contains("tool blew up"),
            "expected failure reason in text, got: {text}"
        );
        assert!(err_body["result"].get("structuredContent").is_none());
    }

    #[tokio::test]
    async fn mcp_resources_list_and_read_expose_host_state() {
        let (state, sid, token, _dir) = test_state_and_session(vec![]);
        state
            .runtime
            .state()
            .set("state://mesh/a", "application/json", json!({"nodes": 10}));
        state
            .runtime
            .state()
            .set("state://notes/readme", "text/plain", json!("hello notes"));
        let router = build_router(state);

        let (list_status, list_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "resources/list",
                "params": {}
            }),
        )
        .await;
        assert_eq!(list_status, StatusCode::OK);
        assert_eq!(
            list_body["result"]["resources"],
            json!([
                {
                    "uri": "state://mesh/a",
                    "name": "state://mesh/a",
                    "mimeType": "application/json"
                },
                {
                    "uri": "state://notes/readme",
                    "name": "state://notes/readme",
                    "mimeType": "text/plain"
                }
            ])
        );

        let (json_status, json_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "resources/read",
                "params": { "uri": "state://mesh/a" }
            }),
        )
        .await;
        assert_eq!(json_status, StatusCode::OK);
        assert_eq!(
            json_body["result"]["contents"],
            json!([{
                "uri": "state://mesh/a",
                "mimeType": "application/json",
                "text": "{\"nodes\":10}"
            }])
        );

        let (text_status, text_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "resources/read",
                "params": { "uri": "state://notes/readme" }
            }),
        )
        .await;
        assert_eq!(text_status, StatusCode::OK);
        assert_eq!(
            text_body["result"]["contents"],
            json!([{
                "uri": "state://notes/readme",
                "mimeType": "text/plain",
                "text": "hello notes"
            }])
        );

        let (missing_status, missing_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "resources/read",
                "params": { "uri": "state://missing" }
            }),
        )
        .await;
        assert_eq!(missing_status, StatusCode::OK);
        assert_eq!(missing_body["error"]["code"], NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_tools_call_serializes_structured_content_into_text_when_stdout_empty() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("json_only_tool".into())]);
        let router = build_router(state);

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "json_only_tool"
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["result"],
            json!({
                "content": [{ "type": "text", "text": "{\"computed\":99}" }],
                "isError": false,
                "structuredContent": { "computed": 99 }
            })
        );
    }

    #[tokio::test]
    async fn mcp_resources_read_exposes_utf8_and_binary_artifacts_and_maps_missing() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::ArtifactRead(None)]);
        let csv_meta = state
            .runtime
            .artifacts()
            .put("text/csv", axum::body::Bytes::from_static(b"a,b\n1,2\n"))
            .expect("put csv");
        let bin_bytes: &[u8] = &[0xff, 0x00, 0xfe, 0x01];
        let bin_meta = state
            .runtime
            .artifacts()
            .put(
                "application/octet-stream",
                axum::body::Bytes::copy_from_slice(bin_bytes),
            )
            .expect("put bin");
        let router = build_router(state);

        let (csv_status, csv_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 40,
                "method": "resources/read",
                "params": { "uri": format!("artifact://{}", csv_meta.id) }
            }),
        )
        .await;
        assert_eq!(csv_status, StatusCode::OK);
        assert_eq!(
            csv_body["result"]["contents"],
            json!([{
                "uri": format!("artifact://{}", csv_meta.id),
                "mimeType": "text/csv",
                "text": "a,b\n1,2\n"
            }])
        );

        let (bin_status, bin_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "resources/read",
                "params": { "uri": format!("artifact://{}", bin_meta.id) }
            }),
        )
        .await;
        assert_eq!(bin_status, StatusCode::OK);
        assert_eq!(
            bin_body["result"]["contents"],
            json!([{
                "uri": format!("artifact://{}", bin_meta.id),
                "mimeType": "application/octet-stream",
                "blob": STANDARD.encode(bin_bytes)
            }])
        );

        let (missing_status, missing_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "resources/read",
                "params": { "uri": "artifact://nonexistent" }
            }),
        )
        .await;
        assert_eq!(missing_status, StatusCode::OK);
        assert_eq!(missing_body["error"]["code"], NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_auto_session_opens_v0_2_with_default_workspace_empty() {
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_allow_in_process_providers(true)
            .with_allow_unauthenticated_mcp_auto_session(true)
            .with_default_workspace_empty()
            .with_default_sandbox_tier(EnforcementTier::DevNone)
            .with_default_capabilities_wire(&[axp_proto::Capability("tool:succeed_tool".into())])
            .expect("strict default capabilities");
        let mut registry = builtin_registry();
        registry
            .register(Arc::new(TestToolProvider))
            .expect("register test provider");
        let state = AppState::with_registry(registry).with_policy(policy);
        let router = build_router(state.clone());

        let loopback =
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000)));
        let init_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .extension(loopback)
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {}
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(init_resp.status(), StatusCode::OK);
        let mcp_sid = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("mcp-session-id header")
            .to_owned();

        let axp_sid = state
            .mcp_sessions
            .read()
            .expect("mcp_sessions lock")
            .get(&mcp_sid)
            .expect("binding")
            .axp_session_id
            .clone();
        {
            let session = state.sessions.get(&axp_sid).expect("session");
            let guard = session.read().expect("session lock");
            assert!(guard.is_v1());
            assert!(guard.workspace.is_none());
            assert!(guard.resources.is_empty());
        }

        let call_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .extension(loopback)
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("mcp-session-id", &mcp_sid)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": { "name": "succeed_tool" }
                        })
                        .to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(call_resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &to_bytes(call_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert!(body.get("error").is_none(), "unexpected error: {body}");
        assert_eq!(body["result"]["isError"], false);
    }

    fn unauthenticated_mcp_auto_session_state() -> AppState {
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_allow_unauthenticated_mcp_auto_session(true)
            .with_allowed_hosts(["evil.example"])
            .with_default_workspace_empty()
            .with_default_sandbox_tier(EnforcementTier::DevNone)
            .with_default_capabilities_wire(&[])
            .expect("empty default capabilities");
        AppState::with_registry(builtin_registry()).with_policy(policy)
    }

    fn mcp_init_request(host: &str, peer: Option<std::net::SocketAddr>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(addr) = peer {
            builder = builder.extension(axum::extract::ConnectInfo(addr));
        }
        builder
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {}
                })
                .to_string(),
            ))
            .expect("request")
    }

    #[tokio::test]
    async fn mcp_unauthenticated_auto_session_enforces_local_peer_and_loopback_host() {
        let state = unauthenticated_mcp_auto_session_state();
        let router = build_router(state.clone());

        let v4_loopback: std::net::SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let v6_loopback: std::net::SocketAddr = "[::1]:41002".parse().unwrap();
        let v4_mapped_loopback: std::net::SocketAddr = "[::ffff:127.0.0.1]:41003".parse().unwrap();
        let remote_v4: std::net::SocketAddr = "203.0.113.10:41004".parse().unwrap();
        let remote_v6: std::net::SocketAddr = "[2001:db8::1]:41005".parse().unwrap();
        let remote_v4_mapped: std::net::SocketAddr = "[::ffff:203.0.113.10]:41006".parse().unwrap();

        // Loopback peers (IPv4, IPv6, IPv4-mapped loopback) with loopback Host are accepted.
        let resp = router
            .clone()
            .oneshot(mcp_init_request("localhost", Some(v4_loopback)))
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let mcp_sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("mcp-session-id header")
            .to_owned();

        let resp = router
            .clone()
            .oneshot(mcp_init_request("localhost", Some(v6_loopback)))
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = router
            .clone()
            .oneshot(mcp_init_request("localhost", Some(v4_mapped_loopback)))
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);

        // Remote peers with spoofed Host: localhost are refused.
        for remote in [remote_v4, remote_v6, remote_v4_mapped] {
            let resp = router
                .clone()
                .oneshot(mcp_init_request("localhost", Some(remote)))
                .await
                .expect("response");
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "remote peer {remote} must be refused"
            );
        }

        // Missing peer address (no ConnectInfo) is refused.
        let resp = router
            .clone()
            .oneshot(mcp_init_request("localhost", None))
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Loopback peer with foreign Host (even if allowlisted for middleware) is refused.
        let resp = router
            .clone()
            .oneshot(mcp_init_request("evil.example", Some(v4_loopback)))
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // DELETE /mcp from a remote peer or with no peer is refused and leaves the session intact.
        for peer in [Some(remote_v4), None] {
            let mut builder = Request::builder()
                .method(Method::DELETE)
                .uri("/mcp")
                .header(header::HOST, "localhost")
                .header("mcp-session-id", &mcp_sid);
            if let Some(addr) = peer {
                builder = builder.extension(axum::extract::ConnectInfo(addr));
            }
            let resp = router
                .clone()
                .oneshot(builder.body(Body::empty()).expect("delete request"))
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert!(
                state
                    .mcp_sessions
                    .read()
                    .expect("mcp_sessions lock")
                    .contains_key(&mcp_sid),
                "refused DELETE must not remove MCP session"
            );
        }

        // DELETE /mcp from a loopback peer succeeds.
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/mcp")
                    .extension(axum::extract::ConnectInfo(v4_loopback))
                    .header(header::HOST, "localhost")
                    .header("mcp-session-id", &mcp_sid)
                    .body(Body::empty())
                    .expect("delete request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn mcp_unauthenticated_auto_session_accepts_tcp_loopback_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let state = unauthenticated_mcp_auto_session_state();
        let server = tokio::spawn(async move {
            crate::serve_with_shutdown(listener, state, async move {
                let _ = rx.await;
            })
            .await
        });

        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        })
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect loopback");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "expected HTTP 200 over TCP loopback, got: {resp}"
        );
        assert!(
            resp.to_ascii_lowercase().contains("\rmcp-session-id:")
                || resp.to_ascii_lowercase().contains("\nmcp-session-id:"),
            "expected mcp-session-id header, got: {resp}"
        );

        let _ = tx.send(());
        server
            .await
            .expect("server join")
            .expect("serve_with_shutdown ok");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_unauthenticated_auto_session_accepts_unix_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("run").join("axp-mcp.sock");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server_path = sock_path.clone();
        let state = unauthenticated_mcp_auto_session_state();
        let server = tokio::spawn(async move {
            crate::serve_unix_with_shutdown(&server_path, state, async move {
                let _ = rx.await;
            })
            .await
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match tokio::net::UnixStream::connect(&sock_path).await {
                Ok(s) => break s,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(err) => panic!("failed to connect to UDS: {err}"),
            }
        };

        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        })
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "expected HTTP 200 over UDS, got: {resp}"
        );
        let mcp_sid = resp
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("mcp-session-id")
                    .then(|| v.trim().to_owned())
            })
            .expect("mcp-session-id header over UDS");

        let mut del_stream = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("connect UDS for DELETE");
        let del_req = format!(
            "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {mcp_sid}\r\nConnection: close\r\n\r\n"
        );
        del_stream
            .write_all(del_req.as_bytes())
            .await
            .expect("write delete");
        let mut del_buf = Vec::new();
        del_stream
            .read_to_end(&mut del_buf)
            .await
            .expect("read delete");
        let del_resp = String::from_utf8_lossy(&del_buf);
        assert!(
            del_resp.starts_with("HTTP/1.1 204 No Content"),
            "expected HTTP 204 for DELETE over UDS, got: {del_resp}"
        );

        let _ = tx.send(());
        server
            .await
            .expect("server join")
            .expect("serve_unix_with_shutdown ok");
    }

    #[test]
    fn handle_initialize_resolves_server_info_name() {
        use crate::ServerPolicy;

        let default_state = AppState::with_registry(builtin_registry());
        let default_res = handle_initialize(&default_state, &json!({}));
        assert_eq!(default_res["serverInfo"]["name"], "axp");

        let titled_policy = ServerPolicy::default()
            .with_title("My Custom Host")
            .expect("title");
        let titled_state = AppState::with_registry(builtin_registry())
            .try_with_policy(titled_policy)
            .expect("titled policy");
        let titled_res = handle_initialize(&titled_state, &json!({}));
        assert_eq!(titled_res["serverInfo"]["name"], "My Custom Host");

        let named_policy = ServerPolicy::default()
            .with_title("My Custom Host")
            .expect("title")
            .with_mcp_server_name("custom-mcp-edge")
            .expect("mcp_server_name");
        let named_state = AppState::with_registry(builtin_registry())
            .try_with_policy(named_policy)
            .expect("named policy");
        let named_res = handle_initialize(&named_state, &json!({}));
        assert_eq!(named_res["serverInfo"]["name"], "custom-mcp-edge");
    }

    #[tokio::test]
    async fn mcp_tools_call_emits_image_block_for_image_artifact() {
        let (state, sid, token, _dir) = test_state_and_session(vec![
            RuntimeCapability::Tool("emit_png_tool".into()),
            RuntimeCapability::ArtifactRead(None),
        ]);
        let router = build_router(state);
        let png: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": { "name": "emit_png_tool" }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(
            body["result"]["content"],
            json!([
                { "type": "text", "text": "rendered" },
                { "type": "image", "data": STANDARD.encode(png), "mimeType": "image/png" }
            ])
        );
    }

    #[tokio::test]
    async fn mcp_tools_call_skips_non_image_and_oversized_artifacts() {
        let (state, sid, token, _dir) = test_state_and_session(vec![
            RuntimeCapability::Tool("emit_skipped_artifacts_tool".into()),
            RuntimeCapability::ArtifactRead(None),
        ]);
        let router = build_router(state);

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": { "name": "emit_skipped_artifacts_tool" }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(
            body["result"]["content"],
            json!([{ "type": "text", "text": "skipped" }])
        );
    }

    #[tokio::test]
    async fn mcp_tools_call_extracts_inline_image_base64_and_strips_from_text_and_structured() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("inline_image_tool".into())]);
        let router = build_router(state);
        let b64 = STANDARD.encode(b"\xff\xd8\xff\xe0jpeg");

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": b64,
                        "mime_type": " Image/JPEG; charset=utf-8 ",
                        "width": 800,
                        "height": 600
                    }
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);
        let content = body["result"]["content"].as_array().expect("content array");
        assert!(content.iter().any(|item| {
            item["type"] == "image" && item["data"] == b64 && item["mimeType"] == "image/jpeg"
        }));
        for item in content {
            if item["type"] == "text" {
                let text = item["text"].as_str().expect("text string");
                assert!(
                    !text.contains(&b64),
                    "base64 must not appear in text block: {text}"
                );
            }
        }
        let structured = &body["result"]["structuredContent"];
        assert!(structured.get("image_base64").is_none());
        assert_eq!(structured["width"], 800);
        assert_eq!(structured["height"], 600);
        assert_eq!(structured["mime_type"], " Image/JPEG; charset=utf-8 ");
    }

    #[tokio::test]
    async fn mcp_tools_call_ignores_inline_image_with_non_image_mime_or_invalid_base64() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("inline_image_tool".into())]);
        let router = build_router(state);
        let b64 = STANDARD.encode(b"plain-text");

        let (mime_status, mime_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 53,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": b64,
                        "mime_type": "text/plain"
                    }
                }
            }),
        )
        .await;
        assert_eq!(mime_status, StatusCode::OK);
        let mime_content = mime_body["result"]["content"]
            .as_array()
            .expect("content array");
        assert!(mime_content.iter().all(|item| item["type"] != "image"));

        let (b64_status, b64_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 54,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": "not!valid!base64",
                        "mime_type": "image/png"
                    }
                }
            }),
        )
        .await;
        assert_eq!(b64_status, StatusCode::OK);
        let b64_content = b64_body["result"]["content"]
            .as_array()
            .expect("content array");
        assert!(b64_content.iter().all(|item| item["type"] != "image"));

        let (empty_status, empty_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 55,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": "",
                        "mime_type": "image/png"
                    }
                }
            }),
        )
        .await;
        assert_eq!(empty_status, StatusCode::OK);
        let empty_content = empty_body["result"]["content"]
            .as_array()
            .expect("content array");
        assert!(empty_content.iter().all(|item| item["type"] != "image"));

        let (bad_sub_status, bad_sub_body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 56,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": b64,
                        "mime_type": "image/png foo"
                    }
                }
            }),
        )
        .await;
        assert_eq!(bad_sub_status, StatusCode::OK);
        let bad_sub_content = bad_sub_body["result"]["content"]
            .as_array()
            .expect("content array");
        assert!(bad_sub_content.iter().all(|item| item["type"] != "image"));
    }

    #[tokio::test]
    async fn mcp_tools_call_respects_artifact_read_grant_for_image_artifacts() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("emit_png_tool".into())]);
        assert!(state.policy.enforce_artifact_read_grant);
        let router = build_router(state);

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 55,
                "method": "tools/call",
                "params": { "name": "emit_png_tool" }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(
            body["result"]["content"],
            json!([{ "type": "text", "text": "rendered" }])
        );
    }

    #[test]
    fn validate_mcp_image_base64_checks_rfc4648_canonical_padding_without_alloc() {
        assert!(validate_mcp_image_base64(&STANDARD.encode(b"a")));
        assert!(validate_mcp_image_base64(&STANDARD.encode(b"ab")));
        assert!(validate_mcp_image_base64(&STANDARD.encode(b"abc")));
        assert!(validate_mcp_image_base64(&STANDARD.encode(b"abcdef")));

        assert!(!validate_mcp_image_base64(""));
        assert!(!validate_mcp_image_base64("abc")); // not multiple of 4
        assert!(validate_mcp_image_base64("AQ==")); // valid 1 byte (0x01)
        assert!(!validate_mcp_image_base64("AR==")); // non-canonical trailing bits for `==`
        assert!(!validate_mcp_image_base64("AAB=")); // non-canonical trailing bits for `=`
        assert!(!validate_mcp_image_base64("AA==AAAA")); // misplaced padding in non-final chunk
        assert!(!validate_mcp_image_base64("AA=A")); // `=` at index 2 without index 3
        assert!(!validate_mcp_image_base64("AA_A")); // invalid URL-safe char `_`
        assert!(!validate_mcp_image_base64("AA\nA")); // whitespace
    }

    #[test]
    fn extract_inline_image_strips_oversized_and_invalid_payloads_from_structured_content() {
        let oversized_b64 = STANDARD.encode(vec![0u8; MAX_MCP_IMAGE_BYTES + 1]);
        let mut oversized = Some(json!({
            "image_base64": oversized_b64,
            "mime_type": "image/png",
            "width": 1920
        }));
        assert!(extract_inline_image(&mut oversized).is_none());
        let oversized_obj = oversized.expect("structured content remains");
        assert!(oversized_obj.get("image_base64").is_none());
        assert_eq!(oversized_obj["image_omitted"], true);
        assert_eq!(oversized_obj["image_omitted_reason"], "exceeds_max_size");
        assert_eq!(oversized_obj["width"], 1920);

        let mut bad_mime = Some(json!({
            "image_base64": STANDARD.encode(b"plain-text"),
            "mime_type": "text/plain"
        }));
        assert!(extract_inline_image(&mut bad_mime).is_none());
        let bad_mime_obj = bad_mime.expect("structured content remains");
        assert!(bad_mime_obj.get("image_base64").is_none());
        assert_eq!(bad_mime_obj["image_omitted"], true);
        assert_eq!(bad_mime_obj["image_omitted_reason"], "invalid_mime_type");

        let mut bad_b64 = Some(json!({
            "image_base64": "AR==",
            "mime_type": "image/png"
        }));
        assert!(extract_inline_image(&mut bad_b64).is_none());
        let bad_b64_obj = bad_b64.expect("structured content remains");
        assert!(bad_b64_obj.get("image_base64").is_none());
        assert_eq!(bad_b64_obj["image_omitted"], true);
        assert_eq!(bad_b64_obj["image_omitted_reason"], "invalid_base64");

        let mut empty = Some(json!({
            "image_base64": "",
            "mime_type": "image/png"
        }));
        assert!(extract_inline_image(&mut empty).is_none());
        let empty_obj = empty.expect("structured content remains");
        assert!(empty_obj.get("image_base64").is_none());
        assert_eq!(empty_obj["image_omitted"], true);
        assert_eq!(empty_obj["image_omitted_reason"], "empty_image");
    }

    #[tokio::test]
    async fn mcp_tools_call_strips_rejected_inline_image_from_structured_and_text() {
        let (state, sid, token, _dir) =
            test_state_and_session(vec![RuntimeCapability::Tool("inline_image_tool".into())]);
        let router = build_router(state);
        let b64 = STANDARD.encode(b"secret-non-image-payload");

        let (status, body) = post_mcp(
            &router,
            &sid,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 57,
                "method": "tools/call",
                "params": {
                    "name": "inline_image_tool",
                    "arguments": {
                        "image_base64": b64,
                        "mime_type": "text/plain",
                        "label": "kept"
                    }
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let content = body["result"]["content"].as_array().expect("content array");
        assert!(content.iter().all(|item| item["type"] != "image"));
        for item in content {
            if item["type"] == "text" {
                let text = item["text"].as_str().expect("text string");
                assert!(
                    !text.contains(&b64),
                    "rejected base64 must not leak into text block: {text}"
                );
            }
        }
        let structured = &body["result"]["structuredContent"];
        assert!(structured.get("image_base64").is_none());
        assert_eq!(structured["image_omitted"], true);
        assert_eq!(structured["image_omitted_reason"], "invalid_mime_type");
        assert_eq!(structured["label"], "kept");
    }
}
