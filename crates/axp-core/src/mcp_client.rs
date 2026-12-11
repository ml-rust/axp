//! Live MCP stdio client provider for `axp-core`.
//!
//! [`McpStdioClientProvider`] spawns a local MCP server over stdio, performs the
//! JSON-RPC 2.0 `initialize` -> `notifications/initialized` -> paginated
//! `tools/list` handshake, and exposes discovered tools through [`Provider`].

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::process::Stdio;

use axp_proto::{CapabilityAnnotations, CapabilityDetail, PROTOCOL_VERSION};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::{
    Error, ExecutionTrust, InProcessFuture, InProcessOutput, InvocationContext, Provider, Result,
    provider::{CapabilityListing, ResolvedCommand},
};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const DESC_MIN_BYTES: usize = axp_proto::MIN_CAPABILITY_DESC_LEN;
const DESC_MAX_BYTES: usize = axp_proto::MAX_CAPABILITY_DESC_LEN;

#[derive(Debug, Clone)]
struct McpDiscoveredTool {
    name: String,
    desc: String,
    schema: serde_json::Value,
    annotations: Option<CapabilityAnnotations>,
}

#[derive(Debug)]
struct McpStdioTransport {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    read_buf: Vec<u8>,
    next_id: u64,
}

impl McpStdioTransport {
    async fn send_json(&mut self, value: &serde_json::Value) -> Result<()> {
        let mut line = serde_json::to_vec(value).map_err(|err| Error::JobSpawn {
            reason: format!("failed to serialize MCP JSON-RPC message: {err}"),
        })?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .await
            .map_err(|err| Error::JobSpawn {
                reason: format!("failed to write to MCP stdio server: {err}"),
            })?;
        self.stdin.flush().await.map_err(|err| Error::JobSpawn {
            reason: format!("failed to flush MCP stdio server stdin: {err}"),
        })
    }

    async fn read_response_for_id(&mut self, expected_id: u64) -> Result<serde_json::Value> {
        loop {
            let bytes_read = self
                .stdout
                .read_until(b'\n', &mut self.read_buf)
                .await
                .map_err(|err| Error::JobSpawn {
                    reason: format!("failed to read from MCP stdio server: {err}"),
                })?;

            if bytes_read == 0 && self.read_buf.is_empty() {
                return Err(Error::JobSpawn {
                    reason: "MCP stdio server closed stdout unexpectedly".to_owned(),
                });
            }

            let raw = std::mem::take(&mut self.read_buf);
            let line = String::from_utf8(raw).map_err(|err| Error::JobSpawn {
                reason: format!("MCP stdio server emitted non-UTF-8 output: {err}"),
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if bytes_read == 0 {
                    return Err(Error::JobSpawn {
                        reason: "MCP stdio server closed stdout unexpectedly".to_owned(),
                    });
                }
                continue;
            }

            let msg: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|err| Error::JobSpawn {
                    reason: format!("invalid JSON from MCP stdio server: {err}"),
                })?;

            if msg.get("id").and_then(serde_json::Value::as_u64) == Some(expected_id) {
                return Ok(msg);
            }

            if let Some(err_obj) = msg
                .get("id")
                .filter(|id| id.is_null())
                .and_then(|_| msg.get("error"))
                .filter(|v| !v.is_null())
            {
                return Err(Error::JobSpawn {
                    reason: format_jsonrpc_error(err_obj),
                });
            }

            if bytes_read == 0 {
                return Err(Error::JobSpawn {
                    reason: "MCP stdio server closed stdout unexpectedly".to_owned(),
                });
            }
        }
    }

    async fn send_request(&mut self, method: &str, params: serde_json::Value) -> Result<u64> {
        let req_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        self.send_json(&req).await?;
        Ok(req_id)
    }

    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let req_id = self.send_request(method, params).await?;
        let msg = self.read_response_for_id(req_id).await?;
        extract_jsonrpc_result(msg)
    }
}

struct ConnectProcessGuard {
    pgid: Option<u32>,
}

impl ConnectProcessGuard {
    fn disarm(&mut self) -> Option<u32> {
        self.pgid.take()
    }
}

impl Drop for ConnectProcessGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid {
            let _ = axp_sandbox::kill_process_group(pgid);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListToolsResult {
    #[serde(default)]
    tools: Vec<McpToolDef>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpToolDef {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    input_schema: Option<serde_json::Value>,
    #[serde(default)]
    annotations: Option<McpToolAnnotationsDef>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpToolAnnotationsDef {
    #[serde(default)]
    read_only_hint: bool,
    #[serde(default)]
    destructive_hint: bool,
    #[serde(default)]
    idempotent_hint: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallToolResponse {
    #[serde(default)]
    content: Vec<McpContentPart>,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    structured_content: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct McpContentPart {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

/// Live MCP stdio client provider exposing discovered tools through [`Provider`].
///
/// Spawns a local MCP server process in its own process group, performs the
/// MCP JSON-RPC 2.0 handshake and paginated `tools/list` discovery during
/// [`Self::connect`], and executes tool calls in-process over a serialized
/// `tokio::sync::Mutex` transport.
pub struct McpStdioClientProvider {
    id: String,
    tools: HashMap<String, McpDiscoveredTool>,
    pgid: Option<u32>,
    transport: Mutex<McpStdioTransport>,
}

impl std::fmt::Debug for McpStdioClientProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpStdioClientProvider")
            .field("id", &self.id)
            .field("tool_count", &self.tools.len())
            .field("pgid", &self.pgid)
            .finish_non_exhaustive()
    }
}

impl Drop for McpStdioClientProvider {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid {
            let _ = axp_sandbox::kill_process_group(pgid);
        }
    }
}

impl McpStdioClientProvider {
    /// Spawn `program` with `args`, complete the MCP stdio handshake, and
    /// discover all advertised tools via paginated `tools/list`.
    ///
    /// Returns [`Error::CapabilityParse`] if `provider_id` or a discovered tool
    /// name is empty or contains `:` or whitespace,
    /// [`Error::DuplicateCapability`] if the server lists duplicate tool names,
    /// or [`Error::JobSpawn`] on process spawn, transport, or protocol error.
    pub async fn connect(
        provider_id: impl Into<String>,
        program: impl Into<String>,
        args: Vec<String>,
    ) -> Result<Self> {
        let provider_id = provider_id.into();
        validate_identifier("provider id", &provider_id)?;

        let program = program.into();
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|err| Error::JobSpawn {
            reason: format!("failed to spawn MCP stdio server `{program}`: {err}"),
        })?;
        let mut pg_guard = ConnectProcessGuard { pgid: child.id() };

        let stdin = child.stdin.take().ok_or_else(|| Error::JobSpawn {
            reason: "MCP stdio server missing piped stdin".to_owned(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| Error::JobSpawn {
            reason: "MCP stdio server missing piped stdout".to_owned(),
        })?;

        let mut transport = McpStdioTransport {
            _child: child,
            stdin,
            stdout: BufReader::new(stdout),
            read_buf: Vec::new(),
            next_id: 1,
        };

        let init_params = serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "axp",
                "version": PROTOCOL_VERSION,
            }
        });
        let _init_result = transport.request("initialize", init_params).await?;

        transport
            .send_json(&serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }))
            .await?;

        let tools = discover_tools(&provider_id, &mut transport).await?;
        let pgid = pg_guard.disarm();

        Ok(Self {
            id: provider_id,
            tools,
            pgid,
            transport: Mutex::new(transport),
        })
    }
}

impl Provider for McpStdioClientProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn trust(&self) -> ExecutionTrust {
        ExecutionTrust::TrustedInProcess
    }

    fn index(&self) -> Result<Vec<CapabilityListing>> {
        let mut listings: Vec<CapabilityListing> = self
            .tools
            .values()
            .map(|tool| CapabilityListing {
                name: tool.name.clone(),
                desc: tool.desc.clone(),
            })
            .collect();
        listings.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listings)
    }

    fn describe(&self, local_name: &str) -> Result<CapabilityDetail> {
        self.tools
            .get(local_name)
            .map(|tool| CapabilityDetail {
                signature: format!("{}(input: object): string", tool.name),
                schema: tool.schema.clone(),
                output_schema: None,
                annotations: tool.annotations,
            })
            .ok_or_else(|| Error::CapabilityNotFound {
                name: local_name.to_owned(),
            })
    }

    fn resolve(&self, _local_name: &str, _params: &serde_json::Value) -> Result<ResolvedCommand> {
        Err(Error::NotImplemented("McpStdioClientProvider::resolve"))
    }

    fn invoke_in_process<'a>(
        &'a self,
        local_name: &'a str,
        params: &'a serde_json::Value,
        ctx: InvocationContext,
    ) -> InProcessFuture<'a> {
        if !self.tools.contains_key(local_name) {
            let name = local_name.to_owned();
            return Box::pin(async move { Err(Error::CapabilityNotFound { name }) });
        }

        Box::pin(async move {
            if ctx.cancel_token.is_cancelled() {
                return Err(Error::JobCancelled);
            }

            if ctx.dry_run {
                return InProcessOutput::json(&serde_json::json!({
                    "dry_run": true,
                    "kind": "capability",
                    "name": local_name,
                    "params": params,
                }));
            }

            let mut transport = tokio::select! {
                biased;
                _ = ctx.cancel_token.cancelled() => return Err(Error::JobCancelled),
                guard = self.transport.lock() => guard,
            };

            if ctx.cancel_token.is_cancelled() {
                return Err(Error::JobCancelled);
            }

            let req_id = transport
                .send_request(
                    "tools/call",
                    serde_json::json!({
                        "name": local_name,
                        "arguments": params,
                    }),
                )
                .await?;

            let msg = tokio::select! {
                biased;
                _ = ctx.cancel_token.cancelled() => return Err(Error::JobCancelled),
                res = transport.read_response_for_id(req_id) => res?,
            };
            drop(transport);

            let result_val = extract_jsonrpc_result(msg)?;
            let call_resp: CallToolResponse =
                serde_json::from_value(result_val).map_err(|err| Error::JobSpawn {
                    reason: format!("invalid MCP tools/call result: {err}"),
                })?;

            let text = collect_text_content(&call_resp.content);
            if call_resp.is_error {
                let reason = if text.is_empty() {
                    "MCP tool returned isError=true".to_owned()
                } else {
                    text
                };
                return Err(Error::JobSpawn { reason });
            }

            let mut out = InProcessOutput::text(text);
            if let Some(structured) = call_resp.structured_content {
                out = out.with_result(structured);
            }
            Ok(out)
        })
    }
}

async fn discover_tools(
    provider_id: &str,
    transport: &mut McpStdioTransport,
) -> Result<HashMap<String, McpDiscoveredTool>> {
    let mut tools = HashMap::new();
    let mut seen_cursors = HashSet::new();
    let mut cursor: Option<String> = None;

    loop {
        let params = match &cursor {
            Some(c) => serde_json::json!({ "cursor": c }),
            None => serde_json::json!({}),
        };
        let result_val = transport.request("tools/list", params).await?;
        let page: ListToolsResult =
            serde_json::from_value(result_val).map_err(|err| Error::JobSpawn {
                reason: format!("invalid MCP tools/list result: {err}"),
            })?;

        for tool in page.tools {
            validate_identifier("capability name", &tool.name)?;
            let desc = normalize_description(provider_id, &tool.name, tool.description.as_deref());
            let schema = match tool.input_schema {
                Some(serde_json::Value::Null) | None => serde_json::json!({
                    "type": "object",
                    "additionalProperties": true
                }),
                Some(s) => s,
            };
            let annotations = tool.annotations.map(|ann| CapabilityAnnotations {
                read_only: ann.read_only_hint,
                destructive: ann.destructive_hint,
                idempotent: ann.idempotent_hint,
                requires_approval: false,
            });

            match tools.entry(tool.name.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(McpDiscoveredTool {
                        name: tool.name,
                        desc,
                        schema,
                        annotations,
                    });
                }
                Entry::Occupied(_) => {
                    return Err(Error::DuplicateCapability {
                        provider: provider_id.to_owned(),
                        name: tool.name,
                    });
                }
            }
        }

        match page.next_cursor.filter(|c| !c.is_empty()) {
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(Error::JobSpawn {
                        reason: "MCP tools/list returned cyclic pagination cursor".to_owned(),
                    });
                }
                cursor = Some(next);
            }
            None => break,
        }
    }

    Ok(tools)
}

fn validate_identifier(kind: &str, raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not be empty"),
        });
    }
    if raw.contains(':') {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not contain `:`"),
        });
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not contain whitespace"),
        });
    }
    Ok(())
}

fn echoes_tool_name(desc: &str, tool_name: &str) -> bool {
    let lower = desc.to_lowercase();
    let name_lower = tool_name.to_lowercase();
    let name_spaced = tool_name.replace('_', " ").to_lowercase();
    lower == name_lower || lower == name_spaced
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_owned();
    }
    let mut end = max_bytes - 3;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = s[..end].trim_end();
    format!("{prefix}...")
}

fn normalize_description(provider_id: &str, tool_name: &str, raw: Option<&str>) -> String {
    let single_line: String = raw
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let mut desc = if single_line.is_empty() || echoes_tool_name(&single_line, tool_name) {
        format!("Invoke MCP tool `{tool_name}`")
    } else {
        single_line
    };

    if desc.len() < DESC_MIN_BYTES {
        desc = format!("{desc} ({provider_id} MCP tool)");
    }

    desc = truncate_utf8_bytes(&desc, DESC_MAX_BYTES);

    if desc.len() < DESC_MIN_BYTES || echoes_tool_name(&desc, tool_name) {
        desc = truncate_utf8_bytes(&format!("MCP tool `{tool_name}`"), DESC_MAX_BYTES);
    }

    desc
}

fn format_jsonrpc_error(err_obj: &serde_json::Value) -> String {
    let code = err_obj.get("code").and_then(serde_json::Value::as_i64);
    let message = err_obj
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown MCP error");
    match code {
        Some(c) => format!("MCP JSON-RPC error ({c}): {message}"),
        None => format!("MCP JSON-RPC error: {message}"),
    }
}

fn extract_jsonrpc_result(mut msg: serde_json::Value) -> Result<serde_json::Value> {
    if let Some(err_obj) = msg.get("error").filter(|v| !v.is_null()) {
        return Err(Error::JobSpawn {
            reason: format_jsonrpc_error(err_obj),
        });
    }
    msg.as_object_mut()
        .and_then(|obj| obj.remove("result"))
        .filter(|v| !v.is_null())
        .ok_or_else(|| Error::JobSpawn {
            reason: "MCP JSON-RPC response missing `result`".to_owned(),
        })
}

fn collect_text_content(parts: &[McpContentPart]) -> String {
    parts
        .iter()
        .filter(|part| part.kind == "text")
        .filter_map(|part| part.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_description_satisfies_registry_constraints() {
        let from_none = normalize_description("mcp", "search", None);
        assert!((DESC_MIN_BYTES..=DESC_MAX_BYTES).contains(&from_none.len()));
        assert!(!from_none.contains('\n'));

        let from_echo = normalize_description("mcp", "git_diff", Some("git diff"));
        assert_ne!(from_echo.to_lowercase(), "git diff");
        assert!((DESC_MIN_BYTES..=DESC_MAX_BYTES).contains(&from_echo.len()));

        let from_short = normalize_description("mcp", "add", Some("Add"));
        assert!((DESC_MIN_BYTES..=DESC_MAX_BYTES).contains(&from_short.len()));

        let long_utf8 = "é".repeat(100);
        let from_long = normalize_description("mcp", "unicode", Some(&long_utf8));
        assert!(from_long.len() <= DESC_MAX_BYTES);
        assert!(from_long.len() >= DESC_MIN_BYTES);

        let multiline = normalize_description("mcp", "multi", Some("Line one\r\nLine two"));
        assert_eq!(multiline, "Line one Line two");
    }

    #[tokio::test]
    async fn connect_rejects_invalid_provider_id() {
        for bad_id in ["", "bad:id", "bad id"] {
            let err = McpStdioClientProvider::connect(bad_id, "true", Vec::new())
                .await
                .expect_err("invalid provider id must fail");
            assert!(
                matches!(err, Error::CapabilityParse { .. }),
                "expected CapabilityParse for {bad_id:?}, got {err}"
            );
        }
    }

    #[cfg(unix)]
    mod unix_tests {
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Duration;

        use axp_proto::{
            EnforcementTier, JobEventFrame, JobPayload, JobStartRequest, JobStatusProto,
        };
        use serde_json::json;

        use super::*;
        use crate::{
            AxpRuntime, CancellationToken, CapabilitySet, RuntimeCapability, SessionOptions,
            Workspace,
        };

        const MOCK_MCP_SERVER_SCRIPT: &str = r#"
LOG_FILE="$1"
HANG_MARKER="$2"
CHILD_PID_FILE="$3"

sleep 30 </dev/null >/dev/null 2>&1 &
printf '%s\n' "$!" > "$CHILD_PID_FILE"

while IFS= read -r line; do
  case "$line" in
    *'"notifications/initialized"'*)
      printf 'initialized\n' >> "$LOG_FILE"
      continue
      ;;
    *'"initialize"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}\n' "$id"
      ;;
    *'"tools/list"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      case "$line" in
        *'"cursor":"page2"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"fail_tool","description":"fail_tool"},{"name":"slow_tool","description":"Simulate a slow tool call\\nwith newline","inputSchema":{"type":"object","additionalProperties":true}},{"name":"hang_tool","description":"Block until cancelled","inputSchema":{"type":"object","additionalProperties":true}},{"name":"rpc_err_tool","description":"Emit a JSON-RPC error","inputSchema":{"type":"object","additionalProperties":true}}]}}\n' "$id"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_tool","description":"Echo tool input with structured output","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true}}],"nextCursor":"page2"}}\n' "$id"
          ;;
      esac
      ;;
    *'"tools/call"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      case "$line" in
        *'"name":"echo_tool"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"echo ok"}],"isError":false,"structuredContent":{"echoed":true}}}\n' "$id"
          ;;
        *'"name":"fail_tool"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"tool failed cleanly"}],"isError":true}}\n' "$id"
          ;;
        *'"name":"rpc_err_tool"'*)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"server failure"}}\n' "$id"
          ;;
        *'"name":"slow_tool"'*)
          printf 'start %s\n' "$id" >> "$LOG_FILE"
          sleep 0.15
          printf 'end %s\n' "$id" >> "$LOG_FILE"
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"slow ok"}]}}\n' "$id"
          ;;
        *'"name":"hang_tool"'*)
          printf 'hang %s\n' "$id" > "$HANG_MARKER"
          sleep 30 </dev/null >/dev/null 2>&1
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"unreachable"}]}}\n' "$id"
          ;;
      esac
      ;;
  esac
done
"#;

        struct MockPaths {
            _dir: tempfile::TempDir,
            log_file: std::path::PathBuf,
            hang_marker: std::path::PathBuf,
            child_pid_file: std::path::PathBuf,
        }

        impl MockPaths {
            fn new() -> Self {
                let dir = tempfile::tempdir().expect("tempdir");
                let log_file = dir.path().join("mcp.log");
                let hang_marker = dir.path().join("hang.marker");
                let child_pid_file = dir.path().join("child.pid");
                Self {
                    _dir: dir,
                    log_file,
                    hang_marker,
                    child_pid_file,
                }
            }

            fn args(&self) -> Vec<String> {
                vec![
                    "-c".to_owned(),
                    MOCK_MCP_SERVER_SCRIPT.to_owned(),
                    "mock-mcp".to_owned(),
                    self.log_file.to_string_lossy().into_owned(),
                    self.hang_marker.to_string_lossy().into_owned(),
                    self.child_pid_file.to_string_lossy().into_owned(),
                ]
            }
        }

        fn make_ctx(ws_path: &Path, cancel_token: CancellationToken) -> InvocationContext {
            let workspace = Workspace::new(ws_path).expect("workspace");
            InvocationContext {
                cwd: Some(workspace.root().to_path_buf()),
                workspace: Some(workspace),
                effective_capabilities: CapabilitySet::default(),
                cancel_token,
                byte_cap: 64 * 1024,
                deadline: None,
                emitter: None,
                dry_run: false,
            }
        }

        fn pid_is_alive(pid: u32) -> bool {
            #[cfg(target_os = "linux")]
            {
                let stat_path = format!("/proc/{pid}/stat");
                let Ok(stat) = std::fs::read_to_string(stat_path) else {
                    return false;
                };
                let Some(rparen) = stat.rfind(')') else {
                    return false;
                };
                let state = stat.as_bytes().get(rparen + 2).copied();
                !matches!(state, Some(b'Z' | b'X') | None)
            }
            #[cfg(not(target_os = "linux"))]
            {
                std::process::Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            }
        }

        #[tokio::test]
        async fn handshake_discovery_registration_and_runtime_invocation() {
            let paths = MockPaths::new();
            let provider = Arc::new(
                McpStdioClientProvider::connect("mcp_mock", "sh", paths.args())
                    .await
                    .expect("connect must succeed"),
            );

            assert_eq!(provider.trust(), ExecutionTrust::TrustedInProcess);
            assert!(matches!(
                provider.resolve("echo_tool", &json!({})),
                Err(Error::NotImplemented("McpStdioClientProvider::resolve"))
            ));

            let runtime = AxpRuntime::new();
            runtime
                .register_provider(provider)
                .expect("provider must register cleanly in AxpRuntime");

            let ws_dir = tempfile::tempdir().expect("ws tempdir");
            let caps = CapabilitySet::new(vec![
                RuntimeCapability::Tool("echo_tool".into()),
                RuntimeCapability::Tool("fail_tool".into()),
                RuntimeCapability::Tool("slow_tool".into()),
            ]);

            let (denied_sid, _) = runtime
                .open_session(
                    Some(Workspace::new(ws_dir.path()).expect("workspace")),
                    EnforcementTier::DevNone,
                    caps.clone(),
                    SessionOptions {
                        allow_in_process_providers: false,
                        ..SessionOptions::default()
                    },
                )
                .expect("open denied session");

            let denied_err = runtime
                .start_job(&JobStartRequest {
                    session_id: denied_sid,
                    cap_token: String::new(),
                    payload: JobPayload::Capability {
                        name: "echo_tool".into(),
                        params: json!({"msg": "hi"}),
                    },
                    cwd: None,
                    capabilities: Vec::new(),
                    idempotency_key: None,
                    dry_run: false,
                    expected_revision: None,
                    wait_ms: None,
                })
                .await
                .expect_err("in-process MCP call must be denied when opt-in is false");
            assert!(matches!(denied_err, Error::CapabilityDenied { .. }));

            let (sid, _) = runtime
                .open_session(
                    Some(Workspace::new(ws_dir.path()).expect("workspace")),
                    EnforcementTier::DevNone,
                    caps,
                    SessionOptions {
                        allow_in_process_providers: true,
                        ..SessionOptions::default()
                    },
                )
                .expect("open allowed session");

            let idx = runtime.index(&sid).expect("index");
            let names: Vec<&str> = idx.entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec!["echo_tool", "fail_tool", "slow_tool"]);

            let echo_detail = runtime.describe(&sid, "echo_tool").expect("describe echo");
            assert!(
                echo_detail
                    .annotations
                    .is_some_and(|a| a.read_only && !a.destructive && a.idempotent)
            );
            let fail_detail = runtime.describe(&sid, "fail_tool").expect("describe fail");
            assert_eq!(
                fail_detail.schema,
                json!({"type": "object", "additionalProperties": true})
            );

            let job_id = runtime
                .start_job(&JobStartRequest {
                    session_id: sid.clone(),
                    cap_token: String::new(),
                    payload: JobPayload::Capability {
                        name: "echo_tool".into(),
                        params: json!({"msg": "hello"}),
                    },
                    cwd: None,
                    capabilities: Vec::new(),
                    idempotency_key: None,
                    dry_run: false,
                    expected_revision: None,
                    wait_ms: None,
                })
                .await
                .expect("start echo_tool");

            let mut stream = runtime
                .attach_job_events(&sid, &job_id, 0)
                .expect("attach events");
            let mut result_value = None;
            let mut terminal_status = None;
            while let Some(frame) = stream.next().await {
                match frame {
                    JobEventFrame::Result { value, .. } => result_value = Some(value),
                    JobEventFrame::Terminal { status, .. } => {
                        terminal_status = Some(status);
                        break;
                    }
                    _ => {}
                }
            }
            assert_eq!(result_value, Some(json!({"echoed": true})));
            assert_eq!(terminal_status, Some(JobStatusProto::Exited { code: 0 }));

            let fail_job_id = runtime
                .start_job(&JobStartRequest {
                    session_id: sid.clone(),
                    cap_token: String::new(),
                    payload: JobPayload::Capability {
                        name: "fail_tool".into(),
                        params: json!({}),
                    },
                    cwd: None,
                    capabilities: Vec::new(),
                    idempotency_key: None,
                    dry_run: false,
                    expected_revision: None,
                    wait_ms: None,
                })
                .await
                .expect("start fail_tool");

            let mut fail_stream = runtime
                .attach_job_events(&sid, &fail_job_id, 0)
                .expect("attach fail events");
            let mut fail_terminal = None;
            while let Some(frame) = fail_stream.next().await {
                if let JobEventFrame::Terminal { status, .. } = frame {
                    fail_terminal = Some(status);
                    break;
                }
            }
            assert!(
                matches!(fail_terminal, Some(JobStatusProto::Failed { ref reason, .. }) if reason.contains("tool failed cleanly")),
                "unexpected fail terminal status: {fail_terminal:?}"
            );

            let log_contents = std::fs::read_to_string(&paths.log_file).expect("read log");
            assert!(log_contents.contains("initialized\n"));
        }

        #[tokio::test]
        async fn duplicate_tool_names_are_rejected_and_errors_map_to_job_spawn() {
            let dup_script = r#"
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"notifications/initialized"'*) continue ;;
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}\n' "$id"
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"dup","description":"First duplicate tool"},{"name":"dup","description":"Second duplicate tool"}]}}\n' "$id"
      ;;
  esac
done
"#;
            let err = McpStdioClientProvider::connect(
                "dup_mcp",
                "sh",
                vec!["-c".to_owned(), dup_script.to_owned()],
            )
            .await
            .expect_err("duplicate tools must be rejected");
            assert!(
                matches!(err, Error::DuplicateCapability { ref provider, ref name } if provider == "dup_mcp" && name == "dup"),
                "unexpected error: {err}"
            );

            let paths = MockPaths::new();
            let provider = McpStdioClientProvider::connect("mcp_err", "sh", paths.args())
                .await
                .expect("connect");
            let ws_dir = tempfile::tempdir().expect("ws tempdir");

            let rpc_err = provider
                .invoke_in_process(
                    "rpc_err_tool",
                    &json!({}),
                    make_ctx(ws_dir.path(), CancellationToken::new()),
                )
                .await
                .expect_err("JSON-RPC error must map to JobSpawn");
            assert!(
                matches!(rpc_err, Error::JobSpawn { ref reason } if reason.contains("server failure")),
                "unexpected rpc error: {rpc_err}"
            );

            let is_err = provider
                .invoke_in_process(
                    "fail_tool",
                    &json!({}),
                    make_ctx(ws_dir.path(), CancellationToken::new()),
                )
                .await
                .expect_err("isError=true must map to JobSpawn");
            assert!(
                matches!(is_err, Error::JobSpawn { ref reason } if reason.contains("tool failed cleanly")),
                "unexpected isError: {is_err}"
            );
        }

        #[tokio::test]
        async fn concurrent_calls_are_serialized_over_transport_mutex() {
            let paths = MockPaths::new();
            let provider = Arc::new(
                McpStdioClientProvider::connect("mcp_serial", "sh", paths.args())
                    .await
                    .expect("connect"),
            );
            let ws_dir = tempfile::tempdir().expect("ws tempdir");

            let args = json!({});
            let (r1, r2) = tokio::join!(
                provider.invoke_in_process(
                    "slow_tool",
                    &args,
                    make_ctx(ws_dir.path(), CancellationToken::new()),
                ),
                provider.invoke_in_process(
                    "slow_tool",
                    &args,
                    make_ctx(ws_dir.path(), CancellationToken::new()),
                ),
            );
            assert_eq!(r1.expect("first call").stdout.as_ref(), b"slow ok");
            assert_eq!(r2.expect("second call").stdout.as_ref(), b"slow ok");

            let log = std::fs::read_to_string(&paths.log_file).expect("read log");
            let call_lines: Vec<&str> = log
                .lines()
                .filter(|line| line.starts_with("start ") || line.starts_with("end "))
                .collect();
            assert_eq!(
                call_lines.len(),
                4,
                "expected 4 serialized log lines: {log}"
            );
            let first_id = call_lines[0].strip_prefix("start ").expect("start line 0");
            assert_eq!(call_lines[1], format!("end {first_id}"));
            let second_id = call_lines[2].strip_prefix("start ").expect("start line 2");
            assert_ne!(first_id, second_id);
            assert_eq!(call_lines[3], format!("end {second_id}"));
        }

        #[tokio::test]
        async fn cancellation_aborts_waiting_call_and_drop_kills_process_group() {
            let paths = MockPaths::new();
            let provider = Arc::new(
                McpStdioClientProvider::connect("mcp_cancel", "sh", paths.args())
                    .await
                    .expect("connect"),
            );
            let ws_dir = tempfile::tempdir().expect("ws tempdir");

            let cancel_token = CancellationToken::new();
            let provider_bg = Arc::clone(&provider);
            let ctx = make_ctx(ws_dir.path(), cancel_token.clone());
            let mut call_handle = tokio::spawn(async move {
                provider_bg
                    .invoke_in_process("hang_tool", &json!({}), ctx)
                    .await
            });

            for _ in 0..200 {
                if paths.hang_marker.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(paths.hang_marker.exists(), "hang_tool never started");

            let pre_cancelled = CancellationToken::new();
            pre_cancelled.cancel();
            let pre_err = provider
                .invoke_in_process(
                    "echo_tool",
                    &json!({}),
                    make_ctx(ws_dir.path(), pre_cancelled),
                )
                .await
                .expect_err("pre-cancelled call must fail fast");
            assert!(matches!(pre_err, Error::JobCancelled));

            let lock_wait_cancel = CancellationToken::new();
            let provider_waiter = Arc::clone(&provider);
            let waiter_ctx = make_ctx(ws_dir.path(), lock_wait_cancel.clone());
            let mut waiter_handle = tokio::spawn(async move {
                provider_waiter
                    .invoke_in_process("echo_tool", &json!({}), waiter_ctx)
                    .await
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            lock_wait_cancel.cancel();
            let waiter_res = tokio::time::timeout(Duration::from_secs(2), &mut waiter_handle)
                .await
                .expect("lock-waiting call must cancel promptly")
                .expect("waiter join must succeed");
            assert!(matches!(waiter_res, Err(Error::JobCancelled)));

            cancel_token.cancel();
            let call_res = tokio::time::timeout(Duration::from_secs(2), &mut call_handle)
                .await
                .expect("cancelled call must return promptly")
                .expect("join must succeed");
            assert!(matches!(call_res, Err(Error::JobCancelled)));

            let child_pid: u32 = std::fs::read_to_string(&paths.child_pid_file)
                .expect("read child pid")
                .trim()
                .parse()
                .expect("valid child pid");
            assert!(pid_is_alive(child_pid), "background sleep must be alive");

            drop(provider);

            let mut exited = false;
            for _ in 0..200 {
                if !pid_is_alive(child_pid) {
                    exited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(exited, "child process {child_pid} survived Drop");
        }

        #[tokio::test]
        async fn dry_run_short_circuits_without_calling_external_mcp_server() {
            let paths = MockPaths::new();
            let provider = McpStdioClientProvider::connect("mcp_dry", "sh", paths.args())
                .await
                .expect("connect");
            let ws_dir = tempfile::tempdir().expect("ws tempdir");
            let mut ctx = make_ctx(ws_dir.path(), CancellationToken::new());
            ctx.dry_run = true;

            let out = provider
                .invoke_in_process("hang_tool", &json!({"x": 1}), ctx)
                .await
                .expect("dry_run must succeed without calling external server");
            assert!(out.stdout.is_empty());
            assert_eq!(
                out.result,
                Some(json!({
                    "dry_run": true,
                    "kind": "capability",
                    "name": "hang_tool",
                    "params": {"x": 1}
                }))
            );
            assert!(!paths.hang_marker.exists());
        }
    }
}
