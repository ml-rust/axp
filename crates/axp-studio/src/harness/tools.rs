//! Tool schema projection and capability-name mapping for OpenAI function calling.

use std::collections::BTreeMap;

use axp_proto::SessionId;
use serde_json::{Value, json};

use crate::error::Result;
use crate::harness::domain::AssistantProfile;
use crate::host::StudioHost;

/// Name of the worker delegation tool offered on write turns.
pub const DELEGATE_WORKER_TOOL: &str = "delegate_worker";

/// Discovery page size used when projecting capabilities.
const PROJECTION_LIMIT: usize = 256;

/// Converts a dotted capability name to an OpenAI function name (`a.b.c` -> `a_b_c`).
#[must_use]
pub fn capability_to_openai_name(capability: &str) -> String {
    capability.replace('.', "_")
}

/// Maps an OpenAI function name back to a registered, non-gated capability name.
#[must_use]
pub fn openai_to_capability_name(
    profile: &AssistantProfile,
    openai_name: &str,
) -> Option<&'static str> {
    let names: &'static [&'static str] = profile.capability_names;
    names.iter().copied().find(|cap| {
        !profile.is_gated(cap)
            && cap.len() == openai_name.len()
            && cap
                .bytes()
                .zip(openai_name.bytes())
                .all(|(a, b)| a == b || (a == b'.' && b == b'_'))
    })
}

/// Projects `capabilities` into OpenAI tool schemas using the session's live
/// descriptions and JSON Schemas.
///
/// Capabilities that are not visible to the session are skipped. Unless
/// `allow_destructive` is set, gated capabilities and capabilities annotated
/// `destructive` or `requires_approval` are dropped.
///
/// # Errors
///
/// Returns [`crate::Error::Axp`] when discovery fails.
pub fn project_capabilities_to_openai_tools(
    host: &StudioHost,
    profile: &AssistantProfile,
    session_id: &SessionId,
    capabilities: &[&str],
    allow_destructive: bool,
) -> Result<Vec<Value>> {
    let mut wanted: Vec<&str> = Vec::with_capacity(capabilities.len());
    for &cap in capabilities {
        if (allow_destructive || !profile.is_gated(cap)) && !wanted.contains(&cap) {
            wanted.push(cap);
        }
    }
    if wanted.is_empty() {
        return Ok(Vec::new());
    }

    let index = host.find_tools(
        session_id,
        Some(profile.namespace),
        None,
        None,
        Some(PROJECTION_LIMIT),
    )?;
    let descriptions: BTreeMap<String, String> = index
        .entries
        .into_iter()
        .map(|entry| (entry.name, entry.desc))
        .collect();
    let visible: Vec<String> = wanted
        .into_iter()
        .filter(|name| descriptions.contains_key(*name))
        .map(str::to_owned)
        .collect();
    if visible.is_empty() {
        return Ok(Vec::new());
    }

    let details = host.inspect_tools(session_id, &visible)?;
    let mut tools = Vec::with_capacity(visible.len());
    for name in visible {
        let Some(detail) = details.capabilities.get(&name) else {
            continue;
        };
        let risky = detail
            .annotations
            .is_some_and(|ann| ann.destructive || ann.requires_approval);
        if risky && !allow_destructive {
            continue;
        }
        let description = descriptions
            .get(&name)
            .map(String::as_str)
            .filter(|d| !d.is_empty())
            .unwrap_or(detail.signature.as_str());
        tools.push(json!({
            "type": "function",
            "function": {
                "name": capability_to_openai_name(&name),
                "description": description,
                "parameters": detail.schema,
            }
        }));
    }
    Ok(tools)
}

/// Returns the OpenAI schema of the `delegate_worker` tool for `profile`.
#[must_use]
pub fn delegate_worker_tool_schema(profile: &AssistantProfile) -> Value {
    let names: Vec<&str> = profile.workers.iter().map(|w| w.name).collect();
    json!({
        "type": "function",
        "function": {
            "name": DELEGATE_WORKER_TOOL,
            "description": profile.delegate_description,
            "parameters": {
                "type": "object",
                "properties": {
                    "worker": {
                        "type": "string",
                        "enum": names,
                        "description": "Target specialist worker."
                    },
                    "task": {
                        "type": "string",
                        "description": "Self-contained sub-task for the worker."
                    }
                },
                "required": ["worker", "task"],
                "additionalProperties": false
            }
        }
    })
}

/// Returns the five LLM-facing meta-tool schemas for `namespace`.
///
/// `approve_job` is deliberately absent so the model cannot approve its own
/// destructive operations.
#[must_use]
pub fn meta_tools_schema(namespace: &str) -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "find_tools",
                "description": format!("Discover session-visible `{namespace}` AXP capabilities by namespace and keyword."),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string", "description": format!("Optional namespace prefix such as '{namespace}'.") },
                        "query": { "type": "string", "description": "Optional keyword filter." },
                        "cursor": { "type": "string", "description": "Optional pagination cursor." },
                        "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of entries to return." }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "inspect_tools",
                "description": "Fetch full signatures, JSON Schemas, and annotations for named capabilities.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "names": { "type": "array", "items": { "type": "string" }, "description": "Capability names to inspect." }
                    },
                    "required": ["names"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "read_state",
                "description": "Read one or more live host state snapshots by URI.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "uris": { "type": "array", "items": { "type": "string" }, "description": "State URIs such as 'state://project/summary'." }
                    },
                    "required": ["uris"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "run_tool",
                "description": format!("Invoke a named `{namespace}` AXP capability with optional dry_run preview and optimistic revision guard."),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Registered capability name." },
                        "params": { "type": "object", "description": "Capability input parameters." },
                        "dry_run": { "type": "boolean", "description": "Preview without mutating the document." },
                        "expected_revision": { "type": "string", "description": "Optional optimistic revision tag." },
                        "wait_ms": { "type": "integer", "minimum": 0, "description": "Bounded synchronous wait in milliseconds." }
                    },
                    "required": ["name"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "read_artifact",
                "description": "Read a content-addressed artifact or a byte range of it.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "artifact_id": { "type": "string", "description": "Content-addressed hex artifact id." },
                        "start": { "type": "integer", "minimum": 0, "description": "Inclusive start byte offset." },
                        "end_exclusive": { "type": "integer", "minimum": 0, "description": "Exclusive end byte offset." }
                    },
                    "required": ["artifact_id"]
                }
            }
        }),
    ]
}
