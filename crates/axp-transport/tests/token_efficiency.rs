#![allow(deprecated)]
//! Discovery byte and token-estimate efficiency tests comparing AXP against MCP `tools/list`.
//!
//! Constructs an [`InProcessProvider`] with realistic nested engineering tool schemas
//! at scales N = 50, 100, and 200, wires it through [`AxpRuntime::with_registry`],
//! [`AppState::with_runtime`], and [`build_router`], and checks paginated `axp.index` +
//! on-demand `axp.describe` against MCP `POST /mcp` `tools/list`.

use std::collections::HashSet;
use std::sync::Arc;

use axp_core::{
    AxpRuntime, CapabilitySet, InProcessOutput, InProcessProvider, ProviderRegistry,
    RuntimeCapability, SessionOptions,
};
use axp_proto::{DescribeRequest, EnforcementTier, IndexRequest, IndexResponse};
use axp_transport::{AppState, build_router};
use axum::{
    body::{Body, Bytes, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const TOOL_TEMPLATES: [(&str, &str); 10] = [
    (
        "mesh_refine",
        "Subdivide computational cells inside a bounded volumetric region",
    ),
    (
        "thermal_solve",
        "Compute steady temperature distribution across coupled solid domains",
    ),
    (
        "modal_extract",
        "Evaluate natural frequencies and mode shapes for elastic assemblies",
    ),
    (
        "beam_deflection",
        "Calculate transverse displacement and bending moments along spans",
    ),
    (
        "plate_stress",
        "Integrate membrane and shear stress components on shell elements",
    ),
    (
        "fluid_inlet",
        "Configure mass flow velocity and turbulence boundary conditions",
    ),
    (
        "ray_trace",
        "Propagate specular reflection paths across enclosed cavity facets",
    ),
    (
        "profile_extrude",
        "Sweep closed planar sketch contours along a linear guide axis",
    ),
    (
        "alloy_assign",
        "Bind temperature dependent mechanical properties to body groups",
    ),
    (
        "field_export",
        "Serialize nodal scalar and vector solution fields for inspection",
    ),
];

fn engineering_tool_schema(name: &str, idx: usize) -> Value {
    json!({
        "type": "object",
        "description": format!("Structured parameters for engineering operation {name}."),
        "additionalProperties": false,
        "required": ["target_domain", "boundary_conditions"],
        "properties": {
            "target_domain": {
                "type": "object",
                "description": "Target geometric domain and material binding.",
                "additionalProperties": false,
                "required": ["region_id"],
                "properties": {
                    "region_id": {
                        "type": "string",
                        "description": "Identifier of the target CAD or mesh region.",
                        "minLength": 1,
                        "maxLength": 128
                    },
                    "material_tag": {
                        "type": "string",
                        "description": "Material library preset applied to the region.",
                        "enum": ["steel_a36", "aluminum_6061", "titanium_6al4v", "copper_c110"],
                        "default": "steel_a36"
                    },
                    "tolerance": {
                        "type": "number",
                        "description": "Geometric snapping and coincidence tolerance in meters.",
                        "minimum": 1e-12,
                        "maximum": 1.0,
                        "default": 1e-6
                    }
                }
            },
            "solver_config": {
                "type": "object",
                "description": "Iterative numerical solver and convergence settings.",
                "additionalProperties": false,
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "Linear or nonlinear solver algorithm selection.",
                        "enum": ["cg_jacobi", "gmres_ilu", "bicgstab", "direct_lu"],
                        "default": "gmres_ilu"
                    },
                    "max_iterations": {
                        "type": "integer",
                        "description": "Maximum solver iterations before stopping.",
                        "minimum": 1,
                        "maximum": 500000,
                        "default": 2500 + (idx % 10) * 100
                    },
                    "preconditioner": {
                        "type": "string",
                        "description": "Preconditioner family used to accelerate convergence.",
                        "enum": ["none", "diagonal", "amg", "incomplete_cholesky"],
                        "default": "amg"
                    },
                    "convergence": {
                        "type": "object",
                        "description": "Residual stopping tolerances and under-relaxation.",
                        "additionalProperties": false,
                        "properties": {
                            "residual_abs": {
                                "type": "number",
                                "description": "Absolute residual norm convergence threshold.",
                                "minimum": 1e-15,
                                "maximum": 1e-1,
                                "default": 1e-9
                            },
                            "residual_rel": {
                                "type": "number",
                                "description": "Relative residual reduction target.",
                                "minimum": 1e-12,
                                "maximum": 1e-1,
                                "default": 1e-6
                            },
                            "relaxation_factor": {
                                "type": "number",
                                "description": "Scalar relaxation factor applied between updates.",
                                "minimum": 0.05,
                                "maximum": 1.5,
                                "default": 0.75
                            }
                        }
                    }
                }
            },
            "boundary_conditions": {
                "type": "array",
                "description": "Ordered list of boundary constraints applied to surfaces.",
                "minItems": 1,
                "maxItems": 64,
                "items": {
                    "type": "object",
                    "description": "Single surface boundary condition definition.",
                    "additionalProperties": false,
                    "required": ["surface_name", "condition_type"],
                    "properties": {
                        "surface_name": {
                            "type": "string",
                            "description": "Named boundary surface patch in the model.",
                            "minLength": 1
                        },
                        "condition_type": {
                            "type": "string",
                            "description": "Physical boundary condition category.",
                            "enum": ["dirichlet", "neumann", "robin", "symmetry", "periodic"]
                        },
                        "magnitude": {
                            "type": "number",
                            "description": "Scalar load or flux magnitude in SI units.",
                            "default": 0.0
                        },
                        "components": {
                            "type": "array",
                            "description": "Cartesian directional vector components.",
                            "minItems": 3,
                            "maxItems": 3,
                            "items": {
                                "type": "number",
                                "description": "Vector component along X, Y, or Z axis."
                            }
                        },
                        "active": {
                            "type": "boolean",
                            "description": "Whether this condition participates in the current step.",
                            "default": true
                        }
                    }
                }
            },
            "mesh_controls": {
                "type": "object",
                "description": "Discretization order, element sizing, and adaptation rules.",
                "additionalProperties": false,
                "properties": {
                    "element_order": {
                        "type": "integer",
                        "description": "Polynomial interpolation order per element.",
                        "enum": [1, 2, 3],
                        "default": 2
                    },
                    "target_size": {
                        "type": "number",
                        "description": "Nominal target edge length in meters.",
                        "minimum": 1e-5,
                        "maximum": 10.0,
                        "default": 0.025
                    },
                    "adaptive_refinement": {
                        "type": "object",
                        "description": "Error-estimator driven mesh refinement settings.",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": {
                                "type": "boolean",
                                "description": "Enable iterative adaptive refinement passes.",
                                "default": true
                            },
                            "max_levels": {
                                "type": "integer",
                                "description": "Maximum hierarchical subdivision depth.",
                                "minimum": 0,
                                "maximum": 8,
                                "default": 3
                            },
                            "error_fraction": {
                                "type": "number",
                                "description": "Fraction of highest-error cells marked per pass.",
                                "minimum": 0.01,
                                "maximum": 0.9,
                                "default": 0.2
                            }
                        }
                    }
                }
            },
            "output_options": {
                "type": "object",
                "description": "Serialization format and derived post-processing fields.",
                "additionalProperties": false,
                "properties": {
                    "format": {
                        "type": "string",
                        "description": "Artifact serialization encoding for solution fields.",
                        "enum": ["binary", "ascii", "json"],
                        "default": "binary"
                    },
                    "include_gradients": {
                        "type": "boolean",
                        "description": "Include spatial gradient tensors in exported fields.",
                        "default": false
                    },
                    "sample_points": {
                        "type": "array",
                        "description": "Optional probe coordinates sampled after completion.",
                        "items": {
                            "type": "object",
                            "description": "Three-dimensional Cartesian probe coordinate.",
                            "additionalProperties": false,
                            "required": ["x", "y", "z"],
                            "properties": {
                                "x": { "type": "number", "description": "X coordinate in meters." },
                                "y": { "type": "number", "description": "Y coordinate in meters." },
                                "z": { "type": "number", "description": "Z coordinate in meters." }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn build_engineering_provider(tool_count: usize) -> (InProcessProvider, Vec<String>) {
    let mut builder = InProcessProvider::builder("engineering");
    let mut names = Vec::with_capacity(tool_count);

    for i in 0..tool_count {
        let (prefix, base_desc) = TOOL_TEMPLATES[i % TOOL_TEMPLATES.len()];
        let name = format!("{prefix}_{i:03}");
        let desc = format!("{base_desc} (variant {i:03})");
        assert!(
            (10..=120).contains(&desc.len()),
            "description `{desc}` length {} out of bounds",
            desc.len()
        );
        assert!(!desc.contains('\n') && !desc.contains('\r'));
        let lower = desc.to_lowercase();
        assert_ne!(lower, name.to_lowercase());
        assert_ne!(lower, name.replace('_', " ").to_lowercase());

        let signature = format!("{name}(input: object): object");
        let schema = engineering_tool_schema(&name, i);
        names.push(name.clone());

        builder = builder.capability(name, desc, signature, schema, |_params, _ctx| {
            Box::pin(async move { Ok(InProcessOutput::default()) })
        });
    }

    let provider = builder
        .build()
        .expect("unique engineering capability names");
    names.sort();
    (provider, names)
}

async fn post_json(
    router: &axum::Router,
    uri: &str,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> (StatusCode, Bytes, Value) {
    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json");
    for (key, value) in extra_headers {
        req_builder = req_builder.header(*key, *value);
    }

    let body = serde_json::to_vec(payload).expect("serialize JSON-RPC payload");
    let resp = router
        .clone()
        .oneshot(req_builder.body(Body::from(body)).expect("build request"))
        .await
        .expect("router response");

    let status = resp.status();
    let raw = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read response bytes");
    let parsed: Value = serde_json::from_slice(&raw).expect("parse response JSON");
    (status, raw, parsed)
}

fn reduction_percent(baseline: usize, reduced: usize) -> f64 {
    assert!(baseline > 0, "baseline must be positive");
    ((baseline as f64 - reduced as f64) / baseline as f64) * 100.0
}

fn assert_efficiency_threshold(scale: usize, label: &str, axp_bytes: usize, mcp_bytes: usize) {
    assert!(
        axp_bytes < mcp_bytes,
        "scale N={scale} ({label}): AXP bytes ({axp_bytes}) must be smaller than MCP ({mcp_bytes})"
    );
    let byte_reduction = reduction_percent(mcp_bytes, axp_bytes);
    assert!(
        byte_reduction >= 85.0,
        "scale N={scale} ({label}): expected >= 85% byte reduction, got {byte_reduction:.2}% (axp={axp_bytes}, mcp={mcp_bytes})"
    );

    let axp_tokens = axp_bytes / 4;
    let mcp_tokens = mcp_bytes / 4;
    let token_reduction = reduction_percent(mcp_tokens, axp_tokens);
    assert!(
        token_reduction >= 85.0,
        "scale N={scale} ({label}): expected >= 85% token reduction, got {token_reduction:.2}% (axp_tokens={axp_tokens}, mcp_tokens={mcp_tokens})"
    );
}

async fn collect_paginated_index(
    router: &axum::Router,
    sid: &axp_proto::SessionId,
    token: &str,
    page_limit: usize,
) -> (Vec<String>, usize) {
    let mut cursor: Option<String> = None;
    let mut seen = HashSet::new();
    let mut collected = Vec::new();
    let mut total_bytes = 0usize;
    let mut rpc_id = 1u64;

    loop {
        let req_params = IndexRequest {
            session_id: sid.clone(),
            cap_token: token.to_owned(),
            namespace: None,
            query: None,
            limit: Some(page_limit),
            cursor: cursor.clone(),
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "axp.index",
            "params": req_params,
        });
        rpc_id += 1;

        let (status, raw, resp) = post_json(router, "/", &[], &payload).await;
        assert_eq!(status, StatusCode::OK, "axp.index HTTP status");
        assert!(
            resp.get("error").is_none(),
            "axp.index returned error: {resp}"
        );
        total_bytes += raw.len();

        let page: IndexResponse =
            serde_json::from_value(resp["result"].clone()).expect("decode IndexResponse");
        assert!(
            page.entries.len() <= page_limit,
            "page exceeded limit {page_limit}: {}",
            page.entries.len()
        );
        for entry in page.entries {
            assert!(
                seen.insert(entry.name.clone()),
                "duplicate entry `{}` in paginated axp.index",
                entry.name
            );
            collected.push(entry.name);
        }

        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    (collected, total_bytes)
}

async fn verify_discovery_efficiency_at_scale(n: usize) {
    let (provider, expected_names) = build_engineering_provider(n);
    let mut registry = ProviderRegistry::new();
    registry
        .register(Arc::new(provider))
        .expect("register engineering provider");

    let runtime = AxpRuntime::with_registry(registry);
    let dir = tempfile::tempdir().expect("tempdir");
    let grants = expected_names
        .iter()
        .map(|name| RuntimeCapability::Tool(name.clone()))
        .collect();

    let (sid, cap_token) = runtime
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
    let token = cap_token.expose().to_owned();

    let state = AppState::with_runtime(runtime)
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let router = build_router(state);

    // 1. AXP paginated discovery path (`limit: Some(50)` with cursor).
    let (mut index_names, index_bytes) = collect_paginated_index(&router, &sid, &token, 50).await;
    assert_eq!(
        index_names.len(),
        n,
        "axp.index must return exactly {n} entries"
    );
    index_names.sort();
    assert_eq!(index_names, expected_names);

    // Also verify multi-page cursor traversal when N == 50 using a smaller page size.
    if n == 50 {
        let (mut small_page_names, _) = collect_paginated_index(&router, &sid, &token, 20).await;
        assert_eq!(small_page_names.len(), n);
        small_page_names.sort();
        assert_eq!(small_page_names, expected_names);
    }

    // 2. AXP on-demand describe for 1 tool and for 3 tools.
    let target_tools = [
        expected_names[0].clone(),
        expected_names[n / 2].clone(),
        expected_names[n - 1].clone(),
    ];
    let mut describe_1_bytes = 0usize;
    let mut describe_3_bytes = 0usize;
    for (idx, tool_name) in target_tools.iter().enumerate() {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 100 + idx,
            "method": "axp.describe",
            "params": DescribeRequest {
                session_id: sid.clone(),
                cap_token: token.clone(),
                name: tool_name.clone(),
            },
        });
        let (status, raw, resp) = post_json(&router, "/", &[], &payload).await;
        assert_eq!(status, StatusCode::OK, "axp.describe HTTP status");
        assert!(
            resp.get("error").is_none(),
            "axp.describe returned error: {resp}"
        );
        assert!(resp["result"]["signature"].is_string());
        assert!(resp["result"]["schema"].is_object());

        if idx == 0 {
            describe_1_bytes = raw.len();
        }
        describe_3_bytes += raw.len();
    }

    // 3. MCP discovery path (`POST /mcp` `tools/list`).
    let auth_header = format!("Bearer {token}");
    let mcp_payload = json!({
        "jsonrpc": "2.0",
        "id": 200,
        "method": "tools/list",
        "params": {},
    });
    let (mcp_status, mcp_raw, mcp_resp) = post_json(
        &router,
        "/mcp",
        &[
            ("authorization", auth_header.as_str()),
            ("x-axp-session-id", sid.as_str()),
        ],
        &mcp_payload,
    )
    .await;
    assert_eq!(mcp_status, StatusCode::OK, "POST /mcp HTTP status");
    assert!(
        mcp_resp.get("error").is_none(),
        "tools/list returned error: {mcp_resp}"
    );
    let tools = mcp_resp["result"]["tools"]
        .as_array()
        .expect("MCP tools array");
    assert_eq!(tools.len(), n, "MCP tools/list must return {n} tools");

    let mut mcp_seen = HashSet::new();
    let mut mcp_names = Vec::with_capacity(n);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name").to_owned();
        assert!(
            mcp_seen.insert(name.clone()),
            "duplicate tool `{name}` in MCP tools/list"
        );
        assert!(tool["inputSchema"].is_object());
        mcp_names.push(name);
    }
    mcp_names.sort();
    assert_eq!(mcp_names, expected_names);

    let mcp_bytes = mcp_raw.len();
    assert_efficiency_threshold(
        n,
        "index + 1 describe",
        index_bytes + describe_1_bytes,
        mcp_bytes,
    );
    assert_efficiency_threshold(
        n,
        "index + 3 describes",
        index_bytes + describe_3_bytes,
        mcp_bytes,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_token_efficiency_at_50_tools() {
    verify_discovery_efficiency_at_scale(50).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_token_efficiency_at_100_tools() {
    verify_discovery_efficiency_at_scale(100).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_token_efficiency_at_200_tools() {
    verify_discovery_efficiency_at_scale(200).await;
}
