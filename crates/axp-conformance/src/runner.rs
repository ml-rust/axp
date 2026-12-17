//! URL-targeted HTTP/SSE conformance runner for AXP `1.0.0` servers.

use std::collections::BTreeSet;
use std::time::Duration;

use axp_proto::{
    PREVIEW_PROFILES, PROFILE_ARTIFACT, PROFILE_CORE, PROFILE_EXECUTION, PROFILE_STATE,
    PROTOCOL_VERSION_1_0,
};
use base64::Engine as _;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for running the URL-targeted AXP `1.0.0` conformance suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceConfig {
    /// Base URL of the AXP server (e.g. `http://127.0.0.1:8080`).
    pub url: String,
    /// Optional bootstrap bearer token required on `session.open`.
    pub token: Option<String>,
    /// Workspace path passed to `session.open` (`resources`).
    pub workspace: String,
    /// Sandbox tier passed to `session.open` (e.g. `"dev-none"`, `"kernel-lsm"`).
    pub sandbox_tier: String,
    /// Stable profiles to verify end-to-end (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`).
    pub profiles: Vec<String>,
}

impl ConformanceConfig {
    /// Build a configuration targeting `url` and `workspace` with all four stable profiles.
    #[must_use]
    pub fn new(url: impl Into<String>, workspace: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: None,
            workspace: workspace.into(),
            sandbox_tier: "dev-none".to_owned(),
            profiles: default_stable_profiles(),
        }
    }

    /// Set the optional bootstrap bearer token for `session.open`.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Set the sandbox tier used when opening test sessions.
    #[must_use]
    pub fn with_sandbox_tier(mut self, sandbox_tier: impl Into<String>) -> Self {
        self.sandbox_tier = sandbox_tier.into();
        self
    }

    /// Set the stable profiles to verify end-to-end.
    #[must_use]
    pub fn with_profiles(mut self, profiles: Vec<String>) -> Self {
        self.profiles = profiles;
        self
    }
}

/// Default stable profile list verified by the conformance suite.
#[must_use]
pub fn default_stable_profiles() -> Vec<String> {
    vec![
        PROFILE_CORE.to_owned(),
        PROFILE_EXECUTION.to_owned(),
        PROFILE_STATE.to_owned(),
        PROFILE_ARTIFACT.to_owned(),
    ]
}

/// Outcome of a single conformance check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseResult {
    /// Unique case identifier.
    pub name: String,
    /// Requirement group (`discovery`, `version_negotiation`, `profile_negotiation`, `strict_v4`, `axp.core`, ...).
    pub group: String,
    /// Whether the check passed.
    pub passed: bool,
    /// Failure details when `passed` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregated report produced by [`run_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteReport {
    /// Server base URL targeted by this run.
    pub target_url: String,
    /// Total number of executed cases.
    pub total: usize,
    /// Number of passing cases.
    pub passed: usize,
    /// Number of failing cases.
    pub failed: usize,
    /// Per-case outcomes in execution order.
    pub cases: Vec<CaseResult>,
}

impl SuiteReport {
    /// Returns `true` if every executed case passed and at least one case ran.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.total > 0 && self.failed == 0 && self.passed == self.total
    }
}

struct RunnerContext<'a> {
    client: Client,
    config: &'a ConformanceConfig,
    rpc_url: String,
    base_trimmed: String,
    cases: Vec<CaseResult>,
}

impl<'a> RunnerContext<'a> {
    fn new(client: Client, config: &'a ConformanceConfig) -> Self {
        let base_trimmed = config.url.trim_end_matches('/').to_owned();
        let rpc_url = match reqwest::Url::parse(&config.url) {
            Ok(parsed) if parsed.path().is_empty() || parsed.path() == "/" => {
                format!("{base_trimmed}/")
            }
            _ => base_trimmed.clone(),
        };
        Self {
            client,
            config,
            rpc_url,
            base_trimmed,
            cases: Vec::new(),
        }
    }

    fn subroute(&self, suffix: &str) -> String {
        format!("{}{}", self.base_trimmed, suffix)
    }

    fn record(&mut self, group: &str, name: &str, result: Result<(), String>) {
        match result {
            Ok(()) => self.cases.push(CaseResult {
                name: name.to_owned(),
                group: group.to_owned(),
                passed: true,
                detail: None,
            }),
            Err(err) => self.cases.push(CaseResult {
                name: name.to_owned(),
                group: group.to_owned(),
                passed: false,
                detail: Some(err),
            }),
        }
    }

    fn has_profile(&self, profile: &str) -> bool {
        self.config.profiles.iter().any(|p| p == profile)
    }

    async fn rpc(
        &self,
        method: &str,
        params: Value,
        bearer: Option<&str>,
    ) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut req = self
            .client
            .post(&self.rpc_url)
            .timeout(DEFAULT_TIMEOUT)
            .json(&body);
        if let Some(tok) = bearer {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("POST {} ({method}) failed: {e}", self.rpc_url))?;
        let status = resp.status();
        if status != StatusCode::OK {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!(
                "POST {} ({method}) returned HTTP {status}: {text}",
                self.rpc_url
            ));
        }
        resp.json::<Value>()
            .await
            .map_err(|e| format!("invalid JSON from {method}: {e}"))
    }

    async fn open_raw(&self, params: Value) -> Result<Value, String> {
        self.rpc("session.open", params, self.config.token.as_deref())
            .await
    }

    async fn open_v1_session(
        &self,
        capabilities: Value,
        profiles: Option<Value>,
        required_profiles: Option<Value>,
    ) -> Result<(String, String, Value), String> {
        let mut params = json!({
            "protocol_version": PROTOCOL_VERSION_1_0,
            "resources": [{ "kind": "workspace", "id": self.config.workspace }],
            "sandbox_tier": self.config.sandbox_tier,
            "capabilities": capabilities,
        });
        if let Some(p) = profiles {
            params["profiles"] = p;
        }
        if let Some(rp) = required_profiles {
            params["required_profiles"] = rp;
        }
        let resp = self.open_raw(params).await?;
        if let Some(err) = resp.get("error") {
            return Err(format!("session.open failed: {err}"));
        }
        let result = resp
            .get("result")
            .cloned()
            .ok_or_else(|| format!("session.open missing result: {resp}"))?;
        let sid = result["session_id"]
            .as_str()
            .ok_or_else(|| format!("missing session_id in {result}"))?
            .to_owned();
        let tok = result["cap_token"]
            .as_str()
            .ok_or_else(|| format!("missing cap_token in {result}"))?
            .to_owned();
        Ok((sid, tok, result))
    }

    async fn close_session_quiet(&self, session_id: &str, cap_token: &str) {
        let _ = self
            .rpc(
                "session.close",
                json!({ "session_id": session_id, "cap_token": cap_token }),
                None,
            )
            .await;
    }
}

fn expect_rpc_error(
    resp: &Value,
    expected_code: i64,
    expected_reason: &str,
    expected_field_path: Option<&str>,
    require_supported_versions: bool,
) -> Result<(), String> {
    let err = resp
        .get("error")
        .ok_or_else(|| format!("expected JSON-RPC error, got: {resp}"))?;
    let code = err["code"]
        .as_i64()
        .ok_or_else(|| format!("missing error.code in {err}"))?;
    if code != expected_code {
        return Err(format!(
            "expected error.code {expected_code}, got {code}: {err}"
        ));
    }
    let reason = err["data"]["details"]["reason"]
        .as_str()
        .ok_or_else(|| format!("missing error.data.details.reason in {err}"))?;
    if reason != expected_reason {
        return Err(format!(
            "expected reason `{expected_reason}`, got `{reason}`: {err}"
        ));
    }
    if let Some(fp) = expected_field_path {
        let got_fp = err["data"]["field_path"]
            .as_str()
            .ok_or_else(|| format!("missing error.data.field_path in {err}"))?;
        if got_fp != fp {
            return Err(format!("expected field_path `{fp}`, got `{got_fp}`: {err}"));
        }
    }
    if require_supported_versions {
        let arr = err["data"]["details"]["supported_versions"]
            .as_array()
            .ok_or_else(|| format!("missing details.supported_versions in {err}"))?;
        if !arr.iter().any(|v| v.as_str() == Some(PROTOCOL_VERSION_1_0)) {
            return Err(format!(
                "details.supported_versions missing `{PROTOCOL_VERSION_1_0}`: {err}"
            ));
        }
    }
    Ok(())
}

/// Run the full URL-targeted AXP `1.0.0` conformance suite against `config.url`.
pub async fn run_suite(config: &ConformanceConfig) -> SuiteReport {
    let client = Client::builder()
        .timeout(DEFAULT_TIMEOUT)
        .build()
        .unwrap_or_else(|_| Client::new());
    let mut ctx = RunnerContext::new(client, config);

    run_discovery_cases(&mut ctx).await;
    run_version_negotiation_cases(&mut ctx).await;
    run_profile_negotiation_cases(&mut ctx).await;
    run_strict_v4_cases(&mut ctx).await;
    run_profile_end_to_end_cases(&mut ctx).await;

    let total = ctx.cases.len();
    let passed = ctx.cases.iter().filter(|c| c.passed).count();
    let failed = total - passed;
    SuiteReport {
        target_url: config.url.clone(),
        total,
        passed,
        failed,
        cases: ctx.cases,
    }
}

async fn run_discovery_cases(ctx: &mut RunnerContext<'_>) {
    let res = async {
        let resp = ctx
            .client
            .get(&ctx.rpc_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(DEFAULT_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("GET {} failed: {e}", ctx.rpc_url))?;
        if resp.status() != StatusCode::OK {
            return Err(format!("expected 200 OK, got {}", resp.status()));
        }
        let header_ver = resp
            .headers()
            .get("axp-protocol-version")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| "missing AXP-Protocol-Version response header".to_owned())?
            .to_owned();
        if header_ver.trim().is_empty() {
            return Err("AXP-Protocol-Version header is empty".to_owned());
        }
        let doc: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid discovery JSON: {e}"))?;
        if doc["protocol"].as_str() != Some("axp") {
            return Err(format!(
                "expected protocol == \"axp\", got {}",
                doc["protocol"]
            ));
        }
        let supported = doc["supported_versions"]
            .as_array()
            .ok_or_else(|| format!("missing supported_versions array in {doc}"))?;
        if !supported
            .iter()
            .any(|v| v.as_str() == Some(PROTOCOL_VERSION_1_0))
        {
            return Err(format!(
                "supported_versions does not contain `{PROTOCOL_VERSION_1_0}`: {doc}"
            ));
        }
        for key in ["rpc", "attach", "artifacts", "artifact"] {
            let val = doc["endpoints"][key]
                .as_str()
                .ok_or_else(|| format!("missing endpoints.{key} in {doc}"))?;
            if val.is_empty() {
                return Err(format!("endpoints.{key} must be non-empty"));
            }
        }
        Ok(())
    }
    .await;
    ctx.record("discovery", "discovery_document_and_headers", res);
}

async fn run_version_negotiation_cases(ctx: &mut RunnerContext<'_>) {
    // 1. Omitted protocol_version
    let res = async {
        let resp = ctx.open_raw(json!({})).await?;
        expect_rpc_error(&resp, -32602, "unsupported_protocol_version", None, true)
    }
    .await;
    ctx.record(
        "version_negotiation",
        "omitted_protocol_version_rejected",
        res,
    );

    // 2. "0.1.0"
    let res = async {
        let resp = ctx.open_raw(json!({ "protocol_version": "0.1.0" })).await?;
        expect_rpc_error(&resp, -32602, "unsupported_protocol_version", None, true)
    }
    .await;
    ctx.record("version_negotiation", "v0_1_0_rejected", res);

    // 3. "1.01.0" (leading zero)
    let res = async {
        let resp = ctx
            .open_raw(json!({ "protocol_version": "1.01.0" }))
            .await?;
        expect_rpc_error(&resp, -32602, "unsupported_protocol_version", None, true)
    }
    .await;
    ctx.record("version_negotiation", "v1_01_0_rejected", res);

    // 4. "1.99.0" negotiates down to "1.0.0"
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": "1.99.0",
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": []
            }))
            .await?;
        if let Some(err) = resp.get("error") {
            return Err(format!(
                "expected 1.99.0 to negotiate to 1.0.0, got error: {err}"
            ));
        }
        let result = &resp["result"];
        if result["protocol_version"].as_str() != Some(PROTOCOL_VERSION_1_0) {
            return Err(format!(
                "expected negotiated protocol_version `1.0.0`, got {}",
                result["protocol_version"]
            ));
        }
        if let (Some(sid), Some(tok)) =
            (result["session_id"].as_str(), result["cap_token"].as_str())
        {
            ctx.close_session_quiet(sid, tok).await;
        }
        Ok(())
    }
    .await;
    ctx.record("version_negotiation", "v1_99_0_negotiates_to_1_0_0", res);
}

async fn run_profile_negotiation_cases(ctx: &mut RunnerContext<'_>) {
    // 1. Omitted profiles -> stable at "1.0", no preview profiles
    let res = async {
        let (sid, tok, result) = ctx.open_v1_session(json!([]), None, None).await?;
        let check = (|| {
            let profiles = result["profiles"]
                .as_object()
                .ok_or_else(|| format!("missing profiles object in {result}"))?;
            let core_ver = profiles
                .get(PROFILE_CORE)
                .and_then(|p| p["version"].as_str());
            if core_ver != Some("1.0") {
                return Err(format!("expected axp.core version 1.0, got {core_ver:?}"));
            }
            for preview in PREVIEW_PROFILES {
                if profiles.contains_key(*preview) {
                    return Err(format!(
                        "preview profile `{preview}` must not be negotiated when `profiles` is omitted"
                    ));
                }
            }
            for stable in [PROFILE_CORE, PROFILE_EXECUTION, PROFILE_STATE, PROFILE_ARTIFACT] {
                if let Some(entry) = profiles.get(stable)
                    && entry["version"].as_str() != Some("1.0")
                {
                    return Err(format!(
                        "stable profile `{stable}` must have version `1.0`, got {}",
                        entry["version"]
                    ));
                }
            }
            Ok(())
        })();
        ctx.close_session_quiet(&sid, &tok).await;
        check
    }
    .await;
    ctx.record(
        "profile_negotiation",
        "omitted_profiles_returns_stable_1_0_only",
        res,
    );

    // 2. axp.core without 1.x fails with profile_unavailable
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": [],
                "profiles": { "axp.core": ["0.2"] }
            }))
            .await?;
        expect_rpc_error(&resp, -32602, "profile_unavailable", None, false)
    }
    .await;
    ctx.record(
        "profile_negotiation",
        "core_without_1x_fails_profile_unavailable",
        res,
    );

    // 3. required_profiles naming axp.channel without profiles fails with profile_unavailable
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": [],
                "required_profiles": ["axp.channel"]
            }))
            .await?;
        expect_rpc_error(&resp, -32602, "profile_unavailable", None, false)
    }
    .await;
    ctx.record(
        "profile_negotiation",
        "required_preview_without_profiles_fails_profile_unavailable",
        res,
    );
}

async fn run_strict_v4_cases(ctx: &mut RunnerContext<'_>) {
    // 1. Unauthenticated malformed params -> -32004 with NO details.supported_versions
    let res = async {
        let resp = ctx
            .rpc(
                "job.start",
                json!({
                    "session_id": "s_unauth_conformance",
                    "cap_token": "ct_invalid_conformance",
                    "unknown_probe": 1,
                    "limit": 9_007_199_254_740_992_u64
                }),
                None,
            )
            .await?;
        let err = resp
            .get("error")
            .ok_or_else(|| format!("expected error, got: {resp}"))?;
        if err["code"].as_i64() != Some(-32004) {
            return Err(format!("expected -32004, got: {err}"));
        }
        if err["data"]["details"].get("supported_versions").is_some()
            && !err["data"]["details"]["supported_versions"].is_null()
        {
            return Err(format!(
                "unauthenticated error must not expose details.supported_versions: {err}"
            ));
        }
        Ok(())
    }
    .await;
    ctx.record("strict_v4", "unauthenticated_malformed_params_32004", res);

    // 2. Unknown field -> unknown_field + field_path
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": [],
                "unknown_safety_flag": true
            }))
            .await?;
        expect_rpc_error(
            &resp,
            -32602,
            "unknown_field",
            Some("/unknown_safety_flag"),
            true,
        )
    }
    .await;
    ctx.record("strict_v4", "unknown_field_rejected", res);

    // 3. x-conformance-test vendor extension accepted
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": [],
                "x-conformance-test": "accepted"
            }))
            .await?;
        if let Some(err) = resp.get("error") {
            return Err(format!("x-conformance-test must be accepted, got: {err}"));
        }
        let sid = resp["result"]["session_id"]
            .as_str()
            .ok_or_else(|| format!("missing session_id: {resp}"))?;
        let tok = resp["result"]["cap_token"]
            .as_str()
            .ok_or_else(|| format!("missing cap_token: {resp}"))?;
        ctx.close_session_quiet(sid, tok).await;
        Ok(())
    }
    .await;
    ctx.record("strict_v4", "vendor_extension_field_accepted", res);

    // 4. workspace / features on 1.0.0 -> version_field_mismatch
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "workspace": ctx.config.workspace,
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": []
            }))
            .await?;
        expect_rpc_error(
            &resp,
            -32602,
            "version_field_mismatch",
            Some("/workspace"),
            true,
        )?;
        let resp2 = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": [],
                "features": ["structured-frames"]
            }))
            .await?;
        expect_rpc_error(
            &resp2,
            -32602,
            "version_field_mismatch",
            Some("/features"),
            true,
        )
    }
    .await;
    ctx.record("strict_v4", "workspace_and_features_mismatch", res);

    // 5. Unknown sandbox_tier -> unknown_value
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": "hypervisor-unknown",
                "capabilities": []
            }))
            .await?;
        expect_rpc_error(&resp, -32602, "unknown_value", Some("/sandbox_tier"), true)
    }
    .await;
    ctx.record("strict_v4", "unknown_sandbox_tier_rejected", res);

    // 6. Bare grant read_file -> unknown_grant at /capabilities/0
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": ["read_file"]
            }))
            .await?;
        expect_rpc_error(
            &resp,
            -32602,
            "unknown_grant",
            Some("/capabilities/0"),
            true,
        )
    }
    .await;
    ctx.record("strict_v4", "bare_grant_unknown_grant", res);

    // 7. Malformed grant fs.read(/unclosed -> invalid_grant at /capabilities/0
    let res = async {
        let resp = ctx
            .open_raw(json!({
                "protocol_version": PROTOCOL_VERSION_1_0,
                "resources": [{ "kind": "workspace", "id": ctx.config.workspace }],
                "sandbox_tier": ctx.config.sandbox_tier,
                "capabilities": ["fs.read(/unclosed"]
            }))
            .await?;
        expect_rpc_error(
            &resp,
            -32602,
            "invalid_grant",
            Some("/capabilities/0"),
            true,
        )
    }
    .await;
    ctx.record("strict_v4", "malformed_grant_invalid_grant", res);

    // 8. limit: 9007199254740992 -> integer_out_of_range
    let res = async {
        let (sid, tok, _) = ctx.open_v1_session(json!([]), None, None).await?;
        let check = async {
            let resp = ctx
                .rpc(
                    "axp.index",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "limit": 9_007_199_254_740_992_u64
                    }),
                    None,
                )
                .await?;
            expect_rpc_error(&resp, -32602, "integer_out_of_range", Some("/limit"), false)
        }
        .await;
        ctx.close_session_quiet(&sid, &tok).await;
        check
    }
    .await;
    ctx.record("strict_v4", "integer_out_of_range_rejected", res);

    // 9 & 10. Execution strict checks: job.start command+code & GET /job/attach?format=log
    if ctx.has_profile(PROFILE_EXECUTION) {
        let (sid, tok, session_res) = match ctx
            .open_v1_session(
                json!(["proc.spawn"]),
                Some(json!({ "axp.execution": ["1.0"] })),
                Some(json!(["axp.execution"])),
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                ctx.record(
                    "strict_v4",
                    "job_start_command_with_code_rejected",
                    Err(err.clone()),
                );
                ctx.record(
                    "strict_v4",
                    "job_attach_format_log_rejected_http_400",
                    Err(err),
                );
                return;
            }
        };
        let _ = session_res;

        let cmd_res = async {
            let resp = ctx
                .rpc(
                    "job.start",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "kind": "command",
                        "command": "echo conformance",
                        "code": "print(1)"
                    }),
                    None,
                )
                .await?;
            expect_rpc_error(&resp, -32602, "unknown_field", Some("/code"), false)
        }
        .await;
        ctx.record("strict_v4", "job_start_command_with_code_rejected", cmd_res);

        let attach_res = async {
            let url = format!(
                "{}?job_id=j_nonexistent&format=log",
                ctx.subroute("/job/attach")
            );
            let resp = ctx
                .client
                .get(&url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET {url} failed: {e}"))?;
            if resp.status() != StatusCode::BAD_REQUEST {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(format!("expected HTTP 400, got {status}: {body}"));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| format!("invalid JSON from /job/attach error: {e}"))?;
            expect_rpc_error(&body, -32602, "unknown_field", Some("/format"), false)
        }
        .await;
        ctx.record(
            "strict_v4",
            "job_attach_format_log_rejected_http_400",
            attach_res,
        );

        ctx.close_session_quiet(&sid, &tok).await;
    }
}

async fn run_profile_end_to_end_cases(ctx: &mut RunnerContext<'_>) {
    if ctx.has_profile(PROFILE_CORE) {
        run_core_profile_case(ctx).await;
    }
    if ctx.has_profile(PROFILE_EXECUTION) {
        run_execution_profile_case(ctx).await;
    }
    if ctx.has_profile(PROFILE_STATE) {
        run_state_profile_case(ctx).await;
    }
    if ctx.has_profile(PROFILE_ARTIFACT) {
        run_artifact_profile_case(ctx).await;
    }
}

async fn run_core_profile_case(ctx: &mut RunnerContext<'_>) {
    let res = async {
        // Open with standard builtin tool grants if permitted, falling back to empty grants.
        let (sid, tok, _) = match ctx
            .open_v1_session(json!(["tool:git_diff", "tool:git_log"]), None, None)
            .await
        {
            Ok(v) => v,
            Err(_) => ctx.open_v1_session(json!([]), None, None).await?,
        };

        let check = async {
            let idx = ctx
                .rpc(
                    "axp.index",
                    json!({ "session_id": sid, "cap_token": tok }),
                    None,
                )
                .await?;
            if let Some(err) = idx.get("error") {
                return Err(format!("axp.index failed: {err}"));
            }
            let entries = idx["result"]["entries"]
                .as_array()
                .ok_or_else(|| format!("axp.index missing entries array: {idx}"))?;

            let entry_names: Vec<String> = entries
                .iter()
                .filter_map(|e| e["name"].as_str().map(str::to_owned))
                .take(2)
                .collect();

            if let Some(first_name) = entry_names.first() {
                let desc = ctx
                    .rpc(
                        "axp.describe",
                        json!({
                            "session_id": sid,
                            "cap_token": tok,
                            "name": first_name
                        }),
                        None,
                    )
                    .await?;
                if let Some(err) = desc.get("error") {
                    return Err(format!("axp.describe({first_name}) failed: {err}"));
                }
                if desc["result"]["signature"].as_str().is_none()
                    || !desc["result"]["schema"].is_object()
                {
                    return Err(format!("axp.describe missing signature/schema: {desc}"));
                }

                let batch = ctx
                    .rpc(
                        "axp.describe_batch",
                        json!({
                            "session_id": sid,
                            "cap_token": tok,
                            "names": entry_names
                        }),
                        None,
                    )
                    .await?;
                if let Some(err) = batch.get("error") {
                    return Err(format!("axp.describe_batch failed: {err}"));
                }
                let caps_map = batch["result"]["capabilities"]
                    .as_object()
                    .ok_or_else(|| format!("describe_batch missing capabilities map: {batch}"))?;
                for name in &entry_names {
                    if !caps_map.contains_key(name) {
                        return Err(format!(
                            "describe_batch missing requested capability `{name}`: {batch}"
                        ));
                    }
                }
            } else {
                let desc_missing = ctx
                    .rpc(
                        "axp.describe",
                        json!({
                            "session_id": sid,
                            "cap_token": tok,
                            "name": "conformance_nonexistent_tool"
                        }),
                        None,
                    )
                    .await?;
                if desc_missing["error"]["code"].as_i64() != Some(-32001) {
                    return Err(format!(
                        "expected -32001 for missing capability, got {desc_missing}"
                    ));
                }
                let batch_empty = ctx
                    .rpc(
                        "axp.describe_batch",
                        json!({
                            "session_id": sid,
                            "cap_token": tok,
                            "names": []
                        }),
                        None,
                    )
                    .await?;
                if !batch_empty["result"]["capabilities"].is_object() {
                    return Err(format!(
                        "describe_batch([]) missing capabilities object: {batch_empty}"
                    ));
                }
            }

            let child_caps: Vec<String> = entry_names
                .first()
                .map(|n| vec![format!("tool:{n}")])
                .unwrap_or_default();
            let delegated = ctx
                .rpc(
                    "session.delegate",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "capabilities": child_caps
                    }),
                    None,
                )
                .await?;
            if let Some(err) = delegated.get("error") {
                return Err(format!("session.delegate failed: {err}"));
            }
            let child_sid = delegated["result"]["session_id"]
                .as_str()
                .ok_or_else(|| format!("missing child session_id: {delegated}"))?
                .to_owned();
            let child_tok = delegated["result"]["cap_token"]
                .as_str()
                .ok_or_else(|| format!("missing child cap_token: {delegated}"))?
                .to_owned();
            if !delegated["result"]["grants"].is_array() {
                return Err(format!("session.delegate missing 1.x grants: {delegated}"));
            }

            let child_idx = ctx
                .rpc(
                    "axp.index",
                    json!({ "session_id": child_sid, "cap_token": child_tok }),
                    None,
                )
                .await?;
            if let Some(err) = child_idx.get("error") {
                return Err(format!("delegated child axp.index failed: {err}"));
            }

            let audit = ctx
                .rpc(
                    "session.audit",
                    json!({ "session_id": sid, "cap_token": tok }),
                    None,
                )
                .await?;
            if let Some(err) = audit.get("error") {
                return Err(format!("session.audit failed: {err}"));
            }
            let events = audit["result"]["events"]
                .as_array()
                .ok_or_else(|| format!("session.audit missing events array: {audit}"))?;
            if !events
                .iter()
                .any(|e| e["event"].as_str() == Some("session_opened"))
            {
                return Err(format!(
                    "session.audit missing `session_opened` event: {audit}"
                ));
            }

            let closed = ctx
                .rpc(
                    "session.close",
                    json!({ "session_id": sid, "cap_token": tok }),
                    None,
                )
                .await?;
            if closed["result"]["ok"].as_bool() != Some(true) {
                return Err(format!("session.close expected ok: true, got {closed}"));
            }

            let after_close = ctx
                .rpc(
                    "axp.index",
                    json!({ "session_id": sid, "cap_token": tok }),
                    None,
                )
                .await?;
            if after_close["error"]["code"].as_i64() != Some(-32004) {
                return Err(format!(
                    "expected -32004 after session.close, got {after_close}"
                ));
            }

            let child_after_close = ctx
                .rpc(
                    "axp.index",
                    json!({ "session_id": child_sid, "cap_token": child_tok }),
                    None,
                )
                .await?;
            if child_after_close["error"]["code"].as_i64() != Some(-32004) {
                return Err(format!(
                    "expected -32004 on child after parent session.close, got {child_after_close}"
                ));
            }

            Ok(())
        }
        .await;

        if check.is_err() {
            ctx.close_session_quiet(&sid, &tok).await;
        }
        check
    }
    .await;
    ctx.record(
        PROFILE_CORE,
        "core_session_index_describe_delegate_audit_close",
        res,
    );
}

#[derive(Debug)]
struct SseEventRecord {
    id: Option<String>,
    data: Value,
}

fn parse_sse_events(body: &str) -> Result<Vec<SseEventRecord>, String> {
    let mut events = Vec::new();
    let mut current_id: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                let data: Value = serde_json::from_str(&joined)
                    .map_err(|e| format!("invalid SSE JSON data `{joined}`: {e}"))?;
                events.push(SseEventRecord {
                    id: current_id.take(),
                    data,
                });
                data_lines.clear();
            } else {
                current_id = None;
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("id:") {
            current_id = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if !data_lines.is_empty() {
        let joined = data_lines.join("\n");
        let data: Value = serde_json::from_str(&joined)
            .map_err(|e| format!("invalid trailing SSE JSON data `{joined}`: {e}"))?;
        events.push(SseEventRecord {
            id: current_id.take(),
            data,
        });
    }
    Ok(events)
}

async fn run_execution_profile_case(ctx: &mut RunnerContext<'_>) {
    let res = async {
        let (sid, tok, _) = ctx
            .open_v1_session(
                json!(["proc.spawn"]),
                Some(json!({ "axp.execution": ["1.0"] })),
                Some(json!(["axp.execution"])),
            )
            .await?;

        let check = async {
            let started = ctx
                .rpc(
                    "job.start",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "kind": "command",
                        "command": "echo conformance_ok"
                    }),
                    None,
                )
                .await?;
            if let Some(err) = started.get("error") {
                return Err(format!("job.start failed: {err}"));
            }
            let job_id = started["result"]["job_id"]
                .as_str()
                .ok_or_else(|| format!("missing job_id in {started}"))?
                .to_owned();

            let mut terminal_status = None;
            for _ in 0..200 {
                let st = ctx
                    .rpc(
                        "job.status",
                        json!({
                            "session_id": sid,
                            "cap_token": tok,
                            "job_id": job_id
                        }),
                        None,
                    )
                    .await?;
                if let Some(err) = st.get("error") {
                    return Err(format!("job.status failed: {err}"));
                }
                let disc = st["result"]["status"]["status"].as_str().unwrap_or("");
                if matches!(disc, "exited" | "killed" | "failed" | "interrupted") {
                    terminal_status = Some(st["result"]["status"].clone());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let terminal = terminal_status
                .ok_or_else(|| format!("job {job_id} did not finish within timeout"))?;
            if terminal["status"].as_str() != Some("exited") || terminal["code"].as_i64() != Some(0)
            {
                return Err(format!("expected exited code 0, got {terminal}"));
            }

            let ticket1_resp = ctx
                .rpc(
                    "job.attach_ticket",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "kind": "job",
                        "job_id": job_id
                    }),
                    None,
                )
                .await?;
            if let Some(err) = ticket1_resp.get("error") {
                return Err(format!("job.attach_ticket failed: {err}"));
            }
            let ticket1 = ticket1_resp["result"]["ticket"]
                .as_str()
                .ok_or_else(|| format!("missing ticket in {ticket1_resp}"))?
                .to_owned();

            let attach_url1 = format!(
                "{}?ticket={ticket1}&job_id={job_id}",
                ctx.subroute("/job/attach")
            );
            let sse1 = ctx
                .client
                .get(&attach_url1)
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET /job/attach failed: {e}"))?;
            if sse1.status() != StatusCode::OK {
                return Err(format!("GET /job/attach returned {}", sse1.status()));
            }
            let sse1_body = sse1
                .text()
                .await
                .map_err(|e| format!("read /job/attach body failed: {e}"))?;
            let events = parse_sse_events(&sse1_body)?;
            if events.is_empty() {
                return Err("GET /job/attach emitted zero SSE events".to_owned());
            }

            let mut log_bytes = Vec::new();
            let mut saw_terminal = false;
            let mut first_seq: Option<u64> = None;
            let mut seqs = BTreeSet::new();
            for ev in &events {
                let seq = ev.data["seq"]
                    .as_u64()
                    .ok_or_else(|| format!("SSE frame missing numeric seq: {:?}", ev.data))?;
                if ev.id.as_deref() != Some(&seq.to_string()) {
                    return Err(format!("SSE id {:?} does not match frame seq {seq}", ev.id));
                }
                if first_seq.is_none() {
                    first_seq = Some(seq);
                }
                seqs.insert(seq);

                match ev.data["kind"].as_str() {
                    Some("log") => {
                        let b64 = ev.data["data"].as_str().ok_or_else(|| {
                            format!("structured log frame missing base64 `data`: {:?}", ev.data)
                        })?;
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| format!("invalid base64 log data `{b64}`: {e}"))?;
                        log_bytes.extend_from_slice(&decoded);
                    }
                    Some("terminal") => {
                        saw_terminal = true;
                    }
                    _ => {}
                }
            }
            let log_text = String::from_utf8_lossy(&log_bytes);
            if !log_text.contains("conformance_ok") {
                return Err(format!(
                    "decoded log frames did not contain `conformance_ok`: {log_text:?}"
                ));
            }
            if !saw_terminal {
                return Err("structured SSE stream missing `terminal` frame".to_owned());
            }
            if seqs.len() < 2 {
                return Err(format!(
                    "expected at least 2 structured frames for Last-Event-ID test, got {seqs:?}"
                ));
            }

            let resume_id = first_seq.ok_or_else(|| "missing first_seq".to_owned())?;
            let ticket2_resp = ctx
                .rpc(
                    "job.attach_ticket",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "kind": "job",
                        "job_id": job_id
                    }),
                    None,
                )
                .await?;
            let ticket2 = ticket2_resp["result"]["ticket"]
                .as_str()
                .ok_or_else(|| format!("missing resume ticket: {ticket2_resp}"))?
                .to_owned();
            let attach_url2 = format!(
                "{}?ticket={ticket2}&job_id={job_id}",
                ctx.subroute("/job/attach")
            );
            let sse2 = ctx
                .client
                .get(&attach_url2)
                .header("Last-Event-ID", resume_id.to_string())
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET /job/attach resume failed: {e}"))?;
            if sse2.status() != StatusCode::OK {
                return Err(format!("GET /job/attach resume returned {}", sse2.status()));
            }
            let sse2_body = sse2
                .text()
                .await
                .map_err(|e| format!("read /job/attach resume body failed: {e}"))?;
            let resumed = parse_sse_events(&sse2_body)?;
            if resumed.is_empty() {
                return Err("Last-Event-ID resume returned zero events".to_owned());
            }
            let mut resumed_terminal = false;
            for ev in &resumed {
                let seq = ev.data["seq"]
                    .as_u64()
                    .ok_or_else(|| format!("resumed frame missing seq: {:?}", ev.data))?;
                if seq <= resume_id {
                    return Err(format!(
                        "Last-Event-ID resume ({resume_id}) replayed frame seq {seq}"
                    ));
                }
                if ev.data["kind"].as_str() == Some("terminal") {
                    resumed_terminal = true;
                }
            }
            if !resumed_terminal {
                return Err("Last-Event-ID resume did not include terminal frame".to_owned());
            }
            Ok(())
        }
        .await;

        ctx.close_session_quiet(&sid, &tok).await;
        check
    }
    .await;
    ctx.record(
        PROFILE_EXECUTION,
        "execution_job_and_structured_sse_resume",
        res,
    );
}

async fn run_state_profile_case(ctx: &mut RunnerContext<'_>) {
    let res = async {
        let (sid, tok, _) = ctx
            .open_v1_session(
                json!([]),
                Some(json!({ "axp.state": ["1.0"] })),
                Some(json!(["axp.state"])),
            )
            .await?;

        let check = async {
            let list = ctx
                .rpc(
                    "state.list",
                    json!({ "session_id": sid, "cap_token": tok }),
                    None,
                )
                .await?;
            if let Some(err) = list.get("error") {
                return Err(format!("state.list failed: {err}"));
            }
            let entries = list["result"]["entries"]
                .as_array()
                .ok_or_else(|| format!("state.list missing entries array: {list}"))?;

            let missing = ctx
                .rpc(
                    "state.read",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "uri": "state://conformance/nonexistent"
                    }),
                    None,
                )
                .await?;
            if missing["error"]["code"].as_i64() != Some(-32001) {
                return Err(format!(
                    "expected -32001 for missing state URI, got {missing}"
                ));
            }

            let uris: Vec<String> = entries
                .iter()
                .filter_map(|e| e["uri"].as_str().map(str::to_owned))
                .take(3)
                .collect();
            let batch = ctx
                .rpc(
                    "state.read_batch",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "uris": uris
                    }),
                    None,
                )
                .await?;
            if let Some(err) = batch.get("error") {
                return Err(format!("state.read_batch failed: {err}"));
            }
            let batch_entries = batch["result"]["entries"]
                .as_object()
                .ok_or_else(|| format!("state.read_batch missing entries object: {batch}"))?;
            for uri in &uris {
                if !batch_entries.contains_key(uri) {
                    return Err(format!(
                        "state.read_batch missing listed uri `{uri}`: {batch}"
                    ));
                }
            }

            let sub_url = ctx.subroute("/state/subscribe");
            let sub_resp = ctx
                .client
                .post(&sub_url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .json(&json!({ "from_seq": 0 }))
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("POST {sub_url} failed: {e}"))?;
            if sub_resp.status() != StatusCode::OK {
                let status = sub_resp.status();
                let body = sub_resp.text().await.unwrap_or_default();
                return Err(format!("POST /state/subscribe returned {status}: {body}"));
            }
            let ct = sub_resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let media = ct.split(';').next().unwrap_or("").trim();
            if !media.eq_ignore_ascii_case("text/event-stream") {
                return Err(format!(
                    "expected text/event-stream from /state/subscribe, got `{ct}`"
                ));
            }
            drop(sub_resp);
            Ok(())
        }
        .await;

        ctx.close_session_quiet(&sid, &tok).await;
        check
    }
    .await;
    ctx.record(PROFILE_STATE, "state_list_read_batch_and_subscribe", res);
}

async fn run_artifact_profile_case(ctx: &mut RunnerContext<'_>) {
    let res = async {
        let (sid, tok, _) = ctx
            .open_v1_session(
                json!(["artifact.read(*)"]),
                Some(json!({ "axp.artifact": ["1.0"] })),
                Some(json!(["axp.artifact"])),
            )
            .await?;

        let check = async {
            let payload: &[u8] = b"conformance_artifact_payload";
            let expected_sha = format!("{:x}", Sha256::digest(payload));

            let put_url = ctx.subroute("/artifacts");
            let put_resp = ctx
                .client
                .put(&put_url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(payload.to_vec())
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("PUT {put_url} failed: {e}"))?;
            if put_resp.status() != StatusCode::CREATED {
                let status = put_resp.status();
                let body = put_resp.text().await.unwrap_or_default();
                return Err(format!("PUT /artifacts expected 201, got {status}: {body}"));
            }
            let meta: Value = put_resp
                .json()
                .await
                .map_err(|e| format!("invalid PUT /artifacts JSON: {e}"))?;
            let id = meta["id"]
                .as_str()
                .ok_or_else(|| format!("missing artifact id: {meta}"))?
                .to_owned();
            let is_64_hex =
                id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !is_64_hex || id != expected_sha {
                return Err(format!(
                    "artifact id `{id}` does not match 64-char SHA-256 `{expected_sha}`"
                ));
            }
            if meta["byte_len"].as_u64() != Some(payload.len() as u64) {
                return Err(format!(
                    "expected byte_len {}, got {}",
                    payload.len(),
                    meta["byte_len"]
                ));
            }

            let get_url = ctx.subroute(&format!("/artifacts/{id}"));
            let get_resp = ctx
                .client
                .get(&get_url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET {get_url} failed: {e}"))?;
            if get_resp.status() != StatusCode::OK {
                return Err(format!(
                    "GET /artifacts/{id} expected 200, got {}",
                    get_resp.status()
                ));
            }
            let full_bytes = get_resp
                .bytes()
                .await
                .map_err(|e| format!("GET /artifacts/{id} bytes failed: {e}"))?;
            if full_bytes.as_ref() != payload {
                return Err("GET /artifacts/{id} bytes mismatch".to_owned());
            }

            let range_resp = ctx
                .client
                .get(&get_url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .header(reqwest::header::RANGE, "bytes=0-3")
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET {get_url} Range failed: {e}"))?;
            if range_resp.status() != StatusCode::PARTIAL_CONTENT {
                return Err(format!(
                    "Range bytes=0-3 expected 206, got {}",
                    range_resp.status()
                ));
            }
            let range_bytes = range_resp
                .bytes()
                .await
                .map_err(|e| format!("Range bytes read failed: {e}"))?;
            if range_bytes.as_ref() != b"conf" {
                return Err(format!(
                    "Range bytes=0-3 expected `conf`, got {:?}",
                    range_bytes
                ));
            }

            let oob_resp = ctx
                .client
                .get(&get_url)
                .bearer_auth(&tok)
                .header("x-axp-session-id", &sid)
                .header(reqwest::header::RANGE, "bytes=9999-10000")
                .timeout(DEFAULT_TIMEOUT)
                .send()
                .await
                .map_err(|e| format!("GET {get_url} OOB Range failed: {e}"))?;
            if oob_resp.status() != StatusCode::RANGE_NOT_SATISFIABLE {
                return Err(format!("OOB Range expected 416, got {}", oob_resp.status()));
            }
            Ok(())
        }
        .await;

        ctx.close_session_quiet(&sid, &tok).await;
        check
    }
    .await;
    ctx.record(PROFILE_ARTIFACT, "artifact_put_get_range_and_416", res);
}
