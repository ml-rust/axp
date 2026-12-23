//! State shared by every case, and the request helpers.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

use axp_proto::PROTOCOL_VERSION_1_0;
use base64::Engine as _;
use reqwest::{Method, RequestBuilder};
use serde_json::{Value, json};

use crate::catalog::Catalog;
use crate::config::{ConformanceConfig, SuiteError};
use crate::http::{MAX_READ_BYTES, Reply, Rpc, SseEvent, pct, read_sse};
use crate::report::{CaseResult, Status, Stop};
use crate::schemas::{Schemas, clip};

/// How long one job or one stream may take before a case gives up.
pub(crate) const WAIT_LIMIT: Duration = Duration::from_secs(30);

/// Identity of a case in the report.
#[derive(Clone, Copy)]
pub(crate) struct Spec {
    pub group: &'static str,
    pub name: &'static str,
    pub profile: &'static str,
    pub rfc: &'static str,
}

pub(crate) const fn spec(
    group: &'static str,
    name: &'static str,
    profile: &'static str,
    rfc: &'static str,
) -> Spec {
    Spec {
        group,
        name,
        profile,
        rfc,
    }
}

/// Run a case body and record its outcome.
macro_rules! case {
    ($ctx:ident, $spec:expr, $body:block) => {{
        let outcome: Result<(), $crate::report::Stop> = (async $body).await;
        $ctx.record($spec, outcome);
    }};
}
pub(crate) use case;

/// Open a session, run a block with it, and always close it.
macro_rules! with_session {
    ($ctx:ident, $s:ident, $open:expr, $body:block) => {{
        let $s = $open.await?;
        let inner: Result<(), $crate::report::Stop> = (async $body).await;
        $ctx.close(&$s).await;
        inner
    }};
}
pub(crate) use with_session;

/// A session that the suite opened.
pub(crate) struct Session {
    pub id: String,
    pub token: String,
    pub open: Value,
}

/// The members of a JSON object as text, without the braces.
pub(crate) fn members_of(params: &Value) -> String {
    params
        .to_string()
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or_default()
        .to_owned()
}

impl Session {
    /// Credentials in `params`, merged with `extra`.
    pub(crate) fn params(&self, extra: Value) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("session_id".to_owned(), json!(self.id));
        map.insert("cap_token".to_owned(), json!(self.token));
        if let Value::Object(more) = extra {
            for (key, value) in more {
                map.insert(key, value);
            }
        }
        Value::Object(map)
    }

    /// Credentials, then `members`, as the text of a `params` object. `members` is JSON text
    /// without braces and not empty, such as `"a":1,"a":2`.
    pub(crate) fn params_text(&self, members: &str) -> String {
        format!(
            r#"{{"session_id":{},"cap_token":{},{members}}}"#,
            json!(self.id),
            json!(self.token)
        )
    }

    /// Bearer and session headers, for the HTTP routes.
    pub(crate) fn authed(&self, rb: RequestBuilder) -> RequestBuilder {
        rb.bearer_auth(&self.token)
            .header("x-axp-session-id", &self.id)
    }
}

/// What a finished command job left behind.
pub(crate) struct JobOutcome {
    pub job_id: String,
    pub status: Value,
    pub stdout: String,
}

/// Shared state of one run.
pub(crate) struct Ctx<'a> {
    pub cfg: &'a ConformanceConfig,
    pub http: reqwest::Client,
    pub schemas: Schemas,
    pub catalog: Catalog,
    pub rpc_url: String,
    pub base: String,
    /// Profiles whose cases run: `axp.core` and the requested ones that the server offers.
    pub run: Vec<String>,
    /// Tier of the suite sessions.
    pub tier: String,
    /// Stable profiles that the server offers.
    pub offered: Vec<String>,
    /// Optional members of `axp.execution` that the server lists.
    pub members: Vec<String>,
    /// Versions that the discovery document lists.
    pub supported_versions: Vec<String>,
    /// `protocol_version` advertised in discovery.
    pub discovery_protocol_version: Option<String>,
    /// `protocol_version` negotiated by the baseline session.
    pub negotiated_protocol_version: Option<String>,
    /// `host_id` reported by the baseline session.
    pub host_id: Option<String>,
    /// Operations exercised during this run.
    exercised_ops: RefCell<BTreeSet<String>>,
    /// File that the suite wrote into the workspace, relative to its root.
    pub probe_file: Option<String>,
    /// Why the probe file is missing.
    pub probe_note: String,
    cases: Vec<CaseResult>,
}

impl<'a> Ctx<'a> {
    pub(crate) fn new(cfg: &'a ConformanceConfig) -> Result<Self, SuiteError> {
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            // A followed redirect can send the tokens under test to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| SuiteError::Config(format!("cannot build the HTTP client: {e}")))?;
        let schemas = Schemas::load().map_err(SuiteError::Config)?;
        let catalog = Catalog::load().map_err(SuiteError::Config)?;
        let base = cfg.url.trim_end_matches('/').to_owned();
        let rpc_url = match reqwest::Url::parse(&cfg.url) {
            Ok(parsed) if parsed.path().is_empty() || parsed.path() == "/" => {
                format!("{base}/")
            }
            Ok(_) => base.clone(),
            Err(e) => {
                return Err(SuiteError::Config(format!(
                    "--url `{}` is not a URL: {e}",
                    cfg.url
                )));
            }
        };
        Ok(Self {
            cfg,
            http,
            schemas,
            catalog,
            rpc_url,
            base,
            run: Vec::new(),
            tier: String::new(),
            offered: Vec::new(),
            members: Vec::new(),
            supported_versions: Vec::new(),
            discovery_protocol_version: None,
            negotiated_protocol_version: None,
            host_id: None,
            exercised_ops: RefCell::new(BTreeSet::new()),
            probe_file: None,
            probe_note: String::new(),
            cases: Vec::new(),
        })
    }

    pub(crate) fn record_op(&self, op: impl Into<String>) {
        self.exercised_ops.borrow_mut().insert(op.into());
    }

    pub(crate) fn exercised_operations(&self) -> Vec<String> {
        self.exercised_ops.borrow().iter().cloned().collect()
    }

    pub(crate) fn runs(&self, profile: &str) -> bool {
        self.run.iter().any(|p| p == profile)
    }

    pub(crate) fn has_member(&self, member: &str) -> bool {
        self.members.iter().any(|m| m == member)
    }

    pub(crate) fn record(&mut self, spec: Spec, res: Result<(), Stop>) {
        let (status, blocking, detail) = match res {
            Ok(()) => (Status::Passed, false, None),
            Err(Stop::Fail(text)) => (Status::Failed, false, Some(text)),
            Err(Stop::NotApplicable(reason)) => (Status::NotApplicable, false, Some(reason)),
            Err(Stop::Skip { reason, blocking }) => (Status::NotExercised, blocking, Some(reason)),
            Err(Stop::Inconclusive(reason)) => (Status::Inconclusive, true, Some(reason)),
        };
        self.cases.push(CaseResult {
            name: spec.name.to_owned(),
            group: spec.group.to_owned(),
            profile: spec.profile.to_owned(),
            rfc: spec.rfc.to_owned(),
            status,
            blocking,
            detail,
        });
    }

    pub(crate) fn take_cases(&mut self) -> Vec<CaseResult> {
        std::mem::take(&mut self.cases)
    }

    /// URL of a route under the base path. `suffix` starts with `/`.
    pub(crate) fn url(&self, suffix: &str) -> String {
        format!("{}{}", self.base, suffix)
    }

    pub(crate) fn req(&self, method: Method, url: &str) -> RequestBuilder {
        if let Some(rest) = url.strip_prefix(&self.base) {
            let route = rest.split('?').next().unwrap_or("");
            let normalized = if route.starts_with("/artifacts/") {
                "/artifacts/{id}"
            } else if route.is_empty() || route == "/" {
                "/"
            } else {
                route
            };
            self.record_op(format!("http:{} {normalized}", method.as_str()));
        }
        self.http.request(method, url).timeout(self.cfg.timeout)
    }

    /// Send a request and read the whole body.
    pub(crate) async fn send(&self, rb: RequestBuilder) -> Result<Reply, String> {
        let mut resp = rb
            .send()
            .await
            .map_err(|e| format!("the request failed: {e}"))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("cannot read the response body: {e}"))?
        {
            if body.len() + chunk.len() > MAX_READ_BYTES {
                return Err(format!(
                    "the response body is larger than {} MiB",
                    MAX_READ_BYTES / (1024 * 1024)
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    /// Send a request and keep the body open for streaming.
    pub(crate) async fn open_stream(
        &self,
        rb: RequestBuilder,
    ) -> Result<reqwest::Response, String> {
        rb.send()
            .await
            .map_err(|e| format!("the request failed: {e}"))
    }

    /// POST a JSON-RPC call with no credentials beyond what `headers` carries.
    pub(crate) async fn rpc_with(
        &self,
        method: &str,
        params: Value,
        headers: &[(&str, &str)],
    ) -> Result<Rpc, String> {
        self.rpc_text(method, &params.to_string(), headers).await
    }

    /// POST a JSON-RPC call whose `params` is JSON text that the caller wrote. A parsed value
    /// cannot hold a repeated field name, so the cases for that rule send text.
    pub(crate) async fn rpc_text(
        &self,
        method: &str,
        params: &str,
        headers: &[(&str, &str)],
    ) -> Result<Rpc, String> {
        self.record_op(format!("rpc:{method}"));
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":{},"params":{params}}}"#,
            json!(method)
        );
        let mut rb = self
            .req(Method::POST, &self.rpc_url)
            .header("content-type", "application/json")
            .body(body);
        for (name, value) in headers {
            rb = rb.header(*name, *value);
        }
        let reply = self.send(rb).await?;
        let body = reply.json()?;
        if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(format!(
                "{method}: the answer is not a JSON-RPC 2.0 object: {body}"
            ));
        }
        if body.get("id") != Some(&json!(1)) {
            return Err(format!(
                "{method}: the answer does not repeat the request id: {body}"
            ));
        }
        if body.get("result").is_some() == body.get("error").is_some() {
            return Err(format!(
                "{method}: the answer needs exactly one of result and error: {body}"
            ));
        }
        Ok(Rpc {
            status: reply.status,
            body,
        })
    }

    pub(crate) async fn rpc(&self, method: &str, params: Value) -> Result<Rpc, String> {
        self.rpc_with(method, params, &[]).await
    }

    // ── Sessions ───────────────────────────────────────────────────────────────

    pub(crate) fn has_workspace(&self) -> bool {
        self.cfg.has_workspace()
    }

    pub(crate) fn baseline_grants(&self) -> Vec<&'static str> {
        if self.has_workspace() {
            vec!["proc.spawn", "fs.read($workspace)"]
        } else {
            Vec::new()
        }
    }

    pub(crate) fn open_params(&self, grants: &[&str]) -> Value {
        let resources: Vec<Value> = self
            .cfg
            .resolved_resources()
            .into_iter()
            .map(|r| json!({ "kind": r.kind, "id": r.id }))
            .collect();
        json!({
            "protocol_version": PROTOCOL_VERSION_1_0,
            "resources": resources,
            "sandbox_tier": self.tier,
            "capabilities": grants,
        })
    }

    /// Call `session.open` with the bootstrap token, when there is one.
    pub(crate) async fn open_rpc(&self, params: Value) -> Result<Rpc, String> {
        self.open_rpc_text(&params.to_string()).await
    }

    /// Like [`Self::open_rpc`], with `params` as JSON text.
    pub(crate) async fn open_rpc_text(&self, params: &str) -> Result<Rpc, String> {
        match self.cfg.token.as_deref() {
            Some(token) => {
                let header = format!("Bearer {token}");
                self.rpc_text(
                    "session.open",
                    params,
                    &[("authorization", header.as_str())],
                )
                .await
            }
            None => self.rpc_text("session.open", params, &[]).await,
        }
    }

    /// The text of the standard `session.open` params, without the members named in `drop`,
    /// followed by `members`. `members` is JSON text such as `"a":1,"a":2`.
    pub(crate) fn open_text(&self, drop: &[&str], members: &str) -> String {
        let mut base = self.open_params(&[]);
        if let Some(map) = base.as_object_mut() {
            for name in drop {
                map.remove(*name);
            }
        }
        let inner = members_of(&base);
        if inner.is_empty() {
            format!("{{{members}}}")
        } else {
            format!("{{{inner},{members}}}")
        }
    }

    pub(crate) async fn open_with(&self, params: Value) -> Result<Session, String> {
        let rpc = self.open_rpc(params).await?;
        let result = self.ok(&rpc, "session.open.response.json")?;
        session_from(result)
    }

    pub(crate) async fn open(&self, grants: &[&str]) -> Result<Session, String> {
        self.open_with(self.open_params(grants)).await
    }

    /// Same as [`Self::open`], for grants that the caller built at run time.
    pub(crate) async fn open_grants(&self, grants: &[String]) -> Result<Session, String> {
        let refs: Vec<&str> = grants.iter().map(String::as_str).collect();
        self.open(&refs).await
    }

    /// Close a session and ignore the outcome.
    pub(crate) async fn close(&self, s: &Session) {
        let _ = self.call(s, "session.close", json!({})).await;
    }

    pub(crate) async fn call(
        &self,
        s: &Session,
        method: &str,
        extra: Value,
    ) -> Result<Rpc, String> {
        self.rpc(method, s.params(extra)).await
    }

    /// Call a method with `members` as the text that follows the credentials in `params`.
    pub(crate) async fn call_text(
        &self,
        s: &Session,
        method: &str,
        members: &str,
    ) -> Result<Rpc, String> {
        self.rpc_text(method, &s.params_text(members), &[]).await
    }

    /// Call a method and require a success that matches `schema`.
    pub(crate) async fn call_ok(
        &self,
        s: &Session,
        method: &str,
        extra: Value,
        schema: &str,
    ) -> Result<Value, String> {
        let rpc = self.call(s, method, extra).await?;
        self.ok(&rpc, schema).map_err(|e| format!("{method}: {e}"))
    }

    /// Check that a JSON-RPC answer is a success, and that its result matches `schema`.
    pub(crate) fn ok(&self, rpc: &Rpc, schema: &str) -> Result<Value, String> {
        if rpc.status != 200 {
            return Err(format!("expected HTTP 200, got {}", rpc.status));
        }
        if let Some(err) = rpc.error() {
            return Err(format!("expected a result, got the error {err}"));
        }
        let result = rpc
            .result()
            .cloned()
            .ok_or_else(|| format!("the answer has no result: {}", rpc.body))?;
        self.schemas.check(schema, "", &result)?;
        Ok(result)
    }

    // ── Jobs and audit ─────────────────────────────────────────────────────────

    /// Poll `job.status` until the job ends. Returns the `status` object.
    pub(crate) async fn wait_terminal(&self, s: &Session, job_id: &str) -> Result<Value, String> {
        let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
        loop {
            let result = self
                .call_ok(
                    s,
                    "job.status",
                    json!({ "job_id": job_id }),
                    "job.status.response.json",
                )
                .await?;
            let status = result
                .get("status")
                .cloned()
                .ok_or("job.status: no status")?;
            let name = status.get("status").and_then(Value::as_str).unwrap_or("");
            if is_final(name) {
                return Ok(status);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "job {job_id} did not end within {WAIT_LIMIT:?}: {status}"
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Read the whole event stream of a job over `GET /job/attach` with bearer auth.
    pub(crate) async fn attach_events(
        &self,
        s: &Session,
        job_id: &str,
        last_event_id: Option<u64>,
    ) -> Result<Vec<SseEvent>, String> {
        let url = format!(
            "{}?session_id={}&job_id={}",
            self.url("/job/attach"),
            pct(&s.id),
            pct(job_id)
        );
        let mut rb = s.authed(self.req(Method::GET, &url));
        if let Some(id) = last_event_id {
            rb = rb.header("Last-Event-ID", id.to_string());
        }
        let mut resp = self.open_stream(rb).await?;
        if resp.status().as_u16() != 200 {
            return Err(format!("GET /job/attach answered HTTP {}", resp.status()));
        }
        let stream = read_sse(&mut resp, WAIT_LIMIT, &|_| false).await?;
        if !stream.ended {
            return Err("the stream of a finished job did not end".to_owned());
        }
        Ok(stream.events)
    }

    /// Start a job that `extra` describes. Return its id.
    pub(crate) async fn start_job(&self, s: &Session, extra: Value) -> Result<String, String> {
        let started = self
            .call_ok(s, "job.start", extra, "job.start.response.json")
            .await?;
        started
            .get("job_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| "job.start: no job_id".to_owned())
    }

    /// Path of `file` under the workspace.
    pub(crate) fn workspace_path(&self, file: &str) -> String {
        std::path::Path::new(&self.cfg.workspace)
            .join(file)
            .to_string_lossy()
            .into_owned()
    }

    /// Run a shell command as a job. Needs `proc.spawn` and the `command` member.
    pub(crate) async fn run_command(
        &self,
        s: &Session,
        command: &str,
    ) -> Result<JobOutcome, String> {
        let job_id = self
            .start_job(s, json!({ "kind": "command", "command": command }))
            .await?;
        check_wire_id("job_id", &job_id)?;
        let status = self.wait_terminal(s, &job_id).await?;
        let events = self.attach_events(s, &job_id, None).await?;
        let mut stdout = Vec::new();
        for event in &events {
            let frame = event.json()?;
            if frame.get("kind").and_then(Value::as_str) == Some("log")
                && frame.get("stream").and_then(Value::as_str) == Some("stdout")
                && let Some(data) = frame.get("data").and_then(Value::as_str)
            {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|e| format!("log data is not base64 ({e}): {data}"))?;
                stdout.extend_from_slice(&bytes);
            }
        }
        Ok(JobOutcome {
            job_id,
            status,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
        })
    }

    /// Ask for an attach ticket. Return the ticket and the whole result.
    pub(crate) async fn attach_ticket(
        &self,
        s: &Session,
        extra: Value,
    ) -> Result<(String, Value), String> {
        let result = self
            .call_ok(
                s,
                "job.attach_ticket",
                extra,
                "job.attach_ticket.response.json",
            )
            .await?;
        let ticket = result
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or("no ticket")?
            .to_owned();
        Ok((ticket, result))
    }

    /// The audit events of a session.
    pub(crate) async fn audit_events(&self, s: &Session) -> Result<Vec<Value>, String> {
        let result = self
            .call_ok(s, "session.audit", json!({}), "session.audit.response.json")
            .await?;
        Ok(result
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Number of audit events with this name.
    pub(crate) async fn count_events(&self, s: &Session, name: &str) -> Result<usize, String> {
        Ok(self
            .audit_events(s)
            .await?
            .iter()
            .filter(|e| e.get("event").and_then(Value::as_str) == Some(name))
            .count())
    }

    /// A `session.open` that must fail, with `extra` merged over the standard params.
    pub(crate) async fn open_err(
        &self,
        params: Value,
        want: &crate::check::Want,
    ) -> Result<(), String> {
        let rpc = self.open_rpc(params).await?;
        self.err(&rpc, want)
    }
}

/// Build a session from a `session.open` result.
pub(crate) fn session_from(result: Value) -> Result<Session, String> {
    let id = result
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or("session.open: no session_id")?
        .to_owned();
    let token = result
        .get("cap_token")
        .and_then(Value::as_str)
        .ok_or("session.open: no cap_token")?
        .to_owned();
    check_wire_id("session_id", &id)?;
    check_wire_id("cap_token", &token)?;
    Ok(Session {
        id,
        token,
        open: result,
    })
}

/// Final job states (RFC 0010 section 5).
pub(crate) fn is_final(status: &str) -> bool {
    matches!(status, "exited" | "killed" | "failed" | "interrupted")
}

/// Ids and tokens that the server issues are ASCII and at most 256 bytes (RFC 0010 section 8).
pub(crate) fn check_wire_id(what: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 256 || !value.is_ascii() {
        return Err(format!(
            "{what} must be non-empty ASCII text of at most 256 bytes, got `{}`",
            clip(value, 40)
        ));
    }
    Ok(())
}

/// The strings of a JSON array. Anything else gives an empty list.
pub(crate) fn strings_of(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Merge `extra` into a copy of `base`. Both must be objects.
pub(crate) fn merged(base: &Value, extra: Value) -> Value {
    let mut out = base.clone();
    if let (Some(target), Value::Object(more)) = (out.as_object_mut(), extra) {
        for (key, value) in more {
            target.insert(key, value);
        }
    }
    out
}
