//! Adapter between the client scenario runner and the Rust `axp-client`.
//!
//! It reads the task from `AXP_SCENARIO` (or from stdin), calls the real
//! `axp-client`, and prints the result in the fixed format of
//! `docs/CONFORMANCE.md`. A client author in another language writes the same
//! small program on top of their own client library.
//!
//! The first argument can select a client with one flaw. The tests of the
//! runner use these to prove that the runner fails on a wrong client:
//!
//! | Argument | Flaw |
//! | --- | --- |
//! | `silent-downgrade` | retries with `0.2.0` after any server error |
//! | `bare-word`, `ignore-missing-profile`, `accept-lower-version` | `unchecked`: sends the input as it is and trusts every answer |
//! | `stop-at-unknown-kind` | ends the stream at the first event kind that it does not know |
//! | `wrong-resume` | resumes with the last seq that it delivered, not the last that it saw |
//! | `send-nothing` | prints a success and sends no request |
//! | `silent`, `garbage`, `crash`, `hang` | prints nothing, prints nonsense, exits with 3, never ends |

use std::io::Read as _;
use std::time::Duration;

use axp_client::{
    AttachJobOptions, Client, Error, OpenSessionOptions, select_protocol_version_from_discovery,
};
use axp_proto::{
    EnforcementTier, JobAttachRequest, JobEventFrame, JobId, SessionOpenRequest,
    SessionOpenResponse,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// Event kinds that 1.0.0 defines.
const KNOWN_KINDS: [&str; 6] = [
    "log",
    "progress",
    "result",
    "artifact",
    "awaiting_approval",
    "terminal",
];

#[derive(Debug, Deserialize)]
struct Task {
    url: Option<String>,
    #[serde(default)]
    discovery: Option<String>,
    open: OpenTask,
    #[serde(default)]
    attach: Option<AttachTask>,
}

#[derive(Debug, Deserialize)]
struct OpenTask {
    params: Value,
    #[serde(default)]
    optional_profiles: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AttachTask {
    job_id: String,
    #[serde(default)]
    resume: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Honest,
    SilentDowngrade,
    Unchecked,
    StopAtUnknownKind,
    WrongResume,
}

/// What the adapter prints.
struct Outcome {
    session: Option<Value>,
    events: Vec<(String, u64)>,
    last_seq: Option<u64>,
    error: Option<Value>,
}

impl Outcome {
    fn success(session: Value) -> Self {
        Self {
            session: Some(session),
            events: Vec::new(),
            last_seq: None,
            error: None,
        }
    }

    fn failure(error: Value) -> Self {
        Self {
            session: None,
            events: Vec::new(),
            last_seq: None,
            error: Some(error),
        }
    }

    fn document(&self) -> Value {
        let events: Vec<Value> = self
            .events
            .iter()
            .map(|(kind, seq)| json!({ "kind": kind, "seq": seq }))
            .collect();
        let mut doc = json!({
            "outcome": if self.error.is_some() { "error" } else { "success" },
            "events": events,
            "last_seq": self.last_seq,
        });
        if let Some(session) = &self.session {
            doc["session"] = session.clone();
        }
        if let Some(error) = &self.error {
            doc["error"] = error.clone();
        }
        doc
    }
}

#[tokio::main]
async fn main() {
    let argument = std::env::args().nth(1).unwrap_or_default();
    let mode = match argument.as_str() {
        "" => Mode::Honest,
        "silent-downgrade" => Mode::SilentDowngrade,
        "unchecked" | "bare-word" | "ignore-missing-profile" | "accept-lower-version" => {
            Mode::Unchecked
        }
        "stop-at-unknown-kind" => Mode::StopAtUnknownKind,
        "wrong-resume" => Mode::WrongResume,
        "send-nothing" => {
            println!(
                "{}",
                json!({
                    "outcome": "success",
                    "session": {
                        "protocol_version": "1.0.0",
                        "tier_as_requested": true,
                        "profiles": ["axp.core", "axp.execution"]
                    },
                    "events": [],
                    "last_seq": null
                })
            );
            return;
        }
        "silent" => return,
        "garbage" => {
            println!("this is not a JSON result");
            return;
        }
        "crash" => {
            eprintln!("client_adapter: simulated crash");
            std::process::exit(3);
        }
        "hang" => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            return;
        }
        other => {
            eprintln!("client_adapter: unknown mode `{other}`");
            std::process::exit(2);
        }
    };
    let task = match read_task() {
        Ok(task) => task,
        Err(e) => {
            eprintln!("client_adapter: {e}");
            std::process::exit(2);
        }
    };
    println!("{}", run(&task, mode).await.document());
}

fn read_task() -> Result<Task, String> {
    let text = match std::env::var("AXP_SCENARIO") {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read the task from stdin: {e}"))?;
            text
        }
    };
    let mut task: Task =
        serde_json::from_str(&text).map_err(|e| format!("the task is not valid: {e}"))?;
    if let Ok(url) = std::env::var("AXP_URL") {
        task.url = Some(url);
    }
    Ok(task)
}

async fn run(task: &Task, mode: Mode) -> Outcome {
    let Some(url) = task.url.as_deref() else {
        return Outcome::failure(json!({ "class": "transport", "message": "the task has no url" }));
    };
    if mode == Mode::Unchecked {
        return run_unchecked(url, &task.open.params).await;
    }
    let client = match Client::new(url) {
        Ok(client) => client,
        Err(e) => return Outcome::failure(error_doc(&e)),
    };

    // The typed request cannot hold a field that it does not define. A client
    // with a typed API refuses such input here, before it sends anything.
    let mut request: SessionOpenRequest = match serde_json::from_value(task.open.params.clone()) {
        Ok(request) => request,
        Err(e) => return refused(&format!("the request type cannot hold the input: {e}")),
    };
    if let Some(field) = field_not_carried(&task.open.params, &request) {
        return refused(&format!(
            "`{field}` is not a field that this client sends. The caller's input is refused"
        ));
    }

    if request.protocol_version.is_none() && task.discovery.as_deref() == Some("use") {
        match client.discover().await {
            Ok(doc) => match select_protocol_version_from_discovery(&doc) {
                Some(version) => request.protocol_version = Some(version),
                None => {
                    return Outcome::failure(json!({
                        "class": "version",
                        "message": "the discovery document lists no version that this client implements"
                    }));
                }
            },
            Err(e) => return Outcome::failure(error_doc(&e)),
        }
    }

    let options = OpenSessionOptions::new()
        .with_optional_profiles(task.open.optional_profiles.iter().cloned());
    let mut opened = client.open_session_with_options(&request, &options).await;
    if mode == Mode::SilentDowngrade && matches!(opened, Err(Error::Rpc { .. })) {
        let mut again = request.clone();
        again.protocol_version = Some("0.2.0".to_owned());
        opened = client.open_session_with_options(&again, &options).await;
    }
    let response = match opened {
        Ok(response) => response,
        Err(e) => return Outcome::failure(error_doc(&e)),
    };

    let outcome = Outcome::success(session_doc(&request, &response));
    match &task.attach {
        Some(attach) => attach_flow(&client, url, &response, attach, mode, outcome).await,
        None => outcome,
    }
}

fn refused(message: &str) -> Outcome {
    Outcome::failure(json!({ "class": "refused", "message": message }))
}

/// Name of the first caller field that the typed request does not send.
fn field_not_carried(params: &Value, request: &SessionOpenRequest) -> Option<String> {
    let kept = serde_json::to_value(request).ok()?;
    let kept = kept.as_object()?;
    params
        .as_object()?
        .iter()
        .find(|(key, value)| !value.is_null() && !kept.contains_key(*key))
        .map(|(key, _)| key.clone())
}

fn session_doc(request: &SessionOpenRequest, response: &SessionOpenResponse) -> Value {
    let tier_as_requested = request
        .sandbox_tier
        .is_some_and(|tier| tier == response.granted_tier && tier != EnforcementTier::Unknown);
    let profiles: Vec<&String> = response
        .profiles
        .as_ref()
        .map(|profiles| profiles.keys().collect())
        .unwrap_or_default();
    json!({
        "protocol_version": response.protocol_version,
        "tier_as_requested": tier_as_requested,
        "profiles": profiles,
    })
}

/// Map a client error to the error object of the result format.
///
/// `axp-client` reports a refused input and a missing profile with one variant
/// and a message, so the adapter reads the message.
fn error_doc(error: &Error) -> Value {
    match error {
        Error::Rpc {
            code,
            message,
            data,
        } => {
            let retryable = data
                .as_ref()
                .and_then(|d| d.get("retryable"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reason = data
                .as_ref()
                .and_then(|d| d.get("details"))
                .and_then(|d| d.get("reason"))
                .and_then(Value::as_str);
            json!({
                "class": "rpc",
                "code": code,
                "retryable": retryable,
                "reason": reason,
                "message": message,
            })
        }
        Error::UnsupportedByServer(message)
            if message.contains("did not negotiate requested profile") =>
        {
            let names: Vec<&str> = message.split('`').skip(1).step_by(2).collect();
            json!({ "class": "profile", "missing_profiles": names, "message": message })
        }
        Error::UnsupportedByServer(message) => json!({ "class": "refused", "message": message }),
        Error::InvalidRpcResponse(message) if message.contains("does not answer a request for") => {
            json!({ "class": "version", "message": message })
        }
        Error::InvalidRpcResponse(message) => json!({ "class": "response", "message": message }),
        Error::Json(e) => json!({ "class": "response", "message": e.to_string() }),
        other => json!({ "class": "transport", "message": other.to_string() }),
    }
}

async fn attach_flow(
    client: &Client,
    url: &str,
    response: &SessionOpenResponse,
    attach: &AttachTask,
    mode: Mode,
    mut outcome: Outcome,
) -> Outcome {
    let request = JobAttachRequest::new(
        response.session_id.clone(),
        response.cap_token.clone(),
        JobId(attach.job_id.clone()),
    );
    let version = client
        .session_version(&response.session_id)
        .unwrap_or_default();
    let first = AttachJobOptions::new();
    if let Err(error) =
        read_stream(client, url, &request, &version, &first, mode, &mut outcome).await
    {
        outcome.error = Some(error);
        return outcome;
    }
    if attach.resume {
        // The cursor is the last seq that the client saw, also of an event that
        // it skipped. A client that resumes from what it delivered repeats events.
        let cursor = if mode == Mode::WrongResume {
            outcome.events.last().map(|(_, seq)| *seq)
        } else {
            outcome.last_seq
        };
        let second = match cursor {
            Some(id) => AttachJobOptions::new().with_last_event_id(id),
            None => AttachJobOptions::new(),
        };
        if let Err(error) =
            read_stream(client, url, &request, &version, &second, mode, &mut outcome).await
        {
            outcome.error = Some(error);
        }
    }
    outcome
}

async fn read_stream(
    client: &Client,
    url: &str,
    request: &JobAttachRequest,
    version: &str,
    options: &AttachJobOptions,
    mode: Mode,
    outcome: &mut Outcome,
) -> Result<(), Value> {
    if mode == Mode::StopAtUnknownKind {
        return raw_stream(url, request, version, options, outcome).await;
    }
    let mut stream = client
        .attach_job_events_stream_with_options(request, options)
        .await
        .map_err(|e| error_doc(&e))?;
    loop {
        match stream.next_event().await {
            Ok(Some(frame)) => outcome
                .events
                .push((frame_kind(&frame).to_owned(), frame.seq())),
            Ok(None) => break,
            Err(e) => return Err(error_doc(&e)),
        }
    }
    if let Some(seq) = stream.last_seq() {
        outcome.last_seq = Some(seq);
    }
    Ok(())
}

fn frame_kind(frame: &JobEventFrame) -> &'static str {
    match frame {
        JobEventFrame::Log { .. } => "log",
        JobEventFrame::Progress { .. } => "progress",
        JobEventFrame::Result { .. } => "result",
        JobEventFrame::Artifact { .. } => "artifact",
        JobEventFrame::AwaitingApproval { .. } => "awaiting_approval",
        JobEventFrame::Terminal { .. } => "terminal",
        _ => "unknown",
    }
}

fn transport(message: &str) -> Value {
    json!({ "class": "transport", "message": message })
}

/// The flawed stream reader of `stop-at-unknown-kind`.
async fn raw_stream(
    url: &str,
    request: &JobAttachRequest,
    version: &str,
    options: &AttachJobOptions,
    outcome: &mut Outcome,
) -> Result<(), Value> {
    let mut body = json!({ "job_id": request.job_id.as_str(), "from_offset": 0 });
    if version == "0.2.0" {
        body["format"] = json!("structured");
    }
    let mut builder = reqwest::Client::new()
        .post(format!("{}/job/attach", url.trim_end_matches('/')))
        .bearer_auth(&request.cap_token)
        .header("x-axp-session-id", request.session_id.as_str())
        .json(&body);
    if let Some(id) = options.last_event_id {
        builder = builder.header("Last-Event-ID", id.to_string());
    }
    let text = builder
        .send()
        .await
        .map_err(|e| transport(&e.to_string()))?
        .text()
        .await
        .map_err(|e| transport(&e.to_string()))?;
    for block in text.split("\n\n") {
        let Some(data) = block.lines().find_map(|line| line.strip_prefix("data:")) else {
            continue;
        };
        let frame: Value =
            serde_json::from_str(data.trim()).map_err(|e| transport(&e.to_string()))?;
        let kind = frame.get("kind").and_then(Value::as_str).unwrap_or("");
        let Some(seq) = frame.get("seq").and_then(Value::as_u64) else {
            return Err(transport("an event has no seq"));
        };
        if !KNOWN_KINDS.contains(&kind) {
            break;
        }
        outcome.events.push((kind.to_owned(), seq));
        outcome.last_seq = Some(seq);
    }
    Ok(())
}

/// The flawed client of `unchecked`: it sends the input as it is, and it
/// trusts every answer.
async fn run_unchecked(url: &str, params: &Value) -> Outcome {
    let mut params = params.clone();
    if params.get("protocol_version").is_none() {
        params["protocol_version"] = json!("1.0.0");
    }
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "session.open", "params": params });
    let sent = reqwest::Client::new().post(url).json(&body).send().await;
    let answer: Value = match sent {
        Ok(response) => match response.json().await {
            Ok(answer) => answer,
            Err(e) => return Outcome::failure(transport(&e.to_string())),
        },
        Err(e) => return Outcome::failure(transport(&e.to_string())),
    };
    if let Some(error) = answer.get("error") {
        return Outcome::failure(json!({
            "class": "rpc",
            "code": error.get("code").and_then(Value::as_i64).unwrap_or(0),
            "retryable": false,
        }));
    }
    let result = answer.get("result").cloned().unwrap_or(Value::Null);
    let asked = params.get("sandbox_tier").and_then(Value::as_str);
    let granted = result.get("granted_tier").and_then(Value::as_str);
    let profiles: Vec<String> = result
        .get("profiles")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    Outcome::success(json!({
        "protocol_version": result.get("protocol_version"),
        "tier_as_requested": asked.is_some() && asked == granted,
        "profiles": profiles,
    }))
}
