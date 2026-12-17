//! Check a client in any language against the client scenarios of RFC 0010.
//!
//! RFC 0010 section 13 asks that a client written only from the RFCs and the
//! schemas passes these scenarios. For each step the runner:
//!
//! 1. starts a scripted HTTP server on a free loopback port,
//! 2. runs the client command once and hands it a task,
//! 3. reads the one JSON result that the client prints,
//! 4. judges the requests that the server received and the result.
//!
//! The task and the result have a fixed format, described in
//! `docs/CONFORMANCE.md`. The task never names the expected answer.

mod judge;
mod process;
mod requests;
mod scenario;
mod server;

use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::SuiteError;
use crate::schemas::{Schemas, clip};

use process::Exit;
use scenario::Step;
use server::{ScriptedServer, Seen, SeenRoute};

/// Version of the task and of the result format.
pub const TASK_FORMAT: u32 = 1;

/// How long the client gets for one step, unless the caller says otherwise.
const DEFAULT_STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// What to run.
#[derive(Debug, Clone)]
pub struct ClientCheckConfig {
    /// The client program and its arguments.
    pub command: Vec<String>,
    /// Scenario ids to run. Empty runs every scenario.
    pub scenarios: Vec<String>,
    /// Time that the client gets for one step. The runner kills it after that.
    pub timeout: Duration,
}

impl ClientCheckConfig {
    /// Run every scenario against `command`.
    #[must_use]
    pub fn new(command: Vec<String>) -> Self {
        Self {
            command,
            scenarios: Vec::new(),
            timeout: DEFAULT_STEP_TIMEOUT,
        }
    }

    /// Run only the scenarios with these ids.
    #[must_use]
    pub fn with_scenarios(mut self, scenarios: Vec<String>) -> Self {
        self.scenarios = scenarios;
        self
    }

    /// Set the time that the client gets for one step.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// A scenario, as the list of scenarios shows it.
#[derive(Debug, Clone, Serialize)]
pub struct ScenarioInfo {
    pub id: String,
    pub rfc: String,
    pub summary: String,
    /// Names of the steps.
    pub steps: Vec<String>,
}

/// The scenarios that the runner knows.
///
/// # Errors
///
/// Returns [`SuiteError::Config`] when the embedded fixture is not valid.
pub fn client_scenarios() -> Result<Vec<ScenarioInfo>, SuiteError> {
    let fixture = scenario::load().map_err(SuiteError::Config)?;
    Ok(fixture
        .scenarios
        .into_iter()
        .map(|s| ScenarioInfo {
            id: s.id,
            rfc: s.rfc,
            summary: s.summary,
            steps: s.steps.into_iter().map(|step| step.name).collect(),
        })
        .collect())
}

/// Outcome of one step.
#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub name: String,
    /// The rule of the RFC that the step checks.
    pub why: String,
    pub passed: bool,
    /// What the client did wrong. Empty when the step passed.
    pub problems: Vec<String>,
    /// The requests that the scripted server received, in order.
    pub requests: Vec<String>,
    /// The result that the client printed, when it was one JSON document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// The end of the standard error of the client, for a step that failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// Outcome of one scenario.
#[derive(Debug, Clone, Serialize)]
pub struct ScenarioReport {
    pub id: String,
    pub rfc: String,
    pub summary: String,
    pub passed: bool,
    pub steps: Vec<StepReport>,
}

/// Outcome of a client check.
#[derive(Debug, Clone, Serialize)]
pub struct ClientReport {
    /// `true` when every step of every scenario that ran passed.
    pub passed: bool,
    pub scenarios: Vec<ScenarioReport>,
}

impl ClientReport {
    /// Names `scenario/step` of the steps that failed.
    #[must_use]
    pub fn failed_steps(&self) -> Vec<String> {
        self.scenarios
            .iter()
            .flat_map(|s| {
                s.steps
                    .iter()
                    .filter(|step| !step.passed)
                    .map(move |step| format!("{}/{}", s.id, step.name))
            })
            .collect()
    }

    /// The report as text for a person.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let mut total = 0usize;
        let mut failed = 0usize;
        for scenario in &self.scenarios {
            let mark = if scenario.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(out, "{mark} {} ({})", scenario.id, scenario.rfc);
            for step in &scenario.steps {
                total += 1;
                if step.passed {
                    let _ = writeln!(out, "  ok   {}", step.name);
                    continue;
                }
                failed += 1;
                let _ = writeln!(out, "  FAIL {}", step.name);
                let _ = writeln!(out, "       rule: {}", step.why);
                for problem in &step.problems {
                    let _ = writeln!(out, "       - {problem}");
                }
                if step.requests.is_empty() {
                    let _ = writeln!(out, "       requests seen: none");
                } else {
                    let _ = writeln!(out, "       requests seen: {}", step.requests.join(", "));
                }
                if let Some(stderr) = &step.stderr {
                    let _ = writeln!(out, "       client stderr: {stderr}");
                }
            }
        }
        if failed == 0 {
            let _ = writeln!(out, "\nAll {total} steps passed.");
        } else {
            let _ = writeln!(out, "\n{failed} of {total} steps failed.");
        }
        out
    }
}

/// Run the client scenarios against the client in `cfg.command`.
///
/// # Errors
///
/// Returns [`SuiteError::Config`] for an empty command, an unknown scenario
/// id, or an embedded fixture that is not valid.
pub async fn run_client_check(cfg: &ClientCheckConfig) -> Result<ClientReport, SuiteError> {
    if cfg.command.is_empty() {
        return Err(SuiteError::Config(
            "no client command. Give it after `--`".to_owned(),
        ));
    }
    let fixture = scenario::load().map_err(SuiteError::Config)?;
    for wanted in &cfg.scenarios {
        if !fixture.scenarios.iter().any(|s| &s.id == wanted) {
            let known: Vec<&str> = fixture.scenarios.iter().map(|s| s.id.as_str()).collect();
            return Err(SuiteError::Config(format!(
                "unknown scenario `{wanted}`. Known: {}",
                known.join(", ")
            )));
        }
    }
    let schemas = Schemas::load().map_err(SuiteError::Config)?;

    let mut scenarios = Vec::new();
    for scenario in &fixture.scenarios {
        if !cfg.scenarios.is_empty() && !cfg.scenarios.contains(&scenario.id) {
            continue;
        }
        let mut steps = Vec::new();
        for step in &scenario.steps {
            steps.push(run_step(cfg, &schemas, step).await);
        }
        scenarios.push(ScenarioReport {
            id: scenario.id.clone(),
            rfc: scenario.rfc.clone(),
            summary: scenario.summary.clone(),
            passed: steps.iter().all(|s| s.passed),
            steps,
        });
    }
    Ok(ClientReport {
        passed: scenarios.iter().all(|s| s.passed),
        scenarios,
    })
}

async fn run_step(cfg: &ClientCheckConfig, schemas: &Schemas, step: &Step) -> StepReport {
    let server = match ScriptedServer::start(step.script.clone()).await {
        Ok(server) => server,
        Err(e) => {
            return StepReport {
                name: step.name.clone(),
                why: step.why.clone(),
                passed: false,
                problems: vec![format!("cannot start the scripted server: {e}")],
                requests: Vec::new(),
                result: None,
                stderr: None,
            };
        }
    };
    let task = task_for(&server.url, &step.task);
    let run = process::run(&cfg.command, &server.url, &task.to_string(), cfg.timeout).await;
    let finished = server.finish();

    let mut problems = Vec::new();
    let mut result = None;
    match &run.exit {
        Exit::Code(Some(0)) => {}
        Exit::Code(Some(code)) => problems.push(format!(
            "the client exited with code {code}. It must exit with 0 after it prints its result, also when the outcome is `error`"
        )),
        Exit::Code(None) => problems.push("a signal ended the client".to_owned()),
        Exit::TimedOut => problems.push(format!(
            "the client did not finish within {:?} and was killed. It must print its result and exit",
            cfg.timeout
        )),
        Exit::Failed(text) => problems.push(text.clone()),
    }
    if !matches!(run.exit, Exit::TimedOut | Exit::Failed(_)) {
        let judged = judge::judge(&run.stdout, &step.expect);
        problems.extend(judged.problems);
        result = judged.document;
    }
    problems.extend(requests::judge(&step.script, &finished, schemas));

    let stderr = run.stderr.trim();
    let stderr = if problems.is_empty() || stderr.is_empty() {
        None
    } else {
        Some(clip(stderr, 800))
    };
    StepReport {
        name: step.name.clone(),
        why: step.why.clone(),
        passed: problems.is_empty(),
        problems,
        requests: finished.seen.iter().map(describe).collect(),
        result,
        stderr,
    }
}

/// The task that the client gets: the fields of the step, the URL, and the format version.
fn task_for(url: &str, fields: &Value) -> Value {
    let mut map = Map::new();
    map.insert("task_format".to_owned(), json!(TASK_FORMAT));
    map.insert("url".to_owned(), json!(url));
    if let Some(fields) = fields.as_object() {
        for (key, value) in fields {
            map.insert(key.clone(), value.clone());
        }
    }
    Value::Object(map)
}

/// One line for a request that the server saw.
fn describe(seen: &Seen) -> String {
    let request = &seen.request;
    match seen.route {
        SeenRoute::Discover => "GET discovery".to_owned(),
        SeenRoute::Open => {
            let version = request
                .json_body()
                .and_then(|b| {
                    b.get("params")
                        .and_then(|p| p.get("protocol_version"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "none".to_owned());
            format!("session.open({version})")
        }
        SeenRoute::Close => "session.close".to_owned(),
        SeenRoute::Attach => match request.header("last-event-id") {
            Some(id) => format!("job/attach(Last-Event-ID {id})"),
            None => "job/attach".to_owned(),
        },
        SeenRoute::Other => format!("{} {}", request.method, request.path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_empty_command_and_an_unknown_scenario_are_config_errors() {
        let empty = run_client_check(&ClientCheckConfig::new(Vec::new())).await;
        assert!(matches!(empty, Err(SuiteError::Config(_))));
        let unknown = run_client_check(
            &ClientCheckConfig::new(vec!["x".to_owned()]).with_scenarios(vec!["nope".to_owned()]),
        )
        .await;
        match unknown {
            Err(SuiteError::Config(text)) => assert!(text.contains("version_discovery"), "{text}"),
            other => panic!("expected a config error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_program_that_cannot_start_fails_every_step_with_a_clear_message() {
        let cfg = ClientCheckConfig::new(vec!["axp-conformance-no-such-program".to_owned()])
            .with_scenarios(vec!["profile_check".to_owned()])
            .with_timeout(Duration::from_secs(5));
        let report = run_client_check(&cfg).await.expect("the check runs");
        assert!(!report.passed);
        for step in report.scenarios.iter().flat_map(|s| &s.steps) {
            assert!(
                step.problems.iter().any(|p| p.contains("cannot start")),
                "{:?}",
                step.problems
            );
        }
        assert!(report.render_text().contains("steps failed"));
    }

    #[test]
    fn the_task_carries_the_url_and_the_fields_and_nothing_else() {
        let task = task_for("http://127.0.0.1:1/axp", &json!({ "discovery": "skip" }));
        assert_eq!(
            task,
            json!({ "task_format": 1, "url": "http://127.0.0.1:1/axp", "discovery": "skip" })
        );
    }

    #[test]
    fn scenarios_list_their_rfc_sections_and_steps() {
        let list = client_scenarios().expect("the fixture loads");
        assert!(list.iter().all(|s| !s.steps.is_empty()));
        assert!(list.iter().any(|s| s.id == "job_events"));
    }
}
