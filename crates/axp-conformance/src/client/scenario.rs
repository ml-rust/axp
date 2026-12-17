//! The client scenarios, as data.
//!
//! The fixture is embedded in the binary. Each step holds the task for the
//! client, the script of the server, and the facts that the result must show.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/client-scenarios.json");

/// Version of the fixture layout.
const FORMAT: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fixture {
    pub format: u32,
    pub spec: String,
    pub scenarios: Vec<Scenario>,
}

/// One rule of the RFC, checked by one or more steps.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scenario {
    pub id: String,
    pub rfc: String,
    pub summary: String,
    pub steps: Vec<Step>,
}

/// One run of the client against one scripted server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    pub name: String,
    /// The sentence of the RFC that the step checks, in plain words.
    pub why: String,
    /// What the caller wants. The runner adds `task_format` and `url`.
    pub task: Value,
    /// The requests that the server expects and its answers, in order.
    pub script: Vec<Exchange>,
    pub expect: Expect,
}

/// The routes that a scripted server serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub(crate) enum Route {
    #[serde(rename = "discover")]
    Discover,
    #[serde(rename = "session.open")]
    Open,
    #[serde(rename = "attach")]
    Attach,
}

impl Route {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Discover => "discovery GET",
            Self::Open => "session.open",
            Self::Attach => "job/attach",
        }
    }
}

/// One expected request and the answer to it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Exchange {
    pub on: Route,
    /// The RFC leaves this request free: the client can send it or not.
    #[serde(default)]
    pub optional: bool,
    /// Facts of the request. Without this, only the rules of the version apply.
    #[serde(default)]
    pub expect: Value,
    pub reply: Reply,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply {
    /// Discovery: HTTP status. Default 200.
    #[serde(default)]
    pub status: Option<u16>,
    /// Discovery: extra response headers.
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    /// Discovery: the JSON body.
    #[serde(default)]
    pub body: Option<Value>,
    /// `session.open`: the JSON-RPC `result`.
    #[serde(default)]
    pub result: Option<Value>,
    /// `session.open`: the JSON-RPC `error`.
    #[serde(default)]
    pub error: Option<Value>,
    /// `job/attach`: the events of the SSE stream. The stream ends after them.
    #[serde(default)]
    pub events: Option<Vec<SseEvent>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SseEvent {
    /// The SSE `id` line. Without it, the frame has no id.
    #[serde(default)]
    pub id: Option<u64>,
    pub data: Value,
}

/// Facts that the result of the client must show. A missing fact is not judged.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Expect {
    pub outcome: String,
    #[serde(default)]
    pub error: Option<ExpectError>,
    #[serde(default)]
    pub session: Option<ExpectSession>,
    #[serde(default)]
    pub events: Option<Vec<ExpectEvent>>,
    #[serde(default)]
    pub last_seq: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectError {
    pub class: Option<String>,
    pub code: Option<i64>,
    pub retryable: Option<bool>,
    pub missing_profiles: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectSession {
    pub protocol_version: Option<String>,
    pub tier_as_requested: Option<bool>,
    #[serde(default)]
    pub profiles_include: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectEvent {
    pub kind: String,
    pub seq: u64,
}

/// Read and check the embedded fixture.
pub(crate) fn load() -> Result<Fixture, String> {
    let fixture: Fixture = serde_json::from_str(FIXTURE)
        .map_err(|e| format!("the client scenario fixture is not valid: {e}"))?;
    check(&fixture)?;
    Ok(fixture)
}

fn check(fixture: &Fixture) -> Result<(), String> {
    if fixture.format != FORMAT {
        return Err(format!(
            "the client scenario fixture has format {}, this build reads {FORMAT}",
            fixture.format
        ));
    }
    if fixture.spec.is_empty() {
        return Err("the client scenario fixture names no spec".to_owned());
    }
    let mut ids = BTreeSet::new();
    for scenario in &fixture.scenarios {
        if !ids.insert(scenario.id.as_str()) {
            return Err(format!("scenario id `{}` appears twice", scenario.id));
        }
        if scenario.rfc.is_empty() || scenario.summary.is_empty() || scenario.steps.is_empty() {
            return Err(format!(
                "scenario `{}` needs an RFC section, a summary and a step",
                scenario.id
            ));
        }
        let mut names = BTreeSet::new();
        for step in &scenario.steps {
            let at = format!("scenario `{}`, step `{}`", scenario.id, step.name);
            if !names.insert(step.name.as_str()) {
                return Err(format!("{at}: the step name appears twice"));
            }
            if step.why.is_empty() {
                return Err(format!("{at}: the step has no reason"));
            }
            if !step.task.is_object() {
                return Err(format!("{at}: the task is not an object"));
            }
            if !matches!(step.expect.outcome.as_str(), "success" | "error") {
                return Err(format!("{at}: outcome must be `success` or `error`"));
            }
            for exchange in &step.script {
                check_reply(exchange).map_err(|e| format!("{at}: {e}"))?;
            }
        }
    }
    Ok(())
}

fn check_reply(exchange: &Exchange) -> Result<(), String> {
    let reply = &exchange.reply;
    let ok = match exchange.on {
        Route::Discover => reply.body.is_some() && reply.result.is_none() && reply.events.is_none(),
        Route::Open => {
            reply.result.is_some() != reply.error.is_some()
                && reply.body.is_none()
                && reply.events.is_none()
        }
        Route::Attach => {
            reply.events.is_some()
                && reply.body.is_none()
                && reply.result.is_none()
                && reply.error.is_none()
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "the reply of a {} exchange has the wrong members",
            exchange.on.describe()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::Schemas;

    #[test]
    fn the_fixture_loads_and_every_scenario_names_its_rfc_section() {
        let fixture = load().expect("fixture loads");
        assert!(fixture.scenarios.len() >= 7);
        for scenario in &fixture.scenarios {
            assert!(scenario.rfc.starts_with("RFC 0010 s"), "{}", scenario.id);
        }
    }

    #[test]
    fn scripted_replies_follow_the_published_schemas() {
        let schemas = Schemas::load().expect("schemas load");
        let fixture = load().expect("fixture loads");
        for scenario in &fixture.scenarios {
            for step in &scenario.steps {
                for exchange in &step.script {
                    let at = format!("{}/{}", scenario.id, step.name);
                    if let (Route::Discover, Some(body)) = (exchange.on, &exchange.reply.body) {
                        schemas
                            .check("discovery.json", "", body)
                            .unwrap_or_else(|e| panic!("{at}: {e}"));
                    }
                    if let (Route::Open, Some(result)) = (exchange.on, &exchange.reply.result) {
                        schemas
                            .check("session.open.response.json", "", result)
                            .unwrap_or_else(|e| panic!("{at}: {e}"));
                    }
                    if let Some(events) = &exchange.reply.events {
                        for event in events {
                            schemas
                                .check("job.event.json", "", &event.data)
                                .unwrap_or_else(|e| panic!("{at}: {e}"));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_exchange_with_the_wrong_reply_is_refused() {
        let exchange: Exchange = serde_json::from_value(serde_json::json!({
            "on": "attach",
            "reply": { "result": {} }
        }))
        .expect("parses");
        assert!(check_reply(&exchange).is_err());
    }
}
