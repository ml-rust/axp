//! Run configuration and the errors that stop a run before any case.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axp_proto::{PREVIEW_PROFILES, PROFILE_CORE, STABLE_PROFILES};
use serde_json::Value;

/// Default size limit of a request body (RFC 0010 section 8).
pub const DEFAULT_MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;

/// A run cannot start, or cannot continue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuiteError {
    /// A flag or a config value is wrong.
    Config(String),
    /// The server refuses the baseline session, so no case can run.
    Preflight(String),
}

impl fmt::Display for SuiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(text) | Self::Preflight(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for SuiteError {}

/// Hook that makes the host publish a state change.
///
/// RFC 0010 gives a client no method that changes host state. The host must
/// change it, so the caller supplies the way to do that.
#[derive(Clone)]
pub struct StateTrigger {
    fire: Arc<dyn Fn() -> Result<(), String> + Send + Sync>,
}

impl StateTrigger {
    /// Build a trigger from a closure that changes the state of the host under test.
    pub fn new(fire: impl Fn() -> Result<(), String> + Send + Sync + 'static) -> Self {
        Self {
            fire: Arc::new(fire),
        }
    }

    /// Build a trigger that runs a shell command on the machine of the suite.
    #[must_use]
    pub fn from_command(command: impl Into<String>) -> Self {
        let command = command.into();
        Self::new(move || {
            let outcome = if cfg!(windows) {
                std::process::Command::new("cmd")
                    .arg("/C")
                    .arg(&command)
                    .status()
            } else {
                std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&command)
                    .status()
            };
            let status =
                outcome.map_err(|e| format!("cannot run the state change command: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("the state change command ended with {status}"))
            }
        })
    }

    pub(crate) fn fire(&self) -> Result<(), String> {
        (self.fire)()
    }
}

impl fmt::Debug for StateTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateTrigger(..)")
    }
}

/// A capability that the suite can call as a `capability` job.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    /// Capability name, as in `tool:<name>`.
    pub name: String,
    /// Params that make the capability end with exit code 0 and no side effect.
    pub params: Value,
}

/// A capability that reads the file at one path param.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadToolSpec {
    /// Capability name, as in `tool:<name>`.
    pub name: String,
    /// Name of the param that carries the path.
    pub path_param: String,
}

/// A typed resource binding for `session.open` (`<kind>:<id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSpec {
    /// Resource kind, for example `workspace` or `project`.
    pub kind: String,
    /// Resource identifier.
    pub id: String,
}

impl ResourceSpec {
    /// Parse a `<kind>:<id>` resource specification.
    ///
    /// # Errors
    ///
    /// Returns [`SuiteError::Config`] when `raw` has no colon, or when either
    /// kind or id is empty.
    pub fn parse(raw: &str) -> Result<Self, SuiteError> {
        let Some((kind, id)) = raw.split_once(':') else {
            return Err(SuiteError::Config(format!(
                "invalid --resource `{raw}`: expected KIND:ID"
            )));
        };
        if kind.is_empty() || id.is_empty() {
            return Err(SuiteError::Config(format!(
                "invalid --resource `{raw}`: kind and id must be non-empty"
            )));
        }
        Ok(Self {
            kind: kind.to_owned(),
            id: id.to_owned(),
        })
    }
}

/// Configuration for running the URL-targeted AXP `1.0` conformance suite.
#[derive(Debug, Clone)]
pub struct ConformanceConfig {
    /// Base URL of the AXP server, for example `http://127.0.0.1:7300`.
    pub url: String,
    /// Bootstrap bearer token for `session.open`, when the server has one.
    pub token: Option<String>,
    /// Workspace directory on the host of the server. The suite binds it in every session.
    pub workspace: String,
    /// Explicit resource bindings for every session. When `None`, falls back to
    /// `workspace` if non-empty, or no resources otherwise.
    pub resources: Option<Vec<ResourceSpec>>,
    /// Tier for the sessions of the suite. `None` picks the first tier that the server grants
    /// out of `kernel-lsm`, `process-token` and `dev-none`.
    pub sandbox_tier: Option<String>,
    /// Stable profiles to run. `axp.core` always runs.
    pub profiles: Vec<String>,
    /// Capability for the positive `capability` job cases.
    pub tool: Option<ToolSpec>,
    /// Capability that reads a file by path, for the `fs.read` cases.
    pub read_tool: Option<ReadToolSpec>,
    /// Optional capability configured on the server to require human approval,
    /// enabling HTTP `job.respond` positive-path conformance.
    pub approval_tool: Option<ToolSpec>,
    /// The caller declares that the server registers no capability.
    pub no_tools: bool,
    /// Shell command that runs for a long time, for the cancel case.
    pub long_command: String,
    /// Request body limit of the server, in bytes.
    pub max_body_bytes: u64,
    /// Run the cases that wait for a real clock, such as ticket expiry.
    pub slow: bool,
    /// Way to make the host publish a state change.
    pub state_trigger: Option<StateTrigger>,
    /// Timeout of one HTTP request.
    pub timeout: Duration,
}

impl ConformanceConfig {
    /// Build a configuration for `url` and `workspace` with all four stable profiles.
    #[must_use]
    pub fn new(url: impl Into<String>, workspace: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: None,
            workspace: workspace.into(),
            resources: None,
            sandbox_tier: None,
            profiles: default_stable_profiles(),
            tool: None,
            read_tool: None,
            approval_tool: None,
            no_tools: false,
            long_command: "sleep 30".to_owned(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            slow: false,
            state_trigger: None,
            timeout: Duration::from_secs(15),
        }
    }

    /// Build a resource-free configuration for `url` with all four stable profiles.
    #[must_use]
    pub fn resource_free(url: impl Into<String>) -> Self {
        Self::new(url, "").with_no_resources()
    }

    /// Set explicit resource bindings for every session.
    #[must_use]
    pub fn with_resources(mut self, resources: Vec<ResourceSpec>) -> Self {
        self.resources = Some(resources);
        self
    }

    /// Open every session with no bound resources.
    #[must_use]
    pub fn with_no_resources(mut self) -> Self {
        self.resources = Some(Vec::new());
        self
    }

    /// Resolved resource list sent in `session.open`.
    #[must_use]
    pub fn resolved_resources(&self) -> Vec<ResourceSpec> {
        if let Some(resources) = &self.resources {
            return resources.clone();
        }
        if !self.workspace.is_empty() {
            return vec![ResourceSpec {
                kind: "workspace".to_owned(),
                id: self.workspace.clone(),
            }];
        }
        Vec::new()
    }

    /// Whether the resolved resource list includes a `workspace` resource.
    #[must_use]
    pub fn has_workspace(&self) -> bool {
        self.resolved_resources()
            .iter()
            .any(|r| r.kind == "workspace")
    }

    /// Set the bootstrap bearer token.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Fix the tier of the suite sessions.
    #[must_use]
    pub fn with_sandbox_tier(mut self, sandbox_tier: impl Into<String>) -> Self {
        self.sandbox_tier = Some(sandbox_tier.into());
        self
    }

    /// Set the stable profiles to run.
    #[must_use]
    pub fn with_profiles(mut self, profiles: Vec<String>) -> Self {
        self.profiles = profiles;
        self
    }

    /// Name a capability for the positive `capability` job cases.
    #[must_use]
    pub fn with_tool(mut self, tool: ToolSpec) -> Self {
        self.tool = Some(tool);
        self
    }

    /// Configure an optional server-controlled capability that pauses for human approval,
    /// enabling the HTTP `job.respond` positive-path conformance case.
    #[must_use]
    pub fn with_approval_tool(mut self, tool: ToolSpec) -> Self {
        self.approval_tool = Some(tool);
        self
    }

    /// Name a capability that reads a file by path.
    #[must_use]
    pub fn with_read_tool(mut self, read_tool: ReadToolSpec) -> Self {
        self.read_tool = Some(read_tool);
        self
    }

    /// Use the built-in capability of the `axp` program: `read_file(path)`.
    #[must_use]
    pub fn with_builtin_tools(self) -> Self {
        self.with_read_tool(ReadToolSpec {
            name: "read_file".to_owned(),
            path_param: "path".to_owned(),
        })
    }

    /// Declare that the server has no capability, so the tool cases do not apply.
    #[must_use]
    pub fn with_no_tools(mut self) -> Self {
        self.no_tools = true;
        self
    }

    /// Set the long-running shell command of the cancel case.
    #[must_use]
    pub fn with_long_command(mut self, command: impl Into<String>) -> Self {
        self.long_command = command.into();
        self
    }

    /// Set the request body limit that the server enforces.
    #[must_use]
    pub fn with_max_body_bytes(mut self, bytes: u64) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Run the cases that wait for a real clock.
    #[must_use]
    pub fn with_slow(mut self, slow: bool) -> Self {
        self.slow = slow;
        self
    }

    /// Set the way to make the host publish a state change.
    #[must_use]
    pub fn with_state_trigger(mut self, trigger: StateTrigger) -> Self {
        self.state_trigger = Some(trigger);
        self
    }

    /// Set the timeout of one HTTP request.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Check the profile names and return the list to run, `axp.core` first.
    pub(crate) fn validated_profiles(&self) -> Result<Vec<String>, SuiteError> {
        let mut out = vec![PROFILE_CORE.to_owned()];
        for name in &self.profiles {
            if STABLE_PROFILES.contains(&name.as_str()) {
                if !out.contains(name) {
                    out.push(name.clone());
                }
            } else if PREVIEW_PROFILES.contains(&name.as_str()) {
                return Err(SuiteError::Config(format!(
                    "`{name}` is a preview profile. The suite covers the stable profiles only: {}",
                    STABLE_PROFILES.join(", ")
                )));
            } else {
                return Err(SuiteError::Config(format!(
                    "unknown profile `{name}`. Use one of: {}",
                    STABLE_PROFILES.join(", ")
                )));
            }
        }
        Ok(out)
    }
}

/// The four stable profiles, `axp.core` first.
#[must_use]
pub fn default_stable_profiles() -> Vec<String> {
    STABLE_PROFILES.iter().map(|p| (*p).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_preview_profiles_are_errors() {
        let bad = ConformanceConfig::new("http://x", "/w").with_profiles(vec!["axp.stat".into()]);
        assert!(bad.validated_profiles().is_err());
        let preview =
            ConformanceConfig::new("http://x", "/w").with_profiles(vec!["axp.channel".into()]);
        assert!(preview.validated_profiles().is_err());
    }

    #[test]
    fn core_is_first_and_always_present() {
        let cfg = ConformanceConfig::new("http://x", "/w")
            .with_profiles(vec!["axp.state".into(), "axp.state".into()]);
        let list = cfg.validated_profiles().expect("valid profiles");
        assert_eq!(list, vec!["axp.core".to_owned(), "axp.state".to_owned()]);
    }

    #[test]
    fn resource_spec_parse_valid_and_invalid() {
        let parsed = ResourceSpec::parse("project:demo").expect("valid resource");
        assert_eq!(parsed.kind, "project");
        assert_eq!(parsed.id, "demo");

        let with_colon_in_id = ResourceSpec::parse("workspace:/tmp:a").expect("colon in id");
        assert_eq!(with_colon_in_id.kind, "workspace");
        assert_eq!(with_colon_in_id.id, "/tmp:a");

        for bad in ["missing_colon", ":empty_kind", "empty_id:", ":"] {
            assert!(
                ResourceSpec::parse(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn resolved_resources_modes() {
        let ws = ConformanceConfig::new("http://x", "/w");
        assert!(ws.has_workspace());
        assert_eq!(
            ws.resolved_resources(),
            vec![ResourceSpec {
                kind: "workspace".to_owned(),
                id: "/w".to_owned(),
            }]
        );

        let free = ConformanceConfig::resource_free("http://x");
        assert!(!free.has_workspace());
        assert!(free.resolved_resources().is_empty());

        let typed =
            ConformanceConfig::resource_free("http://x").with_resources(vec![ResourceSpec {
                kind: "project".to_owned(),
                id: "p1".to_owned(),
            }]);
        assert!(!typed.has_workspace());
        assert_eq!(
            typed.resolved_resources(),
            vec![ResourceSpec {
                kind: "project".to_owned(),
                id: "p1".to_owned(),
            }]
        );
    }
}
