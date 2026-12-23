//! Preflight: read discovery, pick the tier, and learn what the server offers.

use axp_proto::STABLE_PROFILES;
use reqwest::Method;
use serde_json::Value;

use crate::config::SuiteError;
use crate::ctx::{Ctx, strings_of};

/// Tiers that `auto` tries, strongest first.
const AUTO_TIERS: &[&str] = &["kernel-lsm", "process-token", "dev-none"];

/// File that the suite writes into the workspace for the `fs.read` cases.
pub(crate) const PROBE_FILE: &str = ".axp-conformance-probe.txt";

impl Ctx<'_> {
    /// Fill the shared facts of the run, or explain why the run cannot start.
    pub(crate) async fn preflight(&mut self, wanted: &[String]) -> Result<(), SuiteError> {
        let reply = self
            .send(self.req(Method::GET, &self.rpc_url))
            .await
            .map_err(|e| SuiteError::Preflight(format!("cannot reach {}: {e}", self.cfg.url)))?;
        if reply.status != 200 {
            return Err(SuiteError::Preflight(format!(
                "GET {} answered HTTP {}. Check --url: it must be the AXP base URL.",
                self.cfg.url, reply.status
            )));
        }
        let doc = reply.json().map_err(SuiteError::Preflight)?;
        self.discovery_protocol_version = doc
            .get("protocol_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.supported_versions = strings_of(doc.get("supported_versions"));

        let tiers: Vec<String> = match &self.cfg.sandbox_tier {
            Some(tier) => vec![tier.clone()],
            None => AUTO_TIERS.iter().map(|t| (*t).to_owned()).collect(),
        };
        let mut errors = Vec::new();
        let mut opened = None;
        for tier in tiers {
            self.tier.clone_from(&tier);
            match self.open(&[]).await {
                Ok(session) => {
                    opened = Some(session);
                    break;
                }
                Err(e) => errors.push(format!("{tier}: {e}")),
            }
        }
        let Some(session) = opened else {
            return Err(SuiteError::Preflight(format!(
                "the server refused a baseline session. Check --token, --workspace / --resource / \
                 --no-resources and --sandbox-tier (the server must offer the tier). Answers: {}",
                errors.join(" | ")
            )));
        };

        self.negotiated_protocol_version = session
            .open
            .get("protocol_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.host_id = session
            .open
            .get("host_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let profiles = session.open.get("profiles").and_then(Value::as_object);
        self.offered = STABLE_PROFILES
            .iter()
            .filter(|p| profiles.is_some_and(|map| map.contains_key(**p)))
            .map(|p| (*p).to_owned())
            .collect();
        self.members = strings_of(
            profiles
                .and_then(|map| map.get("axp.execution"))
                .and_then(|p| p.get("optional")),
        );
        self.close(&session).await;

        self.run = wanted
            .iter()
            .filter(|p| *p == "axp.core" || self.offered.contains(p))
            .cloned()
            .collect();
        Ok(())
    }

    /// Write the probe file into the workspace through a command job.
    pub(crate) async fn write_probe_file(&mut self) {
        if !self.has_workspace() {
            self.probe_note = "the run has no bound workspace".to_owned();
            return;
        }
        if !self.runs("axp.execution") || !self.has_member("command") {
            self.probe_note = "the run has no command jobs".to_owned();
            return;
        }
        let outcome = async {
            let s = self.open(&["proc.spawn", "fs.write($workspace)"]).await?;
            let result = self
                .run_command(&s, &format!("echo conformance-probe> {PROBE_FILE}"))
                .await;
            self.close(&s).await;
            let job = result?;
            if job.status.get("code").and_then(Value::as_i64) != Some(0) {
                return Err(format!("the write command ended with {}", job.status));
            }
            Ok::<(), String>(())
        }
        .await;
        match outcome {
            Ok(()) => self.probe_file = Some(PROBE_FILE.to_owned()),
            Err(e) => self.probe_note = format!("the suite cannot write {PROBE_FILE}: {e}"),
        }
    }
}
