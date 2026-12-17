//! Self-check integration test booting a live `axp-transport` server and running `run_suite`.

use axp_conformance::{ConformanceConfig, default_stable_profiles, run_suite};
use axp_transport::{AppState, ServerPolicy, serve};
use serde_json::Value;

#[tokio::test(flavor = "multi_thread")]
async fn self_check_live_transport_server_passes_all_conformance_cases() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");

    let state = AppState::new()
        .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
        .expect("valid policy");
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });

    let workspace = tempfile::tempdir().expect("tempdir");
    let ws_path = workspace
        .path()
        .canonicalize()
        .expect("canonicalize tempdir")
        .to_string_lossy()
        .into_owned();

    let config = ConformanceConfig::new(format!("http://{addr}"), ws_path)
        .with_sandbox_tier("dev-none")
        .with_profiles(default_stable_profiles());

    let report = run_suite(&config).await;
    let failures: Vec<String> = report
        .cases
        .iter()
        .filter(|c| !c.passed)
        .map(|c| {
            format!(
                "{}::{}: {}",
                c.group,
                c.name,
                c.detail.as_deref().unwrap_or("")
            )
        })
        .collect();

    assert!(
        report.all_passed(),
        "conformance suite failed ({}/{} passed):\n{}",
        report.passed,
        report.total,
        failures.join("\n")
    );
}

#[test]
fn client_scenarios_fixture_parses_and_covers_required_scenarios() {
    let raw = include_str!("../fixtures/client-scenarios.json");
    let doc: Value = serde_json::from_str(raw).expect("valid client-scenarios.json");
    let scenarios = doc["scenarios"]
        .as_array()
        .expect("scenarios must be an array");

    let expected_ids = [
        "discovery_negotiation",
        "v0_2_fallback",
        "job_event_unknown_skipping_with_seq",
        "strict_v0_2_grant_rejection",
        "missing_required_profiles",
    ];
    for id in expected_ids {
        let found = scenarios
            .iter()
            .find(|s| s["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing required client scenario `{id}`"));
        assert!(
            found["steps"]
                .as_array()
                .is_some_and(|steps| !steps.is_empty()),
            "scenario `{id}` must have non-empty steps"
        );
    }
}
