//! The suite against the real router. Every case must pass, and the claim must stand.

mod common;

use axp_conformance::{CLAIM, ConformanceConfig, run_suite};

#[tokio::test(flavor = "multi_thread")]
async fn the_real_router_is_conformant() {
    let server = common::start_server().await;
    let cfg = common::config_for(&server, format!("http://{}", server.addr));
    let report = run_suite(&cfg).await.expect("the suite runs");
    assert!(
        report.conformant,
        "the real router must support the claim. Missing: {:?}\n{}",
        report.missing,
        common::describe_problems(&report)
    );
    assert_eq!(report.claim(), Some(CLAIM));
    assert!(report.profiles_offered_not_run.is_empty());
    assert!(report.render_text().contains(CLAIM));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subset_of_profiles_does_not_support_the_claim() {
    let server = common::start_server().await;
    let cfg = common::config_for(&server, format!("http://{}", server.addr))
        .with_profiles(vec!["axp.state".to_owned()]);
    let report = run_suite(&cfg).await.expect("the suite runs");
    assert!(!report.conformant);
    assert_eq!(report.claim(), None);
    assert!(!report.render_text().contains(CLAIM));
    assert!(
        report
            .profiles_offered_not_run
            .contains(&"axp.execution".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_profile_names_are_errors() {
    let server = common::start_server().await;
    let cfg = common::config_for(&server, format!("http://{}", server.addr))
        .with_profiles(vec!["axp.nothing".to_owned()]);
    assert!(run_suite(&cfg).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_bootstrap_token_stops_the_run_before_any_case() {
    let server = common::start_server().await;
    let cfg =
        common::config_for(&server, format!("http://{}", server.addr)).with_token("not-the-token");
    let err = run_suite(&cfg).await.expect_err("preflight must fail");
    assert!(err.to_string().contains("--token"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transparent_proxy_changes_nothing() {
    let server = common::start_server().await;
    let url = common::start_proxy(server.addr, common::Mutation::Transparent).await;
    let cfg = common::config_for(&server, url);
    let report = run_suite(&cfg).await.expect("the suite runs");
    assert!(
        report.conformant,
        "Missing: {:?}\n{}",
        report.missing,
        common::describe_problems(&report)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resource_free_server_passes_conformance() {
    let server = common::start_server().await;
    let url = common::start_proxy(server.addr, common::Mutation::RejectWorkspaceKind).await;
    let cfg = ConformanceConfig::resource_free(url)
        .with_token(common::BOOTSTRAP_TOKEN)
        .with_sandbox_tier("dev-none")
        .with_no_tools()
        .with_state_trigger(server.state_trigger.clone());
    let report = run_suite(&cfg).await.expect("the suite runs");
    let failures = common::failed(&report);
    assert!(
        failures.is_empty(),
        "resource-free server had failures: {failures:?}\n{}",
        common::describe_problems(&report)
    );
    // Without --approval-tool, execution::approval_lifecycle is honestly NotExercised (non-blocking).
    let apr = report
        .cases
        .iter()
        .find(|c| c.group == "execution" && c.name == "approval_lifecycle")
        .expect("approval_lifecycle case present");
    assert_eq!(apr.status, axp_conformance::Status::NotExercised);
    assert!(!apr.blocking);
}
