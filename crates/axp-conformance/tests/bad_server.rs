//! A server that is made wrong on purpose. The suite must fail on each one.

mod common;

use axp_conformance::run_suite;
use common::Mutation;

async fn run_against(mutation: Mutation) -> axp_conformance::SuiteReport {
    let server = common::start_server().await;
    let url = common::start_proxy(server.addr, mutation).await;
    let cfg = common::config_for(&server, url);
    run_suite(&cfg).await.expect("the suite runs")
}

fn assert_fails(report: &axp_conformance::SuiteReport, expected: &[&str]) {
    assert!(!report.conformant, "the suite must not support the claim");
    assert_eq!(report.claim(), None);
    let failed = common::failed(report);
    for name in expected {
        assert!(
            failed.iter().any(|f| f == name),
            "case {name} must fail. Failed: {failed:?}\n{}",
            common::describe_problems(report)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_grants_everything_fails() {
    let report = run_against(Mutation::GrantEverything).await;
    assert_fails(
        &report,
        &[
            "authorization::command_without_proc_spawn",
            "authorization::tool_without_grant",
            "authorization::read_tool_without_fs_read",
            "authorization::delegate_cannot_widen",
            "authorization::wrong_token_on_every_method",
            "authorization::http_routes_require_credentials",
            "artifact::read_needs_the_artifact_grant",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ignores_unknown_fields_fails() {
    let report = run_against(Mutation::IgnoreUnknownFields).await;
    assert_fails(
        &report,
        &[
            "strict::unknown_field_on_every_method",
            "strict::nested_unknown_field",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ignores_repeated_fields_fails() {
    let report = run_against(Mutation::IgnoreRepeatedFields).await;
    assert_fails(
        &report,
        &[
            "strict::repeated_field_top_level",
            "strict::repeated_field_nested",
            "strict::repeated_field_in_attach_and_subscribe",
            "strict::repeated_field_starts_nothing",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_replay_fails() {
    let report = run_against(Mutation::NoReplay).await;
    assert_fails(
        &report,
        &[
            "execution::resume_with_last_event_id",
            "execution::replay_gap_on_attach",
            "state::replay_gap",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_wrong_status_codes_fails() {
    let report = run_against(Mutation::WrongStatus).await;
    assert_fails(&report, &["artifact::put_and_get", "artifact::byte_ranges"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_reusable_tickets_fails() {
    let report = run_against(Mutation::TicketReusable).await;
    assert_fails(
        &report,
        &["authorization::attach_ticket_is_single_use_and_bound"],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ignores_host_and_origin_fails() {
    let report = run_against(Mutation::HostOriginIgnored).await;
    assert_fails(&report, &["http::host_and_origin_are_checked"]);
}
