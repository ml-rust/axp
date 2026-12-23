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

// ── Defective implementation calibration (Cases 01–18) ─────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn defective_01_discovery_and_describe_mismatch_fails() {
    let report = run_against(Mutation::DiscoveryDescribeMismatch).await;
    assert_fails(&report, &["core::index_and_describe"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_02_advertised_capability_without_valid_dispatch_fails() {
    let report = run_against(Mutation::AdvertisedCapabilityNoDispatch).await;
    assert_fails(&report, &["execution::capability_job"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_03_incorrect_schema_acceptance_fails() {
    let report = run_against(Mutation::IncorrectSchemaAcceptance).await;
    assert_fails(&report, &["execution::capability_schema_validation"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_05_invalid_capability_narrowing_fails() {
    let report = run_against(Mutation::InvalidCapabilityNarrowing).await;
    assert_fails(
        &report,
        &[
            "authorization::delegate_cannot_widen",
            "authorization::delegate_scoped_grant_narrowing",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_06_incorrect_session_ownership_fails() {
    let report = run_against(Mutation::IncorrectSessionOwnership).await;
    assert_fails(&report, &["authorization::job_of_another_session"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_07_contradictory_terminal_states_fails() {
    let report = run_against(Mutation::ContradictoryTerminalStates).await;
    assert_fails(&report, &["execution::terminal_state_integrity"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_09_invalid_state_revision_behaviour_fails() {
    let report = run_against(Mutation::InvalidStateRevision).await;
    assert_fails(&report, &["state::revision_monotonicity"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_10_artifact_length_mismatch_fails() {
    let report = run_against(Mutation::ArtifactLengthMismatch).await;
    assert_fails(
        &report,
        &[
            "artifact::put_and_get",
            "artifact::content_integrity_and_dedup",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_11_missing_artifact_bytes_fails() {
    let report = run_against(Mutation::MissingArtifactBytes).await;
    assert_fails(
        &report,
        &[
            "artifact::put_and_get",
            "artifact::content_integrity_and_dedup",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_12_incorrect_range_response_fails() {
    let report = run_against(Mutation::IncorrectRangeResponse).await;
    assert_fails(&report, &["artifact::byte_ranges"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_13_expired_or_closed_grant_still_accepted_fails() {
    let report = run_against(Mutation::ClosedSessionStillAccepted).await;
    assert_fails(
        &report,
        &[
            "authorization::closed_session_is_dead",
            "state::closed_session_cannot_access_state",
        ],
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn defective_14_incorrect_enforcement_reporting_fails() {
    let report = run_against(Mutation::IncorrectEnforcementReporting).await;
    assert_fails(&report, &["guarantees::granted_tier_matches_request"]);
}

#[test]
fn defective_17_skipped_mandatory_case_never_passes_conformance() {
    let report = axp_conformance::SuiteReport::from_parts(
        "http://127.0.0.1:7300",
        "dev-none",
        vec!["axp.core".to_owned()],
        vec!["axp.core".to_owned()],
        vec!["axp.core".to_owned()],
        vec![
            axp_conformance::CaseResult {
                name: "ok_case".to_owned(),
                group: "core".to_owned(),
                profile: "axp.core".to_owned(),
                rfc: "0010 s3".to_owned(),
                status: axp_conformance::Status::Passed,
                blocking: false,
                detail: None,
            },
            axp_conformance::CaseResult {
                name: "mandatory_skipped".to_owned(),
                group: "authorization".to_owned(),
                profile: "axp.core".to_owned(),
                rfc: "0010 s7".to_owned(),
                status: axp_conformance::Status::NotExercised,
                blocking: true,
                detail: Some("missing required fixture".to_owned()),
            },
        ],
    );
    assert!(!report.conformant);
    assert_eq!(report.claim(), None);
    assert_eq!(
        report.result_scope.kind,
        axp_conformance::ScopeKind::Partial
    );
    assert_eq!(report.not_exercised, 1);
    assert_eq!(report.skipped_cases.len(), 1);
    assert!(report.skipped_cases[0].blocking);
}

#[test]
fn defective_18_unsupported_or_unrun_profile_never_fully_verified() {
    // Offered profile not run -> non-conformant and Partial.
    let unrun = axp_conformance::SuiteReport::from_parts(
        "http://127.0.0.1:7300",
        "dev-none",
        vec!["axp.core".to_owned()],
        vec!["axp.core".to_owned(), "axp.execution".to_owned()],
        vec!["axp.core".to_owned()],
        vec![axp_conformance::CaseResult {
            name: "ok_case".to_owned(),
            group: "core".to_owned(),
            profile: "axp.core".to_owned(),
            rfc: "0010 s3".to_owned(),
            status: axp_conformance::Status::Passed,
            blocking: false,
            detail: None,
        }],
    );
    assert!(!unrun.conformant);
    assert_eq!(unrun.claim(), None);
    assert_eq!(unrun.result_scope.kind, axp_conformance::ScopeKind::Partial);

    // Requested profile not offered by server -> never reported as Full scope.
    let unsupported = axp_conformance::SuiteReport::from_parts(
        "http://127.0.0.1:7300",
        "dev-none",
        vec!["axp.core".to_owned(), "axp.artifact".to_owned()],
        vec!["axp.core".to_owned()],
        vec!["axp.core".to_owned()],
        vec![axp_conformance::CaseResult {
            name: "ok_case".to_owned(),
            group: "core".to_owned(),
            profile: "axp.core".to_owned(),
            rfc: "0010 s3".to_owned(),
            status: axp_conformance::Status::Passed,
            blocking: false,
            detail: None,
        }],
    );
    assert!(unsupported.conformant);
    assert_eq!(
        unsupported.result_scope.kind,
        axp_conformance::ScopeKind::Scoped
    );
    assert!(
        unsupported
            .profiles_requested_not_offered
            .contains(&"axp.artifact".to_owned())
    );
    assert!(!unsupported.result_scope.limitations.is_empty());
}
