//! The client runner against the Rust `axp-client` and against wrong clients.
//!
//! The adapter is the example `client_adapter`. `cargo test -p axp-conformance`
//! and `cargo nextest run -p axp-conformance` build it. For a single test
//! target, build it first: `cargo build -p axp-conformance --example client_adapter`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use axp_conformance::{ClientCheckConfig, ClientReport, client_scenarios, run_client_check};

fn adapter() -> PathBuf {
    // Cargo puts examples next to the programs, whatever the layout of the test binaries is.
    let target = Path::new(env!("CARGO_BIN_EXE_axp-conformance"))
        .parent()
        .expect("target directory");
    let path = target
        .join("examples")
        .join(format!("client_adapter{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.exists(),
        "build the adapter first: cargo build -p axp-conformance --example client_adapter ({})",
        path.display()
    );
    path
}

fn command(mode: Option<&str>) -> Vec<String> {
    let mut command = vec![adapter().to_string_lossy().into_owned()];
    command.extend(mode.map(str::to_owned));
    command
}

async fn check(mode: Option<&str>, scenarios: &[&str], timeout: Duration) -> ClientReport {
    let cfg = ClientCheckConfig::new(command(mode))
        .with_scenarios(scenarios.iter().map(|s| (*s).to_owned()).collect())
        .with_timeout(timeout);
    run_client_check(&cfg).await.expect("the check runs")
}

fn problems_of(report: &ClientReport, scenario: &str, step: &str) -> String {
    report
        .scenarios
        .iter()
        .filter(|s| s.id == scenario)
        .flat_map(|s| &s.steps)
        .filter(|s| s.name == step)
        .flat_map(|s| s.problems.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rust_client_passes_every_scenario() {
    let report = check(None, &[], Duration::from_secs(30)).await;
    let failed = report.failed_steps();
    assert!(
        failed.is_empty(),
        "axp-client fails {failed:?}\n{}",
        report.render_text()
    );
    let ran = report.scenarios.iter().flat_map(|s| &s.steps).count();
    let known: usize = client_scenarios()
        .expect("scenarios load")
        .iter()
        .map(|s| s.steps.len())
        .sum();
    assert_eq!(ran, known, "every step must run");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_clients_fail_the_step_that_catches_them() {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "silent-downgrade",
            "version_fallback",
            "no_retry_when_the_error_lists_versions",
            "unexpected session.open",
        ),
        (
            "bare-word",
            "strict_input",
            "bare_tool_word_is_refused_on_0_2_0",
            "RFC 0010 s4 refuses",
        ),
        (
            "ignore-missing-profile",
            "profile_check",
            "required_profile_missing",
            "the outcome is `success`",
        ),
        (
            "accept-lower-version",
            "version_in_response",
            "answer_in_0_2_0_to_a_1_0_0_request",
            "the outcome is `success`",
        ),
        (
            "stop-at-unknown-kind",
            "job_events",
            "unknown_kinds_are_skipped_and_resume_uses_the_last_seq",
            "the delivered events",
        ),
        (
            "wrong-resume",
            "job_events",
            "unknown_kinds_are_skipped_and_resume_uses_the_last_seq",
            "Last-Event-ID",
        ),
    ];
    for &(mode, scenario, step, needle) in cases {
        let report = check(Some(mode), &[scenario], Duration::from_secs(30)).await;
        let name = format!("{scenario}/{step}");
        assert!(
            report.failed_steps().contains(&name),
            "{mode} must fail {name}\n{}",
            report.render_text()
        );
        let problems = problems_of(&report, scenario, step);
        assert!(
            problems.contains(needle),
            "{mode}: expected `{needle}` in:\n{problems}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_prints_nothing_nonsense_or_crashes_fails_every_step() {
    for (mode, needle) in [
        ("silent", "printed nothing"),
        ("garbage", "not one JSON document"),
        ("crash", "exited with code 3"),
        ("send-nothing", "never sent"),
    ] {
        let report = check(Some(mode), &["profile_check"], Duration::from_secs(30)).await;
        assert!(!report.passed, "{mode}");
        for step in report.scenarios.iter().flat_map(|s| &s.steps) {
            assert!(!step.passed, "{mode}: {}", step.name);
            assert!(
                step.problems.iter().any(|p| p.contains(needle)),
                "{mode}: expected `{needle}` in {:?}",
                step.problems
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_hangs_is_killed_and_fails() {
    let report = check(Some("hang"), &["profile_check"], Duration::from_secs(2)).await;
    assert!(!report.passed);
    for step in report.scenarios.iter().flat_map(|s| &s.steps) {
        assert!(
            step.problems.iter().any(|p| p.contains("was killed")),
            "{:?}",
            step.problems
        );
    }
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_axp-conformance"))
        .args(args)
        .output()
        .expect("run axp-conformance")
}

#[test]
fn the_client_mode_lists_runs_and_reports_through_the_exit_code() {
    let list = cli(&["client", "--list"]);
    assert_eq!(list.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&list.stdout).contains("job_events (RFC 0010 s5"));

    let adapter = adapter();
    let adapter = adapter.to_str().expect("UTF-8 path");
    let pass = cli(&["client", "--scenario", "profile_check", "--", adapter]);
    assert_eq!(
        pass.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pass.stdout)
    );
    let fail = cli(&[
        "client",
        "--scenario",
        "profile_check",
        "--",
        adapter,
        "crash",
    ]);
    assert_eq!(fail.status.code(), Some(1));
    let unknown = cli(&["client", "--scenario", "nope", "--", adapter]);
    assert_eq!(unknown.status.code(), Some(2));
}

#[test]
fn the_server_flags_still_work() {
    let help = cli(&["--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--url",
        "--workspace",
        "--builtin-tools",
        "--state-change-hook",
    ] {
        assert!(text.contains(flag), "{flag} is missing from --help");
    }
}
