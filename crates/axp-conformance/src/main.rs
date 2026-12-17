//! CLI entry point for running the AXP `1.0.0` conformance suite against a server URL.

use std::process::ExitCode;

use axp_conformance::{ConformanceConfig, default_stable_profiles, run_suite};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "axp-conformance",
    about = "Run the URL-targeted AXP 1.0.0 HTTP/SSE conformance suite"
)]
struct Cli {
    /// Base URL of the target AXP server (e.g. http://127.0.0.1:8080).
    #[arg(long)]
    url: String,

    /// Optional bootstrap bearer token for session.open.
    #[arg(long)]
    token: Option<String>,

    /// Workspace directory path passed to session.open.
    #[arg(long)]
    workspace: Option<String>,

    /// Sandbox tier passed to session.open.
    #[arg(long = "sandbox-tier", default_value = "dev-none")]
    sandbox_tier: String,

    /// Comma-separated stable profiles to test (defaults to all 4 stable profiles).
    #[arg(long, value_delimiter = ',')]
    profiles: Vec<String>,

    /// Emit the SuiteReport as JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let workspace = match cli.workspace {
        Some(ws) => ws,
        None => match std::env::current_dir() {
            Ok(dir) => dir.to_string_lossy().into_owned(),
            Err(err) => {
                eprintln!("failed to determine current directory for --workspace: {err}");
                return ExitCode::FAILURE;
            }
        },
    };
    let profiles = if cli.profiles.is_empty() {
        default_stable_profiles()
    } else {
        cli.profiles
    };

    let mut config = ConformanceConfig::new(cli.url, workspace)
        .with_sandbox_tier(cli.sandbox_tier)
        .with_profiles(profiles);
    if let Some(token) = cli.token {
        config = config.with_token(token);
    }

    let report = run_suite(&config).await;

    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialize SuiteReport: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "AXP 1.0.0 conformance against {}: {}/{} passed",
            report.target_url, report.passed, report.total
        );
        for case in &report.cases {
            if case.passed {
                println!("  [PASS] {}::{}", case.group, case.name);
            } else {
                println!(
                    "  [FAIL] {}::{}: {}",
                    case.group,
                    case.name,
                    case.detail.as_deref().unwrap_or("unknown error")
                );
            }
        }
    }

    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
