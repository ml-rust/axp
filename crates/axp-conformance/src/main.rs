//! Command line of the AXP conformance suite.

use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

use axp_conformance::{
    ClientCheckConfig, ConformanceConfig, ReadToolSpec, ResourceSpec, StateTrigger, SuiteError,
    ToolSpec, client_scenarios, default_stable_profiles, run_client_check, run_suite,
};
use clap::Parser;

/// Check an AXP server over HTTP. Exit code 0 means the evidence supports an
/// AXP 1.0 claim, 1 means it does not, 2 means the run could not start.
///
/// To check an AXP client of any language, run `axp-conformance client --help`.
#[derive(Debug, Parser)]
#[command(name = "axp-conformance", version)]
struct Cli {
    /// Base URL of the AXP server, for example http://127.0.0.1:7300/axp.
    #[arg(long)]
    url: String,
    /// Bootstrap bearer token of the server.
    #[arg(long, conflicts_with = "token_file")]
    token: Option<String>,
    /// Read the bootstrap bearer token from a file.
    #[arg(long)]
    token_file: Option<std::path::PathBuf>,
    /// Workspace directory on the host of the server. It must exist there.
    /// The suite writes `.axp-conformance-probe.txt` into it.
    #[arg(long)]
    workspace: Option<String>,
    /// Typed resource binding for sessions (`KIND:ID`). Repeat the flag for more.
    #[arg(
        long = "resource",
        value_name = "KIND:ID",
        conflicts_with = "no_resources"
    )]
    resources: Vec<String>,
    /// Open sessions with no resources (for resource-free servers).
    #[arg(long, conflicts_with_all = ["workspace", "resources"])]
    no_resources: bool,
    /// Tier of the suite sessions: kernel-lsm, process-token, container or dev-none.
    /// Without it the suite tries kernel-lsm, process-token and dev-none in turn.
    #[arg(long)]
    sandbox_tier: Option<String>,
    /// Stable profiles to run, comma separated. axp.core always runs.
    #[arg(long, value_delimiter = ',')]
    profiles: Option<Vec<String>>,
    /// Name of a capability that ends with exit code 0 and no side effect.
    #[arg(long, requires = "tool_params")]
    tool: Option<String>,
    /// JSON params for --tool.
    #[arg(long)]
    tool_params: Option<String>,
    /// Name of a capability that reads the file at one path param.
    #[arg(long)]
    read_tool: Option<String>,
    /// Name of the path param of --read-tool.
    #[arg(long, default_value = "path")]
    read_tool_path_param: String,
    /// Use the built-in capability of the axp program: read_file(path).
    #[arg(long, conflicts_with_all = ["read_tool", "no_tools"])]
    builtin_tools: bool,
    /// The server registers no capability, so the capability cases do not apply.
    #[arg(long)]
    no_tools: bool,
    /// Shell command that runs for a long time, for the cancel case.
    #[arg(long, default_value = "sleep 30")]
    long_command: String,
    /// Request body limit of the server, in bytes.
    #[arg(long, default_value_t = axp_conformance::DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: u64,
    /// Run the cases that wait for a real clock (ticket expiry, 31 seconds).
    #[arg(long)]
    slow: bool,
    /// Shell command that makes the host change its state, for the change_event_and_resume case.
    #[arg(long)]
    state_change_hook: Option<String>,
    /// Timeout of one HTTP request, in seconds.
    #[arg(long, default_value_t = 15)]
    timeout_secs: u64,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
}

fn config(cli: &Cli) -> Result<ConformanceConfig, SuiteError> {
    let base = if cli.no_resources {
        ConformanceConfig::resource_free(&cli.url)
    } else if !cli.resources.is_empty() {
        let mut resolved =
            Vec::with_capacity(cli.resources.len() + usize::from(cli.workspace.is_some()));
        if let Some(ws) = &cli.workspace {
            resolved.push(ResourceSpec {
                kind: "workspace".to_owned(),
                id: ws.clone(),
            });
        }
        for raw in &cli.resources {
            resolved.push(ResourceSpec::parse(raw)?);
        }
        ConformanceConfig::new(&cli.url, cli.workspace.as_deref().unwrap_or(""))
            .with_resources(resolved)
    } else if let Some(ws) = &cli.workspace {
        ConformanceConfig::new(&cli.url, ws)
    } else {
        ConformanceConfig::resource_free(&cli.url)
    };
    let mut cfg = base
        .with_profiles(cli.profiles.clone().unwrap_or_else(default_stable_profiles))
        .with_long_command(&cli.long_command)
        .with_max_body_bytes(cli.max_body_bytes)
        .with_slow(cli.slow)
        .with_timeout(Duration::from_secs(cli.timeout_secs));
    let token = match (&cli.token, &cli.token_file) {
        (Some(token), _) => Some(token.clone()),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| {
                    SuiteError::Config(format!("cannot read --token-file {}: {e}", path.display()))
                })?
                .trim()
                .to_owned(),
        ),
        (None, None) => None,
    };
    if let Some(token) = token {
        cfg = cfg.with_token(token);
    }
    if let Some(tier) = &cli.sandbox_tier {
        cfg = cfg.with_sandbox_tier(tier);
    }
    if let Some(name) = &cli.tool {
        let raw = cli.tool_params.as_deref().unwrap_or("{}");
        let params = serde_json::from_str(raw)
            .map_err(|e| SuiteError::Config(format!("--tool-params is not JSON: {e}")))?;
        cfg = cfg.with_tool(ToolSpec {
            name: name.clone(),
            params,
        });
    }
    if cli.builtin_tools {
        cfg = cfg.with_builtin_tools();
    }
    if let Some(name) = &cli.read_tool {
        cfg = cfg.with_read_tool(ReadToolSpec {
            name: name.clone(),
            path_param: cli.read_tool_path_param.clone(),
        });
    }
    if cli.no_tools {
        cfg = cfg.with_no_tools();
    }
    if let Some(command) = &cli.state_change_hook {
        cfg = cfg.with_state_trigger(StateTrigger::from_command(command));
    }
    Ok(cfg)
}

/// Check an AXP client of any language against the client scenarios of RFC 0010.
///
/// The runner starts a scripted server for each step, runs the client command
/// once, gives it the task in `AXP_URL` and `AXP_SCENARIO` (the same JSON is on
/// stdin), and reads one JSON result from stdout. Exit code 0 means every step
/// passed, 1 means a step failed, 2 means the run could not start.
#[derive(Debug, Parser)]
#[command(name = "axp-conformance client")]
struct ClientCli {
    /// Run only this scenario. Repeat the flag for more. Default: every scenario.
    #[arg(long = "scenario", value_name = "ID")]
    scenarios: Vec<String>,
    /// Time that the client gets for one step, in seconds. The runner kills it after that.
    #[arg(long, default_value_t = 30)]
    timeout_secs: u64,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// List the scenarios and their RFC sections, then exit.
    #[arg(long)]
    list: bool,
    /// The client program and its arguments. Put it after `--`.
    #[arg(last = true, required_unless_present = "list")]
    command: Vec<String>,
}

async fn client_main(cli: ClientCli) -> ExitCode {
    if cli.list {
        let list = match client_scenarios() {
            Ok(list) => list,
            Err(e) => {
                eprintln!("axp-conformance: {e}");
                return ExitCode::from(2);
            }
        };
        if cli.json {
            match serde_json::to_string_pretty(&list) {
                Ok(text) => println!("{text}"),
                Err(e) => {
                    eprintln!("axp-conformance: cannot render the list: {e}");
                    return ExitCode::from(2);
                }
            }
        } else {
            for scenario in &list {
                println!("{} ({})", scenario.id, scenario.rfc);
                println!("  {}", scenario.summary);
                println!("  steps: {}", scenario.steps.join(", "));
            }
        }
        return ExitCode::SUCCESS;
    }
    if cli.timeout_secs == 0 {
        eprintln!("axp-conformance: --timeout-secs must be at least 1");
        return ExitCode::from(2);
    }
    let cfg = ClientCheckConfig::new(cli.command)
        .with_scenarios(cli.scenarios)
        .with_timeout(Duration::from_secs(cli.timeout_secs));
    let report = match run_client_check(&cfg).await {
        Ok(report) => report,
        Err(e) => {
            eprintln!("axp-conformance: {e}");
            return ExitCode::from(2);
        }
    };
    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("axp-conformance: cannot render the report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        println!("{}", report.render_text());
    }
    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // `client` is a mode with its own flags. The server flags stay as they were,
    // so the present command lines of CI and docs keep working.
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).and_then(|arg| arg.to_str()) == Some("client") {
        let rest = std::iter::once(OsString::from("axp-conformance client"))
            .chain(args.into_iter().skip(2));
        return client_main(ClientCli::parse_from(rest)).await;
    }
    let cli = Cli::parse();
    let cfg = match config(&cli) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("axp-conformance: {e}");
            return ExitCode::from(2);
        }
    };
    let report = match run_suite(&cfg).await {
        Ok(report) => report,
        Err(e) => {
            eprintln!("axp-conformance: {e}");
            return ExitCode::from(2);
        }
    };
    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("axp-conformance: cannot render the report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        println!("{}", report.render_text());
    }
    if report.conformant {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
