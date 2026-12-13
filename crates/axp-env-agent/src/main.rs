//! Entrypoint for the `axp-env-agent` static PID-1 container binary.

#[cfg(target_os = "linux")]
mod agent;

fn main() {
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args();
        let _program = args.next();
        if args.next().as_deref() == Some("--self-check") {
            let mode = args.next().unwrap_or_default();
            let extra = args.next();
            let code = agent::run_self_check(&mode, extra.as_deref());
            std::process::exit(code);
        }
        if let Err(err) = agent::run() {
            eprintln!("axp-env-agent fatal error: {err}");
            std::process::exit(1);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("axp-env-agent is only supported on Linux");
        std::process::exit(1);
    }
}
