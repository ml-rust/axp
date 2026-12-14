//! Entrypoint for the `axp-env-agent` static PID-1 container binary.

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod vm_init;

fn main() {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--self-check") {
            let mode = args.get(2).map(String::as_str).unwrap_or_default();
            let extra = args.get(3).map(String::as_str);
            let code = agent::run_self_check(mode, extra);
            std::process::exit(code);
        }

        let mut is_vm = false;
        let mut idx = 1;
        while idx < args.len() {
            if args[idx] == "--platform" && args.get(idx + 1).map(String::as_str) == Some("vm") {
                is_vm = true;
                break;
            }
            idx += 1;
        }
        if !is_vm {
            // SAFETY: `getpid(2)` has no preconditions.
            let is_pid1 = unsafe { libc::getpid() } == 1;
            if is_pid1 && std::path::Path::new("/axp-boot/config").exists() {
                is_vm = true;
            }
        }

        let res = if is_vm {
            vm_init::run_vm_agent()
        } else {
            agent::run()
        };
        if let Err(err) = res {
            let msg = format!("axp-env-agent fatal error: {err}");
            eprintln!("{msg}");
            if is_vm {
                vm_init::write_kmsg(&msg);
            }
            std::process::exit(1);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("axp-env-agent is only supported on Linux");
        std::process::exit(1);
    }
}
