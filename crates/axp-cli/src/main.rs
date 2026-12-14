fn main() -> std::process::ExitCode {
    axp_core::run_helper_if_requested();
    axp_cli::run()
}
