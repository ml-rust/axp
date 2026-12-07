# Changelog

## [Unreleased]

- `runtime`: add embeddable `AxpRuntime` and `InProcessProvider` to host AXP in-process.
- `protocol`: add v0.1 negotiation, `session.delegate`, `job.respond`, `dry_run`, `expected_revision`, and `wait_ms` inline results.
- `discovery`: add `axp.index` filters (`namespace`, `query`, `limit`, `cursor`), `axp.describe_batch`, and `state.list`, `state.read`, `state.read_batch`.
- `artifacts`: add `PUT /artifacts`, `GET /artifacts/{id}` with `Range` support, and `GET /job/attach?format=structured`.
- `mcp`: add `POST /mcp` edge adapter with `artifact://<id>` reads and `McpStdioClientProvider`.
- `auth`: add `Authorization: Bearer` and `x-axp-session-id` headers, `--bootstrap-token-file`, `AXP_BOOTSTRAP_TOKEN`, and `--workspace-root`.
- `sandbox`: add Linux `rlimit` and seccomp hardening, macOS Seatbelt `process-token`, Windows sandbox plan, and `probe_capabilities()`.
- `security`: add `Host`, `Origin`, and `Content-Type` middleware, process-group cleanup, and zero-oracle auth errors.
