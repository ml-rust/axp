<div align="center">

# axp

<h3>A protocol for sandboxed agent execution with lean context use.</h3>

<p>
AXP gives AI agents a sandboxed place to run code and tools. On Linux, `kernel-lsm` runs under Landlock and seccomp-bpf. On macOS, `process-token` runs under Seatbelt.
</p>

<p>
  <a href="#protocol"><strong>Protocol</strong></a>
  ·
  <a href="#sandbox-tiers"><strong>Sandbox</strong></a>
  ·
  <a href="#mcp-mounts"><strong>MCP</strong></a>
  ·
  <a href="#quick-start"><strong>Example</strong></a>
  ·
  <a href="CONTRIBUTING.md"><strong>Contributing</strong></a>
</p>

<p>
  <a href="https://discord.gg/jBhFk9kHPg">
    <img src="https://img.shields.io/discord/1453357769720594543?label=Discord&logo=discord&logoColor=white&color=5865F2" alt="Join the Discord">
  </a>
</p>

<p>
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/ml-rust/axp" alt="License">
  </a>
  <a href="https://github.com/ml-rust/axp/stargazers">
    <img src="https://img.shields.io/github/stars/ml-rust/axp?style=social" alt="GitHub stars">
  </a>
</p>

</div>

AXP (Agent Execution Protocol) gives each agent a session. The session binds a workspace, capability grants, and a streamed job log. The agent reads a compact tool index and loads a tool's schema only when it selects that tool. AXP works alongside MCP.

AXP is an early draft. The protocol and the runtime will change.

- **What is here:** a JSON-RPC over HTTP server (`axp serve`), an embeddable runtime (`AxpRuntime`, `InProcessProvider`), and `axp-client`. Agents run shell commands, WebAssembly components, and named capabilities as jobs.
- **Language:** the runtime and client are Rust. Python is not needed. The sandbox calls Landlock and seccomp on Linux, or Seatbelt on macOS. Code mode runs WebAssembly through `wasmtime`.
- **Built on:** `tokio`, `axum`, `landlock`, `seccompiler`, and `wasmtime`.

### Not supported yet

- Sandbox tier `container` and Windows `process-token` (fails closed). Job start fails.
- Network filtering for `net.connect` and a PTY for `pty.open`.
- SDKs for TypeScript, Python, and Go.
- Persistent sessions. A server restart ends all sessions and jobs.

## Protocol

An agent opens a session with `session.open`. The session holds a workspace, a sandbox tier, and capability grants.

```text
Agent ──► session.open ──► Session
                             ├─► Workspace     (root directory for file access)
                             ├─► Sandbox tier  (enforced for each job)
                             ├─► Capabilities  (grants, checked per call, session.delegate)
                             ├─► Discovery     (axp.index, axp.describe, axp.describe_batch)
                             ├─► Host state    (state.list, state.read, state.read_batch)
                             ├─► Jobs          (command, code, capability, job.respond, artifacts)
                             └─► Audit         (session.audit)
```

- **Capabilities.** A grant names one permission: `fs.read(<path>)`, `fs.write(<path>)`, `proc.spawn`, `tool:<name>`, `net.connect(<domain>)`, or `pty.open`. A job can request only grants its session holds. `session.delegate` mints attenuated child sessions. The [Sandbox tiers](#sandbox-tiers) section lists what each grant enforces.
- **Discovery.** `axp.index` filters capabilities by `namespace`, `query`, `limit`, and `cursor`. `axp.describe` and `axp.describe_batch` return signatures, schemas, `output_schema`, and `annotations`.
- **Host state.** `state.list`, `state.read`, and `state.read_batch` expose read-only host state URIs.
- **Jobs.** `job.start` runs shell commands, WebAssembly components, or named capabilities. It supports `wait_ms` synchronous results, `dry_run`, `expected_revision`, and `job.respond` approvals. `GET /job/attach` streams log frames or structured frames (`?format=structured`). `PUT /artifacts` and `GET /artifacts/{id}` store and fetch content-addressed payloads.
- **Audit.** `session.audit` returns session, job, and approval events. The audit log does not cover file or network activity.

The methods, parameters, and error codes are listed in [docs/RUNTIME-API.md](docs/RUNTIME-API.md).

The protocol design is in [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md). Changes to the protocol go through an RFC in [rfcs/](rfcs/README.md).

## Quick Start

Prerequisites: Rust 1.85 or later. Build the workspace from source or depend on its crates via path or git dependencies.

Cargo feature flags:

| Crate | Default | Optional |
| ----- | ------- | -------- |
| `axp-core` | `codemode` | Disable default features to omit `wasmtime`. |
| `axp-proto` | None | `rkyv` |
| `axp-transport` | `codemode` | `sonic` |

Build and start the server:

```bash
cargo build --release -p axp-cli
./target/release/axp serve --allow-dev-none
```

The server prints `AXP runtime listening on http://127.0.0.1:7300` and runs until you stop it.

Open a second terminal. Open a session that allows command jobs:

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"session.open","params":{"workspace":"/absolute/path/to/project","sandbox_tier":"dev-none","capabilities":["proc.spawn"]}}'
```

The `result` object holds `session_id` and `cap_token`. Copy both values into the next requests. The `dev-none` tier enforces no sandbox and requires `--allow-dev-none`. Use `kernel-lsm` on Linux or `process-token` on macOS to enforce one.

Start a command job:

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"job.start","params":{"session_id":"<session_id>","cap_token":"<cap_token>","kind":"command","command":"echo hello"}}'
```

The `result` object holds `job_id`. Stream the job log:

```bash
curl -N 'http://127.0.0.1:7300/job/attach?session_id=<session_id>&cap_token=<cap_token>&job_id=<job_id>&from_offset=0'
```

Each `data:` line holds the frame. The `data` field is a byte array. For `echo hello`, it is `[104,101,108,108,111,10]`.

`axp demo runtime` runs one session through index, job, and attach against a running server.

### Serve flags

| Flag | Default | Purpose |
| ---- | ------- | ------- |
| `--addr <socket-addr>` | `127.0.0.1:7300` | Address to bind. |
| `--allow-non-loopback` | `false` | Allow binding to a non-loopback IP address. |
| `--allow-dev-none` | `false` | Allow sessions to request the `dev-none` tier. |
| `--workspace-root <PATH>` | None | Restrict session workspaces to this root directory (repeatable). |
| `--bootstrap-token-file <PATH>` | None | File containing the bootstrap bearer token for `session.open`. |
| `--allow-host <HOST>` | None | Extra HTTP `Host` header value to allow (repeatable). |
| `--mcp-provider <id>` | None | Provider id for one static MCP tool. Use with the other three `--mcp-*` flags. |
| `--mcp-tool <name>` | None | Tool name for one static MCP tool. |
| `--mcp-desc <text>` | None | Description for one static MCP tool. |
| `--mcp-bridge <program>` | None | Bridge program that runs the tool. |
| `--mcp-config <path>` | None | JSON file that mounts one or more tools. Do not combine with the other `--mcp-*` flags. |

Set `AXP_BOOTSTRAP_TOKEN` instead of `--bootstrap-token-file` to pass the bootstrap token via environment variable.

## Sandbox tiers

Each session declares a sandbox tier. A job fails to start when the host cannot enforce its tier. The runtime never falls back to a weaker tier.

| Tier | Enforcement | Support |
| ---- | ----------- | ------- |
| `kernel-lsm` | Landlock limits file access, `rlimit` clamps resources, and seccomp-bpf blocks `ptrace`, `process_vm_readv`, `process_vm_writev`, and io_uring calls. | Linux with Landlock. Other systems fail job start. |
| `process-token` | Seatbelt (`sandbox_init`) and `rlimit` on macOS (best-effort). Windows builds `WindowsSandboxPlan` and fails closed. | macOS. Windows and Linux fail job start. |
| `dev-none` | None | All systems. Requires `--allow-dev-none` on `axp serve`. |
| `container` | Not implemented | Job start fails. |

Under `kernel-lsm`, a job reads the workspace and the `fs.read` paths. It writes only to `fs.write` paths.

| Grant | Enforced by | Notes |
| ----- | ----------- | ----- |
| `fs.read(<path>)` | Landlock (`kernel-lsm`) or Seatbelt (`process-token`) | The workspace root is always readable. |
| `fs.write(<path>)` | Landlock (`kernel-lsm`) or Seatbelt (`process-token`) | The workspace root is read-only unless a write grant covers it. |
| `proc.spawn` | Engine check | Required for `command` jobs. The seccomp filter does not block `execve`. |
| `tool:<name>` | Engine check | Required for `capability` jobs. Authorizes one named capability. |
| `net.connect(<domain>)` | None | Accepted and parsed. The runtime does not filter or block network access. |
| `pty.open` | None | Accepted and parsed. The runtime does not open a PTY. |

Call `axp_sandbox::probe_capabilities()` to check which tiers the host enforces. Sandboxing limits what a job can reach. It does not stop prompt injection. See [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md#72-kernel-sandbox-portable-contract-per-os-backends).

## MCP mounts

AXP supports three MCP integration paths:

- **Static mounts:** `axp serve` mounts static tool descriptors and runs your bridge program per call.
- **Live stdio client:** `McpStdioClientProvider` in `axp-core` connects to external MCP stdio servers.
- **Inbound HTTP edge:** `POST /mcp` exposes AXP tools, host state resources, and `artifact://<id>` reads to MCP clients.

```bash
axp serve \
  --mcp-provider docs \
  --mcp-tool search \
  --mcp-desc "Search documentation with an external MCP bridge" \
  --mcp-bridge axp-mcp-bridge
```

To mount one or more tools from one provider, pass a JSON file with `--mcp-config mcp.json`. The file format, validation rules, and call argv are in [docs/MCP-MOUNTS.md](docs/MCP-MOUNTS.md).

## Status

| Area | State |
| ---- | ----- |
| Protocol | v0.1 draft (`0.1.0`). See [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md). |
| Runtime | `axp serve` HTTP server and embeddable `AxpRuntime` (`InProcessProvider`). Sessions and jobs live in memory. |
| Sandbox | `kernel-lsm` on Linux. `process-token` on macOS (best-effort). Windows `process-token` fails closed. |
| Code mode | WebAssembly components via `wasmtime`. |
| MCP interop | Static mounts, `McpStdioClientProvider`, and `POST /mcp` HTTP edge. |
| Rust client | `axp-client` crate in this workspace. See [Rust client](#rust-client). |
| SDKs (TypeScript, Python, Go) | Planned. |

### Rust client

`axp-client` exposes `Client` for HTTP JSON-RPC calls, SSE streams, and artifact transfers:

- Session and approvals: `open_session`, `open_session_with_token`, `delegate_session`, `close_session`, `session_audit`, and `respond_job`.
- Discovery and host state: `index`, `describe`, `describe_batch`, `list_state`, `read_state`, and `read_state_batch`.
- Jobs and streams: `start_job`, `job_status`, `cancel_job`, `attach_job`, `attach_job_stream`, and `attach_job_events_stream`.
- Artifacts: `put_artifact`, `get_artifact`, and `get_artifact_range`.

`axp-client` builds with plain HTTP by default (`reqwest` with `default-features = false`). Enable a `reqwest` TLS feature or pass a TLS-enabled `reqwest::Client` via `with_http_client` for `https://` URLs.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for conventions and checks.

Questions and design discussion happen on [Discord](https://discord.gg/jBhFk9kHPg).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE).
