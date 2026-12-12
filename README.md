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

AXP (Agent Execution Protocol) gives each agent a session. The session binds typed resources (such as an optional workspace), capability grants, and a streamed job log. The agent reads a compact tool index and loads a tool's schema only when it selects that tool. AXP works alongside MCP.

AXP is an early draft. The protocol and the runtime will change.

- **What is here:** a JSON-RPC over HTTP server (`axp serve`), first-party CLI client commands (`axp connect`, `index`, `describe`, `run`, `artifact get`, `disconnect`), an embeddable runtime (`AxpRuntime`, `InProcessProvider`), shared desktop studio runtime (`axp-studio`), and `axp-client`. Agents run shell commands, WebAssembly components, and named capabilities as jobs.
- **Language:** the runtime and client are Rust. Python is not needed. The sandbox calls Landlock and seccomp on Linux, or Seatbelt on macOS. Code mode runs WebAssembly through `wasmtime`.
- **Built on:** `tokio`, `axum`, `landlock`, `seccompiler`, and `wasmtime`.

### Versioning

| Version | Meaning |
| ------- | ------- |
| **AXP release `0.3.0`** | Version of the software distribution (crates and CLI) |
| **AXP protocol `0.2.0`** | Version of the negotiated wire-level contract (`protocol_version` in `session.open`) |
| **Profile version `0.2`** | Version of an individual protocol profile (`axp.core`, `axp.execution`, etc.) |

### Not supported yet

- Sandbox tier `container` and Windows `process-token` (fails closed). Job start fails.
- Network filtering for `net.connect(<domain>)` (fails closed with `grant_unenforced` on non-`dev-none` tiers) and a PTY for `pty.open` (fails closed on all tiers with `grant_unimplemented`).
- SDKs for TypeScript, Python, and Go.
- Persistent sessions. A server restart ends all sessions and jobs.

## Protocol

An agent opens a session with `session.open`. In protocol `0.2.0`, the session binds `resources` (`ResourceRef` entries such as `workspace`, or `[]`), a `sandbox_tier`, negotiated `profiles`, `grants` (with `enforced_by` and `guarantees`), and `lifecycle` (`durable`, `idle_timeout_ms`, `reattach_running`).

```text
Agent ──► session.open ──► Session
                             ├─► Resources     (ResourceRef workspace, or [])
                             ├─► Sandbox tier  (enforced for each job)
                             ├─► Profiles      (negotiated profiles & guarantees)
                             ├─► Grants        (enforced_by + guarantees, checked per call, session.delegate)
                             ├─► Lifecycle     (durable, idle_timeout_ms, reattach_running)
                             ├─► Discovery     (GET <base> L0, axp.index, axp.describe, axp.describe_batch)
                             ├─► Host state    (state.list, state.read, state.read_batch, state.subscribe)
                             ├─► Jobs          (command, code, capability, job.respond, artifacts)
                             └─► Audit         (session.audit)
```

- **Capabilities & `$workspace`.** A grant names one permission: `fs.read(<path>)`, `fs.write(<path>)`, `proc.spawn`, `tool:<name>`, `artifact.read(<sha256>|*)`, `net.connect(<domain>)`, or `pty.open`. Paths may use `$workspace` or `$workspace/<relpath>`. Protocol `0.2.0` requires explicit `fs.read($workspace)` for workspace reads, supports `required_profiles` / `required_guarantees`, and fails closed on `net.connect` (non-`dev-none`) and `pty.open`. A job can request only grants its session holds; `session.delegate` mints attenuated child sessions. The [Sandbox tiers](#sandbox-tiers) section lists what each grant enforces.
- **Discovery.** Unauthenticated `GET`/`HEAD <base>` returns content-negotiated L0 discovery (`application/json`, `text/markdown`, `text/plain`, `text/html`). Local desktop hosts publish `0600` run-directory manifests via `LocalEndpointGuard` (`Client::connect_local`). Authenticated `axp.index` filters capabilities by `namespace`, `query`, `limit`, and `cursor`; `axp.describe` and `axp.describe_batch` return signatures, schemas, `output_schema`, and `annotations`.
- **Host state.** `state.list`, `state.read`, `state.read_batch`, and resumable `GET <base>/state/subscribe` SSE expose read-only eager or lazy (`StateProvider`) host state URIs, including cooperative presence at `state://host/presence`.
- **Jobs.** `job.start` runs shell commands, WebAssembly components, or named capabilities. It supports `wait_ms` synchronous results (returning early on `AwaitingApproval`), `dry_run`, `expected_revision`, and `job.respond` approvals. `GET <base>/job/attach` streams log frames or structured frames (`?format=structured`). `PUT <base>/artifacts` and `GET <base>/artifacts/{id}` store and fetch content-addressed payloads (in-memory or disk-backed `DiskArtifactBackend`).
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
| `axp-client` | None | `tls` (`reqwest/rustls`, enabled in `axp-cli`). |

Build and start the server. On Unix, `axp serve` defaults to a `0600` Unix domain socket (`<runtime_dir>/axp.sock`, override with `--socket <PATH>`). To listen on TCP instead, pass `--addr` together with a bootstrap token and `--workspace-root`:

```bash
cargo build --release -p axp-cli
AXP_BOOTSTRAP_TOKEN=dev-secret \
  ./target/release/axp serve \
  --addr 127.0.0.1:7300 \
  --workspace-root /absolute/path/to/project \
  --allow-dev-none
```

The server prints `AXP runtime listening on http://127.0.0.1:7300` and runs until you stop it.

Open a second terminal. Open a session that allows command jobs:

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -H 'authorization: Bearer dev-secret' \
  -d '{"jsonrpc":"2.0","id":1,"method":"session.open","params":{"protocol_version":"0.2.0","resources":[{"kind":"workspace","id":"/absolute/path/to/project"}],"sandbox_tier":"dev-none","capabilities":["fs.read($workspace)","proc.spawn"]}}'
```

Legacy `0.1.0` clients remain supported (omitted `protocol_version` defaults to `0.1.0` unless disabled via `min_protocol_version`).

The `result` object holds `session_id` and `cap_token`. Copy both values into the next requests. The `dev-none` tier enforces no sandbox and requires `--allow-dev-none`. Use `kernel-lsm` on Linux or `process-token` on macOS to enforce one.

Start a command job:

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"job.start","params":{"session_id":"<session_id>","cap_token":"<cap_token>","kind":"command","command":"echo hello"}}'
```

The `result` object holds `job_id`. Stream the job log via `POST /job/attach` with a bearer token:

```bash
curl -N http://127.0.0.1:7300/job/attach \
  -H 'content-type: application/json' \
  -H 'authorization: Bearer <cap_token>' \
  -d '{"session_id":"<session_id>","job_id":"<job_id>","from_offset":0}'
```

Each `data:` line holds the frame. The `data` field is a byte array. For `echo hello`, it is `[104,101,108,108,111,10]`.

Or use the built-in CLI client (persists an atomic `0600` session profile without storing bootstrap tokens):

```bash
# Connects to the default Unix domain socket on Unix (or pass --socket <PATH> / an http:// URL)
axp connect --workspace /absolute/path/to/project --sandbox-tier dev-none --capability tool:read_file
axp index
axp describe read_file
axp run read_file --params '{"path":"README.md"}'
axp disconnect
```

`axp demo runtime` runs one session through index, job, and attach against a running server.

### Serve flags

| Flag | Default | Purpose |
| ---- | ------- | ------- |
| `--socket <PATH>` | `<runtime_dir>/axp.sock` (Unix) | Unix domain socket path (`0600` inside `0700` dir); default local transport on Unix. |
| `--addr <socket-addr>` | None (required on non-Unix) | Opt into a TCP listener. Requires `--bootstrap-token-file` (or `AXP_BOOTSTRAP_TOKEN`) and `--workspace-root`. |
| `--base-path <PATH>` | `/` | HTTP mount prefix for all routes (e.g. `/axp`). |
| `--title <TEXT>` | `AXP Runtime` | Public display title emitted by L0 discovery. |
| `--summary <TEXT>` | Generic AXP summary | Public single-line summary emitted by L0 discovery. |
| `--allow-non-loopback` | `false` | Allow binding to a non-loopback IP address. |
| `--allow-dev-none` | `false` | Allow sessions to request the `dev-none` tier. |
| `--workspace-root <PATH>` | None | Restrict session workspaces to this root directory (repeatable). |
| `--default-workspace <PATH>` | None | Per-session scratch workspace root for sessions omitting `workspace`. |
| `--default-sandbox-tier <TIER>` | None | Default sandbox tier for sessions omitting `sandbox_tier`. |
| `--default-capability <CAP>` | None | Default capability granted when `session.open` omits `capabilities` (repeatable). |
| `--bootstrap-token-file <PATH>` | None | File containing the bootstrap bearer token for `session.open` and MCP auto-sessions. |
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

Under `kernel-lsm`, a job reads only the granted `fs.read` paths (in `0.2.0`, `fs.read($workspace)` must be requested explicitly; only legacy `0.1.0` has implicit workspace-root read) and writes only to `fs.write` paths.

| Grant | Enforced by | Notes |
| ----- | ----------- | ----- |
| `fs.read(<path>)` | Landlock (`kernel-lsm`) or Seatbelt (`process-token`) | Explicit `fs.read($workspace)` is required in `0.2.0` (only legacy `0.1.0` has implicit workspace-root read). |
| `fs.write(<path>)` | Landlock (`kernel-lsm`) or Seatbelt (`process-token`) | The workspace root is read-only unless a write grant covers it. |
| `proc.spawn` | Engine check | Required for `command` jobs. The seccomp filter does not block `execve`. |
| `tool:<name>` | Engine check | Required for `capability` jobs. Authorizes one named capability. |
| `artifact.read(<sha256>\|*)` | Transport check (default) | Enforced by default on `GET <base>/artifacts/{id}` and MCP `artifact://` reads (opt out via `ServerPolicy::with_enforce_artifact_read_grant(false)`). |
| `net.connect(<domain>)` | None (`dev-none` only); fail-closed elsewhere | Fails closed (`grant_unenforced`) on non-`dev-none` tiers. |
| `pty.open` | Fail-closed | Fails closed (`grant_unimplemented`) on all tiers. |

Call `axp_sandbox::probe_capabilities()` to check which tiers the host enforces. Sandboxing limits what a job can reach. It does not stop prompt injection. See [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md#72-kernel-sandbox-portable-contract-per-os-backends).

## MCP mounts

AXP supports three MCP integration paths:

- **Static mounts:** `axp serve` mounts static tool descriptors and runs your bridge program per call.
- **Live stdio client:** `McpStdioClientProvider` in `axp-core` connects to external MCP stdio servers.
- **Inbound HTTP edge:** `POST <base>/mcp` and `DELETE <base>/mcp` expose AXP tools, host state resources, and `artifact://<id>` reads to MCP clients (supporting explicit `x-axp-session-id` + `cap_token` or CSPRNG `Mcp-Session-Id` auto-sessions); `GET <base>/mcp` serves a browser-friendly HTML explainer while returning `405` (`Allow: POST, DELETE`) to MCP/SSE clients.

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
| Protocol | `0.2.0` (RFC 0002, backward-compatible with `0.1.0`). See [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md). |
| Runtime | `axp serve` HTTP server, embeddable `AxpRuntime` (`InProcessProvider`, lazy `StateProvider`, pluggable `ArtifactBackend`), and shared `axp-studio` crate. |
| Discovery | Unauthenticated `GET`/`HEAD <base>` L0 discovery, local run-dir `LocalEndpointGuard` + `Client::connect_local`, and authenticated `axp.index`/`axp.describe`. |
| Sandbox | `kernel-lsm` on Linux. `process-token` on macOS (best-effort). Windows `process-token` fails closed. |
| Code mode | WebAssembly components via `wasmtime`. |
| MCP interop | Static mounts, `McpStdioClientProvider`, and `POST`/`DELETE`/`GET <base>/mcp` HTTP edge with auto-sessions. |
| Rust client & CLI | `axp-client` crate (with optional `tls` feature) and `axp` CLI client subcommands (`connect`, `index`, `describe`, `run`, `artifact get`, `disconnect`). |
| SDKs (TypeScript, Python, Go) | Planned. |

### Rust client

`axp-client` exposes `Client` for HTTP JSON-RPC calls, SSE streams, and artifact transfers:

- Transport & discovery: HTTP/HTTPS and Unix domain sockets (`Client::new_unix` / `unix://` URLs on Unix), plus `discover`, `connect_local`, `connect_local_in`, `discover_local`, and `discover_local_in`.
- Session and approvals: `open_session`, `open_session_with_token`, `delegate_session`, `close_session`, `session_audit`, and `respond_job`.
- Discovery and host state: `index`, `describe`, `describe_batch`, `list_state`, `read_state`, `read_state_batch`, `subscribe_state`, and `subscribe_state_with_options`.
- Jobs and streams: `start_job`, `start_job_wait`, `run_tool_sync`, `job_status`, `cancel_job`, `attach_ticket`, `attach_job`, `attach_job_stream`, and `attach_job_events_stream`.
- Artifacts: `put_artifact`, `put_artifact_with_filename`, `get_artifact`, `get_artifact_range`, and streaming SHA-256-verified `download_artifact_to_writer`.

`axp-client` builds with plain HTTP by default (`reqwest` with `default-features = false`). Enable the `tls` feature (`axp-client = { ..., features = ["tls"] }`) or pass a TLS-enabled `reqwest::Client` via `with_http_client` for `https://` URLs.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for conventions and checks.

Questions and design discussion happen on [Discord](https://discord.gg/jBhFk9kHPg).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE).
