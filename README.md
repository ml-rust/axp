# axp

AXP (Agent Execution Protocol) is an open protocol for agents to discover and run work in applications, computers and services, under explicit permissions.

<p align="center">
  <img src="docs/assets/axp-overview.svg" alt="Products such as remote desktops, agent harnesses and CAD tools sit on top of AXP. Providers and protocol profiles connect AXP to local processes, virtual machines, native applications, containers, remote hosts and external APIs." width="560">
</p>

AXP is a protocol layer. It is not an agent harness, a remote desktop product or a VM manager. Those products build on AXP. An execution environment joins AXP through a provider. A new kind of interaction joins through an independently versioned protocol profile. The core protocol stays the same.

AXP works alongside MCP. An agent reads a compact tool index and loads a tool's schema only when it selects that tool, so tool lists cost little context.

Protocol `1.0.0` freezes four stable profiles (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`), published in [`schemas/v1.0/`](schemas/v1.0/) and verified by `axp-conformance`. Preview profiles (`axp.code`, `axp.channel`, `axp.terminal`, `axp.lease`, `axp.environment`) remain `0.x` and require explicit opt-in in `profiles`.

## Protocol areas

| Area | What it gives an agent | Methods and routes |
| ---- | ---------------------- | ------------------ |
| Discovery | A self-describing endpoint, a compact tool index, and one schema on demand | `GET <base>`, `axp.index`, `axp.describe`, `axp.describe_batch` |
| Sessions | One authorized interaction, bound to typed resources, a sandbox tier, profiles, grants and a lifecycle | `session.open`, `session.close` |
| Capabilities | Named tools from any provider: built-in, in-process, MCP or WebAssembly | `tool:<name>` grants |
| Execution | Async jobs that run commands or capabilities (`axp.execution` `1.0`), plus optional WebAssembly code (`axp.code` `0.1` preview with `--allow-code-jobs`), with approvals and cancellation | `job.start`, `job.status`, `job.cancel`, `job.respond` |
| State and events | Read-only host state and resumable event streams | `state.list`, `state.read`, `state.read_batch`, `<base>/state/subscribe`, `<base>/job/attach` |
| Channels | Interactive two-way channels (`axp.channel` `0.1`, `axp.terminal` `0.1`, `axp.lease` `0.1` control leases and takeover) | `channel.open`, `channel.status`, `channel.list`, `channel.close`, `channel.attach_ticket`, `lease.acquire`, `lease.renew`, `lease.release`, `GET <base>/channel/attach` |
| Artifacts | Content-addressed files with byte-range reads | `PUT <base>/artifacts`, `GET <base>/artifacts/{id}` |
| Authorization | One permission per grant, and the enforcer of each grant reported back | `fs.read`, `fs.write`, `proc.spawn`, `tool:<name>`, `artifact.read`, `net.connect`, `pty.open` |
| Delegation | Child sessions with fewer grants. Closing a parent ends its children. | `session.delegate` |
| Transport | JSON-RPC over HTTP with SSE streams, on a Unix socket or TCP | `axp serve`, `axp-client` |

Every grant in a `session.open` response names who enforces it: the operating system, the AXP runtime, or a transport check. A host never reports an unenforced grant as enforced. It stops `session.open` with an error instead.

The methods, parameters and error codes are in [docs/RUNTIME-API.md](docs/RUNTIME-API.md). Production setup is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). The design and its boundaries are in [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md).

## Execution environments

| Environment | How AXP reaches it |
| ----------- | ------------------ |
| Local processes | `command` jobs run under the OS sandbox: Landlock and seccomp on Linux, Seatbelt on macOS, AppContainer/LPAC, Job Object, and ConPTY on Windows (`process-token`). |
| Native applications | The application embeds the runtime (`AxpRuntime`), registers its functions as capabilities (`InProcessProvider`), and publishes live state (`StateProvider`). |
| External APIs | MCP servers and bridge programs mount as capabilities. See [MCP](#mcp). |
| WebAssembly code | `code` jobs run WebAssembly components through `wasmtime`, inside the server process. The server offers them only when started with `--allow-code-jobs`. |
| Remote hosts | `axp serve --addr` listens on TCP with a bootstrap token. The server speaks plain HTTP, so put a TLS proxy in front of it. `axp-client` connects over HTTPS. |
| Containers | `axp.environment` `0.1` manages OCI containers through `axp-env-oci` (rootless Podman) and `axp-env-agent` (Linux PID-1 guest agent). |
| Virtual machines | `axp.environment` `0.1` manages lightweight Linux VMs via `vz` (macOS Virtualization.framework) and `hcs` (Windows HCS), advertising `env.kernel_isolation` and managed via `axp env image add` / `axp env kit add`. |

## Install

Rust 1.88 or later is required.

```bash
cargo install axp-cli
```

This installs the `axp` binary: the server (`axp serve`) and a command-line client. Cargo skips pre-releases. To install one, name it: `cargo install axp-cli --version 1.0.0-rc.1`.

The [releases page](https://github.com/ml-rust/axp/releases) has ready-made programs for Linux (x86_64), macOS (Apple silicon) and Windows (x86_64). Releases after `0.10.1` also have the checksum file `SHA256SUMS-axp` and a signed build record for each program. Check a download before you run it:

```bash
sha256sum --check --ignore-missing SHA256SUMS-axp     # macOS: shasum -a 256
gh attestation verify axp-linux-x86_64 -R ml-rust/axp # needs a recent GitHub CLI
```

To embed AXP or call it from Rust, add the crates you need:

```bash
cargo add axp-core axp-transport   # runtime and HTTP server
cargo add axp-client               # client
```

| Crate | Version | Default features | Optional features |
| ----- | ------- | ---------------- | ----------------- |
| `axp-proto` | `1.0.0` | None | `rkyv`, `preview` |
| `axp-client` | `1.0.0` | None | `tls` (`reqwest/rustls`), `preview` |
| `axp-cli` | `1.0.0` | None. Always built with TLS for `https://` URLs. | `env-oci`, `env-vz`, `env-hcs` (enable `--env-config` on `axp serve`) |
| `axp-core` | `0.x` | `codemode` | Disable default features to leave out `wasmtime`. |
| `axp-transport` | `0.x` | `codemode` | `sonic` |
| `axp-env-oci` | `0.x` | None | Rootless Podman environment provider |
| `axp-env-agent` | `0.x` | None | Static Linux PID-1 guest agent |
| `axp-conformance` | `0.x` | None | Protocol `1.0.0` black-box conformance runner. Not published to crates.io: run it from a checkout of this repository. |

`axp-proto`, `axp-client` and `axp-cli` follow Cargo SemVer from `1.0.0`. The other crates stay on `0.x`, and a breaking change raises their minor version. A release tag `vX.Y.Z` sets the version of the first three. The changelog of each release names the version of the others.

## Quick start

This example runs on Linux with Landlock, and needs `curl` and `jq`. On macOS, use `"sandbox_tier":"process-token"`. On macOS the socket is `$HOME/Library/Application Support/axp/run/axp.sock`.

Start the server:

```bash
axp serve
```

```text
AXP runtime listening on unix:///run/user/1000/axp/axp.sock
```

In a second terminal, open a sandboxed session on a workspace directory:

```bash
SOCK="$XDG_RUNTIME_DIR/axp/axp.sock"
mkdir -p /tmp/axp-demo && echo hello > /tmp/axp-demo/hello.txt

rpc() { curl -s --unix-socket "$SOCK" http://localhost/ \
  -H 'content-type: application/json' -H "authorization: Bearer $TOKEN" -d "$1"; }

OPEN=$(rpc '{"jsonrpc":"2.0","id":1,"method":"session.open","params":{
  "protocol_version":"1.0.0",
  "resources":[{"kind":"workspace","id":"/tmp/axp-demo"}],
  "sandbox_tier":"kernel-lsm",
  "capabilities":["fs.read($workspace)","proc.spawn"]}}')
SID=$(echo "$OPEN" | jq -r .result.session_id)
TOKEN=$(echo "$OPEN" | jq -r .result.cap_token)
echo "$OPEN" | jq -c '.result | {granted_tier, grants}'
```

The response names each grant's enforcer. The OS enforces the read scope:

```text
{"granted_tier":"kernel-lsm","grants":[{"enforced_by":"os","grant":"fs.read(/tmp/axp-demo)","guarantees":["fs.read_scope"]},{"enforced_by":"runtime","grant":"proc.spawn","guarantees":["proc.spawn_gate"]}]}
```

Start a command job and stream its output. Each `log` event carries base64 bytes in `data`:

```bash
run() {
  JOB=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"job.start\",\"params\":{
    \"session_id\":\"$SID\",\"kind\":\"command\",\"command\":\"$1\",\"wait_ms\":5000}}" \
    | jq -r .result.job_id)
  curl -sN --unix-socket "$SOCK" http://localhost/job/attach \
    -H 'content-type: application/json' -H "authorization: Bearer $TOKEN" \
    -d "{\"session_id\":\"$SID\",\"job_id\":\"$JOB\",\"from_offset\":0}" \
    | sed -n 's/^data: //p' | jq -j 'select(.kind=="log") | .data | @base64d'
}

run 'cat hello.txt'
run 'cat /etc/hostname'
```

The first job reads inside the workspace. The sandbox blocks the second:

```text
hello
cat: /etc/hostname: Permission denied
```

The command-line client runs named capabilities without hand-written JSON:

```bash
axp connect --workspace /tmp/axp-demo --sandbox-tier kernel-lsm \
  --capability 'fs.read($workspace)' --capability tool:read_file
axp index
axp run read_file --params '{"path":"hello.txt"}'
axp disconnect
```

`axp index` lists `read_file: Read and output the contents of a file by path`, and `axp run` prints `hello`.

## Server options

On Unix, `axp serve` listens on a `0600` Unix socket inside a `0700` directory. A TCP listener needs a bootstrap token and at least one `--workspace-root`:

```bash
AXP_BOOTSTRAP_TOKEN=dev-secret axp serve \
  --addr 127.0.0.1:7300 \
  --workspace-root /absolute/path/to/project
```

| Flag | Default | Purpose |
| ---- | ------- | ------- |
| `--socket <PATH>` | `<runtime_dir>/axp.sock` (Unix) | Unix socket path. |
| `--addr <socket-addr>` | None (required on non-Unix) | Listen on TCP. Requires `--bootstrap-token-file` (or `AXP_BOOTSTRAP_TOKEN`) and `--workspace-root`. |
| `--base-path <PATH>` | `/` | HTTP mount prefix for all routes, for example `/axp`. |
| `--title <TEXT>` | `AXP Runtime` | Display title in discovery responses. |
| `--summary <TEXT>` | Generic AXP summary | One-line summary in discovery responses. |
| `--allow-non-loopback` | `false` | Allow binding to a non-loopback IP address. |
| `--allow-dev-none` | `false` | Allow sessions to request the `dev-none` tier, which has no sandbox. |
| `--allow-code-jobs` | `false` | `[preview]` Allow sessions to submit `code` jobs (`axp.code` `0.1`). The code runs inside the server process. |
| `--min-protocol-version <VER>` | `0.2.0` | Minimum accepted protocol version (`0.2.0` or `1.0.0`). Use `1.0.0` to refuse the deprecated `0.2.0`. No value accepts `0.1.0`. |
| `--workspace-root <PATH>` | None | Restrict session workspaces to this directory (repeatable). |
| `--default-workspace <PATH>` | None | Each session that names no workspace gets a new empty directory under this path. The server removes it when the session ends. |
| `--default-sandbox-tier <TIER>` | None | Tier for sessions that name no tier. |
| `--default-capability <CAP>` | None | Grant given when `session.open` names no capabilities (repeatable). Name a tool as `tool:<name>`. The server does not start with a bare tool name. |
| `--bootstrap-token-file <PATH>` | None | File with the bootstrap token for `session.open` and MCP sessions. |
| `--allow-host <HOST>` | None | Extra HTTP `Host` header value to accept (repeatable). |
| `--mcp-provider <id>` | None | Provider id for one static MCP tool. Use with the other three `--mcp-*` flags. |
| `--mcp-tool <name>` | None | Tool name for one static MCP tool. |
| `--mcp-desc <text>` | None | Description for one static MCP tool. |
| `--mcp-bridge <program>` | None | Program that runs the tool. |
| `--mcp-config <path>` | None | JSON file that mounts one or more tools. Do not combine with the other `--mcp-*` flags. |
| `--env-config <path>` | None | JSON file configuring execution environment providers (requires `--features env-oci`, `env-vz`, or `env-hcs`). |
| `--state-dir <PATH>` | None | Keep sessions, jobs and artifacts across a restart. Must lie outside every workspace root. |
| `--reattach-window-secs <N>` | `0` | Seconds kept job and terminal keepers wait for a restarting server (max `86400`; requires `--state-dir`). |
| `--max-keepers <N>` | `256` | Maximum concurrent keeper processes when `--reattach-window-secs` is nonzero. |

### Keeping sessions across a restart

**Upgrade from `0.10.x`:** the first `1.x` server that opens a `--state-dir` converts it to a new format. The conversion goes one way. Before the upgrade, copy the whole state directory while the server is stopped. A `0.10.x` server refuses the converted directory, so a downgrade needs your copy. Sessions that use protocol `0.1.0` end at the upgrade.

Without `--state-dir`, a restart ends every session and job. With `--state-dir` and `--reattach-window-secs 0` (the default), `session.open` reports `lifecycle.durable: true`. Unfinished jobs and open terminal channels then end as `interrupted` at restart or shutdown. With `--reattach-window-secs <N>` (`N > 0`), command jobs and terminal channels keep running for up to `N` seconds without a server:

| Before the restart | After the restart |
| ------------------ | ----------------- |
| Open session | Continues with the same id and token. |
| Closed, expired or idle-timed-out session | Stays ended. Its token fails. |
| Finished job | Keeps its status and logs. |
| Running or waiting job | Reports `interrupted` when `--reattach-window-secs 0`; keeper-backed command jobs keep running when `> 0`. |
| `job.start` with a known `idempotency_key` | Returns the recorded job. A changed request under the same key fails with `idempotency_conflict`. |
| Open terminal channel | Reports `closed` (`close_reason: "interrupted"`) when `--reattach-window-secs 0`; keeper-backed terminals keep running when `> 0`. |
| Artifact | Readable by id. |

Session, job and channel ids are never issued twice. MCP sessions end at a restart. Time the server is down counts toward a session's idle timeout.

On Linux and macOS, a crash can leave the processes of a job or terminal running. The next start kills them. Each process records itself in the state directory before it runs any command, so a crash at any moment leaves no process unrecorded. On Windows, a job's processes end with the server.

A clean shutdown also marks running jobs `interrupted`. A second server on the same state directory stops with an error. So does a server whose host id differs from the one the directory was created with. On Unix, the server sets the state directory to mode `0700` and its files to `0600`.

Grants overlapping `--state-dir` fail `session.open` and `job.start` with `grant_unenforced` (`reserved_path`) on every tier, including `dev-none`.

With `--reattach-window-secs <N>` (`N > 0`), `session.open` reports `lifecycle.reattach_running: true`, and `job.status` includes `reattachable`. Each command job and terminal channel runs under its own small keeper process. The keeper stores the output while no server runs. This works on Linux, macOS and Windows, and in `oci` environments.

To end everything that still runs, stop the server and run `axp state stop --state-dir <PATH>`. It does not reach into an `oci` environment: a job there ends when the window passes.

## Sandbox tiers

Each session declares a sandbox tier. A job stops with an error when the host cannot enforce its tier. The runtime never falls back to a weaker tier.

| Tier | Enforcement | Platforms |
| ---- | ----------- | --------- |
| `kernel-lsm` | Landlock limits file access, `rlimit` caps resources, and seccomp-bpf blocks `ptrace`, `process_vm_readv`, `process_vm_writev` and io_uring calls. | Linux with Landlock. Other systems stop job start with an error. |
| `process-token` | Seatbelt (`sandbox_init`) and `rlimit` on macOS, without a memory limit; AppContainer/LPAC, Win32 Job Object, and ConPTY on Windows. | macOS and Windows. Linux stops job start with an error. |
| `dev-none` | None (Win32 Job Object process-tree teardown on Windows). | All systems. Requires `--allow-dev-none`. |
| `container` | OCI container or VM isolation via `axp-env-oci`, `axp-env-vz`, or `axp-env-hcs` (when bound to an `environment` resource). | Linux (`env-oci`), macOS (`env-vz`), Windows (`env-hcs`). A session with no bound environment opens when no grant needs an enforcer. Its `command` jobs stop with `environment_required`. |

| Grant | Enforced by | Notes |
| ----- | ----------- | ----- |
| `fs.read(<path>)` | Landlock (`kernel-lsm`), Seatbelt (macOS `process-token`), or LPAC AppContainer ACLs (Windows `process-token`) | A session reads its workspace only with an explicit `fs.read($workspace)`. No version grants it implicitly. |
| `fs.write(<path>)` | Landlock (`kernel-lsm`), Seatbelt (macOS `process-token`), or LPAC AppContainer ACLs (Windows `process-token`) | The workspace is read-only unless a write grant covers it. |
| `proc.spawn` | AXP runtime (+ Win32 Job Object on Windows) | Required for `command` jobs. The seccomp filter does not block `execve`. |
| `tool:<name>` | AXP runtime | Required for `capability` jobs. Authorizes one named capability. A bare name such as `read_file` fails with `unknown_grant` on a `1.x` session. |
| `artifact.read(<sha256>\|*)` | Transport check | Checked on `GET <base>/artifacts/{id}` and MCP `artifact://` reads. |
| `net.connect(<host>[:<port>])` | Egress proxy + OS sandbox (Linux `kernel-lsm`, macOS `process-token`, `container`) | Enforces `net.egress_scope` via a per-tree HTTP/SOCKS5 proxy and OS/container network confinement; fails closed (`grant_unenforced`) when unavailable, and always on Windows `process-token`. |
| `pty.open` | AXP runtime + OS sandbox (Linux/macOS/Windows) | Expands to terminal channel grants when `axp.terminal` `0.1` is negotiated on Linux, macOS, or Windows; stops `session.open` with `grant_unimplemented` without `axp.terminal`. |

Paths in grants can use `$workspace` and `$workspace/<relpath>`. A job can request only grants its session holds.

Call `axp_sandbox::probe_capabilities()` to see which tiers a host enforces. A sandbox limits what a job can reach. It does not stop prompt injection.

## MCP

AXP connects to MCP in three ways:

- **Static mounts:** `axp serve` mounts tool descriptors and runs your bridge program for each call.
- **Live stdio client:** `McpStdioClientProvider` in `axp-core` connects to an MCP stdio server and exposes its tools as capabilities.
- **Inbound HTTP edge:** `POST <base>/mcp` and `DELETE <base>/mcp` expose AXP tools, host state and `artifact://<id>` reads to MCP clients.

```bash
axp serve \
  --mcp-provider docs \
  --mcp-tool search \
  --mcp-desc "Search documentation with an external MCP bridge" \
  --mcp-bridge axp-mcp-bridge
```

To mount several tools from one provider, pass a JSON file with `--mcp-config mcp.json`. The file format and the bridge call arguments are in [docs/MCP-MOUNTS.md](docs/MCP-MOUNTS.md).

## Rust client

`axp-client` exposes `Client` for JSON-RPC calls, SSE streams and artifact transfers:

| Area | Functions |
| ---- | --------- |
| Connection | `Client::new`, `Client::new_unix` (`unix://` URLs), `Client::connect_local`, `discover`, and the free function `discover_local` |
| Sessions | `open_session`, `open_session_with_token`, `open_session_with_options`, `delegate_session`, `close_session`, `session_audit` |
| Discovery and state | `index`, `describe`, `describe_batch`, `list_state`, `read_state`, `read_state_batch`, `subscribe_state` |
| Jobs | `start_job`, `start_job_wait`, `run_tool_sync`, `job_status`, `cancel_job`, `respond_job`, `attach_ticket`, `attach_job`, `attach_job_stream`, `attach_job_events_stream` |
| Channels (feature `preview`) | `channel_open`, `channel_status`, `channel_list`, `channel_close`, `channel_attach_ticket`, `channel_attach` (`ChannelConnection` over TCP and Unix sockets), `lease_acquire`, `lease_renew`, `lease_release` |
| Artifacts | `put_artifact`, `get_artifact`, `get_artifact_range`, `download_artifact_to_writer` (checks SHA-256 while streaming) |

`axp-client` speaks plain HTTP by default. For `https://` URLs, enable the `tls` feature. `Client::builder` sets timeouts, `TCP_NODELAY` and the `User-Agent`.

## Not available yet

- Non-terminal interactive channel profiles are not specified yet (interactive terminal channels ship under `axp.channel` `0.1` + `axp.terminal` `0.1` on Linux, macOS, and Windows).
- Client libraries in languages other than Rust.

## Versions

| Version | Meaning |
| ------- | ------- |
| `axp-proto`, `axp-client`, `axp-cli` `1.0.0` | Wire types, client SDK, and CLI binary (Cargo SemVer). |
| Runtime crates `0.x` | Server and provider crates (`axp-core`, `axp-transport`, etc.). |
| Protocol `1.0.0` | The wire contract a client sends as `protocol_version` in `session.open`. `0.2.0` is deprecated. `0.1.0` is refused, and so is a `session.open` that omits `protocol_version`. Send `1.0.0`. |
| Stable profile `1.0` | Stable profile contract (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`), matching the session's `major.minor`. |
| Preview profile `0.x` | Exact-versioned preview profiles (`axp.code`, `axp.channel`, `axp.terminal`, `axp.lease`, `axp.environment`). |

## Security

Report a vulnerability privately. See [SECURITY.md](SECURITY.md), which also lists the supported versions.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Protocol changes go through an RFC in [rfcs/](rfcs/README.md).

Questions and design discussion happen on [Discord](https://discord.gg/jBhFk9kHPg).

## License

Apache-2.0. See [LICENSE](LICENSE).
