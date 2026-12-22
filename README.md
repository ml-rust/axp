# axp

AXP (Agent Execution Protocol) is an open protocol for agents to discover and run work in applications, computers and services, under explicit permissions.

<p align="center">
  <img src="docs/assets/axp-overview.svg" alt="Products such as remote desktops, agent harnesses and CAD tools sit on top of AXP. Providers and protocol profiles connect AXP to local processes, virtual machines, native applications, containers, remote hosts and external APIs." width="560">
</p>

AXP is a protocol layer. It is not an agent harness, a remote desktop product or a VM manager. Those products build on AXP. An execution environment joins AXP through a provider. A new kind of interaction joins through an independently versioned protocol profile. The core protocol stays the same.

There are two ways to use AXP:

- **Native AXP (recommended):** connect directly via the AXP HTTP/JSON-RPC API or SDK — or, if the agent has a shell, use the **`axp` CLI**. You get a compact tool index with on-demand schema loading, explicit session grants, OS sandboxing, streaming jobs, interactive approvals, durable sessions, and audit.
- **AXP MCP server (`/mcp`):** for environments without a shell or a native AXP client (such as hosted chat apps that only connect to tools over MCP). It keeps AXP's execution, sandboxing, grants, and audit, while trading away on-demand schema loading and streaming because MCP pulls every tool schema upfront on `tools/list` and buffers `tools/call`. If your agent has a shell, prefer the `axp` CLI.

## Public beta

AXP `1.0` is in public beta. The protocol, its [JSON Schemas](schemas/v1.0/) and the Rust server and client are complete and ready to try. Use the beta to build and test. A defect that a tester finds can still change the protocol before `1.0.0`.

You can help in three ways:

- **Build on it.** [Install](#install) the beta and connect an agent or an application.
- **Move an existing project.** [docs/UPGRADING.md](docs/UPGRADING.md) lists what changes from `0.x`.
- **Write your own server or client**, in any language. `axp-conformance` checks it against the specification. See [docs/CONFORMANCE.md](docs/CONFORMANCE.md).

Tell us what breaks, what is unclear and what is missing: [open a beta report](https://github.com/ml-rust/axp/issues/new?template=beta-report.yml). Report a vulnerability [privately](SECURITY.md).

`1.0.0` follows when the conditions in [RFC 0010](rfcs/0010-v1-scope-and-compatibility.md#13-conditions-for-100) are met. Two of them need people outside this repository: a security review, and an application that runs on a pre-release.

## Built with AXP

| Application | What it does | How it uses AXP |
| ----------- | ------------ | --------------- |
| [Calibr](https://github.com/ml-rust/calibr) | 3D CAD, simulation, drawings and CNC | Embeds the runtime. Its design functions are AXP capabilities. |
| [AEC Studio](https://github.com/ml-rust/aec-studio) | Building design (BIM) on the desktop | Embeds the runtime through its engine, [aecr](https://github.com/ml-rust/aecr). |
| [Gliderun](https://github.com/ml-rust/gliderun) | Desktop agent for voice and text | Sees and controls the desktop through [axp-cu](https://github.com/ml-rust/axp-cu), a computer-use engine on AXP. |

These applications use AXP `0.x` releases today.

## Stable and preview

| Part | Profiles | Promise |
| ---- | -------- | ------- |
| Stable `1.0` | `axp.core`, `axp.execution`, `axp.state`, `axp.artifact` | From `1.0.0` on, no `1.x` release breaks them. Only a security fix can. |
| Preview `0.1` | `axp.code`, `axp.channel`, `axp.terminal`, `axp.lease`, `axp.environment` | Can change in any minor release. A session gets one only when it names it in `profiles`. |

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

Every grant in a `session.open` response names who enforces it: the operating system, the AXP runtime, or a transport check. A host never reports an unenforced grant as enforced. It stops `session.open` with an error. Only the `dev-none` tier, which the operator must allow, opens a session without enforcement, and it reports `none`.

The methods, parameters and error codes are in [docs/RUNTIME-API.md](docs/RUNTIME-API.md). Production setup is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). What each guarantee covers, and its gaps, is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). The design and its boundaries are in [docs/AXP-ARCHITECTURE.md](docs/AXP-ARCHITECTURE.md).

## Execution environments

| Environment | How AXP reaches it |
| ----------- | ------------------ |
| Local processes | `command` jobs run under the OS sandbox: Landlock and seccomp on Linux, Seatbelt on macOS, AppContainer/LPAC, Job Object, and ConPTY on Windows (`process-token`). |
| Native applications | The application embeds the runtime (`AxpRuntime`), registers its functions as capabilities (`InProcessProvider`), and publishes live state (`StateProvider`). |
| External APIs | `axp serve` mounts static tool descriptors backed by a bridge program you supply (`--mcp-*` / `--mcp-config`); Rust embedders can also connect to a stdio MCP server via `McpStdioClientProvider` in `axp-core`. See [Using AXP with MCP clients](#using-axp-with-mcp-clients). |
| WebAssembly code | `code` jobs run WebAssembly components through `wasmtime`, inside the server process. The server offers them only when started with `--allow-code-jobs`. |
| Remote hosts | `axp serve --addr` listens on TCP with a bootstrap token. The server speaks plain HTTP, so put a TLS proxy in front of it. `axp-client` connects over HTTPS. |
| Containers | `axp.environment` `0.1` manages OCI containers through `axp-env-oci` (rootless Podman) and `axp-env-agent` (Linux PID-1 guest agent). |
| Virtual machines | `axp.environment` `0.1` manages lightweight Linux VMs via `vz` (macOS Virtualization.framework) and `hcs` (Windows HCS), advertising `env.kernel_isolation` and managed via `axp env image add` / `axp env kit add`. |

## Install

Rust 1.88 or later is required.

```bash
cargo install axp-cli --version 1.0.0-beta.6
```

This installs the `axp` binary: the server (`axp serve`) and a command-line client. Cargo never picks a pre-release by itself, so name the version.

The [releases page](https://github.com/ml-rust/axp/releases) has ready-made programs for Linux (x86_64), macOS (Apple silicon) and Windows (x86_64). The beta is marked as a pre-release there. The Linux binary runs on Ubuntu 22.04 and Debian 12 or later. Releases after `0.10.1` also have the checksum file `SHA256SUMS-axp` and a signed build record for each program. Check a download before you run it:

```bash
sha256sum --check --ignore-missing SHA256SUMS-axp     # macOS: shasum -a 256
gh attestation verify axp-linux-x86_64 -R ml-rust/axp # needs a recent GitHub CLI
```

To embed AXP or call it from Rust, add the crates you need:

```bash
cargo add axp-core@0.11.0-beta.6 axp-transport@0.11.0-beta.6   # runtime and HTTP server
cargo add axp-client@1.0.0-beta.6                              # client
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

Useful options:

| Flag | Purpose |
| ---- | ------- |
| `--min-protocol-version 1.0.0` | Refuse clients that still use the deprecated protocol `0.2.0`. |
| `--state-dir <PATH>` | Keep sessions, jobs and artifacts across a restart. |
| `--reattach-window-secs <N>` | Keep running jobs and terminals alive while the server restarts. |
| `--mcp-config <PATH>` | Mount MCP tools from a JSON file. |

[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) lists every option and covers TLS, `systemd`, restarts, upgrades and hardening.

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
| `tool:<name>` | AXP runtime | Required for `capability` jobs. Authorizes one named capability. A bare name such as `read_file` fails with `unknown_grant` on a `1.x` session. Takes one exact capability name; `*` wildcards are not supported. |
| `artifact.read(<sha256>\|*)` | Transport check | Checked on `GET <base>/artifacts/{id}` and MCP `artifact://` reads. |
| `net.connect(<host>[:<port>])` | Egress proxy + OS sandbox (Linux `kernel-lsm`, macOS `process-token`, `container`) | Enforces `net.egress_scope` via a per-tree HTTP/SOCKS5 proxy and OS/container network confinement; fails closed (`grant_unenforced`) when unavailable, and always on Windows `process-token`. |
| `pty.open` | AXP runtime + OS sandbox (Linux/macOS/Windows) | Expands to terminal channel grants when `axp.terminal` `0.1` is negotiated on Linux, macOS, or Windows; stops `session.open` with `grant_unimplemented` without `axp.terminal`. |

Paths in grants can use `$workspace` and `$workspace/<relpath>`. A job can request only grants its session holds.

Call `axp_sandbox::probe_capabilities()` to see which tiers a host enforces. A sandbox limits what a job can reach. It does not stop prompt injection.

## Using AXP with MCP clients

Native AXP (or the `axp` CLI when the agent has a shell) is the recommended path. For agents without a shell or native AXP client, `axp serve` also exposes an **AXP MCP server** at `POST <base>/mcp` and `DELETE <base>/mcp` for tools, host state, and `artifact://<id>` reads.

Know the tradeoffs of the `/mcp` compatibility bridge:
- `tools/list` returns every authorized tool's full JSON schema upfront (losing AXP's on-demand `axp.index` / `axp.describe` context savings).
- `tools/call` buffers output until completion rather than streaming live frames.
- Jobs that enter `AwaitingApproval` are cancelled and returned as `is_error: true` because MCP has no interactive approval round-trip.
- Auto-opened `Mcp-Session-Id` sessions are non-durable and negotiate stable profiles only.

To mount external tools inside `axp serve`, pass a static descriptor backed by a bridge program you supply (`--mcp-*` or `--mcp-config`; see below). Rust embedders can also connect to a stdio MCP server via `McpStdioClientProvider` in `axp-core` (library-only; not wired in `axp serve`).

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

`axp-client` speaks plain HTTP by default. For `https://` URLs, enable the `tls` feature. The client follows no redirects, so give it the final address. `Client::builder` sets timeouts, `TCP_NODELAY` and the `User-Agent`.

## Not available yet

- Client libraries in languages other than Rust.
- A memory limit for jobs on macOS.
- Network access for jobs under `process-token` on Windows. `net.connect` stops `session.open` with an error there.
- Interactive channels other than terminals.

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
