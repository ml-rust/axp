# AXP: Agent Execution Protocol

## Technical Architecture (v1.0)

> **What AXP is:** an open protocol for agents to discover and run work in applications, computers and services, under explicit permissions. AXP defines sessions, capabilities, execution, state, artifacts, authorization, delegation and transport. Providers connect it to execution environments. Protocol profiles add specialized interaction without changing the core.
>
> **Two ways to use AXP.** Use **native AXP (recommended)** — directly over HTTP/JSON-RPC or via the `axp` CLI when the agent has a shell — for compact on-demand schema loading, explicit session grants, OS sandboxing, streaming jobs, interactive approvals, durable sessions, and audit. For agents without a shell or native AXP client, AXP also serves an **MCP server (`/mcp`)** that keeps AXP's execution, sandboxing, and audit while trading away on-demand schema loading and streaming (see §8).

This document describes the protocol's boundaries, object model, layers and security design. The accepted RFCs and `schemas/v1.0/` decide when this document differs from them.

### Versioning

| Version | Meaning |
| ------- | ------- |
| **AXP `1.0.0` (`axp-proto`, `axp-client`, `axp-cli`)** | Version of the wire types, client SDK, and CLI binary |
| **Runtime crates `0.x` (`axp-core`, `axp-transport`, …)** | Version of the Rust server/embedding crates |
| **AXP protocol `1.0.0`** | Negotiated wire contract (`protocol_version` in `session.open`). `0.2.0` is deprecated. `0.1.0` is refused, and so is a `session.open` that omits `protocol_version`. |
| **Stable profile `1.0`** | Matches the session's `major.minor` protocol version (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`) |
| **Preview profile `0.x`** | Exact per-profile version (`axp.code`, `axp.channel`, `axp.terminal`, `axp.lease`, `axp.environment`) |

---

## 1. Charter and design principles

### 1.1 Mission

AXP is an open, implementation-independent protocol for secure, context-efficient, stateful interaction and execution across applications, computers, services and execution environments.

AXP is infrastructure, not an end-user product. Products build on AXP without changing it.

<p align="center">
  <img src="assets/axp-overview.svg" alt="Products such as remote desktops, agent harnesses and CAD tools sit on top of AXP. Providers and protocol profiles connect AXP to local processes, virtual machines, native applications, containers, remote hosts and external APIs." width="520">
</p>

### 1.2 Scope

AXP defines the contracts for:

- **Discovery:** hosts, resources and capabilities.
- **Negotiation:** protocol versions, profiles and transports.
- **Authorization:** authentication, grants and delegated access.
- **Lifecycle:** sessions and the resources they bind.
- **Execution:** jobs, approvals and cancellation.
- **Observation:** host state and event subscriptions.
- **Interaction:** two-way communication channels.
- **Data:** artifacts and binary data exchange.
- **Recovery:** reconnect, replay and interoperability.

### 1.3 Boundary

Each responsibility belongs to exactly one layer. A profile is optional and versioned on its own. A host implements only the profiles it needs.

| Core protocol | Profile | Downstream product |
| ------------- | ------- | ------------------ |
| Capability discovery | Terminal interaction | VM provisioning |
| Protocol negotiation | Desktop interaction | Desktop streaming implementation |
| Sessions and delegation | Browser interaction | Video encoding |
| Execution lifecycle | Environment management | Agent planning and memory |
| Authorization contracts | Filesystem operations | Cloud hosting |
| State observation | | Billing and subscriptions |
| Event subscriptions | | End-user GUI |
| Artifact references | | |
| Transport abstraction | | |

A CAD application can implement core, execution, state and artifacts. A remote desktop product can implement core, desktop, terminal and environment profiles. Neither implements the other's profiles.

<p align="center">
  <img src="assets/axp-product-boundary.svg" alt="Example: human clients, AI agents and external SDKs reach a remote desktop product through AXP. AXP defines the protocol and its profiles. The product implements screen capture, video encoding, input injection, VM management, OS integration, network relay, storage, user management and the GUI." width="480">
</p>

In this example, AXP defines how a client discovers a desktop, requests access, negotiates a stream, obtains control and loses it on revocation. The product implements capture, encoding, rendering, networking, OS integration and the user experience. Any AXP client can then drive any compatible desktop product.

The four `1.0` stable profiles are `axp.core`, `axp.execution`, `axp.state`, and `axp.artifact` (specified in `schemas/v1.0/` and verified by `axp-conformance`). The `0.x` preview profiles are `axp.code` (`0.1`), `axp.channel` (`0.1`), `axp.terminal` (`0.1`), `axp.lease` (`0.1`), and `axp.environment` (`0.1`). The desktop, browser, and filesystem profiles are not specified yet.

### 1.4 Design principles

| Principle | Requirement |
| --------- | ----------- |
| Protocol-first | The specification is authoritative, not the Rust implementation. |
| Implementation-independent | Any language can implement AXP. |
| Host-independent | A host can be an application, computer, container, VM, device or service. |
| Agent-independent | AXP depends on no particular LLM, agent framework or harness. |
| Transport-extensible | Protocol semantics do not depend on HTTP or SSE alone. |
| Capability-driven | Clients discover what a host supports instead of assuming it. |
| Composable | Several hosts and providers can cooperate. |
| Context-efficient | Progressive discovery, selective state reads and compact results stay fundamental. |
| Secure by design | Explicit permissions, least privilege, delegation and revocation. |
| Minimal core | Specialized functions never enlarge the base protocol. |
| Extensible | A new application domain never requires a core redesign. |
| Interoperable | Adapters connect existing protocols and infrastructure, such as MCP. |

The execution model rests on five more rules:

1. **Session-first:** every agent gets an isolated, stateful, resumable session.
2. **Resource-first:** each session binds explicit typed resources (such as an optional `workspace`), never ambient host state.
3. **Stream-first:** execution runs as a structured async job with streaming logs instead of atomic call and return.
4. **Capability-first:** the agent holds explicit, least-privilege, attenuable grants instead of blanket access.
5. **Sandbox-first:** a trusted supervisor enforces the isolation boundary before the session runs anything.

### 1.5 Constraints

Keywords follow RFC 2119.

1. AXP MUST stay independent of specific applications, operating systems, programming languages, LLM providers and agent harnesses.
2. AXP MUST NOT require a particular virtualization technology, desktop environment, browser engine or cloud provider.
3. Specialized functions SHOULD live in optional, independently versioned profiles and external providers.
4. Protocol semantics MUST stay independent of the transport wherever practical.
5. High-throughput and real-time data SHOULD use a negotiated data-plane transport instead of JSON-RPC.
6. Hosts MUST advertise their capabilities, profiles, limits and security guarantees.
7. A requested security guarantee that the host cannot enforce MUST fail closed.
8. Progressive discovery and context efficiency MUST stay foundational design goals.
9. The specification MUST be implementable without the reference Rust runtime.
10. A new downstream product MUST NOT require product-specific core changes when existing primitives or profiles cover its needs.

### 1.6 Control plane and data plane

The control plane governs access and interaction. The data plane carries high-volume or real-time payloads. AXP governs both, but it does not implement media transports. For example, AXP can negotiate a WebRTC stream for a desktop session and leave the video transport to WebRTC.

<p align="center">
  <img src="assets/axp-control-data-plane.svg" alt="An AXP client talks to a host over two planes. The control plane carries authentication, capabilities, session management, channel negotiation, grants and revocation. The data plane carries video and audio, terminal I/O, binary transfers, telemetry and interactive input." width="440">
</p>

Today, the control plane runs over HTTP JSON-RPC, job logs and state events stream over SSE, and interactive channels (`axp.channel` `0.1` / `axp.terminal` `0.1` / `axp.lease` `0.1`) use WebSocket upgrades on `GET <base>/channel/attach` for the data plane.

### 1.7 Non-goals

AXP is not:

- an agent harness.
- a remote desktop application.
- a virtualization platform or cloud hosting service.
- a browser engine or model inference engine.
- an end-user application.

AXP ships reference implementations, SDKs, adapters and optional runtimes. They never define the protocol's boundaries. A conforming AXP server needs no LLM, no `wasmtime`, no desktop environment and no agent harness. `axp-studio` is a reference runtime for desktop hosts, not a required component.

### 1.8 Decision rule

Before adding a function, classify it:

| Class | Where it goes |
| ----- | ------------- |
| Universal protocol primitive | Core protocol |
| Specialized interaction contract | Profile |
| Connection to an environment | Provider |
| Product behaviour | Downstream product |

Only universal primitives enter the core. Keep the core minimal, the contracts explicit, the extensions composable and the implementations replaceable.

---

## 2. The object model

```text
Client (agent host)
   │  opens
   ▼
Session ── bound to ──► Resources        (Vec<ResourceRef>, e.g. workspace)
   │                ├─► SandboxTier      (declared, enforced before first job)
   │                ├─► Profiles         (negotiated profiles & guarantees)
   │                ├─► Grants           (GrantReport: enforced_by + guarantees)
   │                └─► Lifecycle        (SessionLifecycle: durable, idle_timeout_ms, reattach_running)
   │
   ├── Discovery ──► CapabilityIndex (name + 1-line desc)  →  describe(name) on demand
   ├── Execution ──► Job (async, streaming logs, durable, reattachable)
   └── Providers ──► Native | CodeMode | MCP-Bridge | InProcess
```

| Primitive | Definition |
| --------- | ---------- |
| **Session** | Stateful execution context identified by `session_id`. Carries bound resources (including an optional `workspace`), sandbox tier, negotiated profiles, capability set, and audit stream. |
| **Resources** | Typed `Vec<ResourceRef>` bindings (e.g. `workspace` root). Paths use `$workspace` / `$workspace/<relpath>`; default-deny outside granted paths. A session reads its workspace root only with an explicit `fs.read($workspace)` grant. |
| **Capability** | Unforgeable, attenuable grant: `fs.read(path)`, `fs.write(path)`, `net.connect(<host>[:<port>])`, `proc.spawn`, `pty.open`, `tool:<name>`, or `artifact.read(<sha256>|*)`. `pty.open` is implemented on Linux, macOS and Windows when `axp.terminal` `0.1` is negotiated (expanding to `channel.open(terminal)`, `channel.control(terminal)`, and `channel.observe(terminal)` with `terminal.group_teardown`, and failing closed with `grant_unimplemented` without `axp.terminal`). `net.connect` enforces `net.egress_scope` on `kernel-lsm` and `process-token` via a per-tree egress proxy and OS confinement, failing closed (`grant_unenforced`) when unavailable. A holder can derive a weaker child grant, never a stronger one. |
| **SandboxTier** | Enforcement guarantee: `kernel-lsm`, `container`, `process-token`, or `dev-none`. Declared per session and never self-downgraded. |
| **Provider** | Backend supplying capabilities: Native, CodeMode, static bridge mounts (`McpToolProvider`), Rust-library-only `McpStdioClientProvider`, or `InProcessProvider`. |
| **Job** | Structured async execution (`command`, `code`, or `capability`) with an ordered, resumable log stream. |
| **CapabilityIndex** | Discovery surface listing `name: one-line description`. Full schemas load only on demand. |

---

## 3. Layered protocol stack

| Layer | Responsibility | Approach |
| ----- | -------------- | -------- |
| **L0 Transport** | Move framed messages | `0600` Unix domain socket default on Unix (opt-in TCP requires bootstrap token + `--workspace-root`), Streamable-HTTP (`POST`/`GET`/`HEAD <base>` under configurable `--base-path`, resumable SSE `POST`/`GET <base>/job/attach` and `POST`/`GET <base>/state/subscribe` with `Last-Event-ID` and `job.attach_ticket`, WebSocket `GET <base>/channel/attach` for `axp.channel` `0.1` / `axp.terminal` `0.1`, `POST`/`DELETE`/`GET <base>/mcp`, `<base>/artifacts`), plus local run-dir discovery (`LocalEndpointGuard`). Optional `rkyv` zero-copy types on `axp-proto`. |
| **L1 Control** | Handshake, auth, capability negotiation, sandbox tier | Stateful sessions with `cap_token`, bootstrap bearer auth, `1.0.0` profile/guarantee negotiation (strict unknown-field and `tool:<name>` grant checks), deprecated `0.2.0` compat (`--min-protocol-version`), and `session.delegate` attenuation. |
| **L2 Discovery** | Lazy capability discovery | Compact `axp.index` catalog plus on-demand `axp.describe` and `axp.describe_batch`. Registration runs a description-quality check. |
| **L3 Execution** | Run jobs, stream logs, reattach | Structured async jobs with durable replay buffer, `wait_ms` inline results, and `job.respond` approvals. |
| **L4 Providers** | Supply capabilities | Native, CodeMode, `McpToolProvider` (static bridge mounts), `McpStdioClientProvider` (Rust library only, not wired in `axp serve`), and `InProcessProvider` behind one `Provider` trait. |
| **L5 Security** | Enforce the boundary | Capability tokens, OS sandbox, process-group cleanup, HTTP host/origin checks, and session audit log. |

**A note on token efficiency.** The model never sees L0 framing bytes. The parser discards them before tokenization. Wire format affects latency and bandwidth rather than model context. Context efficiency lives at L2, which controls what enters the model's context window.

---

## 4. Wire formats: two independent concerns

1. **Model-facing representation (L2)** (what the model reads):
   - **Discovery index:** `name: one-line description`. Compact and sufficient to select a capability (§6).
   - **On-demand detail:** TypeScript-style signatures, JSON Schema 2020-12 input schemas, optional `output_schema`, and safety annotations.
   - The model emits JSON or code.
2. **Network representation (L0)** (what crosses the socket):
   - **JSON-RPC 2.0** over HTTP baseline with SSE log and structured event streams.
   - Optional `sonic` feature on `axp-transport` enables `sonic-rs` JSON handling.
   - Optional `rkyv` feature on `axp-proto` adds zero-copy serialization derives on fixed-schema wire types.

---

## 5. Execution model: structured async jobs

Execution uses a structured async **job** with a streaming log. This matches how agents reason over discrete, finite results. Live interactive sessions, such as a terminal, use `axp.channel` `0.1`, `axp.terminal` `0.1`, and `axp.lease` `0.1` (control leases, takeover, return stack, and `state://channel/<id>/lease`) over `GET <base>/channel/attach` (§1.6).

```text
job.start { kind, ..., capabilities[], cwd }  → { job_id }
   ↳ POST /job/attach (or GET ?ticket=...)    → ordered, resumable SSE stream (tickets via job.attach_ticket)
job.respond { job_id, approval_id, decision } → approve or reject paused step
job.cancel { job_id }                         → signal running job
job.status { job_id }                         → pending | running | awaiting_approval | exited | killed | failed (with optional `detail: Option<ErrorDetail>`) | interrupted
```

**Reliability (transport-independent):**

- Command lifetime is decoupled from connection lifetime.
- **Reattach-by-job-id** replays from a bounded offset buffer via `from_offset` or `Last-Event-ID`, returning `409 Conflict` / `-32005` `replay_gap` (`earliest_seq`, `latest_seq`) when the requested offset falls outside the retained buffer. JSON-RPC errors carry structured `error.data: ErrorDetail`.
- **Idempotent** job start via `idempotency_key`, plus explicit cancel and approval responses.
- The log channel is ordered and resumable.
- **Durable host** (`axp serve --state-dir`, `lifecycle.durable: true`): sessions, token digests, job records and logs, idempotency keys, channel records and artifacts survive a restart in a `redb` database and per-job files. Without `--reattach-window-secs > 0`, an unfinished job reports `interrupted` at restart and never runs again, and on Unix the next start kills process groups left by a crash.
- **Reattach-running host** (`axp serve --state-dir <PATH> --reattach-window-secs <N>`, `lifecycle.reattach_running: true`): reattachable command jobs and terminal channels run under per-tree keeper processes that survive server restarts within the window, writing logs and HMAC-signed exit records so a restarted server reattaches live trees or adopts completed outcomes. In an `oci` environment the agent starts the tree and reports its exit, and the keeper takes over its output streams. Code-mode jobs, in-process jobs, VM environment trees, and trees started past `--max-keepers` are not keeper-backed (`reattachable: false`) and end as `interrupted` at restart. Grants overlapping `--state-dir` fail with `grant_unenforced` (`reserved_path`) on every tier, including `dev-none`.

**Code mode** (`kind: "code"`, preview profile `axp.code` `0.1`): the agent submits a WebAssembly component (`wasm-component`). The runtime executes it inside `wasmtime` using the WASM Component Model when `codemode` is compiled in and the operator passes `--allow-code-jobs` (off by default). The component runs inside the server process, not in the sandbox of the session, so enable the switch only for clients that you trust with the server's user account. Components call session capabilities without an inference round-trip per step. Otherwise `job.start` returns `-32003` (`NOT_IMPLEMENTED`).

**PTY** (`pty.open`): implemented on Linux, macOS, and Windows (ConPTY) when `axp.terminal` `0.1` is negotiated, expanding to `channel.open(terminal)`, `channel.control(terminal)`, and `channel.observe(terminal)` with `terminal.group_teardown`. Windows also reports `proc.tree_teardown`. Fails closed with `grant_unimplemented` without `axp.terminal`.


---

## 6. Discovery: index for breadth, schema on demand

The model receives a **compact index of every capability** (`name: description`) to track available tools. The **full typed schema loads only for the selected capability** to fill in arguments.

```text
axp.index            → {entries: [{name, desc}, …], next_cursor?}
axp.describe(name)   → {signature, schema, output_schema?, annotations?}
axp.describe_batch   → {capabilities: {name: detail, …}}
```

- **Filtering and pagination:** `axp.index` filters by `namespace`, `query`, `limit`, and `cursor`.
- **Description quality check:** capability registration rejects missing, too-short, too-long, multiline, or name-echoing descriptions.

---

## 7. Security model: zero-trust local execution

### 7.1 Object-capability core

- Capabilities use unforgeable session tokens (`cap_token`) paired with explicit grant sets. Possession of the token and session grant authorizes execution.
- **Attenuation:** `session.delegate` mints a strictly weaker child session with narrower grants, optional shorter TTL, and `allow_in_process_providers` control.

### 7.2 Kernel sandbox (portable contract, per-OS backends)

The agent requests capabilities **abstractly**. A trusted supervisor compiles them to OS-native policy. The agent **never writes OS-specific policy**. This provides a cross-platform contract and blocks config-based escapes.

| OS / Arch | Enforcement backend | Tier |
| --------- | ------------------- | ---- |
| Linux (x86_64/arm64) | **Landlock** + **seccomp-bpf** + **setrlimit** | `kernel-lsm` |
| macOS (x86_64/arm64) | **Seatbelt** / `sandbox_init` (SBPL) + **setrlimit** | `process-token` |
| Windows (x86_64/arm64) | **AppContainer** (LPAC when available) + **Job Object** | `process-token` |
| Linux | Rootless Podman OCI containers (`axp-env-oci`) | `container` |
| macOS, Windows | Linux VMs through Virtualization.framework (`vz`) or HCS (`hcs`) | `container` |

- **The tier is declared per session.** A client can refuse to run sensitive work under a weaker tier. A session's tier **cannot be downgraded** by agent-local config.
- Sandbox guarantees differ by platform. AXP states the tier honestly and fails closed when an OS cannot enforce it.

### 7.3 Network egress

Operating systems provide no kernel primitive for domain allowlisting. On Linux `kernel-lsm` and macOS `process-token`, AXP enforces `net.connect(<host>[:<port>])` (`net.egress_scope` guarantee) by combining a per-tree HTTP/SOCKS5 egress proxy in the supervisor with OS network confinement:

- **Linux (`kernel-lsm`):** applies Landlock ABI 9 Unix socket resolution restrictions (falling back to blocking `socket(AF_UNIX)` via seccomp on older kernels for all trees, whether or not `net.connect` is granted) plus seccomp socket-family allowlisting; isolates each proxied process tree in a user and network namespace with no external routes, drops all capabilities after namespace setup, and hides `/etc/resolv.conf` and `/etc/hosts`.
- **macOS (`process-token`):** restricts Seatbelt profiles to loopback-only networking and a minimal non-networking `mach-lookup` allowlist.
- **Windows (`process-token`):** no egress backend. `net.connect` fails closed with `grant_unenforced` and `details.cause` `egress_backend_unavailable`.

When egress enforcement cannot be initialized or is unavailable on the host, AXP fails closed with `grant_unenforced`.

### 7.4 Sandbox policy outside the agent's reach

- Sandbox **policy is control-plane** and lives outside the workspace. The agent process cannot alter or disable its own sandbox.
- Workspace files are read-only unless covered by an explicit `fs.write` grant.
- Policy compiles in the supervisor before spawning each child process.

### 7.5 Honest limits

In-OS sandboxes share the host kernel. Sandboxing limits **blast radius**. It does not stop prompt injection. Hardened deployments pair sandboxing with control/data-plane separation and human approval (`job.respond`) for sensitive actions. AXP records session lifecycle, job lifecycle, approval events, and network egress denials/summaries in `session.audit`. File mutations are not audited.

---

## 8. Using AXP natively vs via the AXP MCP server (`/mcp`)

There are two ways to connect an agent to AXP:

1. **Fully native AXP (recommended):** the agent speaks AXP directly (`POST <base>`, SSE job/state streams, WebSocket channels), or invokes the **`axp` CLI** when it has a shell. This unlocks compact `axp.index` + on-demand `axp.describe`, explicit session grants, OS sandboxing, streaming jobs, interactive `job.respond` approvals, durable sessions, and `session.audit`.
2. **AXP MCP server (`POST <base>/mcp` / `DELETE <base>/mcp`):** for agents without a shell or native AXP client (such as hosted chat apps that only connect to tools over MCP). It serves `initialize`, `notifications/*`, `tools/list`, `tools/call`, `resources/list`, and `resources/read` (including `artifact://<id>`), supporting explicit `x-axp-session-id` + `cap_token` mode and CSPRNG `Mcp-Session-Id` auto-sessions; `GET <base>/mcp` serves a browser HTML explainer while keeping `405` (`Allow: POST, DELETE`) for MCP/SSE clients. Because MCP's wire model differs from native AXP, `/mcp` returns every authorized tool's full schema upfront on `tools/list`, buffers `tools/call` output until completion, cancels jobs that hit `AwaitingApproval` (`is_error: true`), and opens non-durable stable-profile-only auto-sessions. If the agent has a shell, prefer the `axp` CLI.

**Mounting external tools.** Inside `axp serve`, static tool descriptors backed by a user-supplied bridge program can be mounted via `--mcp-provider`/`--mcp-tool`/`--mcp-desc`/`--mcp-bridge` or `--mcp-config <path>`. Rust embedders using `axp-core` directly can also attach `McpStdioClientProvider` to spawn an outbound stdio MCP server (library-only; not wired in `axp serve`).

---

## 9. Implementation

- **Core: Rust workspace.** Ships `axp-proto`, `axp-client`, and `axp-cli` at `1.0.0`, plus runtime crates (`axp-sandbox`, `axp-codemode`, `axp-core`, `axp-env-agent`, `axp-env-oci`, `axp-env-vm`, `axp-env-vz`, `axp-env-hcs`, `axp-transport`, `axp-studio`) at `0.x`, `schemas/v1.0/`, and the `axp-conformance` suite. Runs on Linux, macOS, and Windows.
- **Execution environments:** `axp-core` defines the environment provider traits and `axp.environment` `0.1` lifecycle. `axp-env-oci` implements the rootless Podman reference provider (`oci`), and `axp-env-agent` provides the static Linux PID-1 guest agent with 4-stage validation (image/policy check, container/agent startup, handshake/capability check, and readiness/liveness verification). `axp-env-vz` (macOS Virtualization.framework) and `axp-env-hcs` (Windows HCS) run Linux VMs on the shared `axp-env-vm` code.
- **Optional features:** `axp-core` and `axp-transport` enable `codemode` (`wasmtime`) by default. `axp-cli` offers `env-oci`, `env-vz` and `env-hcs` for execution environments. `axp-proto` adds optional `rkyv` derives, `axp-transport` adds optional `sonic` JSON parsing, and `axp-client` adds optional `tls` (`reqwest/rustls`, enabled in `axp-cli`).
- **SDKs:** `axp-client` provides the Rust async HTTP/SSE client. TypeScript, Python, and Go SDKs are planned.

---

## 10. Minimal message sketch (illustrative, JSON-RPC + SSE baseline)

```jsonc
// 1. open a sandboxed session (1.0.0)
→ {"jsonrpc":"2.0","id":1,"method":"session.open","params":{
     "protocol_version":"1.0.0",
     "resources":[{"kind":"workspace","id":"/proj"}],
     "sandbox_tier":"kernel-lsm",
     "capabilities":["fs.read($workspace)","fs.write($workspace)","proc.spawn"],
     "required_profiles":["axp.execution"],"required_guarantees":["fs.write_scope"]}}
← {"jsonrpc":"2.0","id":1,"result":{
     "session_id":"s_91","granted_tier":"kernel-lsm","cap_token":"ct_...",
     "protocol_version":"1.0.0","host_id":"workstation-01",
     "resources":[{"host":"workstation-01","kind":"workspace","id":"/proj"}],
     "profiles":{"axp.core":{"version":"1.0"},"axp.execution":{"version":"1.0","optional":["command","capability"]},"axp.state":{"version":"1.0"},"axp.artifact":{"version":"1.0"}},
     "grants":[{"grant":"fs.read(/proj)","enforced_by":"os","guarantees":["fs.read_scope"]},{"grant":"fs.write(/proj)","enforced_by":"os","guarantees":["fs.write_scope"]},{"grant":"proc.spawn","enforced_by":"runtime","guarantees":["proc.spawn_gate"]}],
     "lifecycle":{"durable":false,"reattach_running":false}}}

// 2. lazy discovery: compact index of authorized capabilities
→ {"jsonrpc":"2.0","id":2,"method":"axp.index","params":{"session_id":"s_91","cap_token":"ct_..."}}
← {"jsonrpc":"2.0","id":2,"result":{"entries":[{"name":"git_diff","desc":"Show uncommitted working-tree changes"}]}}

// 3. detail only for the chosen tool
→ {"jsonrpc":"2.0","id":3,"method":"axp.describe","params":{"session_id":"s_91","cap_token":"ct_...","name":"git_diff"}}
← {"jsonrpc":"2.0","id":3,"result":{"signature":"git_diff(): string","schema":{ /* JSON Schema */ }}}

// 4. structured async job with streaming logs
→ {"jsonrpc":"2.0","id":4,"method":"job.start","params":{
     "session_id":"s_91","cap_token":"ct_...","kind":"command","command":"git diff"}}
← {"jsonrpc":"2.0","id":4,"result":{"job_id":"j_5"}}

// 5. attach or reattach via GET /job/attach?session_id=s_91&job_id=j_5&from_offset=0
//    (header: Authorization: Bearer ct_...; 1.x always emits structured JobEventFrame)
← id: 1
← data: {"kind":"log","job_id":"j_5","seq":1,"ts_millis":1700000000000,"stream":"stdout","data":"ZGlmZg=="}

← id: 2
← data: {"kind":"terminal","job_id":"j_5","seq":2,"ts_millis":1700000000100,"status":{"status":"exited","code":0}}
```

---

## 11. Status & contributing

Protocol `1.0.0` is specified by the accepted RFCs, `schemas/v1.0/`, and `axp-conformance`. The protocol develops in the open under an Apache-2.0 license, with changes proposed through a public RFC process. Feedback, implementations, and conformance reports are welcome. See `CONTRIBUTING.md` and `rfcs/README.md`.
