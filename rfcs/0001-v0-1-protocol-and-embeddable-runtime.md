# RFC 0001 — v0.1 Protocol and Embeddable Runtime

|                    |                     |
| ------------------ | ------------------- |
| **Status**         | Accepted            |
| **Author(s)**      | AXP Maintainers     |
| **Created**        | 2026-12-06          |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/13 |
| **Supersedes**     | —                   |

## Summary

AXP `0.1.0` locks the wire protocol and introduces an embeddable in-process Rust runtime (`AxpRuntime`). It hardens local and TCP transport auth, and replaces raw-byte log frames with a tagged `JobEventFrame` union and content-addressed artifacts. It also adds idempotency, human-in-the-loop approvals, filtered discovery, child token delegation, and read-only host state.

## Implementation status

This table reconciles the RFC with the code shipped in releases `0.2.0` and `0.3.0`. It overrides the sections below where they differ.

- **Shipped:** the code matches this RFC (as of `0.2.0`).
- **Shipped (0.3):** deferred from `0.2.0` and shipped in release `0.3.0`.
- **Amended:** the code differs, and the code is now the contract.
- **Dropped:** removed from this RFC.

| Item | `0.2.0` code | Status |
| --- | --- | --- |
| Default local transport | TCP `127.0.0.1:7300` (`axp serve --addr` default). No Unix socket listener. | Shipped (0.3): `0600` Unix socket (inside `0700` dir) is the default on Unix (`--socket <PATH>`); `--addr` opts into TCP. |
| `--stdio` transport | No such flag. | Dropped. A Unix socket and the local endpoint manifest cover local launch. Stdio cannot carry the SSE and artifact routes. |
| Bootstrap token on TCP | Optional (`ServerPolicy::bootstrap_token` defaults to `None`). | Shipped (0.3): required on every TCP listener (`--bootstrap-token-file` or `AXP_BOOTSTRAP_TOKEN`). |
| `--workspace-root` allowlist on TCP | Optional. | Shipped (0.3): required on every TCP listener alongside the bootstrap token. |
| `Host` and `Content-Type` checks | Enforced in the router. | Shipped. |
| `Origin` check | Any `Origin` header returns `403`. No allowlist. | Amended: stricter than this RFC. |
| Non-loopback bind opt-in | `--allow-non-loopback`. | Shipped. |
| `dev-none` opt-in | `axp serve` needs `--allow-dev-none`. `ServerPolicy::default()` sets `allow_dev_none: true` for embedders. | Shipped (0.3): `ServerPolicy::default()` sets `allow_dev_none: false`. |
| `cap_token` in URL query | Accepted on `GET <base>/job/attach` and `GET <base>/state/subscribe`. | Shipped (0.3): removed from both routes (rejected with `401 Unauthorized`). |
| `cap_token` in JSON params | Request types carry `cap_token`. Bearer header is also accepted. | Amended: JSON-param tokens stay. They do not leak into URLs, referrers or access logs. |
| `job.attach_ticket` | Not implemented. | Shipped (0.3): mints 30s single-use tickets for `job/attach` and `state/subscribe`. See "Attach tickets" below. |
| `POST /job/attach` | Not routed. Only `GET` exists. | Shipped (0.3): routed alongside `POST /state/subscribe` with `Authorization: Bearer <cap_token>` + JSON body. |
| `AXP-Protocol-Version` HTTP header | Not sent or checked. | Dropped. `protocol_version` in `session.open` carries the version. |
| 1-RTT SSE from `job.start` | Not implemented. `wait_ms` ships instead. | Dropped. `wait_ms` covers short jobs, `job.attach` covers streams. |
| `Last-Event-ID` resumes at `id + 1` | Implemented. | Shipped. |
| `JobEventFrame` union | Implemented behind `structured-frames`. | Shipped. |
| `ErrorDetail` in JSON-RPC `error.data` | `data` is never populated. | Shipped (0.3): populated in JSON-RPC `error.data`. |
| `JobStatusProto::Failed.detail` | `Failed { reason }` only. | Shipped (0.3): `Failed { reason, detail }` carries optional `ErrorDetail`. |
| `idempotency_key`, `dry_run`, `expected_revision` | Fields on `JobStartRequest`. | Shipped. |
| `job.respond` decision values | `approve` / `reject`. | Amended: `reject` replaces `deny`. |
| `job.signal` | Not implemented. `job.cancel` ships. | Dropped. No consumer needs `checkpoint`, `user1` or `user2`. |
| `CapabilityAnnotations.cost_class` | Not implemented. | Dropped. No consumer reads it. |
| `axp.index` filters | `namespace`, `query`, `cursor`, `limit`. No `tag`, no `total`. | Amended: the shipped fields are the contract. |
| `session.delegate` shape | Request: `capabilities`, `ttl_secs`, `allow_in_process_providers`. Response: `session_id`, `granted_tier`, `cap_token`. | Amended: the shipped shape is the contract. `read_only_artifacts`, `expires_at_millis` and `granted_capabilities` are dropped. |
| `allow_in_process_trusted` on `session.open` | No such field. Delegation can only narrow `allow_in_process_providers`. | Amended: the host sets it, and delegation narrows it. |
| `state.list`, `state.read`, `state.subscribe` | Implemented, plus `state.read_batch`. | Shipped. |
| `artifact.read` grant on artifact routes | Enforced only with `ServerPolicy::with_enforce_artifact_read_grant(true)`. Default `false`. | Shipped (0.3): enforced by default (`enforce_artifact_read_grant: true`). |
| Linux cgroup memory and PID caps | `rlimit` only. | Dropped from this RFC. No RFC owns it yet. RFC 0006 environments apply CPU, memory and PID caps inside the environment only. |
| macOS `Container` via `Virtualization.framework` | `container` tier fails job start. | Dropped from this RFC. RFC 0006 delivers the `container` tier through environments. No macOS provider exists yet. |
| Windows Job Objects and AppContainer | `process-token` fails closed on Windows. | Dropped from this RFC. No RFC owns it yet. |

### Attach tickets

`job.attach_ticket` mints a ticket for one `GET <base>/job/attach` or `GET <base>/state/subscribe` stream. A ticket:

- expires 30 seconds after minting.
- works once. A second use returns `401`.
- names one job, or one `state/subscribe` filter, in one session.
- dies when its session closes, expires or is revoked.
- never appears in server logs or traces. The router redacts the `ticket` query value.

Non-browser clients use `POST <base>/job/attach` or `POST <base>/state/subscribe` with `Authorization: Bearer <cap_token>`, and need no ticket.

## Motivation

AXP `0.0.0` establishes job execution and sandbox tiers. Embedded host applications such as CAD, simulation, or calibration suites hit four gaps today:

- **Unsafe local defaults:** Unauthenticated TCP on `127.0.0.1:7300` exposes sessions to local processes and browser CSRF. Query-string `cap_token` parameters leak secrets into URLs and logs.
- **Unstructured streams and large outputs:** `LogEventFrame.data` encodes `Vec<u8>` as a JSON integer array, inflating frame size. Streams lack standard frames for progress, typed results, binary artifacts, and approval prompts.
- **Daemon-only coupling:** Host applications must run `axp serve` over loopback HTTP to invoke capabilities. That path forces serialization overhead on large in-memory buffers.
- **Missing safety primitives:** Long-running solvers and mutating tools lack idempotency keys, revision guards, cooperative signals, typed error hints, and safety annotations.

## Guide-level explanation

Hosts embed AXP directly via `axp_core::AxpRuntime` or run `axp serve` over a `0600` Unix Domain Socket. Clients open a session, negotiate `0.1.0` features, discover tools on demand, and stream jobs in 1-RTT.

### Opening a session and negotiating features

```jsonc
// POST / (Authorization: Bearer <bootstrap_token> on TCP)
// Header: AXP-Protocol-Version: 0.1.0
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "session.open",
  "params": {
    "protocol_version": "0.1.0",
    "features": ["structured-frames", "artifacts", "approvals", "delegation", "state"],
    "workspace": "/projects/sim-case",
    "sandbox_tier": "kernel-lsm",
    "capabilities": ["tool:solve_mesh", "artifact.read(*)"]
  }
}
```

The server returns `protocol_version`, the intersected `features` list, `session_id`, `granted_tier`, and `cap_token`. HTTP callers send `Authorization: Bearer <cap_token>` on later requests instead of placing tokens in JSON params or query strings.

### Streaming structured jobs and approvals

A client sends `job.start` to `POST /` with `Accept: text/event-stream` for 1-RTT streaming. The request carries `idempotency_key` and optional `expected_revision`. The response stream emits typed `JobEventFrame` events:

```text
id: 1
data: {"job_id":"j_42","seq":1,"ts_millis":1733520000100,"kind":"progress","percent":25.0,"message":"assembling matrix","metrics":{"dof":120000}}

id: 2
data: {"job_id":"j_42","seq":2,"ts_millis":1733520001200,"kind":"awaiting_approval","approval_id":"apr_1","summary":"Overwrite mesh results","impact":"Modifies 3 files","input_schema":{"type":"object"}}
```

A human or host UI resolves `apr_1` through `job.respond`. On finish, the stream emits a `result` frame with `revision` and `undo_token`, `artifact` frames, and a `terminal` frame.

### Embedding `AxpRuntime` in-process

An application links `axp-core`, builds `AxpRuntime`, and registers async `TrustedInProcess` providers alongside `SandboxedSubprocess` providers. Handlers receive `InvocationContext` with the workspace, effective capabilities, `CancellationToken`, `byte_cap`, and `deadline`. They return zero-copy `bytes::Bytes` artifacts without socket serialization.

## Reference-level explanation

### 1. Protocol version and feature negotiation

- **Version constant:** `axp_proto::PROTOCOL_VERSION` updates from `"0.0.0"` to `"0.1.0"`.
- **Feature identifiers:** `features: Vec<String>` defines five v0.1 capabilities:
  - `structured-frames`: emits `JobEventFrame` union events on job streams.
  - `artifacts`: enables SHA-256 `Artifact` frames and `/artifacts` endpoints.
  - `approvals`: enables `AwaitingApproval` frames and `job.respond`.
  - `delegation`: enables `session.delegate` and `artifact.read(<sha256>)` grants.
  - `state`: enables `state.list`, `state.read`, and `state.subscribe`.
- **`session.open` negotiation:** `SessionOpenRequest` adds `protocol_version: String` and `features: Vec<String>`. `SessionOpenResponse` adds `protocol_version: String` and the intersected `features: Vec<String>`. Unknown feature names are ignored. Incompatible major versions return `INVALID_PARAMS`.
- **HTTP header:** Clients and servers send `AXP-Protocol-Version: 0.1.0` on HTTP requests and responses. Servers reject unsupported major versions with HTTP `400` and a JSON-RPC `INVALID_PARAMS` body.

### 2. Transport and authentication

| Transport | Flag / Default | Auth & Isolation Controls |
| --- | --- | --- |
| Unix Domain Socket | Default local transport | Socket uses `0600` mode inside a `0700` directory. Peer UID must match server UID. |
| Standard I/O | `--stdio` | Newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`. Inherits parent process trust boundary. |
| TCP / HTTP | `--addr <host:port>` | Requires CSPRNG bootstrap bearer token, `--workspace-root` allowlist, and HTTP header checks. |

- **TCP bootstrap token:** `axp serve --addr` requires a CSPRNG bearer token via token file, environment variable, or inherited file descriptor. Passing a token as a CLI argument is forbidden.
- **TCP hardening:** HTTP handlers require `Content-Type: application/json` on `POST /`. They check `Host` against the bound listener address and reject cross-origin `Origin` headers unless allowlisted.
- **Explicit unsafe opt-ins:** `--allow-dev-none` is required to grant `EnforcementTier::DevNone`. Non-loopback `--addr` bindings require an explicit opt-in flag alongside TLS or a terminating proxy.
- **Bearer session auth:** HTTP clients pass `Authorization: Bearer <cap_token>` on `POST /` and `POST /job/attach`. HTTP handlers reject `cap_token` in JSON bodies or URL queries. Token types redact secrets in `Debug` output.
- **Browser `EventSource` attachment:** Native browser `EventSource` cannot set `Authorization` headers. Clients call `job.attach_ticket` over bearer-authenticated `POST /` to mint a single-use ticket for `GET /job/attach?ticket=<ticket>`. Non-browser clients use `POST /job/attach` with `Authorization: Bearer <cap_token>`.
- **Strict resume offset:** When `Last-Event-ID` parses as `id`, replay starts strictly at `id + 1`. Clients never receive duplicate last frames.
- **1-RTT streaming:** Sending `job.start` to `POST /` with `Accept: text/event-stream` returns an SSE stream directly, starting at `seq = 1`. Standard `Accept: application/json` returns `{ "job_id": "..." }`.

### 3. Structured `JobEventFrame` union and binary artifacts

`JobEventFrame` replaces `LogEventFrame` when `structured-frames` is negotiated. Every frame carries `job_id: JobId`, `seq: u64`, `ts_millis: u64`, and an internally tagged `kind` payload:

| Variant (`kind`) | Fields | Semantics |
| --- | --- | --- |
| `log` | `stream: LogStreamProto`, `data: String` | Standard output or error chunk with base64-encoded `data`. |
| `progress` | `percent: f32`, `message: String`, `metrics: Option<Value>` | Bounded progress update (`0.0..=100.0`) with optional numeric telemetry. |
| `result` | `value: Value`, `revision: Option<String>`, `undo_token: Option<String>` | Typed JSON result with optional post-mutation revision and undo handle. |
| `artifact` | `artifact_id: String`, `media_type: String`, `byte_len: u64`, `inline_base64: Option<String>` | Reference to a SHA-256 binary artifact, optionally inlined below a server byte threshold. |
| `awaiting_approval` | `approval_id: String`, `summary: String`, `impact: String`, `input_schema: Option<Value>` | Pauses execution until `job.respond` resolves `approval_id`. |
| `terminal` | `status: JobStatusProto` | Final frame emitted once when the job stops. |

**Artifact data plane:**

- **Content addressing:** `artifact_id` is the lowercase hex `SHA-256` digest of the artifact bytes.
- **HTTP/UDS transfer:** `PUT /artifacts` stores bytes up to the session byte cap and returns `{ artifact_id, byte_len }`. `GET /artifacts/{id}` streams raw bytes and supports HTTP `Range` requests. Both require bearer auth and an `artifact.read(<sha256>)` or `artifact.read(*)` grant.
- **In-process transfer:** `AxpRuntime` stores and returns `bytes::Bytes` handles directly with zero copies.

### 4. Idempotency, HITL approvals, errors, and safety metadata

- **`job.start` additions:** `JobStartRequest` adds optional `idempotency_key: Option<String>`, `dry_run: bool`, and `expected_revision: Option<String>`.
  - Repeated `job.start` calls with the same `session_id` and `idempotency_key` return the original `job_id` without re-running work.
  - `expected_revision` returns a `conflict` error when the target resource revision differs.
  - `dry_run: true` runs parameter checks and returns planned effects without mutating state.
- **`job.respond`:** Resolves a pending `AwaitingApproval` pause:

```jsonc
// Request: job.respond
{
  "session_id": "s_91",
  "job_id": "j_42",
  "approval_id": "apr_1",
  "decision": "approve", // "approve" | "deny"
  "input": {}            // optional JSON object matching input_schema
}
```

The runtime records every approval prompt and `job.respond` decision in `session.audit`.

- **`job.signal`:** `JobSignalRequest { session_id, job_id, signal }` sends cooperative signals (`"cancel"`, `"checkpoint"`, `"user1"`, or `"user2"`) to subprocesses or `CancellationToken` listeners.
- **Typed `ErrorDetail`:** `JsonRpcError.data` and `JobStatusProto::Failed` carry an optional structured `ErrorDetail`:

```rust
pub struct ErrorDetail {
    pub kind: ErrorKind,             // invalid_params | unauthorized | forbidden | conflict | timeout | rate_limited | internal
    pub retryable: bool,
    pub retry_after_ms: Option<u64>,
    pub field_path: Option<String>,  // RFC 6901 JSON Pointer on schema errors
    pub details: Option<serde_json::Value>,
}
```

Invalid WebAssembly code payloads return JSON-RPC `INVALID_PARAMS` (`-32602`) with `field_path: Some("/code")`.

- **Capability schemas and annotations:** `CapabilityDetail` (returned by `axp.describe`) adds:
  - `output_schema: Option<serde_json::Value>`: JSON Schema 2020-12 describing the `Result.value` shape.
  - `annotations: CapabilityAnnotations { read_only: bool, destructive: bool, idempotent: bool, requires_approval: bool, cost_class: CostClass }` (`low | medium | high`).

### 5. Embeddable in-process runtime and trust boundary

`AxpRuntime` moves out of transport state into `axp-core`:

- **Single core engine:** Host applications construct `AxpRuntime` directly in Rust without `axp serve`. `axp_transport::AppState` wraps `Arc<AxpRuntime>`.
- **Explicit trust separation:** `Provider` declares `ExecutionTrust`:
  - `ExecutionTrust::SandboxedSubprocess`: runs inside an OS sandbox (`KernelLsm`, `Container`, or `ProcessToken`).
  - `ExecutionTrust::TrustedInProcess`: runs an async Rust handler inside the host process.
- **No silent downgrade:** Sessions under `KernelLsm`, `Container`, or `ProcessToken` reject `TrustedInProcess` providers by default. Callers must opt in via `allow_in_process_trusted: true` in `SessionOpenRequest`, which `session.audit` logs.
- **Handler contract:** In-process providers implement an async trait receiving `InvocationContext`:

```rust
pub struct InvocationContext {
    pub workspace: PathBuf,
    pub effective_capabilities: CapabilitySet,
    pub cancel_token: CancellationToken,
    pub byte_cap: u64,
    pub deadline: Instant,
}
```

Before execution, `AxpRuntime` performs four guards:

- **Schema check:** Checks inputs against JSON Schema and emits RFC 6901 `field_path` errors on mismatch.
- **Concurrency cap:** Acquires a per-runtime `Semaphore` permit before invoking the handler.
- **Timeout bound:** Enforces `deadline` across handler execution.
- **Panic isolation:** Wraps invocation with `catch_unwind` to convert panics into typed `internal` job errors.

### 6. Discovery scale, delegation, and host state

- **Filtered, paginated `axp.index`:** `IndexRequest` adds optional `namespace`, `tag`, `cursor`, and `limit` fields. `IndexResponse` adds `next_cursor: Option<String>` and `total: Option<u64>`.
- **`session.delegate`:** Mints an attenuated child token scoped to a subset of parent grants:

```jsonc
// Request: session.delegate
{
  "session_id": "s_91",
  "capabilities": ["tool:read_file", "artifact.read(sha256:abc...)"],
  "ttl_secs": 300,
  "read_only_artifacts": true
}
```

`SessionDelegateResponse` returns `{ cap_token, expires_at_millis, granted_capabilities }`. Closing or revoking a parent immediately revokes all child tokens. Child tokens can delegate further only with strictly narrower bounds and shorter TTLs.

- **Lightweight read-only state:** When `state` is negotiated, hosts expose project resources through three methods:
  - `state.list { session_id, prefix?, cursor?, limit? }` -> `{ resources: [{ uri, name, media_type, revision? }], next_cursor? }`
  - `state.read { session_id, uri }` -> `{ uri, media_type, revision?, content_text?, artifact_id? }`
  - `state.subscribe { session_id, uri }` -> streams `{ uri, revision }` change events over SSE.

State mutations occur only through capability jobs, never through `state.*` methods.

## Security implications

- **Socket and TCP exposure:** A `0600` UDS inside a `0700` directory blocks local multi-user snooping and browser CSRF. CSPRNG bootstrap tokens, `--workspace-root` allowlists, and `Host`/`Origin` checks close unauthenticated TCP access.
- **In-process trust boundary:** `TrustedInProcess` code shares host memory and bypasses kernel LSM boundaries. Requiring explicit session opt-in stops `KernelLsm` clients from assuming in-process tools are kernel-sandboxed.
- **Artifact and delegation isolation:** Binding `GET /artifacts/{id}` to `artifact.read(<sha256>)` prevents hash probing and unauthorized reads by delegated sub-agents.
- **Honest desktop sandbox tiers:** AXP refuses silent tier downgrades across all operating systems:
  - **Linux:** Enforces `KernelLsm` via Landlock, seccomp-BPF, `rlimits`, and cgroup memory and PID caps.
  - **macOS:** Apple `sandbox_init` is deprecated and insufficient for strong isolation. AXP marks `sandbox_init` as a best-effort legacy `ProcessToken` tier and routes `Container` isolation to Apple `Virtualization.framework`.
  - **Windows:** Implements `ProcessToken` via Job Objects (process-tree kill, CPU, RAM, and PID caps) and AppContainer over scratch workspaces. When AppContainer setup fails on a requested tier, `session.open` fails closed.

## Backward compatibility

`0.1.0` introduces breaking changes over the `0.0.0` draft wire contract:

| Surface | `0.0.0` Behavior | `0.1.0` Behavior |
| --- | --- | --- |
| Default transport | TCP `127.0.0.1:7300` without bootstrap auth | `0600` UDS. `--addr` requires bootstrap token and `--workspace-root`. |
| Session token placement | `cap_token` in JSON params and `GET /job/attach` query | `Authorization: Bearer <cap_token>` with `POST /job/attach` or `job.attach_ticket`. |
| Stream resume (`Last-Event-ID`) | Treated as `from_offset` (`id`) | Resumes strictly at `id + 1`. |
| Stream frame shape | `LogEventFrame` with `data: Vec<u8>` | `JobEventFrame` tagged union with base64 `data` in `log`. |
| `JobStatusProto::Failed` | `{ status: "failed", reason: String }` | Adds optional `detail: Option<ErrorDetail>`. |
| Code payload error code | Server-specific error on bad Wasm payload | JSON-RPC `INVALID_PARAMS` (`-32602`) with `ErrorDetail`. |

**Migration notes:**

- **Client headers and negotiation:** Send `AXP-Protocol-Version: 0.1.0`, `Authorization: Bearer <cap_token>`, and `protocol_version` plus `features` in `session.open`.
- **Stream decoder:** Replace `LogEventFrame` parsing with a `JobEventFrame` tagged-enum decoder that base64-decodes `log.data`.
- **Reconnect offset:** Send the last received `seq` value directly in `Last-Event-ID` without incrementing.

## Alternatives considered

- **Keep query-string `cap_token` for `EventSource`:** Rejected because tokens leak into proxy logs, shell history, and referrers. A single-use `job.attach_ticket` keeps native `EventSource` working safely.
- **Allow `TrustedInProcess` silently under `KernelLsm`:** Rejected because it breaks AXP's fail-closed sandbox guarantee and misleads clients.
- **Inline large binary payloads in JSON-RPC results:** Rejected because base64 JSON inflates memory by ~33% and prevents HTTP `Range` reads.
- **Expose writable state via `state.write`:** Rejected because mutations belong in auditable, schema-checked `job.start` calls with `idempotency_key` and `approvals`.

## Unresolved questions

- **Multi-node artifact replication:** Routing `artifact_id` references across distributed worker nodes is deferred to a future RFC.
- **Cross-session artifact garbage collection:** Retention policies and reference counting after referencing sessions close remain open for implementation tuning.
