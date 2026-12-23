# RFC 0002 — Resources, Profiles, Security Guarantees, and Session Lifecycle

|                    |                                                    |
| ------------------ | -------------------------------------------------- |
| **Status**         | Accepted                                           |
| **Author(s)**      | AXP Maintainers                                    |
| **Created**        | 2026-12-11                                         |
| **Tracking issue** | https://github.com/ml-rust/axp/discussions/3       |
| **Supersedes**     | —                                                  |

## Summary

Protocol `0.2.0` fixes four contracts that are expensive to change later:

- **Resources:** a session binds a list of `ResourceRef` values instead of one required filesystem workspace.
- **Profiles:** the authenticated `session.open` response reports versioned profiles instead of a flat feature list.
- **Security guarantees:** each granted capability reports who enforces it and which named guarantees hold. A client can require guarantees, and `session.open` fails closed when the host cannot give them.
- **Lifecycle:** connection loss never ends a session or a job, and a host restart never re-runs work or reports a dead job as running.

This RFC changes the specification only. Transports, SDKs and storage backends are implementation work that follows it. It builds on RFC 0001 as reconciled in that RFC's "Implementation status" table.

## Motivation

- **Hosts without a workspace:** `SessionOpenRequest` resolves to a required `Workspace` in `axp-core::Session`. A CAD application or an in-process API host has no directory to offer. `0.2.0` hosts work around this with `DefaultWorkspace::PerSessionSubdir` or `DefaultWorkspace::Shared`.
- **Flat feature list:** `SUPPORTED_FEATURES` cannot carry a version per feature group. A host also cannot add its own feature group without colliding with future core names.
- **Unenforced grants that look enforced:** `net.connect(<domain>)` and `pty.open` parse and succeed, but nothing filters the network and nothing opens a PTY. A client cannot tell this from the protocol.
- **No ranking of enforcement:** "kernel", "provider" and "runtime" enforcement are not ordered by strength. A provider VM can be stronger than an OS process policy, or weaker. A minimum-level field cannot express what a client needs.
- **Unstated lifecycle:** no spec says what happens to a session on disconnect, or to a running job on host restart. Durable storage hooks need these rules first. Without them, a restarted host can run an idempotent `job.start` twice.

## Guide-level explanation

### Opening a session

```jsonc
// POST <base>/  (Authorization: Bearer <bootstrap_token> on TCP)
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "session.open",
  "params": {
    "protocol_version": "0.2.0",
    "resources": [{ "kind": "workspace", "id": "/projects/sim-case" }],
    "sandbox_tier": "kernel-lsm",
    "capabilities": ["fs.read($workspace)", "fs.write(/projects/sim-case/out)", "proc.spawn", "tool:solve_mesh"],
    "profiles": { "axp.execution": ["0.2"], "axp.state": ["0.2"] },
    "required_profiles": ["axp.execution"],
    "required_guarantees": ["fs.write_scope"]
  }
}
```

```jsonc
// result
{
  "session_id": "s_91",
  "cap_token": "…",
  "protocol_version": "0.2.0",
  "host_id": "workstation-01",
  "granted_tier": "kernel-lsm",
  "resources": [{ "host": "workstation-01", "kind": "workspace", "id": "/projects/sim-case" }],
  "profiles": {
    "axp.core": { "version": "0.2" },
    "axp.execution": { "version": "0.2", "optional": ["command"] },
    "axp.state": { "version": "0.2" }
  },
  "grants": [
    { "grant": "fs.read(/projects/sim-case)", "enforced_by": "os", "guarantees": ["fs.read_scope"] },
    { "grant": "fs.write(/projects/sim-case/out)", "enforced_by": "os", "guarantees": ["fs.write_scope"] },
    { "grant": "proc.spawn", "enforced_by": "runtime", "guarantees": ["proc.spawn_gate"] },
    { "grant": "tool:solve_mesh", "enforced_by": "runtime", "guarantees": ["tool.gate"] }
  ],
  "lifecycle": { "durable": false }
}
```

A CAD host with no directory opens a session with `"resources": []` and runs capability jobs only.

### What a client reads from the response

- **`resources`:** what the session acts on. Binding a resource grants no permission by itself.
- **`profiles`:** which protocol contracts the host implements for this session. A profile grants no permission either.
- **`grants`:** what the session may do, who enforces each grant, and which guarantees hold.
- **`lifecycle.durable`:** whether the session survives a host restart.

## Reference-level explanation

### 1. Protocol version and compatibility policy

> **Protocol `1.x`:** [RFC 0010](0010-v1-scope-and-compatibility.md) replaces the compatibility policy and the version of internal bridges. This section stays in force for `0.2.0`.

- **Version:** `axp_proto::PROTOCOL_VERSION` becomes `"0.2.0"`. The protocol version is independent of crate versions. Release `0.3.0` ships protocol `0.2.0`.
- **Previous version:** a `0.2.0` server also accepts `protocol_version: "0.1.0"` requests and answers them in the `0.1.0` shape. An omitted `protocol_version` means `"0.1.0"`. A host may disable `"0.1.0"` through server policy (for example `min_protocol_version: "0.2.0"`) when legacy implicit workspace-read semantics are undesired.
- **Strict version matching:** a `0.2.0` server accepts only enabled versions from `{"0.1.0", "0.2.0"}`. Any other value fails with `invalid_params` (`-32602`), reason `unsupported_protocol_version`.
- **No mixed-version fields:** sending `resources`, `profiles`, `required_profiles` or `required_guarantees` with `"0.1.0"` or an omitted `protocol_version` fails with `invalid_params` (`-32602`), reason `version_field_mismatch`. Sending `workspace` or `features` with `"0.2.0"` fails the same way. A server never silently ignores a field from the other version, so omitting `protocol_version` can never silently drop `required_profiles` or `required_guarantees`.
- **Session-scoped version:** a session remembers its negotiated protocol version. Later methods (such as `session.delegate`) validate requests and format responses for that version; sending `resources` on a `0.1.0` session fails with `version_field_mismatch`.
- **Internal bridges:** bridges that open sessions on a client's behalf (such as the MCP edge) request `"0.2.0"` explicitly on a `0.2.0` server rather than relying on an omitted `protocol_version`.
- **Before 1.0:** each protocol minor version can break the previous one. A server supports the current and the previous minor version.
- **Additive changes:** a new optional field, profile, guarantee name or resource kind is not a breaking change. Clients ignore unknown fields and unknown names.
- **Breaking changes:** a removed field, a changed meaning or a new required field needs a new protocol minor version and an RFC.

### 2. Resources

```rust
pub struct ResourceRef {
    /// Host id. Omitted means the server that receives the request.
    pub host: Option<String>,
    /// Resource kind: a core kind, a profile-defined kind, or `x-<vendor>.<kind>`.
    pub kind: String,
    /// Identifier, unique within (`host`, `kind`).
    pub id: String,
}
```

**Identity rules:**

- **`host`:** a host id is unique within the server that issues it. It has no global meaning. The server reports its own id as `host_id` in the `session.open` response.
- **Omitted `host`:** the server resolves it to its own `host_id` on receipt. The response and all later messages carry the resolved value.
- **`kind`:** a lower-case token. Core defines one kind, `workspace`. Profiles define others. A vendor kind uses `x-<vendor>.<kind>`.
- **`id`:** unique within (`host`, `kind`). It is opaque to the client. For `workspace`, the client can pass an absolute path as `id`.
- **Binding and stable identity:** `session.open` resolves each reference to one object and binds the session to it. Exact identity and generation rules are kind-defined: for `workspace`, the host canonicalizes the path and records filesystem object identity (such as device/inode or an open directory handle); future resource kinds (`display`, `vm`, `window`, …) define their own identity semantics in their profile RFCs.
- **No rebinding:** a binding never silently switches to a different security principal or unauthorized object. The host verifies the binding's identity before use; if the object disappears, cannot be verified, or is replaced by another object reusing the same `id`, operations fail closed with reason `resource_unavailable`.
- **Server-chosen default:** when the server picks the workspace, the response `id` is an opaque server-assigned value. The server path never appears on the wire — neither in `resources` nor in `grants`.
- **Workspace-relative capability paths:** in `0.2.0`, `fs.read(...)` and `fs.write(...)` accept `$workspace` and `$workspace/<relpath>` (no `..`, no leading `/`) in addition to absolute paths. The server resolves `$workspace` against the session's bound workspace (failing with `workspace_required` if the session has none). Any `fs.*` grant targeting a server-chosen default workspace is reported on the wire in `$workspace` form so the physical host path never leaks through `grants`, and delegations on that session can narrow it with `$workspace/<relpath>`.

**Session rules:**

- **Omitted `resources`:** the server applies its configured default resource policy: a default workspace (as in `0.1.0`), an explicit empty default (`[]`) for hosts that do not use workspaces (such as CAD or API hosts), or fail closed with `workspace_required` when unconfigured.
- **`resources: []`:** the session binds no resources. The server never substitutes a default. This matches the `capabilities` rule for `None` versus `Some(vec![])`.
- **Workspace limit:** a `0.2.0` session binds at most one `workspace`. A second one fails with reason `resource_limit`. This is an implementation limit. A later version can raise it without a wire change.
- **Unknown kind:** a kind the host does not implement fails with reason `resource_kind_unsupported`.
- **Jobs without a workspace:** a `command` or `code` job in a session with no `workspace` fails with reason `workspace_required`. `capability` jobs need no workspace.

**Membership versus permission:**

- **Binding grants nothing.** In `0.2.0`, binding a `workspace` grants no implicit read access (the `0.1.0` implicit workspace-root read exception applies to `0.1.0` sessions only).
- **Every access needs an explicit grant.** Reading or writing a workspace requires `fs.read(...)` or `fs.write(...)` (for example `fs.read($workspace)` or `fs.write($workspace/out)`). Hosts that want default read access configure it through server default capabilities.

**Delegation:**

- **`session.delegate`** adds optional `resources: Vec<ResourceRef>`.
- **Omitted:** the child inherits all parent resources.
- **Present:** each reference must name a resource bound to the parent. Anything else fails with reason `delegation_widens`.
- **Same object:** a child reference resolves to the object the parent bound, never to a fresh resolution.
- **Conformance:** the suite tests that delegation cannot widen resources or grants.

### 3. Profiles

> **Protocol `1.x`:** [RFC 0010](0010-v1-scope-and-compatibility.md) replaces the profile versions, the meaning of an omitted `profiles`, the `code` member and the check order. This section stays in force for `0.2.0`.

A profile is a named, versioned contract: a fixed set of methods, frames and fields.

**Initial profiles:**

| Profile | Contents | Replaces `0.1.0` features |
| --- | --- | --- |
| `axp.core` | `session.*`, `axp.index`, `axp.describe`, `axp.describe_batch`, `ErrorDetail` | `delegation`, `discovery` |
| `axp.execution` | `job.*`, `JobEventFrame`, approvals, `idempotency_key`, `wait_ms` | `structured-frames`, `approvals`, `wait-ms` |
| `axp.state` | `state.list`, `state.read`, `state.read_batch`, `state.subscribe` | `state`, `state-subscribe` |
| `axp.artifact` | `PUT <base>/artifacts`, `GET <base>/artifacts/{id}`, artifact frames | `artifacts` |

**Optional members:** `axp.execution` has three optional members, one per `JobPayload` kind: `command`, `code` and `capability`. The response `optional` list is server-advertised per session (not separately negotiated by the client); invoking a `JobPayload` kind not listed in `optional` fails with `not_implemented`. Every other profile member is required.

**Negotiation:**

- **Request:** `profiles: { "<name>": ["<major.minor>", …] }`. Omitted means every **policy-enabled** profile on the host (which may be a subset of compiled-in profiles), at its highest version. Each version string must be `<major>.<minor>` of ASCII digits; malformed strings fail with `invalid_params` (`-32602`). Version matching is exact (`0.2` does not implicitly match `0.1`).
- **Required profiles:** `required_profiles: Vec<String>` (omitted means none required beyond `axp.core`). When `profiles` is explicitly provided, every name in `required_profiles` must appear in `profiles` (otherwise `session.open` fails with `invalid_params` (`-32602`), so `required_profiles` cannot widen an explicit client restriction). When `profiles` is omitted, `required_profiles` requires those profiles from the host's policy-enabled set at their highest version. If any required profile is unavailable or has no overlapping version, `session.open` fails closed with `invalid_params` (`-32602`), reason `profile_unavailable`, with `details.missing` listing the unmet names.
- **Response:** `profiles: { "<name>": { "version": "<major.minor>", "optional": [ … ] } }`. The server picks the highest version present in both lists.
- **`axp.core`:** always present at the session's negotiated minor version. A client cannot opt out of it.
- **Optional mismatch:** a non-required profile that the server does not support, or whose versions do not overlap, is left out of the response. The client checks the response before relying on it.
- **Session-bound version:** each session binds one negotiated version per profile at `session.open`. Later calls carry no per-call profile version and always execute under the negotiated version.
- **Vendor profiles:** `x-<vendor>.<name>`, for example `x-acme.cad`. Names starting `axp.` are reserved for RFCs.

**Discovery placement:** profiles appear only in the authenticated `session.open` response. RFC 0000 L0 discovery stays unchanged and never lists profiles.

**Errors and check precedence:**

- Request checks run in order: transport/envelope → authentication (`401` / `-32004`) → negotiated profile availability (`501` / `-32003`) → capability authorization (`403` / `-32002`) → parameter and resource validation.
- **Method or route outside negotiated profiles:** fails with JSON-RPC code `-32003` (`NOT_IMPLEMENTED`), `ErrorDetail` kind `invalid_params`, reason `not_implemented`. Non-JSON-RPC HTTP routes (such as `/artifacts`, `/job/attach`, `/state/subscribe`) return HTTP `501` with the same `ErrorDetail` payload.
- **Implemented method, missing grant:** fails with JSON-RPC code `-32002` (`DENIED`), `ErrorDetail` kind `forbidden`.
- Profile and grant errors come after authentication, so neither reveals host details to an unauthenticated caller.

### 4. Security guarantees

Each entry in the response `grants` list describes one granted capability:

```rust
pub struct GrantReport {
    pub grant: Capability,
    pub enforced_by: EnforcedBy, // runtime | os | provider | none
    pub guarantees: Vec<String>,
}
```

- **`enforced_by`:** who enforces the grant. It is descriptive and has no order of strength.
  - `runtime`: the AXP runtime checks it.
  - `os`: an OS sandbox enforces it, for example Landlock or Seatbelt.
  - `provider`: an external provider enforces it, for example a VM sandbox service.
  - `none`: nothing enforces it.
- **`guarantees`:** names of properties the host promises for this grant. A client compares names, never `enforced_by` values.
- **Authority over `granted_tier`:** `grants` is authoritative for enforcement and guarantees. `granted_tier` describes the OS sandbox tier applied to process execution and does not imply that every grant is OS-enforced.

**Initial guarantee registry:**

| Guarantee | Applies to | Scope & property | Does not guarantee | `0.2.0` runtime |
| --- | --- | --- | --- | --- |
| `fs.read_scope` | `fs.read(...)` | Sandboxed child processes read only `fs.read` paths (`0.1.0` sessions also allow the workspace root). | Does not sandbox trusted in-process callbacks. Does not cover the host tier's fixed read baseline of system program and library paths (see `docs/THREAT-MODEL.md`, Known limits). | `os` under `kernel-lsm` and `process-token` |
| `fs.write_scope` | `fs.write(...)` | Sandboxed child processes write only `fs.write` paths within the OS sandbox boundary (inheritable fds closed on spawn). | Does not sandbox trusted in-process callbacks or prevent host-side side effects outside the child process. | `os` under `kernel-lsm` and `process-token` |
| `proc.spawn_gate` | `proc.spawn` | Runtime starts a `command` job only when `proc.spawn` is granted. | Does not prevent a started process from spawning descendants unless the OS sandbox restricts it. | `runtime` |
| `tool.gate` | `tool:*` | Runtime invokes a `capability` job only when `tool:<name>` is granted. | Does not sandbox the implementation or side effects of a trusted in-process callback. | `runtime` |
| `artifact.read_gate` | `artifact.read(...)` | Artifact HTTP/RPC reads require a matching `artifact.read` grant. | Does not govern external access to the underlying storage backend outside AXP. | `runtime` when artifact-read enforcement is on |
| `net.egress_scope` | `net.connect(...)` | Sandboxed child processes connect only to `net.connect` domains. | Does not restrict trusted in-process callbacks. | Not offered |

- **New names:** core names need an RFC. Vendor names use `x-<vendor>.<name>`.
- **Conformance and backend qualification:** each core guarantee has black-box conformance tests (including symlink and traversal escape attempts for `fs.write_scope`). A host may advertise a guarantee only when its actual enforcement backend satisfies those tests — never by sandbox tier name alone. Platforms or best-effort backends that cannot satisfy a guarantee omit it rather than advertising it.

**Grant states:**

| State | Example | `session.open` rule |
| --- | --- | --- |
| Implemented and enforced | `fs.write` under `kernel-lsm` | Granted and reported with its guarantees. |
| Implemented, not enforced | `net.connect(<domain>)`, or any `fs.*` grant under `dev-none` | Granted only when the granted tier is `dev-none`, and reported with `enforced_by: none`. Any other tier fails with kind `forbidden`, reason `grant_unenforced`. |
| Not implemented | `pty.open` | Fails with kind `forbidden`, reason `grant_unimplemented`, in every tier, `dev-none` included. |

**Required guarantees:**

- **Request field:** `required_guarantees: Vec<String>`. Omitted means none required.
- **Rule:** a required guarantee holds only when **every** resulting grant in its capability class carries that guarantee, and at least one such grant is present. Otherwise `session.open` fails with kind `forbidden`, reason `guarantee_unavailable`, and `details.missing` lists the missing names.
- **`dev-none`:** a `dev-none` session offers no `fs.*` guarantees. A client that requires `fs.write_scope` never gets a `dev-none` session.
- **Delegation:** a child session inherits its parent's tier, and each delegated grant is re-evaluated against the child's bound resources and enforcement context rather than blindly copied.

### 5. Session and job lifecycle

**Independent lifetimes:**

- **Connection loss** does not end a session and does not cancel a job.
- **Stream loss and replay gaps:** a dropped `job/attach` or `state/subscribe` stream leaves the job or subscription intact, and the client resumes with `Last-Event-ID`. Replay buffers are bounded (and ephemeral across non-durable restarts). A durable host either keeps `seq` monotonic across restarts or fails any pre-restart `Last-Event-ID` with `replay_gap`; in all cases, if `Last-Event-ID + 1` falls outside the retained window, the host fails the resume with `conflict` (`-32005` / HTTP `409`), reason `replay_gap`, reporting `details.earliest_seq` and `details.latest_seq` so the client re-snapshots (`state.list` / `state.read`) rather than silently missing events or stalling.
- **Session end:** a session ends by `session.close`, expiry, parent revocation or a host idle timeout. Ending a session rejects new calls (`unauthorized`), cancels in-flight jobs, rejects pending approvals, closes active streams and cascades recursively to child sessions.
- **Idle timeout:** a host with an idle timeout reports it as `lifecycle.idle_timeout_ms`.
- **`0.2.0` runtime:** it already behaves this way. Sessions live in server memory, independent of HTTP connections, and the attach handler has no cancel path.

**Host restart:**

- **`lifecycle.durable: false`:** all sessions end on restart. Their tokens then fail like any unknown token.
- **`lifecycle.durable: true`:** strict all-or-nothing durability contract covering the full recovery table below (sessions, token verifiers, job records, idempotency entries and artifacts). Optional `lifecycle.reattach_running` (default `false`) separately reports whether surviving child processes can be reattached after restart.
- **At-most-once admission and write-ahead order:** a durable host provides **at-most-once admission** to its own execution dispatcher for a given session-scoped `idempotency_key` (not exactly-once execution or external side effects). Before spawning or invoking a job, it atomically persists `(job = pending, idempotency_key, request_fingerprint)`, then transitions the job to `running` once started.

| State at restart | Recovery rule |
| --- | --- |
| Live session | Restored with the same `session_id` and token verifier, subject to expiry and host policy. |
| Expired, closed or revoked session | Stays ended. Restart never revives it. |
| Terminal job | Status, result and artifact references stay readable. |
| Job pending (dispatch uncertain) | Terminal status `interrupted`. Never automatically dispatched or re-run. |
| Job running, process survived | Reattach is allowed only when `lifecycle.reattach_running` is `true` (false in the `0.2.0` runtime); otherwise `interrupted`. |
| Job running, process lost | Terminal status `interrupted`. Never reported as `running`. Never re-run. |
| Job awaiting approval | Terminal status `interrupted`. A pending approval is never approved by recovery. |
| `job.start` retried with a known `idempotency_key` | If the canonical request fingerprint matches, returns the recorded job (including `interrupted`) and never starts new work. If the fingerprint differs, fails with `conflict` (`-32005`), reason `idempotency_conflict`. |

**New terminal status:** `JobStatusProto::Interrupted` means the outcome is unknown. The job can have started or made changes before stopping; the client reconciles domain state (for example via `state.read` and `expected_revision`) before deciding whether to retry under a new `idempotency_key`.

**Storage rules for durable hosts:**

- **Idempotency entries:** a host persists each `(session_id, idempotency_key, request_fingerprint)` entry atomically with its `pending` job record before dispatch, and retains it for the lifetime of the session (purged only when the session ends, never silently evicted while the session is live). A host that persists jobs after dispatch, without keys, or without request fingerprints breaks at-most-once admission.
- **Tokens, expiry and revocation:** a host stores only a one-way cryptographic hash (such as SHA-256 or a keyed digest) of each high-entropy `cap_token`, verified in constant time — never the raw token. Persisted sessions record `expires_at` (enforced on reload); closed or revoked sessions are deleted or tombstoned and never revived; revoking a parent session cascades to persisted child sessions.
- **`0.2.0` runtime:** `axp serve --state-dir <PATH>` reports `lifecycle.durable: true` and follows the table above. It stores SHA-256 token digests, records each job before it spawns, and never reuses a session, job, channel or lease id. MCP auto-sessions stay non-durable. `lifecycle.reattach_running` stays `false`.

### 6. Error reasons

All new errors use existing `ErrorKind` values and existing JSON-RPC error codes. The reason goes in `ErrorDetail.details.reason`. This depends on `ErrorDetail` being sent in JSON-RPC `error.data`, which RFC 0001 moves to release `0.3.0`.

| Reason | JSON-RPC code | Kind |
| --- | --- | --- |
| `unsupported_protocol_version` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `version_field_mismatch` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `profile_unavailable` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `not_implemented` | `-32003` (`NOT_IMPLEMENTED`) | `invalid_params` |
| `resource_unavailable` | `-32005` (`CONFLICT`) | `conflict` |
| `resource_kind_unsupported` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `resource_limit` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `workspace_required` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `delegation_widens` | `-32002` (`DENIED`) | `forbidden` |
| `grant_unenforced` | `-32002` (`DENIED`) | `forbidden` |
| `grant_unimplemented` | `-32002` (`DENIED`) | `forbidden` |
| `guarantee_unavailable` | `-32002` (`DENIED`) | `forbidden` |
| `idempotency_conflict` | `-32005` (`CONFLICT`) | `conflict` |
| `replay_gap` | `-32005` (`CONFLICT`) / HTTP `409` | `conflict` |

### 7. Wire changes and Rust crate impact

| Message | Change |
| --- | --- |
| `SessionOpenRequest` | Adds `resources`, `profiles`, `required_profiles`, `required_guarantees`. `workspace` and `features` are accepted only under `0.1.0`; mixing versions fails with `version_field_mismatch`. |
| `SessionOpenResponse` | Adds `host_id`, `resources`, `profiles`, `grants`, `lifecycle`. `features` is sent only under `0.1.0`. |
| `SessionDelegateRequest` | Adds `resources` (`0.2.0` sessions only). |
| `SessionDelegateResponse` | Adds `resources`, `grants` (`0.2.0` sessions only). |
| `JobStatusProto` | Adds `Interrupted`. |

**Rust crate notes (release `0.3.0`):**

- **`rkyv` compatibility:** `SessionOpen*`, `SessionDelegate*` and `JobStatusProto` derive `rkyv::Archive` under the `rkyv` feature. New fields on these types stay fixed-schema and `rkyv`-compatible (for example, `BTreeMap` for `profiles` and no dynamic `serde_json::Value` fields).
- **Optional workspace in `axp-core`:** `Session.workspace` and `InvocationContext.{workspace, cwd}` become `Option<...>` so `capability` jobs can run without a workspace. In-process embedders (such as `axp-studio`) update for this breaking `0.3.0` crate change.

## Security implications

- **Fail closed on unenforced grants:** sandboxed sessions stop accepting `net.connect` and `pty.open`. A client can no longer believe a network filter exists when none does.
- **No ranking of enforcers:** clients require named guarantees, so a weak provider cannot pass as strong by claiming `provider`.
- **Guarantees are promises, not proof:** a dishonest host can report false guarantees. The conformance suite checks honest implementations. It cannot stop a malicious host. Trust in a host still comes from authentication and deployment.
- **No silent version downgrade:** mixing `0.2.0` fields with `0.1.0` or an omitted `protocol_version` fails closed, so `required_profiles` and `required_guarantees` are never dropped silently.
- **Discovery leakage:** profiles, grants and guarantees appear only after authentication. L0 discovery leaks nothing new.
- **Default workspace paths:** server-chosen workspace ids are opaque and `fs.*` grants inside them use `$workspace` form on the wire, so the server's directory layout stays private across both `resources` and `grants`.
- **Restart safety:** recovery never approves a pending approval, never revives a revoked session and never re-runs a job of unknown outcome.
- **Token storage:** durable hosts store token hashes, so a leaked store does not leak live tokens.
- **No implicit workspace read in `0.2.0`:** binding a workspace grants no read access in `0.2.0`; reading requires an explicit `fs.read(...)` grant (`0.1.0` sessions keep the legacy workspace-root exception).

## Backward compatibility

`0.2.0` is a breaking protocol version. The server keeps `0.1.0` behaviour for clients that send `0.1.0` or omit `protocol_version`.

| Surface | `0.1.0` | `0.2.0` |
| --- | --- | --- |
| Session target | `workspace: Option<String>` | `resources: Option<Vec<ResourceRef>>` |
| Session without a workspace | Not possible | `resources: []` |
| Workspace root read | Implicit on workspace binding | Explicit `fs.read($workspace)` grant |
| Feature negotiation | `features: Vec<String>` | `profiles` map |
| Grant reporting | None | `grants` with `enforced_by` and `guarantees` |
| `net.connect` in a sandboxed tier | Accepted, not enforced | Rejected with `grant_unenforced` |
| `pty.open` | Accepted, not implemented | Rejected with `grant_unimplemented` |
| Job lost on restart | Undefined | `interrupted` |

**Migration:**

- Replace `"workspace": "<path>"` with `"resources": [{ "kind": "workspace", "id": "<path>" }]`, and add `"fs.read($workspace)"` to `capabilities` if jobs need workspace read access.
- Replace `features` with `profiles`. Read `profiles` and `grants` from the response before relying on them.
- Drop `net.connect` and `pty.open` from sandboxed session requests, or open the session under `dev-none`.
- Treat `interrupted` as a terminal status with unknown outcome.

## Alternatives considered

- **`Session.workspace: Option<Workspace>`:** rejected. It is a breaking change, and the second resource kind would break the session shape again.
- **Ordered enforcement levels with a client minimum:** rejected. `runtime`, `os` and `provider` describe who enforces, not how strongly. A minimum of `os` would reject `proc.spawn`, which only the runtime can enforce.
- **Profiles in L0 discovery:** rejected. RFC 0000 keeps L0 to protocol basics, and profiles reveal host details.
- **`host://` and `resource://` URIs:** deferred. `{host, kind, id}` holds the same information, and URI syntax can wait for a second host kind.
- **A permission verb list (`observe`, `control`, `administer`, …):** deferred. Each grant already names one permission. A desktop profile RFC can revisit it.
- **`failed` for jobs lost on restart:** rejected. `failed` says the job ran and failed. `interrupted` says the outcome is unknown, which changes whether a client retries.
- **Accepting unenforced grants with a warning:** rejected. A warning that nobody reads gives the same result as silent acceptance.

## Unresolved questions

- **`host_id` format and federation:** whether `host_id` is a free string or constrained token, and how a future federation RFC namespaces `host_id` under an authority context.
- **Vendor names:** whether `x-<vendor>` needs a registry or reverse-DNS form.
- **Patch versions in profiles:** profiles carry `major.minor` only. Whether patch levels need reporting is open.
- **Further resource kinds:** `terminal`, `display` and others come with the profile RFCs that use them.
- **Channels:** `channel.*` and the control/data-plane split come in a later RFC, together with a working PTY provider.
