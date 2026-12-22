# Runtime API reference

This page documents the AXP HTTP/JSON-RPC/SSE surface and the `axp` CLI. For the design, read [AXP-ARCHITECTURE.md](AXP-ARCHITECTURE.md).

## Contract scope: normative `1.0` vs preview and Rust server notes

- **Normative `1.0` contract:** The stable profiles (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`), `schemas/v1.0/`, HTTP status mappings, `state://host/presence`, and the CLI exit-code / `--json` contracts below are normative for AXP `1.0.0` (RFC 0010 §§8, 10, 12).
- **Preview profiles (`0.x`):** `axp.code` (`0.1`), `axp.channel` (`0.1`), `axp.terminal` (`0.1`), `axp.lease` (`0.1`), and `axp.environment` (`0.1`) are previews. Clients must select them explicitly in `profiles`, and they may change in any minor release.
- **Rust server notes:** `axp serve` flags, `ServerPolicy`, keeper reattachment, Windows AppContainer/LPAC details, and `0.2.0` compatibility behavior describe the reference Rust runtime (`axp-core` / `axp-transport` `0.x`).

## Versioning

| Version | Meaning |
| ------- | ------- |
| **AXP `1.0.0` (`axp-proto`, `axp-client`, `axp-cli`)** | Version of the wire types, client SDK, and CLI binary |
| **Runtime crates `0.x` (`axp-core`, `axp-transport`, …)** | Version of the Rust server/embedding crates |
| **AXP protocol `1.0.0`** | Negotiated wire contract (`protocol_version` in `session.open`). `0.2.0` is deprecated. `0.1.0` is refused, and so is a `session.open` that omits `protocol_version`. |
| **Stable profile version `1.0`** | Matches the session's `major.minor` protocol version (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`) |
| **Preview profile version `0.x`** | Exact per-profile version (`axp.code`, `axp.channel`, `axp.terminal`, `axp.lease`, `axp.environment`) |

## Transport

| Endpoint | Purpose |
| -------- | ------- |
| `POST <base>` | JSON-RPC 2.0 requests and responses (default `<base>` is `/`; non-root mounts such as `--base-path /axp` also accept `<base>/`). |
| `GET` / `HEAD <base>` | Unauthenticated L0 endpoint discovery (`application/json`, `text/markdown`, `text/plain`, or `text/html` via `Accept`, with `Vary: Accept` and representation-scoped `ETag`). |
| `POST <base>/mcp` | Compatibility MCP JSON-RPC 2.0 server (`initialize`, `tools/*`, `resources/*`) for MCP-only clients. Supports explicit `x-axp-session-id` + `cap_token` mode or auto-opened CSPRNG `Mcp-Session-Id` sessions on `initialize` (when server defaults are configured). Tradeoffs vs native AXP: `tools/list` returns every full tool schema upfront, `tools/call` buffers output, jobs hitting `AwaitingApproval` are cancelled (`is_error: true`), and auto-sessions are non-durable with stable profiles only. Optional; embedders can disable it via `ServerPolicy::with_mcp_edge(false)`. |
| `DELETE <base>/mcp` | Terminate an auto-opened `Mcp-Session-Id` session and reclaim its ephemeral workspace (`204 No Content`). |
| `GET` / `HEAD <base>/mcp` | Returns `405 Method Not Allowed` (`Allow: POST, DELETE`) for MCP/SSE/non-HTML clients, or a static HTML notice referencing MCP and AXP for browsers (`Accept: text/html`). |
| `POST` / `GET <base>/job/attach` | Server-Sent Events stream of one job's log or structured frames. |
| `POST` / `GET <base>/state/subscribe` | Resumable Server-Sent Events stream of host-state change notifications (`StateChangeEvent`). |
| `GET <base>/channel/attach` | WebSocket upgrade for interactive channel I/O (`axp.channel` `0.1`). Authenticates with `Authorization: Bearer <cap_token>` or `?ticket=<ticket>` from `channel.attach_ticket`. Browser `Origin` headers require explicit opt-in via `channel_allowed_origins` (default rejects `Origin` with `403 Forbidden`). |
| `PUT <base>/artifacts` | Store raw artifact bytes. Returns `201 Created` JSON `ArtifactMeta`. |
| `GET <base>/artifacts/{id}` | Fetch artifact bytes with `ETag`, `Content-Type`, and `Range` support. |

`GET <base>` returns the discovery document. It has `protocol`, `protocol_version` (the newest version), `supported_versions` (every version the server accepts, given `--min-protocol-version`), `title`, `summary`, `spec_url`, `docs_url`, `endpoints` and `quickstart`. Each value in `endpoints` is an absolute path that already includes the base path. With `--base-path /axp`, `endpoints.rpc` is `/axp` and `endpoints.attach` is `/axp/job/attach`. Join these paths to the scheme, host and port of the server, not to a URL that has the base path.

For local ephemeral-port desktop hosts, `axp_transport::LocalEndpointGuard` writes `0600` manifests to `<run_dir>/<app>/<pid>.json` and `latest.json` (`$AXP_RUNTIME_DIR` or `$XDG_RUNTIME_DIR/axp`), and `axp_client::Client::connect_local("<app>")` discovers and connects to live loopback instances automatically.
On Unix, `axp serve` defaults to a `0600` Unix domain socket (`--socket <PATH>`, default `<runtime_dir>/axp.sock`) at base path `/`. Pass `--addr <socket-addr>` to opt into TCP (requires `--bootstrap-token-file` / `AXP_BOOTSTRAP_TOKEN` and `--workspace-root`).

For terminal agents and interactive use, `axp` ships first-party CLI client commands: `axp connect [<url> | --socket <path> | --local <app>] [--token-file <path> | --token-stdin]` (defaults to the local Unix socket on Unix when bare), `axp index`, `axp describe <name>`, `axp run <capability> [--params <json>] [--wait-approval]`, `axp respond <job_id> <approval_id> --approve|--reject [--input <json>] [--wait-approval]`, `axp artifact get <id> [-o <path>]`, and `axp disconnect`.

Optional Cargo features: `axp-proto` provides `rkyv` for zero-copy derives, `axp-transport` provides `sonic` for `sonic-rs` JSON handling, and `axp-client` provides `tls` (`reqwest/rustls`, enabled in `axp-cli`).

Middleware enforces four HTTP rules on every route:

- `Origin`: Requests carrying an `Origin` header fail with `403 Forbidden`, except `GET <base>/channel/attach` when the origin is explicitly allowlisted via `channel_allowed_origins`.
- `Host`: Requests with a missing, duplicate, malformed, or disallowed `Host` (outside loopback and `--allow-host`) fail with `403 Forbidden`.
- `Content-Type`: `POST <base>` (and `<base>/`) and `POST <base>/mcp` require one `application/json` header or fail with `415 Unsupported Media Type`.
- Body size: Request bodies are capped at 8 MiB.
Every JSON-RPC request needs `"jsonrpc": "2.0"`, a `method`, and `params`.

## Authentication

When `AXP_BOOTSTRAP_TOKEN` or `--bootstrap-token-file` is set, `session.open` requires `Authorization: Bearer <token>`.

`session.open` returns `session_id` and `cap_token`. Authenticate subsequent calls by route:

- `POST <base>`: Pass `session_id` and `cap_token` in `params`, or via `x-axp-session-id` and `Authorization: Bearer <cap_token>` headers.
- `POST <base>/job/attach` and `POST <base>/state/subscribe`: Pass `Authorization: Bearer <cap_token>` and a JSON request body (no ticket needed).
- `GET <base>/job/attach` and `GET <base>/state/subscribe`: Pass `Authorization: Bearer <cap_token>` with `session_id` (query or `x-axp-session-id` header), or a single-use 30s `?ticket=<ticket>` minted via `job.attach_ticket`. Query-string `cap_token` is rejected with `401 Unauthorized`. Resume with `Last-Event-ID` (`id + 1`) or `from_offset`/`from_seq`.
- `GET <base>/channel/attach`: Pass `Authorization: Bearer <cap_token>` with `session_id` (query or `x-axp-session-id` header), or a single-use 30s ticket via `GET <base>/channel/attach?channel_id=<id>&role=<observe|control>&ticket=<ticket>` minted via `channel.attach_ticket`, with optional `control_epoch=<epoch>` for unacknowledged-frame settlement. Query-string `cap_token` is rejected with `401 Unauthorized`.
- `POST <base>/mcp` and `DELETE <base>/mcp`: Either explicit AXP mode (`Authorization: Bearer <cap_token>` + `x-axp-session-id` on `POST`), or MCP auto-session mode (`Authorization: Bearer <bootstrap_token>` required on `initialize` **and** on every follow-up `POST`/`DELETE` alongside `Mcp-Session-Id`, unless loopback-only `allow_unauthenticated_mcp_auto_session` is enabled; that mode requires a loopback TCP peer or Unix socket in addition to a loopback `Host` header, and must not be used behind a local reverse proxy because the proxy makes every caller look local). Mixing `x-axp-session-id` and `Mcp-Session-Id` returns `400 Bad Request`.
- `PUT <base>/artifacts` and `GET <base>/artifacts/{id}`: Require both `Authorization: Bearer <cap_token>` and `x-axp-session-id` headers (plus `artifact.read(<id>)` or `artifact.read(*)`, enforced by default; opt out via `ServerPolicy::with_enforce_artifact_read_grant(false)`).

An unknown session, expired or closing session, and wrong token return the same `UNAUTHORIZED` error. The error does not reveal whether a session exists.

## Server restarts

`session.open` returns `lifecycle.durable`. It is `true` when the server runs with `--state-dir`, except for MCP auto-sessions. A durable session keeps its id and `cap_token` across a server restart. The server stores only a SHA-256 digest of the token.

After a restart:

- `job.status` of a job that had finished returns its status, and `job/attach` replays its logs.
- With `--reattach-window-secs 0` (default), a job that had not finished returns `interrupted` and never runs again; with `--reattach-window-secs > 0`, keeper-backed command jobs keep running across restarts within the window.
- `job.start` with a known `idempotency_key` and the same request returns the recorded job. A different request returns `conflict` (`-32005`) with reason `idempotency_conflict`.
- With `--reattach-window-secs 0` (default), `channel.status` of a channel that was open returns `closed` with `close_reason: "interrupted"`, and a retried `channel.open` with its `idempotency_key` returns that channel and starts nothing; with `--reattach-window-secs > 0`, keeper-backed terminal channels keep running across restarts within the window.
- `state/subscribe` event numbers continue above every number issued before the restart.
- `lifecycle.reattach_running` is `false` when `--reattach-window-secs` is `0` (default) or when the session binds an environment that does not survive restarts (`survives_restart: false`). Code-mode jobs, in-process jobs, VM environment trees, and trees started past `--max-keepers` report `reattachable: false`.
- With `--reattach-window-secs <N>` (`N > 0`, max `86400`, requires `--state-dir`) and `--max-keepers <N>` (default `256`), `lifecycle.reattach_running` is `true`:
  - Command jobs and terminal channels run under per-tree keeper processes that survive server restarts within the window, on Linux, macOS and Windows. This includes trees in `oci` environments.
  - Right after a restart, the server does not know a terminal's lease until its keeper answers. An attach, a `lease.*` call and a `state.read` of the lease wait up to 5 seconds. Then they fail with `details.reason: "resource_unavailable"` and `retryable: true`. `channel.status` then omits `lease`. Send the request again.
  - After a restart, attach to the terminal channel again with `from_seq` to read the output you missed. `hello.up_next_seq` is the `seq` of your next input frame. On a lease-managed channel, pass your last `control_epoch`: `hello.prior_epoch_end_seq` is one past the last input frame that reached the terminal.
  - `JobStatusResponse.reattachable` reports `true` for keeper-backed jobs, `false` when `max_keepers` is exhausted or `0`, and is omitted when `--reattach-window-secs` is `0`.
  - Grants overlapping `--state-dir` fail `session.open` and `job.start` with `grant_unenforced` (`reserved_path`) on every tier, including `dev-none`.
  - Run `axp state stop --state-dir <PATH>` after stopping the server to terminate all kept process trees and finalize their durable records. A tree in an `oci` environment ends when the reattach window passes.
  - An embedder that sets a reattach window must call `axp_core::run_helper_if_requested()` at process entry, before it starts logging or an async runtime. One that calls `AxpRuntime::enable_durable_with_reattach` itself must also pass the result to `AppState::with_restored_state` before it serves. Without it, the startup sweep ends the trees it restored.
  - Under `systemd`, `KillMode=control-group` (default) or `KillMode=mixed` kills keeper processes on restart; set `KillMode=process` so keepers survive `systemctl restart`, and run `axp state stop --state-dir <PATH>` after `systemctl stop`.

## Methods

On `1.x` sessions, requests reject unknown fields (except `x-*` vendor fields), a field that appears twice in one object (`duplicate_field`), unknown enum values (`unknown_value`), integers above `2^53 - 1` (`integer_out_of_range`), and bare tool names without `tool:` (`unknown_grant`). `0.1.0` is refused. `0.2.0` is deprecated and can be disabled with `--min-protocol-version 1.0.0`. No session reads its workspace without an explicit `fs.read($workspace)` grant.

| Method | Params | Result |
| ------ | ------ | ------ |
| `session.open` | `1.0.0`: `protocol_version` (`"1.0.0"`), `profiles` (optional map; omitted enables stable profiles only), `required_profiles`, `required_guarantees`, `resources` (`ResourceRef[]`), `sandbox_tier`, `capabilities` (`$workspace` paths, `tool:<name>`). `0.2.0` deprecated compat: `protocol_version: "0.2.0"`. | `session_id`, `granted_tier`, `cap_token`, `protocol_version`, `host_id`, `resources`, `profiles`, `grants`, `lifecycle` |
| `session.delegate` | `session_id`, `cap_token`, `capabilities` (optional array), `resources` (optional `ResourceRef[]`), `ttl_secs` (optional), `allow_in_process_providers` (optional bool) | `session_id`, `granted_tier`, `cap_token`, `resources`, `grants` |
| `session.close` | `session_id`, `cap_token` | `ok` |
| `session.audit` | `session_id`, `cap_token` | `events` (each with `ts_millis`, `event`, and event fields) |
| `axp.index` | `session_id`, `cap_token`, `namespace` (optional), `query` (optional), `limit` (optional), `cursor` (optional) | `entries` (`name`, `desc`), `next_cursor` (optional) |
| `axp.describe` | `session_id`, `cap_token`, `name` | `signature`, `schema`, `output_schema` (optional), `annotations` (optional) |
| `axp.describe_batch` | `session_id`, `cap_token`, `names` (string array) | `capabilities` (map of name to detail) |
| `state.list` | `session_id`, `cap_token`, `prefix` (optional) | `entries` (`uri`, `content_type`, `revision`) |
| `state.read` | `session_id`, `cap_token`, `uri` | `uri`, `content_type`, `revision`, `value` |
| `state.read_batch` | `session_id`, `cap_token`, `uris` (string array) | `entries` (map of URI to state entry) |
| `job.start` | `session_id`, `cap_token`, payload ([Job payloads](#job-payloads)), `cwd` (optional), `capabilities` (optional), `idempotency_key` (optional), `dry_run` (optional), `expected_revision` (optional), `wait_ms` (optional) | `job_id`, plus optional `status`, `result`, `revision`, `undo_token`, `artifacts` |
| `job.status` | `session_id`, `cap_token`, `job_id` | `job_id`, `status` (`pending`, `running`, `awaiting_approval`, `exited`, `killed`, `failed`, `interrupted`), `seq`, optional `detail` (`ErrorDetail` on `failed`), optional `reattachable` (`bool`, present when `reattach_window > 0`) |
| `job.cancel` | `session_id`, `cap_token`, `job_id` | `ok` |
| `job.respond` | `session_id`, `cap_token`, `job_id`, `approval_id`, `decision` (`approve` or `reject`), `input` (optional) | `ok` |
| `job.attach_ticket` | `session_id`, `cap_token`, `kind` (`"job"` with `job_id`, or `"state_subscribe"` with optional `prefix`) | `ticket`, `expires_at_millis` |
| `channel.open` | `session_id`, `cap_token`, `kind` (`"terminal"`), `resource` (optional), `params` (optional, kind-specific: `argv`, `cwd`, `env`, `cols`, `rows`, `term`), `bindings` (optional), `idempotency_key` (optional) | `channel_id`, `kind`, `state`, `directions`, `binding`, `limits` |
| `channel.status` | `session_id`, `cap_token`, `channel_id` | `channel_id`, `kind`, `state`, `owner_session_id`, `attachments`, `down_seq`, `up_seq`, optional `close_reason`, optional `detail` |
| `channel.list` | `session_id`, `cap_token`, optional `kind` | `entries` (array of `channel.status` objects) |
| `channel.close` | `session_id`, `cap_token`, `channel_id` | `ok` |
| `channel.attach_ticket` | `session_id`, `cap_token`, `channel_id`, `role` (`"control"` or `"observe"`) | `ticket`, `expires_at_millis` |
| `lease.acquire` | `session_id`, `cap_token` (optional), `channel_id`, `mode` (`if_free`, `request`, `takeover`), `ttl_ms` (optional), `actor` (optional), `note` (optional) | `lease_id`, `state`, `channel_id`, `control_epoch`, optional `depth`, optional `expires_at_millis` |
| `lease.renew` | `session_id`, `cap_token` (optional), `lease_id`, `ttl_ms` (optional) | `lease_id`, `expires_at_millis` |
| `lease.release` | `session_id`, `cap_token` (optional), `lease_id`, `restore` (optional bool) | `ok`, `control_epoch` |
| `environment.create` | `session_id`, `cap_token`, `template`, `capabilities`, `required_guarantees` (optional), `idempotency_key` (optional) | `EnvironmentReport` (`environment_id`, `generation`, `template`, `state`, optional `owner_session_id`, `host_managed`, `tier`, `grants`, `guarantees`, `runs_inside`, `limits`, `created_at_millis`, optional `error`) |
| `environment.status` | `session_id`, `cap_token`, `environment_id`, `wait_ms` (optional, `<= 60000`) | `EnvironmentReport` |
| `environment.list` | `session_id`, `cap_token` | `environments` (array of `EnvironmentReport`), `templates` (with `survives_restart`, `shares_supported`, and `guarantees`) |
| `environment.remove` | `session_id`, `cap_token`, `environment_id` | `EnvironmentReport` |

`session.open` accepts `sandbox_tier` values `kernel-lsm`, `container`, `process-token`, and `dev-none` (`allow_dev_none` defaults to `false`). See [Sandbox tiers](../README.md#sandbox-tiers) in the README for what each tier enforces.

On Windows, `process-token` runs commands and ConPTY terminal channels inside an AppContainer token bound to a Win32 Job Object (`proc.tree_teardown` on `proc.spawn`, also advertised on `dev-none`):
- **LPAC vs Standard AppContainer:** `windows_appcontainer_mode` (`auto`, `lpac`, or `standard`) controls whether Less Privileged AppContainer (LPAC) is probed (`lpac` fails closed instead of falling back to Standard AppContainer). `fs.read_scope` and `fs.write_scope` are advertised only when LPAC is active.
- **ACL walk limit:** `max_grant_walk_objects` (default `1_000_000`, must be `> 0`) bounds AppContainer ACL labelling walks; skipped hard links or reparse points emit a `grant_acl_partial` audit event.
- **Error reasons (`details.reason`):** `path_reserved`, `batch_program`, `command_multiline`, `command_too_long`, `program_not_found`, and `cpu_time_limit` (on `timeout` errors).

`net.connect(<host>[:<port>])` grants network egress and reports the `net.egress_scope` guarantee on Linux `kernel-lsm` and macOS `process-token`. Windows `process-token` has no egress backend and refuses it with `egress_backend_unavailable`. Hosts may be DNS names (domain-suffix matching), `=<name>` for exact host matching, IPv4 literals, or bracketed IPv6 literals (`[::1]:443`). Sandboxed tiers (`kernel-lsm`, `process-token`) reject `localhost`, wildcards, single-label names, non-ASCII names, and public suffixes; `dev-none` permits them without enforcement. When egress cannot be enforced or initialized, `session.open` or `job.start` fails closed with `grant_unenforced` and `details.cause` set to `egress_backend_unavailable`, `egress_setup_failed`, or `egress_limit`.

When `axp.terminal` `0.1` is negotiated on Linux, macOS, or Windows, `pty.open` expands to `channel.open(terminal)`, `channel.control(terminal)`, and `channel.observe(terminal)`. Without `axp.terminal`, `pty.open` fails closed with `grant_unimplemented`.

When `axp.terminal` (`snapshot` optional member) and `axp.state` are negotiated, `state://channel/<channel_id>/screen` exposes the terminal screen snapshot via `state.read`, gated by `channel.observe(terminal)` or `channel.control(terminal)` grants.

When `axp.lease` `0.1` (depends on `axp.channel`) is negotiated or a channel kind is in `lease_managed_kinds` (default `["terminal"]`), control leases govern channel input. `channel.takeover(<kind>[,<channel_id>])` (guarantee `channel.takeover_gate`) authorizes `mode: "takeover"`. WebSocket attachments exchange `role`, `role_ack`, `lease_request`, and `lease_granted` control frames; `state://channel/<channel_id>/lease` exposes `LeaseStateView`. Errors use `details.reason` values `lease_not_held`, `lease_unsupported`, and `control_taken` (also sent before closing displaced non-lease-aware controllers).

When `axp.environment` `0.1` (optional member `create`) is negotiated, sessions can manage and bind execution environments:
- **Resource kind:** `environment` (`{"kind":"environment","id":"<environment_id>"}`) binds a session to an existing environment.
- **Grants:** `environment.create(<template>)`, `environment.observe(<id>)`, `environment.bind(<id>)`, and `environment.remove(<id>)` (exact targets; no `*` wildcards).
- **Guarantees:** `env.process_isolation`, `env.host_fs_scope`, `env.host_ipc_none`, `env.network_none`, and `env.kernel_isolation` on VM providers (`vz`, `hcs`), alongside `proc.tree_teardown` on `proc.spawn` and terminal grants in bound sessions.
- **VM policy & failure causes:** `ServerPolicy` adds `max_environments_creating` (default `4`) and `vm_kit_override_sha256`; environment errors may include `details.cause` values `path_form`, `too_many`, `mount_below`, `filesystem_unsupported`, and `share_identity_unsupported`.
- **State:** `state://environment/<id>` exposes environment status via `state.read` when authorized by `environment.observe(<id>)` (or `bind`, `remove`, or owner).
- **Bound-session exceptions:** A session bound to an `environment` resource may run `command` jobs and `terminal` channels without a `workspace` resource, evaluates grants against the `container` tier, and enforces `environment_grant_mismatch` on channel control attach, `lease.acquire`, and takeover if the caller's environment grants do not match.
- **Error reasons (`details.reason`):** `environment_template_unknown`, `environment_grant_class`, `environment_path_reserved`, `environment_share_invalid`, `environment_write_without_read`, `environment_cwd_invalid`, `environment_tier_mismatch`, `environment_required`, `environment_job_unsupported`, `environment_grant_mismatch`, `environment_policy_denied`, `environment_host_managed`, `environment_backend_unavailable`, and `environment_not_ready`.

`job.attach` and `state.subscribe` are streaming SSE endpoints, not JSON-RPC methods. Calling them through `POST <base>` returns `INVALID_REQUEST` pointing to `POST`/`GET <base>/job/attach` and `POST`/`GET <base>/state/subscribe`.

### Example: open a session

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"session.open","params":{"protocol_version":"1.0.0","resources":[{"kind":"workspace","id":"/absolute/path/to/project"}],"sandbox_tier":"dev-none","capabilities":["fs.read($workspace)","proc.spawn"]}}'
```

The response has this shape:

```json
{"jsonrpc":"2.0","id":1,"result":{"session_id":"<session_id>","granted_tier":"dev-none","cap_token":"<cap_token>","protocol_version":"1.0.0","host_id":"workstation-01","resources":[{"host":"workstation-01","kind":"workspace","id":"/absolute/path/to/project"}],"profiles":{"axp.core":{"version":"1.0"},"axp.execution":{"version":"1.0","optional":["command","capability"]},"axp.state":{"version":"1.0"},"axp.artifact":{"version":"1.0"}},"grants":[{"grant":"fs.read($workspace)","enforced_by":"none","guarantees":[]},{"grant":"proc.spawn","enforced_by":"runtime","guarantees":["proc.spawn_gate"]}],"lifecycle":{"durable":false,"reattach_running":false}}}
```

## Host presence (`state://host/presence`)

`state://host/presence` is the normative host-state URI under `axp.state` `1.0` for cooperative UI/host presence:

| Field | Type | Meaning |
| ----- | ---- | ------- |
| `actor` | string (`"human"` \| `"agent"` \| `"idle"`; open set) | Currently active actor on the host |
| `busy` | boolean | Whether the host is busy with an active interaction |
| `updated_at_millis` | integer (`<= 2^53 - 1`) | Unix epoch milliseconds when presence last changed |
| `reason` | string (optional) | Short human-readable reason (e.g. `"dragging slider"`) |

Other `state://host/*` URIs are reserved; `state://channel/*` and `state://environment/*` belong to their `0.x` previews.

## Job payloads

`job.start` reads the payload fields at the top level of `params`. The `kind` field selects the payload type.

| `kind` | Profile | Fields | Grant that the check requires |
| ------ | ------- | ------ | ----------------------------- |
| `command` | `axp.execution` `1.0` | `command`: shell string, run with `sh -c` | `proc.spawn` |
| `capability` | `axp.execution` `1.0` | `name`: registry capability name. `params`: JSON object passed to the resolver | `tool:<name>` |
| `code` | `axp.code` `0.1` (preview) | `code`: base64 WebAssembly component. `lang`: optional, must be `wasm-component` when present | None beyond the job capabilities check |

The `cwd` field is relative to the workspace. The `capabilities` field lists job-level grants. Each job grant must fit inside the session grants.

Code mode (`kind: "code"`) is a `0.1` preview (`axp.code`). It requires `--allow-code-jobs` on `axp serve` (off by default) and the `codemode` feature on `axp-core` and `axp-transport`. The code runs inside the server process, not in the sandbox of the session. Without the switch, `job.start` for `kind: "code"` returns `-32003` (`NOT_IMPLEMENTED`), and a `1.x` session gets no `axp.code` profile. A restored session keeps its place when the switch is off, and loses `axp.code`.

### Example: start a command job

```bash
curl -s http://127.0.0.1:7300/ \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"job.start","params":{"session_id":"<session_id>","cap_token":"<cap_token>","kind":"command","command":"echo hello"}}'
```

The response contains `{"job_id":"<job_id>"}` inside `result`.

## Discovery

`axp.index` returns only the capabilities that the session can use. A session can use a capability when it holds a matching `tool:<name>` grant.

The built-in capabilities are:

| Name | Params | Runs |
| ---- | ------ | ---- |
| `git_diff` | None | `git -c core.pager=cat -c core.fsmonitor=false diff --no-ext-diff --no-textconv` |
| `git_log` | None | `git -c core.pager=cat -c core.fsmonitor=false log --no-ext-diff --no-textconv --oneline -20` |
| `read_file` | `path` (string) | `cat -- <path>` (workspace files, or outside workspace with `fs.read(<path>)`) |

A capability description must:

- Contain 10 to 120 bytes.
- Contain no line break.
- Not only repeat the capability name.

Registration fails with a description-quality error when a description breaks a rule.

### Input schemas

`job.start` checks the `params` of a capability against its `schema` before the tool runs. The server enforces JSON Schema 2020-12. A provider with a keyword that the server cannot enforce fails to register, and the error names the tool and the place in the schema.

| Keywords | Behavior |
| -------- | -------- |
| `type`, `enum`, `const`, `pattern`, and the number, string, array and object rules | Enforced |
| `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else`, `dependentSchemas` | Enforced |
| `$ref` to a place in the same schema, such as `#/$defs/node` | Enforced |
| `format`, `title`, `description`, `default`, `examples`, and names that start with `x-` | Accepted and not checked |
| `unevaluatedProperties`, `unevaluatedItems`, `$dynamicRef`, `$anchor`, a `$ref` to another document, and unknown keywords | Refused |

`pattern` follows ECMA-262 without lookaround and backreferences. The server refuses a pattern that uses them.

## Streaming logs

Non-browser clients stream via `POST <base>/job/attach` with `Authorization: Bearer <cap_token>` and a JSON body (`session_id`, `job_id`, optional `from_offset`, optional `format`).

`GET <base>/job/attach` accepts either `Authorization: Bearer <cap_token>` (with `session_id` query or `x-axp-session-id` header) or a single-use 30s `?ticket=<ticket>` minted via `job.attach_ticket` (redacted from URI logs, bound to one session/target, and invalidated when the session closes or expires). Query-string `cap_token` is rejected with `401 Unauthorized`.

| Parameter | Required | Meaning |
| --------- | -------- | ------- |
| `session_id` | No | Session that owns the job (or pass `x-axp-session-id` header; omitted when using `ticket`). |
| `ticket` | No | Single-use 30s attach ticket from `job.attach_ticket` (for `EventSource` / browser clients). |
| `job_id` | Yes | Job to attach to (must match the ticket's bound `job_id` when `ticket` is used). |
| `from_offset` | No | Sequence number to resume from. Default `0`. |
| `format` | No | `0.2.0` only: `log` (default) or `structured`. On `1.x`, `format` is undefined and streams always emit `JobEventFrame`. |

When `Last-Event-ID` parses as a `u64`, the stream resumes at `id + 1` instead of `from_offset`. If the requested sequence falls outside the retained buffer, the endpoint returns `409 Conflict` (`-32005` `replay_gap` with `earliest_seq` and `latest_seq`).

A session keeps the output of its most recent finished jobs, 128 by default. An older finished job without an `idempotency_key` is removed. An older job with a key keeps its status, result and artifacts, and loses its log and event stream: every read of them returns `replay_gap`.

Each SSE event sets `id` to the sequence `seq`. On `1.x` sessions (and on `0.2.0` with `format=structured`), `data` holds a `JobEventFrame` tagged by `kind`:

| `kind` | Fields |
| ------ | ------ |
| `log` | `job_id`, `seq`, `ts_millis`, `stream` (`stdout` or `stderr`), base64 `data` |
| `progress` | `job_id`, `seq`, `ts_millis`, `percent`, `message`, optional `metrics` |
| `result` | `job_id`, `seq`, `ts_millis`, `value`, optional `revision`, optional `undo_token` |
| `artifact` | `job_id`, `seq`, `ts_millis`, `artifact_id`, `media_type`, `byte_len`, optional `inline_base64` |
| `awaiting_approval` | `job_id`, `seq`, `ts_millis`, `approval_id`, `summary`, `impact`, optional `input_schema` |
| `terminal` | `job_id`, `seq`, `ts_millis`, `status` |

Jobs keep running when the client disconnects. Reattach with the job id and the last `id` value received.

`POST <base>/state/subscribe` (with `Authorization: Bearer <cap_token>` + JSON body) and `GET <base>/state/subscribe` (with `Authorization: Bearer <cap_token>` or `?ticket=<ticket>` from `job.attach_ticket`; query-string `cap_token` is rejected with `401 Unauthorized`) stream host-state change notifications (`StateChangeEvent`: `seq`, `uri`, optional `content_type`, `revision`, `kind`: `updated` | `removed`, `ts_millis`) with optional `prefix`, `from_seq`, and `Last-Event-ID` (`id + 1`) resumption (returning `409 Conflict` / `-32005` `replay_gap` with `earliest_seq` and `latest_seq` if outside the retained buffer), closing automatically when the session closes/expires or the server shuts down.

## Artifacts and MCP edge

- `PUT <base>/artifacts` stores raw bytes under their lowercase SHA-256 hex digest (optional `x-axp-filename` header) and returns `ArtifactMeta`.
- `GET <base>/artifacts/{id}` returns raw bytes with `ETag`, optional `Content-Disposition` filename, and single byte-range `Range` support (`206 Partial Content`, served via `ArtifactStore::get_range` without loading the whole file on disk-backed stores).
- `POST <base>/mcp` serves `initialize`, `notifications/*`, `tools/list`, `tools/call`, `resources/list`, and `resources/read` (including `artifact://<id>`); `DELETE <base>/mcp` tears down auto-opened `Mcp-Session-Id` sessions.

## Audit events

`session.audit` accepts optional `after_seq` (integer `>= 0`) and `limit` (integer `1..=10000`) parameters for cursor pagination. Each returned entry carries a per-session monotonic `seq`, and the response includes `truncated` (true when older events were evicted by the retention cap) and `has_more` (true when additional events follow the returned page). Durable sessions (`--state-dir`) persist audit events across restarts.

`session.audit` returns events of these kinds:

| `event` | Extra fields |
| ------- | ------------ |
| `session_opened` | None |
| `session_closed` | None |
| `session_restored` | None. A host with `--state-dir` restored the session after a restart. |
| `audit_truncated` | None. Earlier audit entries were evicted when the per-session retention cap was reached. |
| `job_started` | `job_id` |
| `job_denied` | `required` (the grant that `job.start` lacked) |
| `job_finished` | `job_id`, `status` |
| `approval_requested` | `job_id`, `approval_id`, `summary` |
| `approval_responded` | `job_id`, `approval_id`, `decision` |
| `egress_denied` | `job_id` or `channel_id`, `host`, `port`, `reason` |
| `egress_summary` | `job_id` or `channel_id`, `destinations` (`[{ host, port, allowed, denied, bytes_up, bytes_down }]`), `truncated` |
| `egress_audit_truncated` | None |
| `environment_created` | `environment_id`, `generation`, `template` |
| `environment_failed` | `environment_id`, `generation`, `cause` |
| `environment_removed` | `environment_id`, `generation`, `reason`, optional `by_session_id` |
| `environment_denied` | `operation`, optional `template` or `environment_id`, `reason` |

The audit log does not record file writes or file reads.

Jobs gated by `requires_approval` or `axp serve --approve <CAP>` pause in `awaiting_approval` before spawning; rejecting finishes the job as `failed` with `details.reason = "approval_rejected"` (`forbidden`), and exceeding the approval wait timeout finishes with `details.reason = "approval_timeout"` (`timeout`).

## Error codes

| Code | Name | Meaning |
| ---- | ---- | ------- |
| -32700 | `PARSE_ERROR` | The request body is not valid JSON. |
| -32600 | `INVALID_REQUEST` | The request is not valid JSON-RPC, or it calls `job.attach` or `state.subscribe` through `POST <base>`. |
| -32601 | `METHOD_NOT_FOUND` | The method name is unknown. |
| -32602 | `INVALID_PARAMS` | The params do not match the method, or the workspace path is invalid. |
| -32603 | `INTERNAL_ERROR` | The server failed to process a valid request. |
| -32001 | `NOT_FOUND` | The capability, job, approval, state URI, or artifact does not exist. |
| -32002 | `DENIED` | The session lacks the grant or policy permission that the call requires. |
| -32003 | `NOT_IMPLEMENTED` | The runtime does not implement the requested feature. |
| -32004 | `UNAUTHORIZED` | The session is unknown, expired, or closing, or the `cap_token` is wrong. |
| -32005 | `CONFLICT` | The `expected_revision`, `replay_gap` (`earliest_seq`, `latest_seq`), `idempotency_conflict`, or resource state conflicts. |

JSON-RPC errors include structured `error.data` (`ErrorDetail`: `kind`, `retryable`, optional `retry_after_ms`, optional `field_path`, and optional `details` such as `details.reason`, `earliest_seq`, `latest_seq`, or `missing`). `schemas/v1.0/error-reasons.json` is the catalog of every `details.reason` that the server emits. Only a reason in the catalog is a promise. Each entry in `reasons` has:

| Field | Meaning |
| ----- | ------- |
| `reason` | The `details.reason` string |
| `stability` | `stable`, or `preview` for a reason of a preview profile that can change in a minor version |
| `origin` | Where the reason appears: `error` (JSON-RPC or HTTP error), `control_frame` (channel WebSocket) or `job_detail` (failed job) |
| `kind` | The `ErrorDetail.kind` that comes with it |
| `jsonrpc_code` | The JSON-RPC code, or none for a frame with no code |
| `methods` | The methods and routes that emit it |
| `when` | What causes it |

`http_status_by_jsonrpc_code` maps each code to its HTTP status (`-32602` to 400, `-32004` to 401, `-32002` to 403, `-32001` to 404, `-32005` to 409, `-32003` to 501, any other to 500). `not_a_promise` lists text that clients must not parse: the `message` of an error and the `reason` string of a failed job. The set of reasons is open. A client that meets an unknown reason decides from the JSON-RPC code and `retryable`.

## CLI exit codes and `--json` output

For `axp serve`, `connect`, `index`, `describe`, `run`, `respond`, `artifact`, `disconnect`, and `state` (RFC 0010 §10):

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success |
| `1` | Runtime or remote error |
| `2` | CLI usage or argument validation error |
| `75` | Job paused awaiting approval (returned by `axp run` / `axp respond` without `--wait-approval`) |
| Job exit code | Returned by `axp run` / `axp respond` when the remote job exits non-zero (non-exit failures return `1`) |

### `--json` output

| Command | `--json` output shape |
| ------- | --------------------- |
| `axp serve` | Not supported; prints startup line (`AXP runtime listening on ...`) |
| `axp connect` | `{"url", "title", "protocol_version", "session_id", "granted_tier", "replaced_session_id"?}` |
| `axp index` | `{"entries": [{"name", "desc"}], "next_cursor"?}` |
| `axp describe <name>` | `{"signature", "schema", "output_schema"?, "annotations"?}` |
| `axp run <cap>` | `{"job_id", "status", "result", "artifacts", "logs"}` (adds top-level `"approval_id"` and `"summary"` when `status.status == "awaiting_approval"`) |
| `axp respond <job_id> <approval_id>` | Same as `axp run <cap>` |
| `axp artifact get <id> -o <path>` | `{"id", "path", "content_type", "bytes", "sha256_verified"}` |
| `axp disconnect` | `{"disconnected": true}` |
| `axp state stop --state-dir <path>` | `{"state_dir", "stopped_keepers", "killed_groups", "finalized_jobs", "finalized_channels"}` |

### Approvals (`--wait-approval` and `axp respond`)

When a job pauses in `awaiting_approval` without `--wait-approval`, `axp run` (and `axp respond` if a follow-up prompt fires) exits with code `75`:

- With `--json`, stdout receives the JSON object above (including `status.status == "awaiting_approval"`, `approval_id`, and `summary`) and stderr stays empty.
- Without `--json`, stderr names `job_id`, `approval_id`, `summary`, and the exact `axp respond` command (including `--profile <name>` when a named profile is active).

Use `axp respond <job_id> <approval_id> --approve|--reject [--input <json>] [--wait-approval] [--json]` to resolve a pending prompt and stream the job to completion. Pass `--wait-approval` to `axp run` or `axp respond` to stay attached while an operator or host resolves the approval externally.

### CLI profiles and state directory

Client subcommands (`connect`, `index`, `describe`, `run`, `respond`, `artifact get`, and `disconnect`) persist the active session under the CLI state directory:

- `AXP_CLI_STATE_DIR`: overrides the base state directory.
- Default base state directory when `AXP_CLI_STATE_DIR` is unset:
  - Linux: `$XDG_STATE_HOME/axp` or `~/.local/state/axp`
  - macOS: `$XDG_STATE_HOME/axp` or `~/Library/Application Support/axp`
  - Windows: `%LOCALAPPDATA%\axp`
- Default profile path (no `--profile` and `AXP_PROFILE` unset or empty): `<state-dir>/profile.json`.
- Named profile path (`--profile <name>` or `AXP_PROFILE=<name>`): `<state-dir>/profiles/<name>.json`.
- `--profile` takes precedence over `AXP_PROFILE`. Profile names must be 1–64 ASCII characters in `[A-Za-z0-9._-]`, must not start with `.` or `-`, must not contain path separators, and must not match reserved Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`). Invalid names fail with exit code `2`.

When `axp connect` targets a profile that already contains a saved session, it opens the new session first (so a failed connect leaves the existing profile intact), makes a best-effort `session.close` request to the old session with a 2-second timeout, atomically saves the new profile, and reports the replacement (`Replaced previous session <old_id> in profile <name|default>.` on stderr, or `"replaced_session_id"` in `--json` output).
