# Changelog

All notable changes to this project appear in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `proto`: add `axp.lease` `0.1` profile (`LeaseAcquireRequest`/`Response`, `LeaseRenewRequest`/`Response`, `LeaseReleaseRequest`/`Response`, `LeaseStateView`), `role`/`role_ack`/`lease_request`/`lease_granted` WS control frames, and `control_epoch` on `hello`.
- `core`: add control-lease state machine, takeover, return stack, `channel.takeover(<kind>[,<channel_id>])` (`channel.takeover_gate`), `lease_managed_kinds`, and `state://channel/<id>/lease`.
- `transport`: add `lease.acquire`, `lease.renew`, and `lease.release` JSON-RPC methods, `control_epoch` query param on `GET <base>/channel/attach`, and `lease_not_held`/`lease_unsupported`/`control_taken` error reasons.
- `client`: add `lease_acquire`, `lease_renew`, `lease_release`, `role_ack`, and `control_epoch` support on `Client` and `ChannelConnection`.

### Changed

- `policy`: on hosts offering `axp.lease`, terminal channels are now lease-managed by default (`ServerPolicy.lease_managed_kinds = ["terminal"]`), so RFC 0003 clients can be closed with `control_taken` (`1008`) and have queued input discarded on takeover; hosts that want legacy unmanaged RFC 0003 behavior can set `ServerPolicy::with_lease_managed_kinds(vec![])`.

## [0.4.0] - 2026-12-12

### Added

- `protocol`: add `axp.channel` `0.1` and `axp.terminal` `0.1` profiles (protocol version remains `0.2.0`), with `max_up_frames` backpressure and `up_window_full` flow-control reporting.
- `transport`: add `channel.open`, `channel.status`, `channel.list`, `channel.close`, `channel.attach_ticket`, and WebSocket `GET <base>/channel/attach` with opt-in `channel_allowed_origins`.
- `sandbox`: add Unix PTY sandbox support (`axp-sandbox::pty`, `/dev/tty` Landlock/Seatbelt baseline, and `terminal.group_teardown`).
- `state`: add `vt100` terminal screen snapshots (`state://channel/<id>/screen`) with grant-gated `state://channel/` access.
- `client`: add `axp-client` channel RPC methods and WebSocket `ChannelConnection` over TCP and Unix sockets.

## [0.3.0] - 2026-12-12

### Added

- `protocol`: implement RFC 0002 (`0.2.0`) with `ResourceRef` bindings, `$workspace` paths, profile/guarantee negotiation, `GrantReport`, `SessionLifecycle`, `interrupted` job status, and structured `ErrorDetail` responses.
- `transport` / `client`: add `job.attach_ticket` (30s single-use, session-bound, log-redacted tickets for `GET <base>/job/attach` and `GET <base>/state/subscribe`), `POST <base>/job/attach`, `POST <base>/state/subscribe`, and `Client::attach_ticket`.
- `client` / `cli`: add Unix domain socket support via `Client::new_unix` and `unix://` URLs in `axp-client`, and `axp connect --socket <PATH>` (defaulting to the local UDS on Unix when bare).
- `proto` / `studio`: add `SessionOpenRequest::v0_2` and `ResourceRef::workspace` builders on `axp-proto`, and `StudioHost::open_session_without_workspace` on `axp-studio`.
- `runtime`: add `session_idle_timeout` reaping and `replay_gap` (`409 Conflict` / `-32005`) reporting with `earliest_seq` and `latest_seq` bounds.

### Changed

- `protocol`: require explicit `fs.read($workspace)` in `0.2.0` while preserving `0.1.0` compatibility (rejecting mixed `0.1.0`/`0.2.0` fields with `version_field_mismatch`).
- `cli`: default `axp serve` to a `0600` Unix domain socket (`--socket <PATH>`, inside a `0700` directory) on Unix; opt into TCP with `--addr <socket-addr>`.

### Security

- `transport`: remove query-string `cap_token` on `GET <base>/job/attach` and `GET <base>/state/subscribe` (rejected with `401 Unauthorized`) and require both a bootstrap token (`--bootstrap-token-file` / `AXP_BOOTSTRAP_TOKEN`) and `--workspace-root` on TCP listeners.
- `policy`: default `ServerPolicy` to `allow_dev_none = false` and `enforce_artifact_read_grant = true`, and fail closed on `pty.open` (`grant_unimplemented`) and non-`dev-none` `net.connect` (`grant_unenforced`).

## [0.2.0] - 2026-12-11

### Added

- `studio`: add the `axp-studio` crate so desktop apps share one assistant runtime (activity feed with lazy AXP state/presence streaming, LLM client, tool loop, and unified loopback AXP server).
- `discovery`: add self-describing endpoint discovery in JSON, Markdown, plain text, and HTML, configurable base-path mounting, and local run-directory discovery for desktop hosts.
- `state`: add resumable SSE host-state subscriptions, on-demand state providers, and a standard host presence URI.
- `artifacts`: add pluggable disk-backed artifact storage, optional artifact filenames, read-grant checks, and streaming SHA-256-verified downloads.
- `mcp`: add automatic MCP sessions with `DELETE /mcp` teardown, protocol version negotiation, and a browser-friendly page on `GET /mcp`.
- `cli`: add `axp connect`, `index`, `describe`, `run`, `artifact get`, and `disconnect` commands.
- `client`: add opt-in `rustls` TLS support and synchronous one-round-trip tool execution helpers.
- `policy`: add configurable server defaults, capability ceilings, and request body size limits.

### Changed

- `protocol`: make workspace, sandbox tier, and capability grants optional on `session.open`, advertise `discovery`, `state-subscribe`, and `wait-ms` features, and serve discovery on `GET` at the base endpoint.

### Fixed

- `runtime`: return immediately from synchronous job waits when approval is required, reclaim finished jobs when a session closes, and report in-process capability errors without a misleading process-spawn prefix.
- `client`: fix quadratic scanning on large multi-chunk SSE lines.

### Security

- `http`: reject requests missing a `Host` header, and harden local discovery manifests and artifact storage against symlinks and non-loopback URLs.

## [0.1.0] - 2026-12-07

### Added

- `runtime`: add an embeddable in-process runtime, typed tool schemas, and synchronous job waiting.
- `client`: add token login, batch discovery and state reads, approval replies, structured streams, and artifact transfers.
- `protocol`: add v0.1 negotiation, session delegation, job approvals, dry runs, and optimistic concurrency checks.
- `discovery`: add catalog filters, pagination, batch capability inspection, and read-only host state queries.
- `artifacts`: add content-addressed artifact storage, byte-range downloads, and structured job event streams.
- `mcp`: add an inbound MCP HTTP endpoint with artifact reads and a live MCP stdio client.
- `sandbox`: add Linux resource and seccomp limits, macOS Seatbelt support, and host capability probing.

### Changed

- `features`: allow disabling WebAssembly code mode and add optional zero-copy binary types, fast JSON parsing, and `reqwest` 0.13.

### Security

- `auth`: add bearer and session headers, bootstrap tokens, and workspace-root containment flags.
- `http`: add `Host`, `Origin`, and `Content-Type` request checks, process-group cleanup, and constant-time session auth.
