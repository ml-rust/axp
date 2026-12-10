# Changelog

All notable changes to this project appear in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `studio`: desktop apps can share one assistant runtime (activity feed, LLM client, tool loop, and local server) instead of keeping their own copy. Depend on the new `axp-studio` crate and describe your app's tools to it.
- `discovery`: add unauthenticated L0 endpoint discovery on `GET`/`HEAD <base>` (content-negotiated JSON, Markdown, plain text, and static HTML with representation-scoped `ETag`), configurable `--base-path` mounting (e.g. `/axp`), optional MCP edge toggle (`ServerPolicy::with_mcp_edge`) with browser-friendly HTML notice on `GET <base>/mcp`, and `axp_client::Client::discover()`.
- `protocol`: export `DiscoveryDocument`, `DiscoveryEndpoints`, `MIN_CAPABILITY_DESC_LEN`, and `MAX_CAPABILITY_DESC_LEN` from `axp-proto`.
- `runtime`: return immediately from `job.start(wait_ms)` when a job pauses on `AwaitingApproval`.
- `security`: reject HTTP requests with a missing `Host` header (`403 Forbidden`) in `axp-transport`.
- `state`: implement resumable `GET <base>/state/subscribe` SSE change streams (`Last-Event-ID + 1`, prefix filtering, clean teardown on `session.close` and server shutdown), lazy on-demand `StateProvider` + `HostStateStore::notify_changed`, cooperative `HOST_PRESENCE_URI` (`state://host/presence`) helpers, and `axp_client::Client::subscribe_state()`.
- `local-discovery`: add cross-OS `LocalEndpointGuard` (`0700`/`0600` atomic `<pid>.json` + `latest.json`, dead-PID pruning, RAII drop cleanup) in `axp-transport` and `Client::connect_local()` / `discover_local()` in `axp-client`.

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
