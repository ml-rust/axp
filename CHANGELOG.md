# Changelog

All notable changes to this project appear in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-10

### Added

- `studio`: desktop apps can share one assistant runtime (activity feed, LLM client, tool loop, and local server) instead of keeping their own copy. Depend on the new `axp-studio` crate and describe your app's tools to it.
- `discovery`: add unauthenticated L0 endpoint discovery on `GET`/`HEAD <base>` (content-negotiated JSON, Markdown, plain text, and static HTML with representation-scoped `ETag`), configurable `--base-path` mounting (e.g. `/axp`), optional MCP edge toggle (`ServerPolicy::with_mcp_edge`) with browser-friendly HTML notice on `GET <base>/mcp`, and `axp_client::Client::discover()`.
- `protocol`: export `DiscoveryDocument`, `DiscoveryEndpoints`, `LocalEndpointManifest`, `StateChangeEvent`, `StateSubscribeRequest`, `HOST_PRESENCE_URI`, `HostPresence`, `MIN_CAPABILITY_DESC_LEN`, and `MAX_CAPABILITY_DESC_LEN` from `axp-proto`.
- `state`: implement resumable `GET <base>/state/subscribe` SSE change streams (`Last-Event-ID + 1`, prefix filtering, clean teardown on `session.close`, delegated TTL expiry, and server shutdown), lazy on-demand `StateProvider` + `HostStateStore::notify_changed`, cooperative `HOST_PRESENCE_URI` (`state://host/presence`) helpers, and `axp_client::Client::subscribe_state()`.
- `local-discovery`: add cross-OS `LocalEndpointGuard` (`0700`/`0600` atomic `<pid>.json` + `latest.json`, dead-PID pruning, RAII drop cleanup) in `axp-transport` and `Client::connect_local()` / `discover_local()` in `axp-client`.
- `artifacts`: add pluggable `ArtifactBackend` trait with `InMemoryArtifactBackend` and restart-persistent `DiskArtifactBackend` (`0700`/`0600`, `seek`/`take` byte ranges), optional `filename` on `ArtifactMeta`/`ArtifactRef` (`x-axp-filename` + `Content-Disposition`), `RuntimeCapability::ArtifactRead` enforcement (`ServerPolicy::with_enforce_artifact_read_grant`), and streaming SHA-256-verified `Client::download_artifact_to_writer`.
- `policy`: add `ServerPolicy` defaults/ceilings (`DefaultWorkspace::{PerSessionSubdir, Shared}`, `default_capabilities`, `max_capabilities`, `default_sandbox_tier`, `allow_in_process_providers`).
- `mcp`: add hardened `POST`/`DELETE <base>/mcp` auto-sessions (256-bit CSPRNG `Mcp-Session-Id`, auth-first bootstrap verification, concurrency cap & TTL eviction, `MCP-Protocol-Version` negotiation, `Accept` `406` check, non-hanging `AwaitingApproval` handling, and `mcp_expose_resources` toggle).
- `cli`: enable opt-in `tls` (`reqwest/rustls`) on `axp-client` and add `axp connect`, `axp index`, `axp describe`, `axp run`, `axp artifact get`, and `axp disconnect` subcommands (atomic `0600` profile without persisting `bootstrap_token`, single-threaded Tokio runtime).

### Changed

- `protocol`: make `SessionOpenRequest.workspace`, `sandbox_tier`, and `capabilities` optional (`Option<...>`) so omitted `capabilities` uses server defaults while explicit `[]` requests zero grants; `GET <base>` now returns `200 OK` L0 discovery instead of `405`.

### Fixed

- `runtime`: return immediately from `job.start(wait_ms)` when a job pauses on `AwaitingApproval`, and reclaim closed sessions' jobs via `evict_terminal_for_session(0)` in `close_session` and `finish_job`.
- `client`: track `scan_offset` in `SseFrameDecoder` so large multi-chunk SSE lines decode in `O(N)` instead of `O(N^2)`.

### Security

- `http`: reject HTTP requests with a missing `Host` header (`403 Forbidden`) in `axp-transport`.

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
