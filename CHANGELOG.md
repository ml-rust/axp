# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - Unreleased

The first stable protocol release, currently in public beta as `1.0.0-beta.N`. For migration steps and Rust API changes, see [docs/UPGRADING.md](https://github.com/ml-rust/axp/blob/main/docs/UPGRADING.md).

`axp-proto`, `axp-client`, and `axp-cli` are versioned `1.0.0`. All other crates are versioned `0.11.0`.

### Added

- Stable protocol `1.0.0` with published JSON schemas (`schemas/v1.0/`) and a catalog of all server error reasons (`schemas/v1.0/error-reasons.json`).
- A language-agnostic conformance suite (`axp-conformance`) to test any AXP server or client. See [docs/CONFORMANCE.md](https://github.com/ml-rust/axp/blob/main/docs/CONFORMANCE.md).
- `axp serve --min-protocol-version <VERSION>` to reject older protocol versions (for example, pass `1.0.0` to refuse `0.2.0` clients).
- `axp serve --allow-code-jobs` to opt in to WebAssembly `code` jobs.
- `axp serve --max-capability <CAP>` (repeatable) to cap the capabilities a session can request (for example, `--max-capability 'fs.read($workspace)'` keeps file reads inside the workspace).
- `axp serve --approve <CAP>` (repeatable) to require interactive approval before starting command jobs (`proc.spawn`) or specific tools (`tool:<name>`), in addition to tools marked `requires_approval`. Rejected or timed-out jobs fail cleanly without spawning a process, and `code` jobs cannot bypass approval gates.
- `axp serve --job-limit KEY=VALUE` (repeatable) to change the resource limits of sandboxed jobs and terminals (`cpu`, `nofile`, `fsize`, `core`, `data`; `none` for no limit). Each limit stays clamped to the server's own hard limit. `ServerPolicy::with_job_limits_wire` and `AxpRuntime::set_job_limits` do the same for embedders.
- `axp serve --windows-appcontainer-mode <auto|lpac|standard>` on Windows so operators can require Less Privileged AppContainer (`lpac`) and fail closed instead of falling back to Standard AppContainer.
- Durable session audit logs (`--state-dir`) now persist across server restarts, record an `audit_truncated` marker and `truncated` flag when old entries roll off, and support cursor pagination via `after_seq` and `limit` (with per-event sequence numbers and `has_more`).
- Denied jobs now appear in the session audit log as `job_denied` events naming the missing capability.
- The discovery document now advertises all supported protocol versions.
- Strict request validation on `1.x` sessions: unknown fields, duplicate fields, unknown enum values, and integers above `2^53 - 1` are rejected with the offending field named.
- A client builder API, per-session open options, and an opt-in `preview` feature in `axp-client` for `0.x` preview profiles.
- `axp-transport` embedders can now configure `ServerPolicy` with `allowed_hosts`, `max_sessions`, `default_workspace_empty`, `default_sandbox_tier`, `server_name`, `discovery_doc_policy`, and `discovery_profile` (omitting `artifacts`/`artifact` from discovery when `axp.artifact` is disabled), plus `axp serve --max-sessions <N>`.
- Named CLI profiles (`--profile <NAME>` or `AXP_PROFILE`) so multiple CLI clients on the same machine stay isolated without overwriting each other's saved session, alongside documented `AXP_CLI_STATE_DIR` support.
- Interactive approval controls in the CLI: `axp run` exits with code `75` and structured JSON details when a job pauses for approval, `axp run --wait-approval` waits for an external decision, and `axp respond` approves or rejects a paused job and streams it to completion.
- In-process tools can now read the calling session ID, job ID, and custom `x-*` session metadata passed when the session was opened.
- Tools that return inline images now appear as native image content blocks over MCP, with malformed or oversized images stripped safely.

### Changed

- AXP now refuses to load a tool when its input schema contains a rule that AXP cannot enforce, such as a misspelled one. The error names the tool and shows where the rule is. Before, the rule was ignored without notice.
- WebAssembly `code` jobs are disabled by default because they run inside the server process. Pass `--allow-code-jobs` to enable them. Restored sessions stay active without code-job access.
- Tool capabilities now require the `tool:<name>` prefix everywhere (CLI flags, config files, templates, and `1.x` requests). Bare tool names are rejected at startup and on `1.x` requests.
- Requesting an unknown sandbox tier now returns an error listing the supported tiers.
- The durable state directory uses a new format and is upgraded automatically on first start with `1.x`. Because conversion is one-way, stop the server and back up the state directory before upgrading if you may need to downgrade.
- `axp run` now forwards the job's exit code (`1`–`255`), uses exit code `75` when a job pauses for approval, and exits with `1` on other errors.
- Wildcards (`*`) in tool permissions (such as `tool:*`) are now rejected with a clear error instead of silently granting no tools; list each permitted tool explicitly.
- Re-running `axp connect` on an existing saved profile now closes the previous session cleanly and notes that it was replaced.
- Rust library APIs were tightened for `1.0` stability (non-exhaustive wire types, strict operator capability parsing, client builder, and configurable restore policies). See [docs/UPGRADING.md](https://github.com/ml-rust/axp/blob/main/docs/UPGRADING.md) for the exact code changes.

### Deprecated

- Protocol `0.2.0` is deprecated. It remains supported during `1.x`, but clients should migrate to `1.0.0`.

### Removed

- Protocol `0.1.0`. Clients must now specify a protocol version, pass workspaces in `resources`, and request `fs.read($workspace)` explicitly.
- Implicit workspace read access; sessions must explicitly request `fs.read($workspace)`.

### Fixed

- Tool inputs are now checked against all the common JSON Schema rules, including text patterns, alternatives and shared definitions. Some of these rules were ignored before, so invalid input could reach a tool. The error now names the field to correct.
- Starting the server against a corrupt or truncated state database now fails cleanly instead of starting with empty state.
- A `capability` job whose `name` has the `tool:` prefix (for example `tool:read_file`) now fails with `invalid_params` naming the bare tool name, instead of a forbidden error asking for the grant `tool:tool:read_file`. The provider id `tool` is now reserved, so no exposed capability name can start with `tool:`.
- `session.open` without `protocol_version` now says the field is missing and lists the supported versions in the message. The error reason (`unsupported_protocol_version`) and `supported_versions` are unchanged.
- Output from jobs that finished while the server was offline is now preserved and replayed after restart.
- Reading the audit log of a session restored after a server restart no longer fails with an internal error; it now returns normally and includes a `session_restored` event.
- Windows: startup now cleans up old cached helper binaries in `%LOCALAPPDATA%\axp\state\bin` so upgrades do not leave stale copies behind.
- Closing an egress proxy now tears down its active tunnels.
- Terminal channels now close cleanly and release their control lease if reconnecting to a keeper fails.
- Prebuilt Linux release binaries now run on Ubuntu 22.04 and Debian 12 (up to `1.0.0-beta.1` they required glibc 2.38).
- macOS: jobs under `process-token` now start reliably instead of failing with `Invalid argument` (macOS does not enforce per-job memory limits), and sandbox startup errors now report the failing step and OS error.
- HTTP `403 Forbidden` responses now include a structured error reason (`host_not_allowed`, `origin_not_allowed`, or `content_type_not_allowed`), and `Host` matching handles IPv6 addresses, default ports, and trailing dots.
- `axp-client` now decodes structured JSON-RPC errors returned with non-2xx HTTP status codes instead of hiding them behind a generic `HttpStatus` error.
- Session audit logs now enforce per-field, in-memory, and durable storage bounds with automatic compaction on startup, and completed job output payloads are released once read so long-lived sessions stay bounded in memory.

### Security

- On Linux `kernel-lsm`, jobs without a `net.connect` grant can no longer connect to host pathname Unix sockets (such as container engine sockets, SSH agents, or `axp serve --socket`) on kernels before Linux 7.1 (Landlock ABI 9). Seccomp now uses a strict socket-family allowlist for all trees, blocking `socket(2)` on pre-ABI-9 kernels while keeping `socketpair(AF_UNIX)` available for local anonymous IPC.
- The Rust client and the command line no longer follow redirects. A redirect to another host could expose your session token. You now get an error that shows the new address. If your server redirects, connect to its final address instead.
- Unauthenticated MCP mode now accepts only loopback connections from the same machine. Do not expose it behind a reverse proxy.
- Updated `wasmtime` to `36.0.25` to fix two host-crash and heap-corruption vulnerabilities in WebAssembly `code` jobs (`RUSTSEC-2026-0691`, `RUSTSEC-2026-0693`).

## [0.10.2] - 2026-12-16

### Added

- Private vulnerability reporting. See [SECURITY.md](https://github.com/ml-rust/axp/blob/main/SECURITY.md).
- Checksums (`SHA256SUMS-axp`) and signed build records for the release programs.

### Changed

- AXP requires Rust 1.88 or later.
- The `axp-env-*` crates no longer enable the `codemode` feature of `axp-core`.
- `wrap_async_fd`, `AsyncFdReader::new` and `AsyncFdWriter::new` in `axp-env-oci` use `axp_sandbox::OwnedAsyncFd`.

### Security

- Fixed sandbox escapes in WebAssembly `code` jobs by updating `wasmtime` (CVE-2026-115893, CVE-2026-115889). All earlier releases are affected. Upgrade every server, and until then accept only clients that you trust with the server's user account.
- Updated `tokio`, `url` and `rustix` to fix known vulnerabilities.

## [0.10.1] - 2026-12-16

### Changed

- `JobRecord`, `LeaseTableSnapshot`, `StatusResp` and `LeaseCommit` have new fields, and `TerminalKeeperCore::commit_lease` has a new parameter.

### Fixed

- Reattachable terminals no longer close or lose queued input when control changes, a client reconnects or the server restarts. Terminals opened by 0.10.0 keep the old behaviour until they close.
- A held terminal lease no longer reads as `free` right after a restart. Requests wait up to 5 seconds, then fail with `resource_unavailable` and `retryable: true`.
- A lease whose session expired while the server was down no longer blocks the terminal.
- Reattachable jobs and terminals on Linux and macOS end when their keeper process dies, except processes that left the job's process group.
- A terminal that opens while its session closes no longer keeps running.
- Large messages no longer break the connection between the server and a keeper.
- A client that disconnects no longer interrupts its request halfway. A `job.start` or MCP tool call now runs to its end unless it is cancelled or its session closes.
- `job.start` with `wait_ms` responds on time when an in-process handler blocks.
- A job whose in-process handler panics reports `failed`.
- Egress tunnels close when their job or terminal ends in an environment.
- Windows: the server accepts `hcs` environment templates.
- Windows: a reattachable job that exceeds its log limit fails with `log buffer overflow`.
- Windows: clients can reconnect to terminals that retain more than 8 MiB of output.
- Windows: job logs recover after a crash.
- Windows: `read_file` accepts an `fs.read` grant for the file.

### Security

- Windows: jobs and terminals under `kernel-lsm`, or under `container` without an environment, now fail. They ran with no confinement in 0.8.0 to 0.10.0. Upgrade every Windows host ([GHSA-2g63-6cm6-2w6w](https://github.com/ml-rust/axp/security/advisories/GHSA-2g63-6cm6-2w6w)).
- Another session can no longer take control of a leased terminal right after a restart.
- A job keeps its own `net.connect` grants after a restart, and no longer gets those of its session. Cancel jobs started by 0.10.0 before you upgrade if they use narrower grants.
- Windows: a job or terminal fails when another directory replaced its workspace.
- The egress proxy blocks more special-purpose IPv6 addresses.

## [0.10.0] - 2026-12-15

### Added

- `axp serve --reattach-window-secs <N>` (up to `86400`, requiring `--state-dir`) and `--max-keepers <N>` (default `256`) keep running command jobs and terminal channels alive across a server restart on Linux, macOS and Windows. Each one runs under its own keeper process. `session.open` then reports `lifecycle.reattach_running: true`, except when the session is bound to an environment that does not survive restarts, and `job.status` includes `reattachable`.
- A terminal channel that reattaches keeps its retained output, its screen, its explicit leases and its input position. A client that reconnects with its last `control_epoch` learns from `hello.prior_epoch_end_seq` which input reached the terminal.
- `axp state stop --state-dir <PATH>` stops all kept process trees and finalizes unfinished jobs and channels offline after the server stops.
- `ServerPolicy::with_reattach_window`, `ServerPolicy::with_max_keepers`, `AxpRuntime::enable_durable_with_reattach`, `AppState::with_restored_state`, `axp_core::run_helper_if_requested`, and `axp_core::keeper::restart::stop_state_dir` for embedders. An embedder that enables the durable runtime itself must pass the returned `RestoredState` to `AppState::with_restored_state` before it serves.
- Command jobs and terminal channels in `oci` environments keep running across a server restart. Their output goes to a keeper while no server runs, and their egress works again after the restart. The environment must run the agent of this release: recreate environments made by an earlier one. Trees in `vz` and `hcs` environments still end with the server.

### Changed

- `JobStatusResponse` gained an optional `reattachable` field, omitted when `--reattach-window-secs` is `0`.
- `JobRecord` and `ChannelRecord` gained optional keeper metadata (`KeeperRef`), and `EnvironmentBindingSnapshot` capabilities govern whether bound sessions report `lifecycle.reattach_running: true`.
- `AxpRuntime::attach_channel`, `attach_channel_with_epoch`, `lease_acquire` and `lease_renew` are `async`. Add `.await` at each call.
- `EnvironmentHandle` gained `spawn_kept`, `signal_kept_tree`, `update_kept_tree_deadlines`, `wait_kept_tree_exit`, `kill_kept_tree` and `supports_reattach_trees`, each with a default for providers that keep no trees. `environment::ExitStatus` gained `reason`: add it to struct literals.
- Improved protocol and runtime hot-path latency: enabled `TCP_NODELAY` on TCP SSE listeners and HTTP clients, added zero-allocation `Host` header validation, introduced a `RawValue` JSON-RPC fast path with `sonic-rs`-compatible borrowed request IDs, added an inline `wait_ms` fast path for in-process capabilities, and reduced session and audit lock contention.

### Fixed

- A Windows terminal whose `argv[0]` is a bare program name, such as `cmd.exe`, is looked up on `PATH`. Before, it failed to start.
- A Windows terminal receives its whole `argv`. Before, its first argument was dropped.

### Security

- File grants overlapping `--state-dir` (including parent directories, child paths, and symlinks) are now rejected with `grant_unenforced` (`reserved_path`) on all platforms and tiers, including `dev-none`. Legacy durable sessions restored with an overlapping grant are ended at restart.

## [0.9.0] - 2026-12-14

### Added

- `axp serve --state-dir <PATH>` keeps sessions, cap tokens (as SHA-256 digests), jobs with their logs, idempotency keys, channel records and artifacts across a server restart, and `session.open` then reports `lifecycle.durable: true`. A job that had not finished reports `interrupted` and never runs again, an open terminal channel reports `closed` with `interrupted`, and session, job, channel and lease ids are never reused. On Linux and macOS, the next start kills job and terminal processes that a crash left running.
- `ServerPolicy::with_state_dir`, `AxpRuntime::enable_durable`, `DurableStore` and `RestoredState` for embedders.
- On Windows, a restored `process-token` session keeps its AppContainer profile and file grants across a restart. A grant root that was replaced while the server was down makes the session's jobs and terminals fail with `grant_unenforced`.

### Changed

- `AxpRuntime::next_session_id` and `AppState::next_session_id` return a `Result`. On a durable host they fail when the id cannot be reserved in the store. Add `?` at each call.
- `SessionOptions` gained `ephemeral_workspace` and `durable`, `ServerPolicy` gained `state_dir`, and `AuditEventKind` gained `SessionRestored`; update struct literals or exhaustive `match` arms if constructing or matching them directly.
- A clean shutdown of a durable server reports running jobs as `interrupted` instead of `killed`.
- `AxpRuntime::with_artifacts` keeps the job engine's configuration and shared state instead of building a new engine.
- The per-session job retention cap no longer removes a finished job that started with an `idempotency_key`. It keeps the job's status, result and artifacts, and drops its output. `job.attach` and event stream reads of that output fail with `replay_gap`. A retry under the key returns the job for the whole session, as RFC 0002 requires.

### Fixed

- A dropped `AxpRuntime` is now freed. Before, the environment hooks held the job engine and channel registry in a reference cycle.
- The Windows startup cleanup now removes the AppContainer profiles and file grants of a crashed server while another process still holds a handle to it. Before, they stayed until that handle closed.

## [0.8.0] - 2026-12-14

### Added

- VM environment providers for macOS (`vz` via Virtualization.framework) and Windows (`hcs` via Host Compute Service), advertising `env.kernel_isolation` alongside the four `env.*` guarantees and `proc.tree_teardown`.
- Reproducible Linux guest kit builder and VM guest agent mode with host-to-guest socket transport, shared directories, and in-process network egress relay.
- `axp env image add` and `axp env kit add` CLI commands for installing and verifying content-addressed VM disk images and kernel/initramfs kits, plus `vm_kit_override_sha256` and `max_environments_creating` server configuration.
- Windows `process-token` sandbox using AppContainer (with LPAC probing when available), Win32 Job Object process-tree teardown (`proc.tree_teardown`) that ends every process of a tree when its first process exits, CPU-time limits (`cpu_time_limit`), and ConPTY terminal channels. Commands that code-mode capabilities run use the same sandbox.
- LPAC-gated `fs.read_scope` and `fs.write_scope` guarantees on Windows, bounded AppContainer ACL grant walks (`max_grant_walk_objects`, default `1_000_000`), `windows_appcontainer_mode` configuration, and the `grant_acl_partial` audit event.
- Windows command and path validation errors (`path_reserved`, `batch_program`, `command_multiline`, `command_too_long`, `program_not_found`) and Windows absolute path support in capability grants.

### Changed

- Windows `dev-none` sessions now run `command` jobs and the commands of code-mode capabilities under a Win32 Job Object, and advertise `proc.tree_teardown`.
- `environment.list` template entries now report `survives_restart` and `shares_supported`, and reserved-path checks use filesystem identity rather than lexical path matching.

### Fixed

- VM lifecycle timing on macOS now uses a sleep-aware monotonic clock (`CLOCK_UPTIME_RAW`) so host sleep does not skew timeouts.
- Windows startup handle-leak checks now compare kernel objects rather than raw handle values, avoiding false positives when an unrelated handle reuses the same numeric value.

## [0.7.0] - 2026-12-13

### Added

- Execution environments (`axp.environment` `0.1`) with `environment.create`, `environment.status`, `environment.list`, and `environment.remove` RPC methods, `environment` resource bindings, and `state://environment/<id>` status views.
- Rootless Podman container environment provider (`axp-env-oci`) and static Linux PID-1 guest agent (`axp-env-agent`) with 4-stage validation, enabled via `--features env-oci` and `axp serve --env-config`.
- Environment grants (`environment.create(<template>)`, `environment.observe(<id>)`, `environment.bind(<id>)`, `environment.remove(<id>)`), guarantees (`env.process_isolation`, `env.host_fs_scope`, `env.host_ipc_none`, `env.network_none`), and audit events (`environment_created`, `environment_failed`, `environment_removed`, `environment_denied`).

### Changed

- Unbound `container` tier sessions now return `environment_required` on `command` jobs instead of failing as unimplemented; bind an `environment` resource to run `command` jobs and `terminal` channels without a `workspace`.
- `RuntimeCapability` gained 4 environment variants (`EnvironmentCreate`, `EnvironmentObserve`, `EnvironmentBind`, `EnvironmentRemove`); update exhaustive matches on `RuntimeCapability` to handle them.
- `SessionAuditEventKind` gained 4 environment variants (`EnvironmentCreated`, `EnvironmentFailed`, `EnvironmentRemoved`, `EnvironmentDenied`); update exhaustive matches on `SessionAuditEventKind` or match `Unknown`.

## [0.6.0] - 2026-12-12

### Added

- Per-tree HTTP and SOCKS5 egress proxy enforcing `net.connect` grants (`net.egress_scope` guarantee) on Linux (`kernel-lsm`) and macOS (`process-token`) across command jobs, subprocess tools, and terminal channels.
- Extended `net.connect` grant syntax supporting `:port`, `=host` exact matching, and IPv4/IPv6 literals.
- Private-address blocking (with opt-in `egress_private_hosts`), configurable connection, lookup, and rate limits, and `egress_denied`, `egress_summary`, and `egress_audit_truncated` audit events.

### Changed

- Sandboxed `0.1.0` sessions with `net.connect` are now proxied (or fail closed when no backend is available) instead of receiving unfiltered network access. Switch `0.1.0` callers that still need unfiltered network access to `dev-none`.
- Sandboxed tiers now reject `localhost`, wildcards, single-label names, non-ASCII names, and public suffixes in `net.connect` grants. Replace `localhost` with an IP-literal grant such as `net.connect(127.0.0.1:8080)` (or use `dev-none` for local development), and use `egress_private_hosts` only to allow granted DNS names that resolve to private addresses.
- macOS `process-token` profiles now restrict `mach-lookup` to a minimal non-networking allowlist. No action is needed unless custom tools require additional Mach services, in which case run them under `dev-none`.
- `SandboxCapabilities` is now `#[non_exhaustive]`. Update exhaustive `SandboxCapabilities` struct literals and matches to include `..`.

### Security

- Linux `kernel-lsm` now enforces Landlock ABI 9 Unix socket resolution restrictions (falling back to blocking `socket(AF_UNIX)` on proxied trees on older kernels), drops all capabilities after namespace setup, and removes `/etc/resolv.conf` and `/etc/hosts` from proxied trees.
- IP literal capability attenuation now uses exact matching instead of dot-suffix matching.

### Fixed

- Spawned processes no longer inherit descriptors that the AXP process holds without close-on-exec; they start with stdio only.
- Linux `kernel-lsm` processes can no longer create namespaces through `clone` with `CLONE_NEW*` flags, and `clone3` returns `ENOSYS` on every policy.
- `session.audit` responses with event kinds a client does not recognize now parse as `SessionAuditEventKind::Unknown`. Add an `Unknown` arm to exhaustive matches on `SessionAuditEventKind`.

## [0.5.0] - 2026-12-12

### Added

- Control leases and takeover (`axp.lease` `0.1`) so humans or higher-privilege sessions can request, take over, renew, and hand back control of a live channel without dropping the connection.
- Explicit `channel.takeover` permission with delegation narrowing so preemption requires an explicit grant rather than coming with normal channel control.
- Live role changes on WebSocket attachments with epoch-based input fencing so an old controller's in-flight input never bleeds into the new controller's session.
- Per-channel lease state at `state://channel/<id>/lease` (grant-gated, showing only whether the caller or another session holds or requested control) and audit events for lease lifecycle transitions.
- Lease RPC methods, automatic role acknowledgements, and unacknowledged input settlement helpers in the Rust client.

### Changed

- Terminal channels are now lease-managed by default on hosts that offer `axp.lease`, so older clients without lease support can be disconnected when another session takes over and may have queued input discarded. Hosts that want the previous unmanaged behavior can set `ServerPolicy::with_lease_managed_kinds(vec![])`.

## [0.4.0] - 2026-12-12

### Added

- Live bidirectional channels (`axp.channel` `0.1`) and interactive terminal sessions (`axp.terminal` `0.1`) over WebSockets, with per-attachment flow control and bounded input queues.
- Unix PTY sandbox support with Landlock and Seatbelt `/dev/tty` policies and process-group teardown.
- Terminal screen snapshots at `state://channel/<id>/screen` for grant-authorized readers.
- Channel RPCs and WebSocket connections over both TCP and Unix domain sockets in the Rust client, plus opt-in WebSocket origin allowlists on the server.

## [0.3.0] - 2026-12-12

### Added

- Protocol `0.2.0` (RFC 0002) with explicit resource bindings, `$workspace` paths, profile and guarantee negotiation, grant reports, session lifecycles, and structured error details.
- Short-lived, single-use attach tickets and `POST` streaming endpoints for job and host-state streams so bearer tokens never appear in URLs.
- Unix domain socket support in the Rust client (`unix://` URLs) and `axp connect --socket`.
- Session idle-timeout reaping and explicit replay-gap reporting when a client resumes outside the retained event window.

### Changed

- `axp serve` now listens on a private (`0600`) Unix domain socket by default on Unix; TCP listening is opt-in via `--addr`.
- Protocol `0.2.0` requires an explicit workspace read grant instead of granting workspace read access implicitly, while keeping `0.1.0` sessions working.

### Security

- Removed query-string session tokens on job and state stream endpoints, and required both a bootstrap token and an explicit `--workspace-root` when serving over TCP.
- Tightened default server policy to disable unsandboxed `dev-none` sessions, enforce artifact read grants, and fail closed on unimplemented or unenforced grants.

## [0.2.0] - 2026-12-11

### Added

- Shared desktop studio runtime (`axp-studio`) with an activity feed, lazy state/presence streaming, LLM tool loop, and loopback server.
- Self-describing endpoint discovery in JSON, Markdown, plain text, and HTML, configurable base-path mounting, and local run-directory discovery.
- Resumable SSE host-state subscriptions, on-demand state providers, and a standard host presence URI.
- Pluggable disk-backed artifact storage with optional filenames, read-grant checks, and streaming SHA-256 verification.
- Automatic MCP session lifecycle with `DELETE /mcp` teardown, protocol negotiation, and a browser landing page on `GET /mcp`.
- CLI commands for connecting, indexing, describing, running tools, fetching artifacts, and disconnecting (`axp connect`, `index`, `describe`, `run`, `artifact get`, `disconnect`).
- Opt-in `rustls` TLS support and synchronous single-call tool helpers in the Rust client.
- Configurable server defaults, capability ceilings, and request body size limits.

### Changed

- Made workspace, sandbox tier, and capability grants optional on `session.open`, and served discovery on `GET` at the base endpoint.

### Fixed

- Synchronous job waits now return immediately when approval is required, finished jobs are reclaimed on session close, and in-process capability errors no longer report a misleading process-spawn prefix.
- Eliminated quadratic scanning on large multi-chunk SSE lines in the Rust client.

### Security

- Rejected HTTP requests without a `Host` header, and hardened local discovery manifests and artifact storage against symlinks and non-loopback URLs.

## [0.1.0] - 2026-12-07

### Added

- Embeddable in-process runtime with typed tool schemas and synchronous job waiting.
- Rust client with token login, batch discovery and state reads, approval replies, structured streams, and artifact transfers.
- Protocol `0.1.0` negotiation, session delegation, job approvals, dry runs, and optimistic concurrency checks.
- Catalog filtering, pagination, batch capability inspection, and read-only host state queries.
- Content-addressed artifact storage, byte-range downloads, and structured job event streams.
- Inbound MCP HTTP endpoint and live MCP stdio client.
- Linux resource and seccomp limits, macOS Seatbelt sandboxing, and host capability probing.

### Changed

- Made WebAssembly code mode optional and added optional zero-copy binary serialization and fast JSON parsing features.

### Security

- Bearer and session header authentication, bootstrap tokens, and workspace-root containment flags.
- `Host`, `Origin`, and `Content-Type` request checks, process-group cleanup, and constant-time session authentication.

[Unreleased]: https://github.com/ml-rust/axp/compare/v1.0.0-beta.5...HEAD
[1.0.0]: https://github.com/ml-rust/axp/compare/v0.10.2...v1.0.0-beta.5
[0.10.2]: https://github.com/ml-rust/axp/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/ml-rust/axp/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/ml-rust/axp/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/ml-rust/axp/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ml-rust/axp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/ml-rust/axp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/ml-rust/axp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/ml-rust/axp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/ml-rust/axp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ml-rust/axp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ml-rust/axp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/axp/releases/tag/v0.1.0
