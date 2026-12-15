# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.2] - 2026-12-16

### Added

- `SECURITY.md` says how to report a vulnerability privately and which versions get fixes.
- Each release has a checksum file, `SHA256SUMS-axp`, and a signed build record for the `axp` program of each platform. The README shows how to check a download.

### Changed

- Rust 1.88 or later is required. Earlier releases stated 1.85, but did not build with it.
- `axp-env-oci`, `axp-env-vm`, `axp-env-vz` and `axp-env-hcs` no longer turn on the `codemode` feature of `axp-core`. An embedder that disables it now builds without `wasmtime`. Code that depends on `axp-core` with default features is not affected.
- `wrap_async_fd`, `AsyncFdReader::new` and `AsyncFdWriter::new` in `axp_env_oci::sys_linux` use `axp_sandbox::OwnedAsyncFd` in place of `AsyncFd<OwnedFd>`. Create one with `OwnedAsyncFd::new`.

### Security

- `code` jobs run on `wasmtime` 36.0.24. Every earlier release uses 34.0.2, which has known sandbox escapes: a crafted WebAssembly component can take over the server process on ARM64 hosts, such as Macs with Apple silicon (CVE-2026-115893). A second escape needs a very large function and concerns every host (CVE-2026-115889). A `code` job needs no special grant, so any client that can open a session can send one. Upgrade every server. Until then, give access only to clients that you trust with the server's own user account.
- The Windows error that 0.10.1 fixed, where a `kernel-lsm` job ran with no confinement, is in 0.8.0, 0.9.0 and 0.10.0.
- `tokio`, `url` and `rustix` are updated to versions without known vulnerabilities.

## [0.10.1] - 2026-12-16

### Changed

- `JobRecord` gained `net_grants` and `LeaseTableSnapshot`, `StatusResp` and `LeaseCommit` gained input position fields. `TerminalKeeperCore::commit_lease` gained a parameter. Add them to struct literals and calls.

### Fixed

- A job whose in-process handler panics before it returns its future reports `failed`. Before, it stayed `running` until the session closed or the server stopped.
- `job.start` with `wait_ms` responds on time when an in-process handler blocks without yielding. Before, the response came only after the handler ended.
- A server and a keeper stay connected when a message close to 1 MiB arrives together with the next one. Before, the link closed.
- A reattachable terminal stays open when another session takes control while input is queued. Before, the first input of the new holder could close the terminal with `error`. A terminal opened by 0.10.0 keeps the old behaviour until it closes.
- A reattachable terminal keeps its queued input when a client reconnects or the server restarts, and control goes to no other session. Before, the input was dropped although the client received an `ack` for it. A terminal opened by 0.10.0 keeps the old behaviour until it closes.
- A lease held by a session that expired while no server ran ends at the restart. Before, it blocked control until its TTL ran out.
- A terminal that opens while its session closes ends with the session. Before, it could keep running with no owner.
- A reattachable job or terminal on Linux and macOS ends when its keeper process dies, for example when the job kills it or the system runs out of memory. Before, it was reported as `interrupted` while its processes could keep running until the next server start. A process that left the process group of the job still survives.
- After a restart, `channel.status` and `state.read` report the lease of a reattachable terminal only once its keeper answers. Before, a held lease could read as `free`, and `lease.renew` and `lease.release` could fail with `not_found` for it. These requests now wait up to 5 seconds. After that, `channel.status` omits `lease` and the others fail with `resource_unavailable` and `retryable: true`: send them again. `lease.acquire` and a terminal attach wait and fail the same way.
- The server finishes a request whose client disconnects. Before, a disconnect during `channel.open` could leave a terminal that no session owned, and `session.close` could stop halfway. A `job.start` or MCP tool call whose client disconnects now runs on until it ends, is cancelled, or its session closes.
- A reattachable Windows job that writes more than its log cap (64 MiB by default) ends and reports `failed` with `log buffer overflow`, as on Linux and macOS. Before, it kept running, lost its output silently, and reported `exited`.
- A client can reconnect to a reattachable Windows terminal that retains more than 8 MiB of output. Before, the server lost its link to the terminal on each attempt. The default retention of 1 MiB is not affected.
- A Windows host accepts `hcs` environment templates. Before, it refused a Linux `workdir` such as `/workspace`, which every template needs, with `environment_cwd_invalid`. Working directories and workspace subdirectories inside the guest now use guest paths, such as `/c/work/app` for `C:\work\app`.
- A durable Windows host recovers a job log that a crash left incomplete. Before, the recovery failed with `Access is denied`.
- `read_file` on Windows accepts an `fs.read` grant that covers the file. Before, it was denied in a session without implicit workspace read.
- A process tree that ends in an environment with a shared egress proxy closes all its tunnels. Before, a tunnel that opened at that moment could stay open and delay the end of the job or terminal.

### Security

- On Windows, a job or terminal under the `kernel-lsm` tier, or under `container` without an environment, fails. Before, a client with `proc.spawn` that asked for one of these tiers ran a job with no file or network confinement, also on a host that refuses `dev-none`. Upgrade every Windows host. Until then, give its bootstrap token only to clients that you trust with the server's own user account.
- After a server restart, no session can take control of a reattached terminal before its keeper returns the lease table. Before, a session with `channel.control` could take control past a lease that another session held. Until you upgrade, start the server with `--reattach-window-secs 0` when sessions that do not trust each other share a terminal.
- A job that starts with fewer `net.connect` grants than its session keeps its own grants after a server restart. Before, it got every `net.connect` grant of the session. A job started by 0.10.0 still gets the session's grants after a restart: cancel it before you upgrade, or open a session with only the grants that the job needs.
- On Windows, a job or terminal fails with `resource_unavailable` when another directory replaced the session's workspace at the same path, as on Linux and macOS. Before, it ran in the new directory.
- The egress proxy refuses a DNS name that resolves to an unassigned part of `2001::/23`, or to a `64:ff9b:1::/48` address that holds a private IPv4 address behind a prefix shorter than `/96`. Before, it treated both as public.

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

[Unreleased]: https://github.com/ml-rust/axp/compare/v0.10.2...HEAD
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
