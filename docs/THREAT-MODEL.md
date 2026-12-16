# AXP Threat Model and Security Test Matrix

This document defines what AXP protects, what it does not protect, what each sandbox tier and environment provider guarantees, and which adversarial tests enforce those claims in CI. Every cited file path and test function exists in this repository.

## 1. Scope, assets, actors, and trust boundaries

### Assets

- **Host filesystem outside grants**: files, directories, symlinks, junctions, and device paths not granted by `fs.read(...)` or `fs.write(...)`.
- **Host network, private IPs, and metadata services**: outbound TCP/UDP/ICMP access, loopback, RFC 1918 / link-local / ULA addresses, and cloud metadata endpoints (`169.254.169.254`, etc.).
- **Host processes and IPC**: sibling processes, `/proc`, host Unix sockets, signals, namespaces, and inherited file descriptors.
- **`--state-dir` and durable server state**: SQLite state, artifact store, session records, and keeper IPC sockets/keys.
- **Cross-session data**: another session's jobs, channels, control leases, artifacts, state keys, and environments.
- **Server availability**: memory, file descriptors, request sizes, frame rates, and concurrent session/job/environment quotas.

### Actors

- **Unauthenticated remote or local caller**: can reach the TCP listener or Unix socket without a session `cap_token` or host open token.
- **Browser page**: untrusted web origin attempting cross-origin requests (CSRF), DNS rebinding via `Host`, or cross-origin WebSocket upgrades via `Origin`.
- **Authenticated AXP or MCP client (including a prompt-injected agent)**: holds a valid `cap_token` for one session and may attempt to widen grants, forge delegation, probe foreign IDs, or abuse tool/channel/environment APIs.
- **Untrusted code inside an execution boundary**: commands in a `command` job or terminal, WebAssembly in a `code` job, or workloads inside an `oci`, `vz`, or `hcs` environment guest.

### Known limits and non-goals

- **`dev-none` confines nothing**: it runs only when explicitly opted in via `--allow-dev-none` (or equivalent host policy).
- **Plain HTTP transport**: AXP serves plain HTTP. Remote deployments must terminate TLS in an external reverse proxy.
- **Shared host kernel on OS sandboxes**: `kernel-lsm` (Linux Landlock/seccomp) and `process-token` (macOS Seatbelt, Windows AppContainer) share the host kernel and do not stop kernel exploits.
- **Prompt injection**: sandboxes limit the blast radius of a prompt-injected agent; they do not prevent prompt injection itself.
- **Local reverse proxy and unauthenticated MCP auto-session**: `allow_unauthenticated_mcp_auto_session` checks that the peer is local (loopback TCP or Unix socket) and `Host` is loopback. Placing a local reverse proxy in front of AXP makes every remote caller appear local to that check; do not enable unauthenticated MCP auto-session behind a local proxy.
- **Outbound MCP stdio servers and `--mcp-bridge`**: external MCP stdio servers spawned by the host and `--mcp-bridge` processes run unsandboxed as the server's OS user.
- **Keepers**: durable restart keepers (`axp-core` keeper processes) run unsandboxed as the server's OS user and add no new process-tree teardown guarantee beyond the underlying OS/tier.
- **Hypervisor and device-emulation bugs**: `env.kernel_isolation` (VM providers `vz` and `hcs`) separates the guest kernel from the host kernel, but does not claim immunity from hypervisor or virtual-device bugs.

---

## 2. CI execution matrix

| Workflow | Job | Runner | What runs | Gating / notes |
| --- | --- | --- | --- | --- |
| `.github/workflows/ci.yml` | `fmt-clippy-test` | `ubuntu-latest` | Formatting, Clippy (workspace + feature matrix), live rootless Podman OCI tests, live QEMU VM test, full `cargo nextest run --workspace` + feature matrix + doctests | Sets `AXP_OCI_LIVE_REQUIRED=1` and `AXP_VM_QEMU_REQUIRED=1` (fail-closed if Podman or QEMU is unavailable). Runs `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 \|\| true`. **Note:** Linux Landlock, seccomp, and egress tests return early if kernel support is absent on the runner rather than failing closed. |
| `.github/workflows/ci.yml` | `fuzz` | `ubuntu-latest` | 5 `cargo-fuzz` targets (`egress_http_head`, `egress_socks5`, `egress_tls_client_hello`, `egress_grant_parse` for 10 s each; `env_control_frame` for 15 s) | Smoke-length runs per PR. |
| `.github/workflows/ci.yml` | `cross-os-check` | `macos-latest` | Clippy, `axp-sandbox` tests, `axp-env-vz` check/unit tests, `axp-cli` `reattach`, `axp-core` `keeper` tests, `axp-transport` `reattach_conformance` + `env_reattach_conformance` | Does **not** run `axp-transport` full conformance, `egress_conformance`, or live `vz` VM tests. |
| `.github/workflows/ci.yml` | `cross-os-check` | `windows-latest` | Clippy, `axp-sandbox`, `axp-core`, `axp-env-hcs` check/unit tests, `windows_conformance` (in both `auto` and `standard` AppContainer modes), `reattach_windows` | Sets `AXP_WINDOWS_SANDBOX_REQUIRED=1` for both `auto` and `standard` modes (fail-closed). Does **not** run live `hcs` VM tests. |
| `.github/workflows/audit.yml` | `audit` | `ubuntu-latest` | `cargo audit --deny warnings` on workspace and `fuzz/Cargo.lock` | Called from `ci.yml` on every change (`workflow_call`), daily cron (`17 5 * * *`), and manual (`workflow_dispatch`). |
| `.github/workflows/vm-live.yml` | `live-vz`, `live-hcs` | `[self-hosted, axp-vz]`, `[self-hosted, axp-hcs]` | Builds guest kits + Alpine ext4 root images on `ubuntu-latest` (`live-inputs`), then runs `vz_live` (`AXP_VZ_LIVE_REQUIRED=1`) and `hcs_live` (`AXP_HCS_LIVE_REQUIRED=1`) | Manual (`workflow_dispatch`) or reusable (`workflow_call`, not currently called by `release.yml`). |
| `.github/workflows/release.yml` | `build-guest-kit`, `live-vz`, `live-hcs` | `ubuntu-latest` + self-hosted `axp-vz` / `axp-hcs` | Builds reproducible guest kits and runs inline `live-vz` / `live-hcs` jobs against them before publishing | Controlled by `ship_vm_providers` (default `false`). Release `0.10.2` shipped with `ship_vm_providers: false` (without running live VM gates). |

---

## 3. Grant guarantee table (Platform × Tier)

Wire tier names are `dev-none`, `process-token`, `kernel-lsm`, and `container` (bound to provider `oci`, `vz`, or `hcs`).

### Unsupported host tiers (fail-closed)

| Host / Tier | Behavior | CI Test |
| --- | --- | --- |
| Linux + `process-token` | Refused; no job starts | `crates/axp-sandbox/src/probe.rs`: `probe_capabilities_supports_matches_fields_on_current_os` (probe unit test; no dedicated Linux `job.start` test) |
| macOS / Windows + `kernel-lsm` | Refused; no job starts | `crates/axp-core/src/job/engine.rs`: `kernel_lsm_on_non_linux_fails_job_start` (runs in CI on `windows-latest`; skipped on `macos-latest` because `cross-os-check` only runs `axp-core` `test(keeper)`); `crates/axp-cli/tests/reattach_windows.rs`: `tier_that_windows_cannot_enforce_starts_nothing` |
| Unbound `container` (no bound environment) | Refuses `fs.*`, `net.connect`, and terminal grants | `crates/axp-transport/tests/environment_conformance.rs`: `rfc0006_03_binding_invariant_and_grants` |
| `dev-none` (all platforms) | Reports no OS filesystem/network confinement guarantees; refused unless `--allow-dev-none` | `crates/axp-sandbox/tests/landlock_fs.rs`: `dev_none_does_not_confine` |

### Reported guarantees (`crates/axp-core/src/capability.rs`)

| Guarantee | Linux (`kernel-lsm`) | macOS (`process-token`) | Windows (`process-token`) | `container` (`oci` / `vz` / `hcs`) | Status & CI Tests |
| --- | --- | --- | --- | --- | --- |
| `fs.read_scope` | Reported (Landlock) | Reported (Seatbelt) — **GAP**: SBPL string unit tests only in `crates/axp-sandbox/src/macos.rs` | LPAC: Reported; Standard AppContainer: `[]` (not reported) | Reported (`oci`, `vz`, `hcs`) | **Linux**: `crates/axp-sandbox/tests/landlock_fs.rs` (`confines_child_to_workspace`, `proc_is_narrowed_under_kernel_lsm`, `symlink_inside_fs_write_to_outside_secret_fails_eacces`, `dotdot_traversal_to_outside_file_fails_eacces`); `crates/axp-core/src/job/engine.rs` (`kernel_lsm_confines_job_to_workspace`). **Windows**: `crates/axp-transport/tests/windows_conformance.rs` (`rfc0007_02_windows_probe_and_process_token_lifecycle`, `rfc0007_08_windows_hard_link_and_junction_grants`). **oci**: `crates/axp-transport/tests/environment_conformance.rs` (`rfc0006_05_oci_live_podman_isolation`). **vz/hcs**: `crates/axp-env-vz/tests/vz_live.rs` (`vz_live_environment_lifecycle`), `crates/axp-env-hcs/tests/hcs_live.rs` (`hcs_live_environment_lifecycle`) — Gated (`vm-live.yml`). **macOS**: **GAP** (no runtime escape test). |
| `fs.write_scope` | Reported (Landlock) | Reported (Seatbelt) — **GAP**: SBPL string unit tests only in `crates/axp-sandbox/src/macos.rs` | LPAC: Reported; Standard AppContainer: `[]` (not reported) | Reported (`oci`, `vz`, `hcs`) | **Linux**: `crates/axp-sandbox/tests/landlock_fs.rs` (`fs_write_confines_writes_to_granted_dir`, `truncate_enforced_by_landlock`, `symlink_inside_fs_write_to_outside_secret_fails_eacces`, `dotdot_traversal_to_outside_file_fails_eacces`). **Windows**: `windows_conformance.rs` (`rfc0007_02_windows_probe_and_process_token_lifecycle`, `rfc0007_08_windows_hard_link_and_junction_grants`). **oci**: `rfc0006_05_oci_live_podman_isolation` (RO share write denial). **vz/hcs**: `vz_live_environment_lifecycle`, `hcs_live_environment_lifecycle` (RO share write denial) — Gated (`vm-live.yml`). **macOS**: **GAP**. |
| `net.egress_scope` | Reported (userns/netns + egress proxy + seccomp) | Reported (Seatbelt + egress proxy) — **GAP**: SBPL string unit tests only, no runtime egress attack test on `macos-latest` | Refused (`grant_unenforced` / `egress_backend_unavailable`) | Reported (`oci`, `vz`, `hcs`) — **GAP** on live container/VM negative egress attempts | **Linux**: `crates/axp-transport/tests/egress_conformance.rs` (`rfc0005_02_proxy_decisions_http_socks5_and_private_hosts`, `rfc0005_03_framing_and_tls_sni_and_server_first`, `rfc0005_04_limits_audit_dedup_truncation_and_session_cap`, `rfc0005_05_spawn_paths_env_attenuation_and_audit_ordering`); `crates/axp-sandbox/tests/seccomp_filter.rs` (`seccomp_denies_network_when_disallowed`, `seccomp_allows_network_when_enabled`). **Windows**: `windows_conformance.rs` (`rfc0007_02_windows_probe_and_process_token_lifecycle`). **macOS & container**: **GAP**. |
| `proc.spawn_gate` | Reported (runtime check + seccomp) | Reported (runtime check + Seatbelt) — **GAP** on Seatbelt runtime spawn denial | Reported (runtime check) | Reported (runtime check) | **Runtime**: `crates/axp-core/src/job/engine.rs` (`command_denied_without_proc_spawn`). **Linux seccomp**: `crates/axp-sandbox/tests/seccomp_filter.rs` (`seccomp_denies_proc_spawn_but_allows_threads`, `seccomp_denies_namespace_clone_with_proc_spawn`). **Windows**: `windows_conformance.rs` + `axp-core`. **macOS**: **GAP** (no runtime Seatbelt spawn-denial test). |
| `proc.tree_teardown` | Not reported on Linux host tiers | Not reported on macOS host tiers | Reported on all Windows tiers (Job Object) | Reported (`oci` PID ns; `vz`/`hcs` VM boundary) | **Windows**: `crates/axp-sandbox/tests/windows_live.rs` (`cpu_time_limit_ends_the_tree_with_the_cpu_exit`, `job_memory_limit_event_is_recorded`); `windows_conformance.rs` (`rfc0007_03_windows_dev_none_job_object_and_reserved_paths`). **oci**: `rfc0006_05_oci_live_podman_isolation`; **vz/hcs**: `vz_live_environment_lifecycle`, `hcs_live_environment_lifecycle` (Gated: `vm-live.yml`) — verify container/VM teardown rather than spawning a background grandchild to assert `proc.tree_teardown` on job cancellation. |
| `tool.gate` | Reported (runtime) | Reported (runtime) | Reported (runtime) | Reported (runtime) | `crates/axp-core/src/job/engine.rs`: `code_payload_capability_missing_grant_fails_job`, `code_mode_invokes_in_process_capability_when_opted_in_and_denies_otherwise`, `job_level_capability_attenuation_denied`. |
| `artifact.read_gate` | Reported when `enforce_artifact_read_grant` is enabled | Reported when enabled | Reported when enabled | Reported when enabled | `crates/axp-transport/tests/conformance.rs`: `malformed_caps_do_not_leak_ephemeral_dir_and_mcp_idle_ttl_expires_and_enforces_artifact_grants`. |
| `channel.open_gate`, `channel.control_gate`, `channel.observe_gate`, `channel.takeover_gate` | Reported (runtime) | Reported (runtime) | Reported (runtime) | Reported (runtime) | `crates/axp-transport/tests/channel_conformance.rs` (`rfc0003_07_delegation_widening`, `rfc0003_08_revocation_closes_live_attachment`, `rfc0003_09_malformed_and_oversized_frames`); `crates/axp-transport/tests/lease_conformance.rs` (`rfc0004_02_busy_foreign_leases_and_implicit_to_explicit`, `rfc0004_04_two_takeovers_lost_history_and_bad_control_epoch`, `rfc0004_09_grant_gate_and_delegation_narrowing`). |
| `terminal.group_teardown` | Reported with `axp.terminal` | Reported with `axp.terminal` | Reported with `axp.terminal` | Reported with `axp.terminal` | Tested via `channel_conformance.rs` / `reattach_conformance.rs`. **Limit:** on Unix, a child that leaves the job's process group can survive a lost keeper. |
| `environment.create_gate`, `environment.observe_gate`, `environment.bind_gate`, `environment.remove_gate` | Reported (runtime) | Reported (runtime) | Reported (runtime) | Reported (runtime) | `crates/axp-transport/tests/environment_conformance.rs`: `rfc0006_02_authorization_and_delegation`, `rfc0006_03_binding_invariant_and_grants`. |

---

## 4. Environment guarantee table (`env.*`, `container` tier)

| Guarantee | `oci` (Linux rootless Podman) | `vz` (macOS Virtualization.framework) | `hcs` (Windows HCS VM) | CI Test | Status |
| --- | --- | --- | --- | --- | --- |
| `env.process_isolation` | Reported (PID namespace) | Reported (VM guest) | Reported (VM guest) | `oci`: `crates/axp-transport/tests/environment_conformance.rs` (`rfc0006_05_oci_live_podman_isolation`); `vz`: `crates/axp-env-vz/tests/vz_live.rs` (`vz_live_environment_lifecycle`); `hcs`: `crates/axp-env-hcs/tests/hcs_live.rs` (`hcs_live_environment_lifecycle`); QEMU: `crates/axp-env-vm/tests/qemu_live.rs` (`live_vm_qemu_conformance`) | `oci`: **Covered** (checks PID ns). `vz` / `hcs`: **Gated (`vm-live.yml`)**. QEMU: **Partial** (control HMAC + boot + positive exec, no negative escape probes). |
| `env.host_fs_scope` | Reported (explicit bind mounts + RO shares) | Reported (VirtioFS shares) | Reported (Plan9/VirtioFS shares) | `oci`: `rfc0006_05_oci_live_podman_isolation` (checks RO share write denial); `vz`: `vz_live_environment_lifecycle`; `hcs`: `hcs_live_environment_lifecycle` | `oci`: **Covered** for RO share write denial. `vz` / `hcs`: **Gated (`vm-live.yml`)**. QEMU: **Partial** (does not test RO write denial or host path escape). |
| `env.host_ipc_none` | Reported (IPC namespace + dropped caps + `NoNewPrivs`) | Reported (VM boundary) | Reported (VM boundary) | `oci`: `rfc0006_05_oci_live_podman_isolation` (checks `NoNewPrivs` and `CapEff=0`) | `oci`: **Partial** (checks `NoNewPrivs`/`CapEff`, does not attempt a forbidden seccomp syscall or host Unix socket connect). `vz` / `hcs`: **Gated (`vm-live.yml`)**. |
| `env.network_none` (when no `net.connect` grants) | Reported (`--network=none`) | Reported (no guest NIC) | Reported (no guest NIC) | `oci`: `rfc0006_05_oci_live_podman_isolation` (does not attempt outbound network connect); `vz` / `hcs`: `vz_live_environment_lifecycle` / `hcs_live_environment_lifecycle` | `oci`: **Partial** (no negative network connect attempt from inside container). `vz` / `hcs`: **Gated (`vm-live.yml`)**. |
| `env.kernel_isolation` | Not reported (shares host Linux kernel) | Reported (separate Linux guest kernel) | Reported (separate Linux guest kernel) | Metadata/template check: `crates/axp-transport/tests/vm_conformance.rs` (`rfc0008_01_template_reports_and_kernel_isolation`); live boot: `vz_live_environment_lifecycle`, `hcs_live_environment_lifecycle`, `live_vm_qemu_conformance` | `vz` / `hcs`: **Gated (`vm-live.yml`)**. Does not claim immunity from hypervisor or device-emulation bugs. |

---

## 5. Non-tier security boundaries and CI coverage

| Boundary | Enforcement | CI Tests | Status |
| --- | --- | --- | --- |
| HTTP middleware: `Origin`, `Host`, `Content-Type` | Rejects `Origin` on JSON-RPC (`403`), enforces `Host` allowlist (`403`), enforces `application/json` on `POST /` (`415`) | `crates/axp-transport/tests/integration.rs` (`origin_header_is_rejected_with_403`, `disallowed_host_header_is_rejected_with_403`, `missing_or_wrong_content_type_is_rejected_with_415`); `crates/axp-transport/src/router.rs` (`middleware_rejects_origin_header_with_403`, `middleware_rejects_bad_malformed_duplicate_and_non_ascii_host_headers`, `middleware_enforces_json_content_type_on_post_root`) | **Covered** |
| HTTP middleware: `DefaultBodyLimit` | Limits request body size via `with_max_request_body_bytes` | None asserting `413 Payload Too Large` end-to-end | **GAP** |
| UDS `0600`/`0700` & TCP fail-closed startup | Refuses symlinks, regular files, and world-readable parent dirs on UDS; sets `0600`/`0700`; refuses non-loopback TCP without `--allow-non-loopback` and any TCP listener without a bootstrap token and `--workspace-root` | `crates/axp-transport/src/router.rs` (`serve_unix_sets_permissions_serves_http_and_removes_socket_on_shutdown`, `bind_unix_socket_rejects_symlink_and_regular_file`, `bind_unix_socket_cleans_stale_socket_and_rejects_live_listener`, `bind_unix_socket_rejects_world_readable_parent_dir_without_mutating_it`); `crates/axp-cli/src/lib.rs` (`serve_tcp_rejects_missing_bootstrap_token`, `serve_tcp_rejects_missing_workspace_root`, `serve_rejects_non_loopback_addr_without_allow_flag`, `serve_uds_rejects_allow_non_loopback`) | **Covered** |
| Zero-existence oracle & session delegation / revocation / TTL | Foreign IDs return identical unauthorized/not-found errors; child sessions cannot widen grants or resources; revocation cascades; TTL closes live attachments | `crates/axp-transport/tests/conformance.rs` (`zero_existence_oracle_across_runtime_and_http`, `session_delegate_attenuation_ttl_and_recursive_revocation_over_http`, `rfc0002_delegation_resource_subset_and_widening_rejected`, `rfc0002_session_ttl_expiry_cancels_inflight_job_and_closes_attach`) | **Covered** |
| Attach tickets & query `cap_token` refusal | Single-use, target-scoped attach tickets; `cap_token` in query string is rejected on SSE and WebSocket attach endpoints; query secrets redacted | `crates/axp-transport/src/attach.rs` (`query_cap_token_is_rejected_with_unauthorized_on_both_sse_endpoints`, `attach_ticket_single_use_and_target_scoped`); `crates/axp-transport/src/channel_attach.rs` (`channel_attach_pre_upgrade_rejects_cap_token_query_and_bad_auth_with_json_error`); `crates/axp-transport/src/handlers.rs` (`channel_attach_ticket_mint_redeem_and_mismatch_behavior`); `crates/axp-transport/src/router.rs` (`redact_query_secrets_masks_ticket_and_cap_token_params`) | **Covered** |
| MCP edge & unauthenticated auto-session | Enforces `Origin`/`Content-Type`; unauthenticated auto-session requires local peer (loopback TCP or Unix socket) and loopback `Host` | `crates/axp-transport/src/mcp_edge.rs` (`mcp_enforces_origin_and_content_type_middleware`, `mcp_unauthenticated_auto_session_enforces_local_peer_and_loopback_host`, `mcp_unauthenticated_auto_session_accepts_tcp_loopback_listener`, `mcp_unauthenticated_auto_session_accepts_unix_socket`); `crates/axp-transport/tests/conformance.rs` (`mcp_auto_session_csprng_auth_first_cap_ttl_approval_and_delete`) | **Covered** |
| Linux FD leak prevention | Sandboxed and `dev-none` children do not inherit unexpected host file descriptors | `crates/axp-sandbox/tests/inherited_fds.rs` (`dev_none_child_does_not_inherit_descriptors`, `kernel_lsm_child_does_not_inherit_descriptors`) | **Covered** |
| Linux seccomp baseline & rlimits | Baseline syscall denylist (including x32) and clamped `RLIMIT_NOFILE`/resource limits under `kernel-lsm` | `crates/axp-sandbox/tests/seccomp_filter.rs` (`seccomp_filter_active_under_kernel_lsm`); `crates/axp-sandbox/tests/landlock_fs.rs` (`resource_limits_enforced_and_clamped`) | **Covered** (subject to kernel-support early return) |
| WebAssembly `code` jobs | Isolated Wasmtime execution with capability gating and fuel/memory limits | `crates/axp-codemode/src/runner.rs`; `crates/axp-core/src/job/engine.rs` (`code_payload_capability_missing_grant_fails_job`, `code_mode_invokes_in_process_capability_when_opted_in_and_denies_otherwise`) | **Covered** |
| `--state-dir` reserved path & keeper isolation | Grants overlapping `--state-dir` are rejected at `session.open` and `job.start`; sandboxed trees do not inherit keeper privileges | `crates/axp-core/tests/durable_restart.rs` (`open_session_rejects_grants_overlapping_state_dir`); `crates/axp-transport/tests/reattach_conformance.rs` (`rfc0009_02_reserved_state_dir_rejected_on_open_and_job_start`, `rfc0009_09_sandboxed_tree_gets_nothing_from_its_keeper`) | **Covered** |
| VM control HMAC/caps & image/kit tampering | Control frames authenticated with per-VM HMAC; image/kit SHA-256 verification and size/quota bounds | `crates/axp-transport/tests/vm_conformance.rs` (`rfc0008_03_shares_reserved_paths_and_limits`, `rfc0008_04_control_protocol_security_and_streams`, `rfc0008_05_quotas_creating_limit_and_restart_lifecycle`); `crates/axp-env-vm/src/control.rs`; `crates/axp-env-vm/src/store.rs` | **Covered** (fuzzed via `env_control_frame`) |

---

## 6. Gaps (input for v1 security hardening)

Each item below is a concrete gap where a reported guarantee or security boundary lacks an adversarial CI test on every reporting platform/tier:

1. **macOS Seatbelt and egress runtime attack tests**: `crates/axp-sandbox/src/macos.rs` only unit-tests generated SBPL policy strings. There is no runtime test on `macos-latest` attempting out-of-scope file read/write, disallowed process spawn, or blocked egress under `process-token`.
2. **macOS CI suite breadth**: `.github/workflows/ci.yml` (`cross-os-check` on `macos-latest`) skips `axp-transport` conformance and `egress_conformance`.
3. **Live VM (`vz` / `hcs`) PR/release gating and guest negative tests**: `vm-live.yml` is manual-only (`workflow_dispatch` / unused `workflow_call`), and `release.yml`'s inline `live-vz` / `live-hcs` jobs run only when `ship_vm_providers: true` (default `false`; release `0.10.2` shipped without them). `qemu_live` (`live_vm_qemu_conformance`) tests boot, HMAC control, and positive exec, but not guest escape, RO share write denial, or negative egress attempts.
4. **Live OCI negative seccomp, IPC, and network tests**: `rfc0006_05_oci_live_podman_isolation` verifies PID namespace, RO share write denial, `NoNewPrivs`, and `CapEff`, but does not execute negative attempts from inside the container against a forbidden seccomp syscall, a host Unix socket, or an outbound network connection.
5. **Egress proxy crash recovery and longer fuzzing**: PR fuzz runs in `.github/workflows/ci.yml` run for 10–15 seconds per target. Longer scheduled fuzz runs and adversarial tests for egress proxy crash/restart under load are missing.
6. **HTTP `413` body-limit test**: `DefaultBodyLimit` (`with_max_request_body_bytes`) has no end-to-end test asserting that an oversized request is rejected with `413 Payload Too Large`.
7. **Linux CI fail-fast guard for Landlock, seccomp, and userns**: unlike `AXP_OCI_LIVE_REQUIRED=1`, `AXP_VM_QEMU_REQUIRED=1`, and `AXP_WINDOWS_SANDBOX_REQUIRED=1`, Linux Landlock, seccomp, and egress tests return early when kernel support is absent instead of failing CI if a runner image regresses.
8. **Crash, full-disk, damaged `--state-dir`, and keeper-reconnect fault tests**: `durable_restart.rs` and `reattach_conformance.rs` cover SIGKILL and hung keeper login, but do not yet test damaged/corrupted `--state-dir` files, full-disk write failures, or keeper reconnect races under adversarial conditions.

### Minor code/doc discrepancies noted during audit

- `crates/axp-proto/src/tier.rs`: doc comments on `EnforcementTier::KernelLsm` and `EnforcementTier::ProcessToken` describe macOS Seatbelt under `KernelLsm`, whereas macOS enforces Seatbelt under `process-token` and refuses `kernel-lsm`.
- `crates/axp-core/src/capability.rs`: `RuntimeCapability::PtyOpen` reports `terminal.group_teardown` and `proc.tree_teardown` only for bound `container` sessions with `axp.terminal` (all other `PtyOpen` requests return `GrantUnimplemented`).
- `README.md`: the `net.connect` capability row omits the `container` tier even though `capability.rs` reports `net.egress_scope` for bound containers.
