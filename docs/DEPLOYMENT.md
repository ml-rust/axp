# Production deployment guide

This guide covers running `axp serve` on a server.

AXP `1.0` is in public beta. Test your setup with the beta, and wait for `1.0.0` before you depend on it for production work.

## 1. Trust domains

Run **one `axp serve` instance per trust domain**. Every session inside a server runs as the same OS user. Capability tokens isolate sessions at the protocol layer, not as separate OS principals. Run separate server processes under separate OS users for mutually untrusted tenants.

## 2. Transport and listener

### Unix socket (default on Unix)

By default on Linux and macOS, `axp serve` binds a `0600` Unix domain socket inside a `0700` directory (`<runtime_dir>/axp.sock`, or `--socket <PATH>`):

```bash
axp serve \
  --socket /var/run/axp/axp.sock \
  --workspace-root /srv/workspaces \
  --state-dir /var/lib/axp/state \
  --min-protocol-version 1.0.0
```

### TCP listener

Opting into TCP (`--addr`) requires a bootstrap token (`--bootstrap-token-file` or `AXP_BOOTSTRAP_TOKEN`) and at least one `--workspace-root`.

`axp serve` speaks plain HTTP. For remote access, bind to loopback and terminate TLS in a reverse proxy (nginx, Caddy, Envoy):

```bash
axp serve \
  --addr 127.0.0.1:7300 \
  --base-path /axp \
  --allow-host axp.example.com \
  --bootstrap-token-file /etc/axp/bootstrap.token \
  --workspace-root /srv/workspaces \
  --state-dir /var/lib/axp/state \
  --min-protocol-version 1.0.0
```

- Forward the `/axp` prefix intact from the reverse proxy. `axp serve` ignores `X-Forwarded-Prefix` and `X-Forwarded-Host` to prevent link injection.
- Generate the bootstrap token with at least 256 bits of entropy (`openssl rand -hex 32 > /etc/axp/bootstrap.token && chmod 0600 /etc/axp/bootstrap.token`).
- Keep `--allow-non-loopback` off unless a firewall restricts access to the port.

## 3. Protocol and capability hardening

| Flag | Recommended value | Effect |
| ---- | ----------------- | ------ |
| `--min-protocol-version` | `1.0.0` | Refuses deprecated `0.2.0` sessions (which ignore unknown fields and accept bare tool names). |
| `--allow-code-jobs` | Omitted (`false`) | Keeps `axp.code` (`0.1` preview, in-process `wasmtime`) disabled. Enable only if you trust in-process Wasm isolation. |
| `--allow-dev-none` | Omitted (`false`) | Refuses unsandboxed `dev-none` sessions. Never enable in production. |
| `--default-capability` | Strict `tool:<name>` | `1.0.0` validates operator defaults at startup and exits non-zero on bare tool names. |

MCP clients need the bootstrap token too. An embedder can turn on MCP sessions without a token (`ServerPolicy::with_allow_unauthenticated_mcp_auto_session`, off by default, no `axp serve` flag). The server then accepts only connections from the same machine with a loopback `Host` and no `Origin`. Every program on that machine can connect, so leave it off on a shared host.

**Resource limits:** a sandboxed job has limits for CPU time, open files, file size and core dumps. Linux and Windows also limit memory. `--job-limit` changes them (table above). macOS has no working memory limit for a process, so a job there can use up the memory of the machine. Run jobs that you do not trust in a virtual machine (`axp.environment` with `env-vz`), or on Linux.

## 4. Durability and keeper reattachment

Pass `--state-dir <PATH>` to persist sessions, SHA-256 token digests, job records, idempotency keys, and artifacts across restarts:

- `--state-dir` must lie **outside** every `--workspace-root`. `axp serve` sets it to `0700` and its files to `0600`, and rejects any grant overlapping `--state-dir` with `grant_unenforced` (`reserved_path`).
- Set `--reattach-window-secs <N>` (`1..=86400`) and `--max-keepers <N>` (default `256`) so `command` jobs and `terminal` channels survive server restarts under per-tree keeper processes.
- To terminate all surviving keepers after stopping the server permanently, run:

```bash
axp state stop --state-dir /var/lib/axp/state
```

### What a restart keeps

Without `--state-dir`, a restart ends every session and job. With `--state-dir` and `--reattach-window-secs 0` (the default), `session.open` reports `lifecycle.durable: true`. Unfinished jobs and open terminal channels then end as `interrupted` at restart or shutdown. With `--reattach-window-secs <N>` (`N > 0`), command jobs and terminal channels keep running for up to `N` seconds without a server:

| Before the restart | After the restart |
| ------------------ | ----------------- |
| Open session | Continues with the same id and token. |
| Closed, expired or idle-timed-out session | Stays ended. Its token fails. |
| Finished job | Keeps its status and logs. |
| Running or waiting job | Reports `interrupted` when `--reattach-window-secs 0`; keeper-backed command jobs keep running when `> 0`. |
| `job.start` with a known `idempotency_key` | Returns the recorded job. A changed request under the same key fails with `idempotency_conflict`. |
| Open terminal channel | Reports `closed` (`close_reason: "interrupted"`) when `--reattach-window-secs 0`; keeper-backed terminals keep running when `> 0`. |
| Artifact | Readable by id. |

Session, job and channel ids are never issued twice. MCP sessions end at a restart. Time the server is down counts toward a session's idle timeout.

On Linux and macOS, a crash can leave the processes of a job or terminal running. The next start kills them. Each process records itself in the state directory before it runs any command, so a crash at any moment leaves no process unrecorded. On Windows, a job's processes end with the server.

### Windows `process-token` host notes

- **Supported Windows baseline:** Full `process-token` support (both LPAC `fs.read_scope`/`fs.write_scope` and `NUL` device access inside jobs) requires **Windows 11 24H2 or Windows Server 2022/2025**.
- **LPAC vs. Standard AppContainer:** `axp serve` runs startup self-checks in Less Privileged AppContainer (`lpac`) mode by default (`--windows-appcontainer-mode auto`). Windows 10 (for example 22H2 build 19045) lacks `ALL RESTRICTED APPLICATION PACKAGES` system ACEs on console/shell objects, so LPAC checks fail and `auto` falls back to standard AppContainer (which omits `fs.read_scope` and `fs.write_scope` from `session.open` grants). Pass `--windows-appcontainer-mode lpac` to fail closed instead of falling back.
- **Windows 10 `\Device\Null` (`NUL`) limitation:** On Windows 10 (build 19045 and earlier), the OS kernel does not grant `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) on `\Device\Null`, so redirects to `NUL` and tools opening `/dev/null` (such as `git`) fail with `Access is denied` inside AppContainer jobs. An unprivileged `axp serve` cannot modify `\Device\Null`'s DACL, and the device object resets on reboot. Operators who must run on Windows 10 can either upgrade to Windows 11 24H2 / Server 2022+ or run an elevated startup task that grants `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) `GENERIC_READ | GENERIC_WRITE` on `\\.\NUL` (per Microsoft's `win32-app-isolation#73`).
- **Host-wide AppContainer directory:** Even when `--state-dir` is set, Windows keeps the per-user AppContainer ACL journal and content-addressed helper binary under `%LOCALAPPDATA%\axp\acl-journal` and `%LOCALAPPDATA%\axp\state\bin` so startup orphan sweeps cover every `axp` instance for that OS user. Stale `axp-<sha256>.exe` copies are swept automatically on startup when not held open by another running server.
- **`USERPROFILE` and `HOME` inside jobs:** By default, `process-token` sets `USERPROFILE` and `HOME` to the granted workspace root (while Windows rewrites `LOCALAPPDATA` and `TEMP` to the AppContainer package storage directory). Tools that derive a profile directory from `USERPROFILE` (such as PowerShell) can therefore create an `AppData` folder inside the workspace; callers that want a clean git working tree can pass `USERPROFILE` explicitly in `job.start` `env` (for example pointing at a scratch directory) or add `AppData/` to `.git/info/exclude`.

A clean shutdown also marks running jobs `interrupted`. A second server on the same state directory stops with an error. So does a server whose host id differs from the one the directory was created with. On Unix, the server sets the state directory to mode `0700` and its files to `0600`.

With `--reattach-window-secs <N>` (`N > 0`), `session.open` reports `lifecycle.reattach_running: true`, and `job.status` includes `reattachable`. Each command job and terminal channel runs under its own small keeper process. The keeper stores the output while no server runs. This works on Linux, macOS and Windows, and in `oci` environments.

`axp state stop` does not reach into an `oci` environment: a job there ends when the window passes.

## 5. `systemd` unit

`systemd` defaults to `KillMode=control-group`, which kills keeper processes on `systemctl restart`. Set `KillMode=process` so keepers outlive server restarts within `--reattach-window-secs`:

```ini
[Unit]
Description=AXP 1.0.0 Runtime
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=axp
Group=axp
ExecStart=/usr/local/bin/axp serve \
  --addr 127.0.0.1:7300 \
  --bootstrap-token-file /etc/axp/bootstrap.token \
  --workspace-root /srv/workspaces \
  --state-dir /var/lib/axp/state \
  --reattach-window-secs 300 \
  --max-keepers 256 \
  --min-protocol-version 1.0.0
KillMode=process
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

Do not put `axp state stop` in `ExecStopPost=`: `systemd` runs `ExecStopPost=` during `systemctl restart`, which would kill keepers before the new process reattaches. Run `axp state stop --state-dir /var/lib/axp/state` manually after `systemctl stop axp` when shutting down permanently.

## 6. Schema upgrades and backups

Always back up `--state-dir` before upgrading `axp`:

```bash
systemctl stop axp
cp -a /var/lib/axp/state "/var/lib/axp/state.bak.$(date +%Y%m%d%H%M%S)"
```

- A `1.x` server opens and migrates the state directory of the last `0.x` release and earlier `1.x` releases.
- The conversion goes one way. An older binary refuses to start on a converted state directory and leaves it untouched. To downgrade, stop the server, restore the backup, and start the older binary.
- Sessions that used protocol `0.1.0` (always) and `0.2.0` sessions (when `--min-protocol-version 1.0.0` is set) end at the first start of the new version, with their jobs.

## 7. All options

| Flag | Default | Purpose |
| ---- | ------- | ------- |
| `--socket <PATH>` | `<runtime_dir>/axp.sock` (Unix) | Unix socket path. |
| `--addr <socket-addr>` | None (required on non-Unix) | Listen on TCP. Requires `--bootstrap-token-file` (or `AXP_BOOTSTRAP_TOKEN`) and `--workspace-root`. |
| `--base-path <PATH>` | `/` | HTTP mount prefix for all routes, for example `/axp`. |
| `--title <TEXT>` | `AXP Runtime` | Display title in discovery responses. |
| `--summary <TEXT>` | Generic AXP summary | One-line summary in discovery responses. |
| `--allow-non-loopback` | `false` | Allow binding to a non-loopback IP address. |
| `--allow-dev-none` | `false` | Allow sessions to request the `dev-none` tier, which has no sandbox. |
| `--allow-code-jobs` | `false` | `[preview]` Allow sessions to submit `code` jobs (`axp.code` `0.1`). The code runs inside the server process. |
| `--min-protocol-version <VER>` | `0.2.0` | Minimum accepted protocol version (`0.2.0` or `1.0.0`). Use `1.0.0` to refuse the deprecated `0.2.0`. `0.1.0` is always rejected regardless of this flag. |
| `--workspace-root <PATH>` | None | Restrict session workspaces to this directory (repeatable). |
| `--default-workspace <PATH>` | None | Each session that names no workspace gets a new empty directory under this path. The server removes it when the session ends. |
| `--default-sandbox-tier <TIER>` | None | Tier for sessions that name no tier. |
| `--max-capability <CAP>` | None | Ceiling on the grants of a session (repeatable). `session.open` fails when it asks for a grant that no listed capability covers. `$workspace` stands for the session's workspace, so `--max-capability 'fs.read($workspace)'` keeps reads inside it. `--workspace-root` limits only the workspace, not the other grants. |
| `--job-limit <KEY=VALUE>` | `cpu=300`, `nofile=1024`, `fsize=256M`, `core=0`, `data=2G` | Resource limits for every sandboxed job and terminal (repeatable). Keys not given keep their default. `none` sets no limit, so the child inherits the server's own. Each limit is clamped to the server's hard limit, so a job never gets more than the server has. Example: `--job-limit fsize=2G --job-limit data=none`. |
| `--default-capability <CAP>` | None | Grant given when `session.open` names no capabilities (repeatable). Name a tool as `tool:<name>`. The server does not start with a bare tool name. |
| `--approve <CAP>` | None | Require pre-spawn `job.respond` approval for jobs that need a matching grant (repeatable). Supports `proc.spawn` (command jobs) and `tool:<name>` (capability jobs); other capability kinds are rejected at startup. |
| `--windows-appcontainer-mode <MODE>` | `auto` | Windows only: AppContainer mode (`auto`, `lpac`, or `standard`). `lpac` requires Less Privileged AppContainer and fails closed instead of falling back to Standard AppContainer. |
| `--bootstrap-token-file <PATH>` | None | File with the bootstrap token for `session.open` and MCP sessions. |
| `--allow-host <HOST>` | None | Extra HTTP `Host` header value to accept (repeatable). |
| `--mcp-provider <id>` | None | Provider id for one static MCP tool. Use with the other three `--mcp-*` flags. |
| `--mcp-tool <name>` | None | Tool name for one static MCP tool. |
| `--mcp-desc <text>` | None | Description for one static MCP tool. |
| `--mcp-bridge <program>` | None | Program that runs the tool. |
| `--mcp-config <path>` | None | JSON file that mounts one or more tools. Do not combine with the other `--mcp-*` flags. |
| `--env-config <path>` | None | JSON file configuring execution environment providers (requires `--features env-oci`, `env-vz`, or `env-hcs`). |
| `--state-dir <PATH>` | None | Keep sessions, jobs and artifacts across a restart. Must lie outside every workspace root. |
| `--reattach-window-secs <N>` | `0` | Seconds kept job and terminal keepers wait for a restarting server (max `86400`; requires `--state-dir`). |
| `--max-keepers <N>` | `256` | Maximum concurrent keeper processes when `--reattach-window-secs` is nonzero. |
