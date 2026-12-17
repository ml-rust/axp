# Production deployment guide

This guide covers deploying `axp serve` (AXP `1.0.0`) in production.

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

## 4. Durability and keeper reattachment

Pass `--state-dir <PATH>` to persist sessions, SHA-256 token digests, job records, idempotency keys, and artifacts across restarts:

- `--state-dir` must lie **outside** every `--workspace-root`. `axp serve` sets it to `0700` and its files to `0600`, and rejects any grant overlapping `--state-dir` with `grant_unenforced` (`reserved_path`).
- Set `--reattach-window-secs <N>` (`1..=86400`) and `--max-keepers <N>` (default `256`) so `command` jobs and `terminal` channels survive server restarts under per-tree keeper processes.
- To terminate all surviving keepers after stopping the server permanently, run:

```bash
axp state stop --state-dir /var/lib/axp/state
```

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
- Restored `0.1.0` sessions (always) and `0.2.0` sessions (when `--min-protocol-version 1.0.0` is set) are terminated at startup along with their jobs.
