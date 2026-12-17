# AXP 1.0.0 Agent Integration Example

End-to-end shell agent speaking AXP `1.0.0` over HTTP JSON-RPC 2.0 and SSE:

1. `GET /` — L0 endpoint discovery (`Accept: application/json`)
2. `session.open` — negotiate `1.0.0` with `fs.read($workspace)`, `proc.spawn`, `tool:read_file`, and `required_guarantees`
3. `axp.index` — load the compact tool catalog
4. `axp.describe` — fetch the full JSON Schema for `read_file` on demand
5. `job.start` — start a `capability` job (`read_file`)
6. `GET /job/attach` — stream structured `JobEventFrame` SSE events (`log`, `result`, `terminal`)
7. `session.close` — close the session

## Prerequisites

- `axp` CLI (`cargo install --path crates/axp-cli` or release binary)
- `curl`, `jq`, `base64`

## Run

Start an AXP server in terminal 1:

```bash
mkdir -p /tmp/axp-agent-ws
printf 'hello from AXP 1.0.0\n' > /tmp/axp-agent-ws/hello.txt

AXP_BOOTSTRAP_TOKEN=dev-secret axp serve \
  --addr 127.0.0.1:7300 \
  --workspace-root /tmp/axp-agent-ws \
  --min-protocol-version 1.0.0
```

Run the agent in terminal 2:

```bash
AXP_URL=http://127.0.0.1:7300 \
AXP_BOOTSTRAP_TOKEN=dev-secret \
AXP_WORKSPACE=/tmp/axp-agent-ws \
./examples/agent-integration/agent.sh hello.txt
```

On macOS, pass `AXP_SANDBOX_TIER=process-token`. For local testing without an OS sandbox (server started with `--allow-dev-none`), pass `AXP_SANDBOX_TIER=dev-none`.
