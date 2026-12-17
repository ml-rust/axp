# AXP 1.0.0 agent integration example

A shell agent that speaks AXP `1.0.0` over HTTP JSON-RPC 2.0 and SSE. It reads one file from a workspace through the `read_file` capability.

1. `GET <base>/` reads the endpoint discovery document. The script stops unless `supported_versions` lists `1.0.0`.
2. `session.open` asks for `1.0.0` with the grants `fs.read($workspace)`, `proc.spawn` and `tool:read_file`, and requires the `tool.gate` guarantee.
3. `axp.index` lists the tools of the session.
4. `axp.describe` fetches the signature and schema of `read_file`.
5. `job.start` starts a `capability` job for `read_file`.
6. `GET <base>/job/attach` reads the job's structured events (`log`, `result`, `terminal`). The script exits with an error unless the job ends with `exited` and code 0.
7. `session.close` ends the session.

## Prerequisites

- `axp` binary: `cargo install axp-cli`, or a release binary
- `curl` and `jq` 1.6 or later
- bash 3.2 or later

## Run

Start a server in terminal 1:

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

The argument is a path relative to the workspace. The default is `hello.txt`.

## Settings

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `AXP_URL` | `http://127.0.0.1:7300` | Address of the server. Include the base path when the server runs with `--base-path`, for example `http://127.0.0.1:7300/axp`. |
| `AXP_BOOTSTRAP_TOKEN` | none | Bootstrap token of the server. A TCP server always has one. |
| `AXP_WORKSPACE` | `/tmp/axp-agent-ws` | Absolute path of the workspace. It must be inside a `--workspace-root` of the server. |
| `AXP_SANDBOX_TIER` | see below | Sandbox tier that `session.open` asks for |

## Sandbox tier

The script picks the tier from the operating system of the machine that runs the script. It does not ask the server. Run the script on the same machine as the server, or set `AXP_SANDBOX_TIER`.

| System | Default tier |
| ------ | ------------ |
| Linux | `kernel-lsm` |
| macOS, Windows (Git Bash, MSYS, Cygwin) | `process-token` |
| Anything else | `dev-none` |

`session.open` fails when the server host cannot run the tier. `dev-none` confines nothing, and the server accepts it only when started with `--allow-dev-none`.
