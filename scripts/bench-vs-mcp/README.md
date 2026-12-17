# AXP and MCP benchmark

This benchmark compares AXP calls with MCP calls on one `axp serve` process. The script starts the server, runs the measurements, and removes everything it created.

The script publishes no numbers. Run it on your machine and compare the results from one machine only.

## What it measures

| Measurement | AXP side | MCP side |
| ----------- | -------- | -------- |
| Read one file and get its bytes | `job.start` with `wait_ms`, then `POST /job/attach` to read the output | `tools/call` on `POST /mcp` |
| Same call, AXP start only | `job.start` with `wait_ms`. It returns the job status and no output. | – |
| Concurrent clients | Each client: `session.open`, one read, `session.close` | The same, with `tools/call` for the read |
| Session setup | `session.open` and `session.close` with the server defaults | `initialize` and `DELETE /mcp` |
| Restart | Time from `SIGTERM` to the first `job.status` that shows a keeper job running | – |
| Keeper memory | RSS of each keeper process | – |

All reads use the `read_file` capability on the same file. Both sides must return exactly the file content. The script checks this on every call.

## What differs between the two sides

- An AXP read takes two requests. `job.start` does not return the output. An MCP read takes one `tools/call`, which runs the job and returns the output.
- The latency and concurrency runs use one session shape for both sides. `session.open` opens the session with the same workspace, grants and sandbox tier. MCP calls use it in explicit mode with `x-axp-session-id`.
- In the session setup run, an AXP session is stored in the state directory. An MCP auto-session is not stored.
- Every request opens a new HTTP connection.
- Times are wall-clock times. Other load on the machine changes them. Run on a quiet machine and repeat the run before you compare.

The script prints this list after the results.

## Errors stop the run

The script exits with a non-zero status and a message on the first of these:

- An HTTP error status.
- A JSON-RPC `error` answer.
- An MCP result with `isError: true`.
- A job that does not exit with code 0.
- Output that is not the file content.
- A number of keeper processes that differs from `KEEPERS`.
- A keeper job that is not running, or not reattachable, after the restart.

## Memory

The keeper is the `axp --axp-keeper-run` process that the server starts for each command job. The script reads the RSS of these processes with `ps`. It does not count the server or the job's own processes. It finds the keepers by the name of its temporary directory, so it also finds them after the restart.

## Prerequisites

- `axp` binary built with `cargo build --release -p axp-cli`, or on `PATH`
- `curl`, `jq`, `python3`, `ps` and `awk`
- bash 3.2 or later

## Run

```bash
cargo build --release -p axp-cli
AXP_BIN=./target/release/axp ./scripts/bench-vs-mcp/run.sh
```

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `AXP_BIN` | `./target/release/axp` if present, else `axp` | Path to the `axp` binary |
| `ITERATIONS` | `50` | Measured calls per series. The script runs 5 more calls first and drops them. |
| `CONCURRENCY` | `16` | Clients in each concurrent wave |
| `ROUNDS` | `5` | Concurrent waves per side. The output shows the median and the maximum. |
| `KEEPERS` | `8` | Running command jobs, each with one keeper process |
| `SANDBOX_TIER` | `kernel-lsm` on Linux, `process-token` on macOS and Windows, else `dev-none` | Sandbox tier of the sessions |
| `JSON_OUT` | `0` | Set to `1` to print JSON and no text |

`bench.py` holds the measurements. `run.sh` starts the server, restarts it, and reads the keeper memory.
