# AXP 1.0.0 vs MCP Benchmark Harness

Reproducible benchmark comparing AXP `1.0.0` (`POST /` + `job.start`) against the inbound MCP edge (`POST /mcp` + `tools/call`) on the same `axp serve` process and tool (`read_file`).

## Metrics measured

1. **Tool-call latency (p50 / p95 ms):** sequential `read_file` invocations over AXP `job.start` (`wait_ms: 5000`) vs MCP `tools/call`.
2. **Concurrent sessions:** `CONCURRENCY` parallel sessions each opening a session (`session.open` vs MCP `initialize`) and executing `read_file`.
3. **Restart / reattach time (ms):** restarts `axp serve --state-dir <dir> --reattach-window-secs 30` with a live keeper-backed `command` job and measures time until `job.status` succeeds on the restarted server.
4. **RSS memory per keeper (KiB):** spawns `KEEPERS` concurrent keeper-backed `command` jobs and samples `VmRSS` / `ps -o rss=` for each keeper child process.

## Prerequisites

- `axp` binary built (`cargo build --release -p axp-cli`) or on `PATH`
- `curl`, `jq`, `python3`

## Repeat

```bash
cargo build --release -p axp-cli
AXP_BIN=./target/release/axp ./scripts/bench-vs-mcp/run.sh
```

Environment overrides:

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `AXP_BIN` | `axp` (or `./target/release/axp` if present) | Path to `axp` binary |
| `ITERATIONS` | `50` | Sequential tool calls per protocol |
| `CONCURRENCY` | `16` | Parallel sessions in concurrency test |
| `KEEPERS` | `8` | Concurrent keeper jobs for RSS measurement |
| `SANDBOX_TIER` | `kernel-lsm` on Linux, `process-token` on macOS | Sandbox tier for benchmark sessions |
| `JSON_OUT` | `0` | Set to `1` to emit machine-readable JSON |
