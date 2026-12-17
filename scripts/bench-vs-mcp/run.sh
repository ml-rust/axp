#!/usr/bin/env bash
# Compare AXP calls with MCP calls on one `axp serve` process.
# See scripts/bench-vs-mcp/README.md for what each number means.
#
# Any error answer stops the run with a non-zero exit status: a JSON-RPC
# error, an HTTP error, an MCP result with isError, a job that does not exit
# with code 0, output that is not the expected file content, a missing
# keeper, or a job that does not survive the restart.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ITERATIONS="${ITERATIONS:-50}"
CONCURRENCY="${CONCURRENCY:-16}"
ROUNDS="${ROUNDS:-5}"
KEEPERS="${KEEPERS:-8}"
if [[ ! "$KEEPERS" =~ ^[1-9][0-9]*$ ]]; then
  echo "bench: KEEPERS must be a positive number, got \`$KEEPERS\`" >&2
  exit 2
fi
JSON_OUT="${JSON_OUT:-0}"

if [[ -z "${AXP_BIN:-}" ]]; then
  if [[ -x "./target/release/axp" ]]; then
    AXP_BIN="./target/release/axp"
  else
    AXP_BIN="axp"
  fi
fi

if [[ -z "${SANDBOX_TIER:-}" ]]; then
  case "$(uname -s)" in
    Linux) SANDBOX_TIER="kernel-lsm" ;;
    Darwin|MINGW*|MSYS*|CYGWIN*) SANDBOX_TIER="process-token" ;;
    *) SANDBOX_TIER="dev-none" ;;
  esac
fi

for cmd in "$AXP_BIN" curl jq python3 ps awk; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/axp-bench.XXXXXX")"
TMP_NAME="$(basename "$TMP_ROOT")"
WS_DIR="${TMP_ROOT}/ws"
STATE_DIR="${TMP_ROOT}/state"
TOKEN_FILE="${TMP_ROOT}/bootstrap.token"
mkdir -p "$WS_DIR" "$STATE_DIR"
printf 'benchmark payload\n' > "${WS_DIR}/bench.txt"
printf 'bench-bootstrap-token-0123456789abcdef\n' > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"
BOOTSTRAP_TOKEN="$(cat "$TOKEN_FILE")"

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  "$AXP_BIN" state stop --state-dir "$STATE_DIR" >/dev/null 2>&1 || true
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
BASE_URL="http://127.0.0.1:${PORT}"

start_server() {
  # `dev-none` needs the operator's switch. An empty array breaks `set -u` on bash 3.2, so use the `+` form.
  local extra=()
  if [[ "$SANDBOX_TIER" == "dev-none" ]]; then
    extra+=(--allow-dev-none)
  fi
  "$AXP_BIN" serve \
    ${extra[@]+"${extra[@]}"} \
    --addr "127.0.0.1:${PORT}" \
    --bootstrap-token-file "$TOKEN_FILE" \
    --workspace-root "$WS_DIR" \
    --default-workspace "$WS_DIR" \
    --default-sandbox-tier "$SANDBOX_TIER" \
    --default-capability 'fs.read($workspace)' \
    --default-capability 'proc.spawn' \
    --default-capability 'tool:read_file' \
    --state-dir "$STATE_DIR" \
    --reattach-window-secs 300 \
    --max-keepers 64 \
    --min-protocol-version 1.0.0 \
    >>"${TMP_ROOT}/server.log" 2>&1 &
  SERVER_PID=$!
  local _
  for _ in $(seq 1 600); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      break
    fi
    if curl -sf -H 'accept: application/json' "${BASE_URL}/" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.05
  done
  echo "server failed to start; log:" >&2
  cat "${TMP_ROOT}/server.log" >&2
  exit 1
}

bench() {
  python3 "${SCRIPT_DIR}/bench.py" --base-url "$BASE_URL" --token "$BOOTSTRAP_TOKEN" "$@"
}

# Print "<count> <avg KiB> <min KiB> <max KiB>" for the keeper processes of this
# run. A keeper is the `--axp-keeper-run` process that the server starts for
# each command job. It is not the server and not the job's own process. The
# state directory name picks out the keepers of this run, also after a restart
# has made them children of another process.
sample_keepers() {
  # The flag is split in the awk text, so the awk process does not match itself.
  ps -eo rss=,args= | awk -v tag="$TMP_NAME" '
    index($0, "--axp-keeper-" "run") && index($0, tag) {
      n++; sum += $1
      if (min == "" || $1 < min) min = $1
      if ($1 > max) max = $1
    }
    END { if (n > 0) printf "%d %.1f %d %d\n", n, sum / n, min, max; else print "0 0 0 0" }'
}

now_ms() {
  python3 -c 'import time; print(int(time.perf_counter() * 1000))'
}

: > "${TMP_ROOT}/server.log"
start_server

# 1-3. Latency, concurrency and session setup.
CALLS_JSON="$(bench calls \
  --workspace "$WS_DIR" --tier "$SANDBOX_TIER" \
  --iterations "$ITERATIONS" --concurrency "$CONCURRENCY" --rounds "$ROUNDS")"

# 4. Memory of one keeper.
KEEPER_START="$(bench keepers --workspace "$WS_DIR" --tier "$SANDBOX_TIER" --count "$KEEPERS")"
K_SID="$(jq -r '.session_id' <<< "$KEEPER_START")"
K_CAP="$(jq -r '.cap_token' <<< "$KEEPER_START")"
JOB_IDS=()
while IFS= read -r job_id; do
  JOB_IDS+=("$job_id")
done < <(jq -r '.job_ids[]' <<< "$KEEPER_START")

# Keepers of finished jobs end a moment after the job. Wait until only the
# keepers of the running jobs are left.
SAMPLE=""
for _ in $(seq 1 100); do
  SAMPLE="$(sample_keepers)"
  if [[ "${SAMPLE%% *}" -eq "$KEEPERS" ]]; then
    break
  fi
  sleep 0.1
done
read -r KEEPERS_FOUND RSS_AVG_KIB RSS_MIN_KIB RSS_MAX_KIB <<< "$SAMPLE"
if [[ "$KEEPERS_FOUND" -ne "$KEEPERS" ]]; then
  echo "bench: expected $KEEPERS keeper processes, found $KEEPERS_FOUND:" >&2
  ps -eo pid=,ppid=,rss=,args= | awk -v tag="$TMP_NAME" 'index($0, "--axp-keeper-" "run") && index($0, tag)' >&2
  exit 1
fi

# 5. Restart. Time from SIGTERM to the first correct job.status answer.
T_RESTART_START="$(now_ms)"
kill "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
start_server
bench status --session-id "$K_SID" --cap-token "$K_CAP" --job-id "${JOB_IDS[0]}" >/dev/null
T_RESTART_END="$(now_ms)"
REATTACH_MS=$((T_RESTART_END - T_RESTART_START))

# Every job must have survived, not only the first.
for job_id in "${JOB_IDS[@]}"; do
  bench status --session-id "$K_SID" --cap-token "$K_CAP" --job-id "$job_id" >/dev/null
done

FINAL_JSON="$(jq \
  --argjson reattach_ms "$REATTACH_MS" \
  --argjson keepers "$KEEPERS" \
  --argjson rss_avg "$RSS_AVG_KIB" \
  --argjson rss_min "$RSS_MIN_KIB" \
  --argjson rss_max "$RSS_MAX_KIB" \
  --arg tier "$SANDBOX_TIER" \
  --arg axp_version "$("$AXP_BIN" --version)" \
  --arg os "$(uname -sm)" \
  '. + {
    restart_to_first_job_status_ms: $reattach_ms,
    keeper_rss_kib: {keepers: $keepers, avg: $rss_avg, min: $rss_min, max: $rss_max},
    environment: {axp: $axp_version, os: $os, sandbox_tier: $tier}
  }' <<< "$CALLS_JSON")"

if [[ "$JSON_OUT" == "1" ]]; then
  jq . <<< "$FINAL_JSON"
  exit 0
fi

echo "=== AXP vs MCP benchmark ==="
jq -r '"Binary: \(.environment.axp), \(.environment.os), tier \(.environment.sandbox_tier)"' <<< "$FINAL_JSON"
echo
echo "Read one file and get its bytes (n=${ITERATIONS}, same session shape on both sides)"
jq -r '"  AXP job.start + job/attach:  p50=\(.latency.axp_job_start_and_attach_ms.p50) ms  p95=\(.latency.axp_job_start_and_attach_ms.p95) ms"' <<< "$FINAL_JSON"
jq -r '"  MCP tools/call:              p50=\(.latency.mcp_tools_call_ms.p50) ms  p95=\(.latency.mcp_tools_call_ms.p95) ms"' <<< "$FINAL_JSON"
jq -r '"  AXP job.start alone:         p50=\(.latency.axp_job_start_only_ms.p50) ms  p95=\(.latency.axp_job_start_only_ms.p95) ms  (status only, no output)"' <<< "$FINAL_JSON"
echo
echo "Concurrent clients, each: session.open, one read, session.close"
jq -r '"  AXP (\(.concurrency.workers) clients, median of \(.concurrency.rounds) waves): \(.concurrency.axp_wave_wall_ms.median) ms  max \(.concurrency.axp_wave_wall_ms.max) ms"' <<< "$FINAL_JSON"
jq -r '"  MCP (\(.concurrency.workers) clients, median of \(.concurrency.rounds) waves): \(.concurrency.mcp_wave_wall_ms.median) ms  max \(.concurrency.mcp_wave_wall_ms.max) ms"' <<< "$FINAL_JSON"
echo
echo "Session setup with the server defaults (n=${ITERATIONS})"
jq -r '"  AXP session.open + session.close:    p50=\(.session_setup.axp_open_close_ms.p50) ms  p95=\(.session_setup.axp_open_close_ms.p95) ms"' <<< "$FINAL_JSON"
jq -r '"  MCP initialize + DELETE /mcp:        p50=\(.session_setup.mcp_initialize_delete_ms.p50) ms  p95=\(.session_setup.mcp_initialize_delete_ms.p95) ms"' <<< "$FINAL_JSON"
echo
jq -r '"Restart: \(.restart_to_first_job_status_ms) ms from SIGTERM to the first job.status that shows the job running"' <<< "$FINAL_JSON"
jq -r '"Keeper memory (\(.keeper_rss_kib.keepers) keepers, RSS of the keeper process only): avg \(.keeper_rss_kib.avg) KiB, min \(.keeper_rss_kib.min) KiB, max \(.keeper_rss_kib.max) KiB"' <<< "$FINAL_JSON"
echo
echo "What differs between the two sides:"
echo "  - An AXP read needs two requests, because job.start returns the job status and not the output. An MCP read is one tools/call, which runs the job and returns the output."
echo "  - Both sides read the same file, and the script checks that both return the same bytes."
echo "  - MCP calls run in explicit mode: they use a session that session.open opened, with the same workspace, grants and tier as the AXP session."
echo "  - Session setup: an AXP session is stored in the state directory. An MCP auto-session is not, and MCP DELETE removes it."
echo "  - Every request opens a new HTTP connection. Times are wall-clock times on this machine. Run on a quiet machine and repeat the run before you compare."
