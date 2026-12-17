#!/usr/bin/env bash
set -euo pipefail

ITERATIONS="${ITERATIONS:-50}"
CONCURRENCY="${CONCURRENCY:-16}"
KEEPERS="${KEEPERS:-8}"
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

for cmd in "$AXP_BIN" curl jq python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

TMP_ROOT="$(mktemp -d)"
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
  "$AXP_BIN" serve \
    --addr "127.0.0.1:${PORT}" \
    --bootstrap-token-file "$TOKEN_FILE" \
    --workspace-root "$WS_DIR" \
    --default-workspace "$WS_DIR" \
    --default-sandbox-tier "$SANDBOX_TIER" \
    --default-capability 'fs.read($workspace)' \
    --default-capability 'proc.spawn' \
    --default-capability 'tool:read_file' \
    --state-dir "$STATE_DIR" \
    --reattach-window-secs 30 \
    --max-keepers 64 \
    --min-protocol-version 1.0.0 \
    >"${TMP_ROOT}/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 100); do
    if curl -sf -H 'accept: application/json' "${BASE_URL}/" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.05
  done
  echo "server failed to start; log:" >&2
  cat "${TMP_ROOT}/server.log" >&2
  exit 1
}

start_server

# Run latency, concurrency, and restart/reattach benchmarks in Python for accurate timing.
RESULTS_JSON="$(python3 - "$BASE_URL" "$BOOTSTRAP_TOKEN" "$WS_DIR" "$SANDBOX_TIER" "$ITERATIONS" "$CONCURRENCY" <<'PY'
import json, sys, time, urllib.request, concurrent.futures

base_url, token, ws_dir, tier, iters, conc = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6])

def post(path, body, headers=None):
    h = {"content-type": "application/json", "authorization": f"Bearer {token}"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(f"{base_url}{path}", data=json.dumps(body).encode(), headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.headers, json.loads(resp.read().decode())

def percentile(vals, p):
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.999999) - 1))
    return round(s[idx], 3)

# 1a. AXP sequential tool-call latency
_, open_res = post("/", {
    "jsonrpc": "2.0", "id": 1, "method": "session.open",
    "params": {
        "protocol_version": "1.0.0",
        "resources": [{"kind": "workspace", "id": ws_dir}],
        "sandbox_tier": tier,
        "capabilities": ["fs.read($workspace)", "proc.spawn", "tool:read_file"],
    }
})
sid = open_res["result"]["session_id"]
cap = open_res["result"]["cap_token"]

axp_lat = []
for i in range(iters):
    t0 = time.perf_counter()
    _, r = post("/", {
        "jsonrpc": "2.0", "id": i + 2, "method": "job.start",
        "params": {
            "session_id": sid, "cap_token": cap,
            "kind": "capability", "name": "read_file",
            "params": {"path": "bench.txt"}, "wait_ms": 5000,
        }
    }, {"authorization": f"Bearer {cap}"})
    assert r["result"]["status"]["status"] == "exited", r
    axp_lat.append((time.perf_counter() - t0) * 1000.0)

post("/", {"jsonrpc": "2.0", "id": 9999, "method": "session.close", "params": {"session_id": sid, "cap_token": cap}}, {"authorization": f"Bearer {cap}"})

# 1b. MCP sequential tool-call latency
hdrs, _ = post("/mcp", {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}}
})
mcp_sid = hdrs.get("Mcp-Session-Id") or hdrs.get("mcp-session-id")

mcp_lat = []
for i in range(iters):
    t0 = time.perf_counter()
    _, r = post("/mcp", {
        "jsonrpc": "2.0", "id": i + 2, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "bench.txt"}}
    }, {"Mcp-Session-Id": mcp_sid})
    assert "result" in r, r
    mcp_lat.append((time.perf_counter() - t0) * 1000.0)

# 2a. AXP concurrent sessions
def one_axp(idx):
    _, o = post("/", {
        "jsonrpc": "2.0", "id": 1, "method": "session.open",
        "params": {
            "protocol_version": "1.0.0",
            "resources": [{"kind": "workspace", "id": ws_dir}],
            "sandbox_tier": tier,
            "capabilities": ["fs.read($workspace)", "tool:read_file"],
        }
    })
    s, c = o["result"]["session_id"], o["result"]["cap_token"]
    _, r = post("/", {
        "jsonrpc": "2.0", "id": 2, "method": "job.start",
        "params": {"session_id": s, "cap_token": c, "kind": "capability", "name": "read_file", "params": {"path": "bench.txt"}, "wait_ms": 5000}
    }, {"authorization": f"Bearer {c}"})
    post("/", {"jsonrpc": "2.0", "id": 3, "method": "session.close", "params": {"session_id": s, "cap_token": c}}, {"authorization": f"Bearer {c}"})
    return r["result"]["status"]["status"] == "exited"

t0 = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
    axp_ok = sum(ex.map(one_axp, range(conc)))
axp_conc_ms = round((time.perf_counter() - t0) * 1000.0, 2)

# 2b. MCP concurrent sessions
def one_mcp(idx):
    h, _ = post("/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": f"bench-{idx}", "version": "1.0"}}
    })
    msid = h.get("Mcp-Session-Id") or h.get("mcp-session-id")
    _, r = post("/mcp", {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "bench.txt"}}
    }, {"Mcp-Session-Id": msid})
    return "result" in r

t0 = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
    mcp_ok = sum(ex.map(one_mcp, range(conc)))
mcp_conc_ms = round((time.perf_counter() - t0) * 1000.0, 2)

print(json.dumps({
    "axp_latency_ms": {"p50": percentile(axp_lat, 50), "p95": percentile(axp_lat, 95)},
    "mcp_latency_ms": {"p50": percentile(mcp_lat, 50), "p95": percentile(mcp_lat, 95)},
    "axp_concurrent": {"sessions": conc, "ok": axp_ok, "wall_ms": axp_conc_ms},
    "mcp_concurrent": {"sessions": conc, "ok": mcp_ok, "wall_ms": mcp_conc_ms},
}))
PY
)"

# 3. Keeper RSS memory measurement
OPEN_KEEPER="$(curl -sS -X POST "${BASE_URL}/" \
  -H 'content-type: application/json' \
  -H "authorization: Bearer ${BOOTSTRAP_TOKEN}" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session.open\",\"params\":{\"protocol_version\":\"1.0.0\",\"resources\":[{\"kind\":\"workspace\",\"id\":\"${WS_DIR}\"}],\"sandbox_tier\":\"${SANDBOX_TIER}\",\"capabilities\":[\"fs.read(\$workspace)\",\"proc.spawn\"]}}")"
K_SID="$(echo "$OPEN_KEEPER" | jq -r '.result.session_id')"
K_CAP="$(echo "$OPEN_KEEPER" | jq -r '.result.cap_token')"

JOB_IDS=()
for i in $(seq 1 "$KEEPERS"); do
  JID="$(curl -sS -X POST "${BASE_URL}/" \
    -H 'content-type: application/json' \
    -H "authorization: Bearer ${K_CAP}" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":$((i + 1)),\"method\":\"job.start\",\"params\":{\"session_id\":\"${K_SID}\",\"cap_token\":\"${K_CAP}\",\"kind\":\"command\",\"command\":\"sleep 8\"}}" \
    | jq -r '.result.job_id')"
  JOB_IDS+=("$JID")
done
sleep 0.3

RSS_AVG_KIB="$(ps -eo ppid=,rss=,args= | awk -v spid="$SERVER_PID" '$1 == spid && /keeper/ {sum += $2; n++} END {if (n > 0) printf "%.1f", sum/n; else print "0.0"}')"

# 4. Restart and reattach time
T_RESTART_START="$(python3 -c 'import time; print(int(time.perf_counter()*1000))')"
kill "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
start_server

FIRST_JOB="${JOB_IDS[0]}"
curl -sf -X POST "${BASE_URL}/" \
  -H 'content-type: application/json' \
  -H "authorization: Bearer ${K_CAP}" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"job.status\",\"params\":{\"session_id\":\"${K_SID}\",\"cap_token\":\"${K_CAP}\",\"job_id\":\"${FIRST_JOB}\"}}" \
  >/dev/null
T_RESTART_END="$(python3 -c 'import time; print(int(time.perf_counter()*1000))')"
REATTACH_MS=$((T_RESTART_END - T_RESTART_START))

FINAL_JSON="$(echo "$RESULTS_JSON" | jq \
  --argjson reattach_ms "$REATTACH_MS" \
  --arg rss_kib "$RSS_AVG_KIB" \
  --argjson keepers "$KEEPERS" \
  '. + {restart_reattach_ms: $reattach_ms, keeper_rss_kib_avg: ($rss_kib | tonumber), keepers_sampled: $keepers}')"

if [[ "$JSON_OUT" == "1" ]]; then
  echo "$FINAL_JSON" | jq .
else
  echo "=== AXP 1.0.0 vs MCP Benchmark ==="
  echo "$FINAL_JSON" | jq -r '"AXP tool-call latency:  p50=\(.axp_latency_ms.p50) ms  p95=\(.axp_latency_ms.p95) ms (n='"$ITERATIONS"')"'
  echo "$FINAL_JSON" | jq -r '"MCP tool-call latency:  p50=\(.mcp_latency_ms.p50) ms  p95=\(.mcp_latency_ms.p95) ms (n='"$ITERATIONS"')"'
  echo "$FINAL_JSON" | jq -r '"AXP concurrent (\(.axp_concurrent.sessions)): \(.axp_concurrent.ok)/\(.axp_concurrent.sessions) ok in \(.axp_concurrent.wall_ms) ms"'
  echo "$FINAL_JSON" | jq -r '"MCP concurrent (\(.mcp_concurrent.sessions)): \(.mcp_concurrent.ok)/\(.mcp_concurrent.sessions) ok in \(.mcp_concurrent.wall_ms) ms"'
  echo "$FINAL_JSON" | jq -r '"Restart + reattach:     \(.restart_reattach_ms) ms"'
  echo "$FINAL_JSON" | jq -r '"Keeper RSS (avg/\(.keepers_sampled)):    \(.keeper_rss_kib_avg) KiB"'
fi
