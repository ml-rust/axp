#!/usr/bin/env bash
set -euo pipefail

AXP_URL="${AXP_URL:-http://127.0.0.1:7300}"
AXP_URL="${AXP_URL%/}"
AXP_WORKSPACE="${AXP_WORKSPACE:-/tmp/axp-agent-ws}"
AXP_BOOTSTRAP_TOKEN="${AXP_BOOTSTRAP_TOKEN:-}"
TARGET_FILE="${1:-hello.txt}"

if [[ -z "${AXP_SANDBOX_TIER:-}" ]]; then
  case "$(uname -s)" in
    Linux) AXP_SANDBOX_TIER="kernel-lsm" ;;
    Darwin|MINGW*|MSYS*|CYGWIN*) AXP_SANDBOX_TIER="process-token" ;;
    *) AXP_SANDBOX_TIER="dev-none" ;;
  esac
fi

for cmd in curl jq base64; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

SESSION_ID=""
CAP_TOKEN=""
RPC_ID=0

cleanup() {
  if [[ -n "$SESSION_ID" && -n "$CAP_TOKEN" ]]; then
    curl -sS -X POST "${AXP_URL}${RPC_PATH:-/}" \
      -H 'content-type: application/json' \
      -H "authorization: Bearer ${CAP_TOKEN}" \
      -d "{\"jsonrpc\":\"2.0\",\"id\":999,\"method\":\"session.close\",\"params\":{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\"}}" \
      >/dev/null || true
  fi
}
trap cleanup EXIT

rpc() {
  local method="$1"
  local params="$2"
  RPC_ID=$((RPC_ID + 1))
  local auth_header=()
  if [[ -n "$CAP_TOKEN" ]]; then
    auth_header=(-H "authorization: Bearer ${CAP_TOKEN}")
  elif [[ -n "$AXP_BOOTSTRAP_TOKEN" ]]; then
    auth_header=(-H "authorization: Bearer ${AXP_BOOTSTRAP_TOKEN}")
  fi
  local resp
  resp="$(curl -sS -X POST "${AXP_URL}${RPC_PATH}" \
    -H 'content-type: application/json' \
    "${auth_header[@]}" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":${RPC_ID},\"method\":\"${method}\",\"params\":${params}}")"
  if echo "$resp" | jq -e '.error != null' >/dev/null; then
    echo "RPC error on ${method}: $(echo "$resp" | jq -c '.error')" >&2
    exit 1
  fi
  echo "$resp"
}

echo "1. GET ${AXP_URL}/ (L0 discovery)"
DISCOVERY="$(curl -sS -H 'accept: application/json' "${AXP_URL}/")"
PROTOCOL="$(echo "$DISCOVERY" | jq -r '.protocol')"
PROTO_VER="$(echo "$DISCOVERY" | jq -r '.protocol_version')"
RPC_PATH="$(echo "$DISCOVERY" | jq -r '.endpoints.rpc')"
ATTACH_PATH="$(echo "$DISCOVERY" | jq -r '.endpoints.attach')"
echo "   protocol=${PROTOCOL} version=${PROTO_VER} rpc=${RPC_PATH} attach=${ATTACH_PATH}"

if [[ "$PROTOCOL" != "axp" ]]; then
  echo "unexpected protocol: $PROTOCOL" >&2
  exit 1
fi

echo "2. session.open (1.0.0, tier=${AXP_SANDBOX_TIER})"
OPEN_PARAMS="$(jq -nc \
  --arg ws "$AXP_WORKSPACE" \
  --arg tier "$AXP_SANDBOX_TIER" \
  '{
    protocol_version: "1.0.0",
    resources: [{ kind: "workspace", id: $ws }],
    sandbox_tier: $tier,
    capabilities: ["fs.read($workspace)", "proc.spawn", "tool:read_file"],
    required_guarantees: ["tool.gate"]
  }')"
OPEN_RESP="$(rpc "session.open" "$OPEN_PARAMS")"
SESSION_ID="$(echo "$OPEN_RESP" | jq -r '.result.session_id')"
CAP_TOKEN="$(echo "$OPEN_RESP" | jq -r '.result.cap_token')"
GRANTED_TIER="$(echo "$OPEN_RESP" | jq -r '.result.granted_tier')"
echo "   session_id=${SESSION_ID} granted_tier=${GRANTED_TIER}"

echo "3. axp.index"
INDEX_RESP="$(rpc "axp.index" "{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\"}")"
echo "$INDEX_RESP" | jq -r '.result.entries[] | "   \(.name): \(.desc)"'

echo "4. axp.describe (read_file)"
DESC_RESP="$(rpc "axp.describe" "{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\",\"name\":\"read_file\"}")"
echo "   signature: $(echo "$DESC_RESP" | jq -r '.result.signature')"

echo "5. job.start (read_file path=${TARGET_FILE})"
JOB_PARAMS="$(jq -nc \
  --arg sid "$SESSION_ID" \
  --arg tok "$CAP_TOKEN" \
  --arg path "$TARGET_FILE" \
  '{
    session_id: $sid,
    cap_token: $tok,
    kind: "capability",
    name: "read_file",
    params: { path: $path }
  }')"
JOB_RESP="$(rpc "job.start" "$JOB_PARAMS")"
JOB_ID="$(echo "$JOB_RESP" | jq -r '.result.job_id')"
echo "   job_id=${JOB_ID}"

echo "6. GET ${AXP_URL}${ATTACH_PATH} (structured SSE)"
ATTACH_URL="${AXP_URL}${ATTACH_PATH}?session_id=${SESSION_ID}&job_id=${JOB_ID}&from_offset=0"
while IFS= read -r line; do
  [[ "$line" == data:* ]] || continue
  payload="${line#data: }"
  kind="$(echo "$payload" | jq -r '.kind')"
  case "$kind" in
    log)
      stream="$(echo "$payload" | jq -r '.stream')"
      text="$(echo "$payload" | jq -r '.data' | base64 -d)"
      printf '   [%s] %s' "$stream" "$text"
      ;;
    result)
      echo "   [result] $(echo "$payload" | jq -c '.value')"
      ;;
    terminal)
      echo "   [terminal] $(echo "$payload" | jq -c '.status')"
      break
      ;;
  esac
done < <(curl -sS -N -H 'accept: text/event-stream' -H "authorization: Bearer ${CAP_TOKEN}" "$ATTACH_URL")

echo "7. session.close"
rpc "session.close" "{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\"}" >/dev/null
SESSION_ID=""
echo "   closed"
