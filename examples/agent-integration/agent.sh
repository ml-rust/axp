#!/usr/bin/env bash
# A shell agent that speaks AXP 1.0.0: discover, open a session, list and
# describe tools, run one capability job, read its output, close the session.
# It runs on bash 3.2 and later.
#
#   AXP_URL               Endpoint, with its base path if the server has one.
#                         Default http://127.0.0.1:7300. Example: http://host:7300/axp
#   AXP_BOOTSTRAP_TOKEN   Bootstrap token of the server, if it has one.
#   AXP_WORKSPACE         Absolute path of the workspace. Default /tmp/axp-agent-ws.
#   AXP_SANDBOX_TIER      Default: kernel-lsm on Linux, process-token on macOS and
#                         Windows, dev-none elsewhere.
#   $1                    File to read, relative to the workspace. Default hello.txt.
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

for cmd in curl jq; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

# The discovery document lists absolute paths that include the base path of the
# server. Join them to the origin (scheme, host and port), not to AXP_URL.
if [[ ! "$AXP_URL" =~ ^(https?://[^/]+) ]]; then
  echo "AXP_URL must start with http:// or https://: ${AXP_URL}" >&2
  exit 1
fi
ORIGIN="${BASH_REMATCH[1]}"

SESSION_ID=""
CAP_TOKEN=""
RPC_PATH="/"
RPC_ID=0

cleanup() {
  if [[ -n "$SESSION_ID" && -n "$CAP_TOKEN" ]]; then
    curl -sS -X POST "${ORIGIN}${RPC_PATH}" \
      -H 'content-type: application/json' \
      -H "authorization: Bearer ${CAP_TOKEN}" \
      -d "{\"jsonrpc\":\"2.0\",\"id\":999,\"method\":\"session.close\",\"params\":{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\"}}" \
      >/dev/null || true
  fi
}
trap cleanup EXIT

# Send one JSON-RPC request. Print the response. Exit on an error answer.
rpc() {
  local method="$1"
  local params="$2"
  RPC_ID=$((RPC_ID + 1))
  local token="$CAP_TOKEN"
  if [[ -z "$token" ]]; then
    token="$AXP_BOOTSTRAP_TOKEN"
  fi
  # An empty array breaks `set -u` on bash 3.2 and 4.3. Use the `+` form for the header.
  local auth_header=()
  if [[ -n "$token" ]]; then
    auth_header=(-H "authorization: Bearer ${token}")
  fi
  local resp
  resp="$(curl -sS -X POST "${ORIGIN}${RPC_PATH}" \
    -H 'content-type: application/json' \
    ${auth_header[@]+"${auth_header[@]}"} \
    -d "{\"jsonrpc\":\"2.0\",\"id\":${RPC_ID},\"method\":\"${method}\",\"params\":${params}}")"
  if ! echo "$resp" | jq -e 'type == "object"' >/dev/null 2>&1; then
    echo "${method}: the server did not answer with JSON: ${resp}" >&2
    exit 1
  fi
  if echo "$resp" | jq -e '.error != null' >/dev/null; then
    echo "RPC error on ${method}: $(echo "$resp" | jq -c '.error')" >&2
    exit 1
  fi
  if ! echo "$resp" | jq -e '.result != null' >/dev/null; then
    echo "${method}: the answer has no result: ${resp}" >&2
    exit 1
  fi
  echo "$resp"
}

echo "1. GET ${AXP_URL}/ (L0 discovery)"
DISCOVERY="$(curl -fsS -H 'accept: application/json' "${AXP_URL}/")"
PROTOCOL="$(echo "$DISCOVERY" | jq -r '.protocol')"
if [[ "$PROTOCOL" != "axp" ]]; then
  echo "unexpected protocol: $PROTOCOL" >&2
  exit 1
fi
# `supported_versions` lists every protocol version the server accepts. A
# server that does not list it is older than 1.0.
if ! echo "$DISCOVERY" | jq -e '(.supported_versions // []) | index("1.0.0") != null' >/dev/null; then
  echo "the server does not accept protocol 1.0.0 (supported_versions: $(echo "$DISCOVERY" | jq -c '.supported_versions // "none"'))" >&2
  exit 1
fi
RPC_PATH="$(echo "$DISCOVERY" | jq -r '.endpoints.rpc')"
ATTACH_PATH="$(echo "$DISCOVERY" | jq -r '.endpoints.attach')"
echo "   protocol=${PROTOCOL} supported_versions=$(echo "$DISCOVERY" | jq -c '.supported_versions') rpc=${RPC_PATH} attach=${ATTACH_PATH}"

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
echo "   session_id=${SESSION_ID} granted_tier=${GRANTED_TIER} protocol_version=$(echo "$OPEN_RESP" | jq -r '.result.protocol_version')"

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

echo "6. GET ${ORIGIN}${ATTACH_PATH} (structured SSE)"
ATTACH_URL="${ORIGIN}${ATTACH_PATH}?session_id=${SESSION_ID}&job_id=${JOB_ID}&from_offset=0"
# The server ends the stream after the terminal event. -f turns an HTTP error
# into a failure of the script.
SSE="$(curl -fsS -N --max-time 120 -H 'accept: text/event-stream' -H "authorization: Bearer ${CAP_TOKEN}" "$ATTACH_URL")"
TERMINAL=""
while IFS= read -r line; do
  [[ "$line" == data:* ]] || continue
  payload="${line#data:}"
  kind="$(echo "$payload" | jq -r '.kind')"
  case "$kind" in
    log)
      stream="$(echo "$payload" | jq -r '.stream')"
      text="$(echo "$payload" | jq -j '.data | @base64d')"
      # The command substitution removed the final newline of the text.
      printf '   [%s] %s\n' "$stream" "$text"
      ;;
    result)
      echo "   [result] $(echo "$payload" | jq -c '.value')"
      ;;
    terminal)
      TERMINAL="$(echo "$payload" | jq -c '.status')"
      echo "   [terminal] ${TERMINAL}"
      ;;
    *)
      # The set of event kinds is open. Skip a kind that this script does not know.
      ;;
  esac
done <<< "$SSE"

if [[ -z "$TERMINAL" ]]; then
  echo "the job stream ended without a terminal event" >&2
  exit 1
fi
if ! echo "$TERMINAL" | jq -e '.status == "exited" and .code == 0' >/dev/null; then
  echo "the job did not exit with code 0: ${TERMINAL}" >&2
  exit 1
fi

echo "7. session.close"
rpc "session.close" "{\"session_id\":\"${SESSION_ID}\",\"cap_token\":\"${CAP_TOKEN}\"}" >/dev/null
SESSION_ID=""
echo "   closed"
