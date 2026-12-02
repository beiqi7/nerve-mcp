#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${SCRIPT_DIR}/.runtime"
mkdir -p "${RUNTIME_DIR}"

CONFIG_FILE="${SCRIPT_DIR}/nerve.json"
PORT=8731
ENABLE_SHELL=""
NO_TUNNEL=0
ROOT_ARGS=()

usage() {
  cat <<EOF
Usage: $0 [options]

Options:
  --config <file>     Path to nerve.json (default: <repo>/nerve.json)
  --root <spec>       Add workspace directly: [alias=]/path[:ro|rw] (repeatable)
  --port <port>       Local loopback port (default: 8731)
  --enable-shell      Enable shell_run tool (CAUTION: not OS-sandboxed)
  --no-tunnel         Run local HTTP server only (for OpenResty/Nginx reverse proxy)
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) CONFIG_FILE="$2"; shift 2 ;;
    --root) ROOT_ARGS+=(--root "$2"); shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --enable-shell) ENABLE_SHELL="--enable-shell"; shift ;;
    --no-tunnel) NO_TUNNEL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $1"; usage; exit 1 ;;
  esac
done

"${SCRIPT_DIR}/scripts/stop.sh" >/dev/null 2>&1 || true

KEY_FILE="${RUNTIME_DIR}/secret.key"

echo "[1/3] Starting Nerve on 127.0.0.1:${PORT}..."
nohup "${SCRIPT_DIR}/nerve" serve \
  --config "${CONFIG_FILE}" \
  ${ROOT_ARGS[@]+"${ROOT_ARGS[@]}"} \
  --key-file "${KEY_FILE}" \
  --runtime-dir "${RUNTIME_DIR}" \
  --log-file "${RUNTIME_DIR}/requests.log" \
  --host 127.0.0.1 \
  --port "${PORT}" \
  ${ENABLE_SHELL} \
  >"${RUNTIME_DIR}/nerve.stdout.log" 2>&1 &
echo $! > "${RUNTIME_DIR}/nerve.pid"

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

if ! curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
  echo "Nerve failed to start. Check ${RUNTIME_DIR}/nerve.stdout.log" >&2
  cat "${RUNTIME_DIR}/nerve.stdout.log" >&2 || true
  exit 1
fi

SECRET_KEY="$(cat "${KEY_FILE}")"
echo "Local health: $(curl -fsS "http://127.0.0.1:${PORT}/health")"
echo "Local Web Console: http://127.0.0.1:${PORT}/ (loopback-only; use ssh -L ${PORT}:127.0.0.1:${PORT} to view remotely)"

if [[ "${NO_TUNNEL}" -eq 1 ]]; then
  echo ""
  echo "Nerve running in --no-tunnel mode."
  echo "Local MCP endpoint: http://127.0.0.1:${PORT}/mcp/${SECRET_KEY}"
  exit 0
fi

CLOUDFLARED_BIN=""
if command -v cloudflared >/dev/null 2>&1; then
  CLOUDFLARED_BIN="$(command -v cloudflared)"
elif [[ -x "${SCRIPT_DIR}/cloudflared" ]]; then
  CLOUDFLARED_BIN="${SCRIPT_DIR}/cloudflared"
else
  echo "Error: cloudflared not found. Install it or run with --no-tunnel." >&2
  exit 1
fi

echo "[2/3] Starting Cloudflare Quick Tunnel..."
rm -f "${RUNTIME_DIR}/tunnel.log"
nohup "${CLOUDFLARED_BIN}" tunnel --no-autoupdate --url "http://127.0.0.1:${PORT}" \
  >"${RUNTIME_DIR}/tunnel.log" 2>&1 &
echo $! > "${RUNTIME_DIR}/tunnel.pid"

TUNNEL_URL=""
for _ in $(seq 1 40); do
  TUNNEL_URL="$(grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "${RUNTIME_DIR}/tunnel.log" | head -n 1 || true)"
  if [[ -n "${TUNNEL_URL}" ]]; then
    break
  fi
  sleep 0.5
done

if [[ -z "${TUNNEL_URL}" ]]; then
  echo "Failed to acquire trycloudflare.com URL. Check ${RUNTIME_DIR}/tunnel.log" >&2
  exit 1
fi

PUBLIC_MCP_URL="${TUNNEL_URL}/mcp/${SECRET_KEY}"
umask 077
echo "${PUBLIC_MCP_URL}" > "${RUNTIME_DIR}/current-mcp-url.txt"

echo "[3/3] Verifying public HTTPS MCP initialize handshake..."
sleep 2
for _ in $(seq 1 10); do
  if curl -fsS -X POST "${PUBLIC_MCP_URL}" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"nerve-smoke","version":"1.0"}}}' \
    | grep -q '"protocolVersion"'; then
    break
  fi
  sleep 1
done

echo ""
echo "=========================================================="
echo "Nerve is LIVE!"
echo "Public MCP URL (treat like a password):"
echo "  ${PUBLIC_MCP_URL}"
echo "Saved to: ${RUNTIME_DIR}/current-mcp-url.txt"
echo "=========================================================="
