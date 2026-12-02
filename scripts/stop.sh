#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${SCRIPT_DIR}/.runtime"

for name in tunnel nerve; do
  pidfile="${RUNTIME_DIR}/${name}.pid"
  if [[ -f "${pidfile}" ]]; then
    pid="$(cat "${pidfile}")"
    if kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      sleep 0.3
      kill -9 "${pid}" 2>/dev/null || true
      echo "Stopped ${name} (pid=${pid})"
    fi
    rm -f "${pidfile}"
  fi
done

rm -f "${RUNTIME_DIR}/current-mcp-url.txt"
echo "Nerve stopped."
