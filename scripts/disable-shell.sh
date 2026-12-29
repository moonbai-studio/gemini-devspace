#!/usr/bin/env bash
# Immediately disable shell execution (allowShell=false, shellProxy.enabled=false).
# Usage: scripts/disable-shell.sh [--stop-proxy]
set -euo pipefail

# shellcheck source=_common.sh
source "$(cd "$(dirname "$0")" && pwd)/_common.sh"

STOP_PROXY=0
for arg in "$@"; do
  case "$arg" in
    --stop-proxy) STOP_PROXY=1 ;;
    -h|--help)
      echo "Usage: $0 [--stop-proxy]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PY="$(find_python3)"

set_shell_mode "$PY" false
echo "Updated $CONFIG_FILE: allowShell=false, shellProxy.enabled=false (0600)."
echo "Effective immediately: both mcp-stdio and shell-proxy re-read config.json before every call."

if [[ "$STOP_PROXY" -eq 1 ]]; then
  "$REPO_ROOT/scripts/proxy.sh" stop
else
  echo "Tip: pass --stop-proxy to also stop the background shell proxy ($LABEL)."
fi

echo "Note: to also hide run_shell from Gemini Desktop's cached tool list, remove and re-add the connector."
