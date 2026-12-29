#!/usr/bin/env bash
# Enable out-of-sandbox shell execution (allowShell=true, shellProxy.enabled=true).
# Usage: scripts/enable-shell.sh [-y|--yes]
set -euo pipefail

# shellcheck source=_common.sh
source "$(cd "$(dirname "$0")" && pwd)/_common.sh"

ASSUME_YES=0
for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help)
      echo "Usage: $0 [-y|--yes]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PY="$(find_python3)"

cat <<EOF
========================================================================
WARNING: Enabling out-of-sandbox shell execution (run_shell)
========================================================================
This sets allowShell=true and shellProxy.enabled=true in:
  $CONFIG_FILE

Once enabled, the connected LLM client can execute arbitrary terminal
commands on your Mac outside Gemini Desktop's App Sandbox with your
normal user privileges (allowedDirs does NOT restrict run_shell).

Read SECURITY.md before proceeding. Never attach untrusted web content
or untrusted prompts to a session with run_shell enabled.
========================================================================
EOF

if [[ "$ASSUME_YES" -ne 1 ]]; then
  printf 'Enable run_shell now? [y/N]: '
  reply=""
  if ! IFS= read -r reply; then
    echo
    echo "Aborted (no confirmation received; pass -y/--yes for non-interactive use)." >&2
    exit 1
  fi
  case "$reply" in
    y|Y|yes|YES|Yes) ;;
    *)
      echo "Aborted. Configuration unchanged."
      exit 1
      ;;
  esac
fi

# Validate configuration, loopback proxy URL, token, and proxy status BEFORE modifying config.json
# so any validation failure exits cleanly without leaving allowShell/shellProxy.enabled partially enabled.
validate_config_file "$PY"
PROXY_URL="$(resolve_proxy_url "$PY")"

PROXY_REACHABLE=0
pre_rc=0
if health_out="$(health_check "$PY")"; then
  PROXY_REACHABLE=1
else
  pre_rc=$?
  if [[ "$pre_rc" -eq 3 ]]; then
    # Proxy is simply not running yet (explicit ECONNREFUSED); config, URL, and 0600 token are valid.
    PROXY_REACHABLE=0
  else
    echo "Aborted: proxy or token validation failed; configuration unchanged." >&2
    exit 1
  fi
fi

set_shell_mode "$PY" true

echo "Updated $CONFIG_FILE: allowShell=true, shellProxy.enabled=true (0600)."

if [[ "$PROXY_REACHABLE" -eq 1 ]]; then
  if refreshed_out="$(health_check "$PY" 2>/dev/null)"; then
    health_out="$refreshed_out"
  fi
  echo "Proxy status: healthy ($PROXY_URL/health) -> $health_out"
else
  echo "Warning: shell proxy is not reachable at $PROXY_URL/health." >&2
  echo "Start it with: $REPO_ROOT/scripts/proxy.sh start (or run $REPO_ROOT/scripts/install.sh)." >&2
fi

cat <<EOF

Next step (required in Gemini Desktop):
  Gemini Desktop caches the MCP tool list at registration time.
  Remove and re-add the custom MCP connector in Gemini Desktop -> Connectors
  so it refreshes the tool catalog and exposes run_shell alongside the
  3 read-only file tools.

To turn shell execution off immediately anytime:
  $REPO_ROOT/scripts/disable-shell.sh [--stop-proxy]
EOF
