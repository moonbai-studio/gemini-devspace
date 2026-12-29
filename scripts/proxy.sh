#!/usr/bin/env bash
# Start, stop, inspect, restart, or rotate token for the gemini-devspace shell proxy.
# Usage: scripts/proxy.sh [start|stop|status|restart|rotate-token]
set -euo pipefail

# shellcheck source=_common.sh
source "$(cd "$(dirname "$0")" && pwd)/_common.sh"

PY="$(find_python3)"

require_macos() {
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: LaunchAgent management is macOS-only. Run $PROXY_BIN directly on this OS." >&2
    exit 1
  fi
}

cmd_start() {
  require_macos
  if [[ ! -f "$PLIST" ]]; then
    echo "LaunchAgent plist not installed: $PLIST (run scripts/install.sh first)" >&2
    exit 1
  fi
  "$PY" "$PROXY_BIN" --config "$CONFIG_FILE" --ensure-token >/dev/null
  launchctl enable "gui/$UID_/$LABEL"
  if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
    launchctl kickstart "gui/$UID_/$LABEL"
  else
    launchctl bootstrap "gui/$UID_" "$PLIST"
  fi
  wait_healthy "$PY"
}

cmd_stop() {
  require_macos

  # Always attempt to unload the LaunchAgent first, even if config.json or shellProxy.url is invalid.
  local was_loaded=0
  local bootout_rc=0
  local bootout_err=""
  if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
    was_loaded=1
    bootout_err="$(launchctl bootout "gui/$UID_/$LABEL" 2>&1)" || bootout_rc=$?
  fi

  local proxy_url=""
  local url_rc=0
  local url_err=""
  if ! proxy_url="$(resolve_proxy_url "$PY" 2>&1)"; then
    url_rc=$?
    url_err="$proxy_url"
    proxy_url=""
  fi

  local still_loaded=0
  local still_listening=0
  local listen_rc=1
  local probe_err=""
  for _ in $(seq 1 15); do
    still_loaded=0
    still_listening=0
    listen_rc=1
    probe_err=""
    if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
      still_loaded=1
    fi
    if [[ "$url_rc" -eq 0 ]]; then
      listen_rc=0
      probe_err="$(proxy_port_listening "$PY" "$proxy_url" 2>&1)" || listen_rc=$?
      if [[ "$listen_rc" -eq 0 ]]; then
        still_listening=1
      fi
    fi
    if [[ "$still_loaded" -eq 0 ]]; then
      if [[ "$url_rc" -ne 0 || "$listen_rc" -eq 1 || "$listen_rc" -ge 2 ]]; then
        break
      fi
    fi
    sleep 0.2
  done

  if [[ "$bootout_rc" -ne 0 && "$still_loaded" -eq 1 ]]; then
    echo "Error: failed to stop $LABEL (launchctl bootout exited $bootout_rc): $bootout_err" >&2
    return 1
  fi
  if [[ "$still_loaded" -eq 1 ]]; then
    echo "Error: $LABEL is still loaded in launchd after bootout." >&2
    return 1
  fi
  if [[ "$bootout_rc" -ne 0 ]]; then
    echo "Error: launchctl bootout failed for $LABEL (exit $bootout_rc): $bootout_err" >&2
    return 1
  fi
  if [[ "$url_rc" -ne 0 ]]; then
    echo "Error: unloaded $LABEL, but could not verify proxy port because shellProxy.url is invalid: $url_err" >&2
    return 1
  fi
  if [[ "$listen_rc" -ge 2 ]]; then
    echo "Error: unloaded $LABEL, but failed to verify that $proxy_url is closed: $probe_err" >&2
    return 1
  fi
  if [[ "$still_listening" -eq 1 ]]; then
    echo "Error: shell proxy endpoint $proxy_url is still listening after stopping $LABEL." >&2
    return 1
  fi

  if [[ "$was_loaded" -eq 0 ]]; then
    echo "Stopped: $LABEL (not loaded)"
  else
    echo "Stopped: $LABEL"
  fi
}

cmd_status() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
      launchctl print "gui/$UID_/$LABEL" | grep -E 'state =|pid =|last exit code =' || true
    else
      echo "launchd: not loaded ($LABEL)"
    fi
  fi
  if out="$(health_check "$PY" 2>/dev/null)"; then
    echo "health: $out"
  else
    local proxy_url
    proxy_url="$(resolve_proxy_url "$PY")"
    echo "health: unreachable ($proxy_url/health)"
    return 1
  fi
}

cmd_restart() {
  require_macos
  if ! launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
    cmd_start
    return
  fi
  launchctl kickstart -k "gui/$UID_/$LABEL"
  wait_healthy "$PY"
}

cmd_rotate_token() {
  "$PY" "$PROXY_BIN" --config "$CONFIG_FILE" --rotate-token
  if [[ "$(uname -s)" == "Darwin" ]] && launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
    wait_healthy "$PY"
  fi
}

case "${1:-status}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  status) cmd_status ;;
  restart) cmd_restart ;;
  rotate-token) cmd_rotate_token ;;
  *)
    echo "Usage: $0 [start|stop|status|restart|rotate-token]" >&2
    exit 2
    ;;
esac
