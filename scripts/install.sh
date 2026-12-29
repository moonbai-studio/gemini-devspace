#!/usr/bin/env bash
# Install gemini-devspace: verify Python 3, create default 0600 config & bearer token,
# install the macOS LaunchAgent (optional via --no-launchagent), and print the exact
# MCP command path for Gemini Desktop.
set -euo pipefail

# shellcheck source=_common.sh
source "$(cd "$(dirname "$0")" && pwd)/_common.sh"

INSTALL_LAUNCHAGENT=1
for arg in "$@"; do
  case "$arg" in
    --no-launchagent) INSTALL_LAUNCHAGENT=0 ;;
    -h|--help)
      echo "Usage: $0 [--no-launchagent]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PY="$(find_python3)"
echo "Using Python: $PY ($("$PY" --version 2>&1))"

# Validate configured port before writing config or plist
"$PY" -c '
import sys
sys.path.insert(0, sys.argv[1])
from src.config import ConfigError, validate_loopback_url
try:
    validate_loopback_url(f"http://127.0.0.1:{sys.argv[2]}", field_name="GEMINI_DEVSPACE_PORT")
except ConfigError as exc:
    print(f"Error: {exc}", file=sys.stderr)
    raise SystemExit(1)
' "$REPO_ROOT" "$PORT"

# 1. Create config directory and default config.json (0600, never overwrite existing)
mkdir -p "$CONFIG_DIR" "$STATE_DIR"
chmod 0700 "$CONFIG_DIR" "$STATE_DIR"

# Record verified Python interpreter path so bin/mcp-stdio uses the exact same Python
# even when launched from GUI apps with a minimal PATH.
"$PY" -c '
import os, pathlib, secrets, stat, sys
target = pathlib.Path(os.path.abspath(pathlib.Path(sys.argv[1]).expanduser()))
py_path = sys.argv[2]
if target.is_symlink():
    print(f"Error: refusing to write symlinked python-path file: {target}", file=sys.stderr)
    raise SystemExit(1)
tmp = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(py_path + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
except BaseException:
    try:
        tmp.unlink()
    except OSError:
        pass
    raise
' "$PYTHON_PATH_FILE" "$PY"

if [[ ! -f "$CONFIG_FILE" ]]; then
  "$PY" -c '
import json, pathlib, sys
src, dst, port, state_dir, default_state_dir = sys.argv[1:6]
data = json.loads(pathlib.Path(src).read_text(encoding="utf-8"))
data["shellProxy"]["url"] = f"http://127.0.0.1:{port}"
if state_dir != default_state_dir:
    data["shellProxy"]["tokenFile"] = str(pathlib.Path(state_dir) / "shell-proxy.token")
    data["auditLog"] = str(pathlib.Path(state_dir) / "audit.log")
pathlib.Path(dst).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
' "$REPO_ROOT/config.example.json" "$CONFIG_FILE" "$PORT" "$STATE_DIR" "$HOME/.local/state/$APP_NAME"
  chmod 0600 "$CONFIG_FILE"
  echo "Created default config (read-only mode): $CONFIG_FILE"
else
  echo "Keeping existing config: $CONFIG_FILE"
fi

# 2. Ensure 0600 shell proxy bearer token
"$PY" "$PROXY_BIN" --config "$CONFIG_FILE" --ensure-token

# 3. Install macOS LaunchAgent for the out-of-sandbox loopback shell proxy
if [[ "$INSTALL_LAUNCHAGENT" -eq 1 ]]; then
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Skipping LaunchAgent installation (non-macOS host). Run bin/shell-proxy manually if needed."
  else
    mkdir -p "$LAUNCH_AGENTS_DIR" "$LOGS_DIR"
    if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 \
      && ! pgrep -f "$PROXY_BIN.*--port $PORT" >/dev/null 2>&1; then
      echo "Error: port $PORT is already in use by another process. Set GEMINI_DEVSPACE_PORT to use another port." >&2
      exit 1
    fi

    "$PY" -c '
import os, pathlib, plistlib, secrets, sys

plist_path = pathlib.Path(os.path.abspath(pathlib.Path(sys.argv[1]).expanduser()))
label, py_bin, proxy_bin, port, cfg_file, log_file = sys.argv[2:8]
if plist_path.is_symlink():
    print(f"Error: refusing to overwrite symlinked plist: {plist_path}", file=sys.stderr)
    raise SystemExit(1)

payload = {
    "Label": label,
    "LimitLoadToSessionType": "Aqua",
    "ProgramArguments": [
        py_bin,
        proxy_bin,
        "--bind",
        "127.0.0.1",
        "--port",
        str(port),
        "--config",
        cfg_file,
    ],
    "EnvironmentVariables": {
        "PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "en_US.UTF-8",
        "PYTHONUTF8": "1",
    },
    "StandardOutPath": log_file,
    "StandardErrorPath": log_file,
    "RunAtLoad": True,
    "KeepAlive": True,
}

tmp = plist_path.parent / f".{plist_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
try:
    with os.fdopen(fd, "wb") as handle:
        plistlib.dump(payload, handle, fmt=plistlib.FMT_XML, sort_keys=False)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, plist_path)
except BaseException:
    try:
        tmp.unlink()
    except OSError:
        pass
    raise
' "$PLIST" "$LABEL" "$PY" "$PROXY_BIN" "$PORT" "$CONFIG_FILE" "$PROXY_LOG_FILE"
    plutil -lint -s "$PLIST"
    launchctl enable "gui/$UID_/$LABEL"
    launchctl bootout "gui/$UID_/$LABEL" 2>/dev/null || true
    launchctl bootstrap "gui/$UID_" "$PLIST"
    echo "LaunchAgent installed: $PLIST"
    wait_healthy "$PY"
  fi
fi

cat <<EOF

========================================================================
Gemini DevSpace (gemini-devspace) installation complete
========================================================================
Config file : $CONFIG_FILE
Audit log   : $STATE_DIR/audit.log
Proxy label : $LABEL (127.0.0.1:$PORT)

Paste this path into Gemini Desktop -> Connectors -> Custom Local MCP:
  $MCP_BIN

Security note:
  By default, allowShell and shellProxy.enabled are BOTH false (read-only
  file tools scoped to allowedDirs). When you understand the risks in
  SECURITY.md, toggle shell execution anytime with:
    $REPO_ROOT/scripts/enable-shell.sh
    $REPO_ROOT/scripts/disable-shell.sh [--stop-proxy]

Manage the proxy anytime:
  $REPO_ROOT/scripts/proxy.sh [start|stop|status|restart|rotate-token]
========================================================================
EOF
