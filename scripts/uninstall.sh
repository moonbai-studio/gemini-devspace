#!/usr/bin/env bash
# Cleanly stop the LaunchAgent, remove the plist and 0600 bearer token.
# Pass --purge to also remove config.json, audit.log, and proxy log files.
set -euo pipefail

# shellcheck source=_common.sh
source "$(cd "$(dirname "$0")" && pwd)/_common.sh"

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help)
      echo "Usage: $0 [--purge]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PY="$(find_python3 || true)"
CONFIGURED_TOKEN_FILE="$DEFAULT_TOKEN_FILE"
CONFIGURED_AUDIT_LOG="$DEFAULT_AUDIT_LOG_FILE"
if [[ -n "$PY" && -f "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]]; then
  CONFIGURED_TOKEN_FILE="$(resolve_token_file "$PY")"
  CONFIGURED_AUDIT_LOG="$("$PY" -c '
import json, os, pathlib, sys
cfg = pathlib.Path(sys.argv[1]).expanduser()
default = pathlib.Path(sys.argv[2]).expanduser()
try:
    data = json.loads(cfg.read_text(encoding="utf-8"))
    al = data.get("auditLog")
    if isinstance(al, str) and al.strip():
        print(os.path.abspath(pathlib.Path(al.strip()).expanduser()))
        raise SystemExit(0)
except Exception:
    pass
print(os.path.abspath(default))
' "$CONFIG_FILE" "$DEFAULT_AUDIT_LOG_FILE")"
fi

paths_equal() {
  local a="$1"
  local b="$2"
  if [[ -n "$PY" ]]; then
    "$PY" -c '
import os, pathlib, sys
a = os.path.abspath(pathlib.Path(sys.argv[1]).expanduser())
b = os.path.abspath(pathlib.Path(sys.argv[2]).expanduser())
raise SystemExit(0 if a == b else 1)
' "$a" "$b"
  else
    [[ "$a" == "$b" ]]
  fi
}

is_managed_config_file() {
  local target="$1"
  if [[ ! -f "$target" || -L "$target" ]]; then
    return 1
  fi
  if [[ -z "$PY" ]]; then
    return 1
  fi
  "$PY" -c '
import json, os, pathlib, stat, sys

repo_root, target_raw, config_dir_raw, default_config_dir_raw = sys.argv[1:5]
sys.path.insert(0, repo_root)
from src.config import ConfigError, load_config

target = pathlib.Path(os.path.abspath(pathlib.Path(target_raw).expanduser()))
parent = target.parent
cfg_dir = pathlib.Path(os.path.abspath(pathlib.Path(config_dir_raw).expanduser()))
default_cfg_dir = pathlib.Path(os.path.abspath(pathlib.Path(default_config_dir_raw).expanduser()))
uid = os.getuid()

macos_aliases = {pathlib.Path("/tmp"), pathlib.Path("/var")} if sys.platform == "darwin" else set()

def _has_unsafe_symlink_ancestor(p: pathlib.Path) -> bool:
    cur = pathlib.Path(p.anchor or os.sep)
    for part in (p.parts[1:] if p.anchor else p.parts):
        cur = cur / part
        if cur in macos_aliases and cur != p:
            continue
        try:
            st = os.lstat(cur)
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    return False

try:
    t_st = os.lstat(target)
    p_st = os.lstat(parent)
except OSError:
    raise SystemExit(1)

if stat.S_ISLNK(t_st.st_mode) or not stat.S_ISREG(t_st.st_mode) or t_st.st_uid != uid:
    raise SystemExit(1)
if stat.S_ISLNK(p_st.st_mode) or not stat.S_ISDIR(p_st.st_mode) or p_st.st_uid != uid:
    raise SystemExit(1)
if (p_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
if _has_unsafe_symlink_ancestor(parent):
    raise SystemExit(1)

try:
    parent_real = parent.resolve(strict=True)
    home_real = pathlib.Path.home().resolve()
except OSError:
    raise SystemExit(1)

forbidden_parents = {
    pathlib.Path("/"),
    home_real,
    home_real / ".config",
    pathlib.Path("/tmp"),
    pathlib.Path("/private/tmp"),
    pathlib.Path("/var"),
    pathlib.Path("/private/var"),
    pathlib.Path("/etc"),
    pathlib.Path("/private/etc"),
    pathlib.Path("/usr"),
}
if parent_real in forbidden_parents:
    raise SystemExit(1)

# Standard ~/.config/gemini-devspace/config.json is trusted once file & parent safety checks pass.
if cfg_dir == default_cfg_dir:
    raise SystemExit(0)

# For custom directories, strictly require exact gemini-devspace config structure.
allowed_top_keys = {
    "allowedDirs",
    "excludePaths",
    "allowHiddenPaths",
    "allowShell",
    "shellProxy",
    "maxOutputChars",
    "auditLog",
}
allowed_proxy_keys = {"enabled", "url", "tokenFile", "fallbackLocal"}

try:
    data = json.loads(target.read_text(encoding="utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)

if not isinstance(data, dict) or not data:
    raise SystemExit(1)
if not set(data.keys()).issubset(allowed_top_keys):
    raise SystemExit(1)
if "allowShell" not in data or not isinstance(data["allowShell"], bool):
    raise SystemExit(1)
sp = data.get("shellProxy")
if not isinstance(sp, dict) or not sp:
    raise SystemExit(1)
if not set(sp.keys()).issubset(allowed_proxy_keys):
    raise SystemExit(1)
if "enabled" not in sp or not isinstance(sp["enabled"], bool):
    raise SystemExit(1)
if "allowedDirs" in data and not isinstance(data["allowedDirs"], list):
    raise SystemExit(1)

try:
    load_config(target)
except ConfigError:
    raise SystemExit(1)

raise SystemExit(0)
' "$REPO_ROOT" "$target" "$CONFIG_DIR" "$DEFAULT_CONFIG_DIR"
}

if [[ "$(uname -s)" == "Darwin" ]]; then
  if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
    bootout_rc=0
    bootout_err="$(launchctl bootout "gui/$UID_/$LABEL" 2>&1)" || bootout_rc=$?
    still_loaded=0
    for _ in $(seq 1 15); do
      if launchctl print "gui/$UID_/$LABEL" >/dev/null 2>&1; then
        still_loaded=1
        sleep 0.2
      else
        still_loaded=0
        break
      fi
    done
    if [[ "$bootout_rc" -ne 0 || "$still_loaded" -eq 1 ]]; then
      echo "Error: failed to unload LaunchAgent $LABEL (launchctl bootout exited $bootout_rc): ${bootout_err:-service still loaded}" >&2
      echo "Uninstall aborted: LaunchAgent is still active." >&2
      exit 1
    fi
    echo "Unloaded LaunchAgent: $LABEL"
  fi
fi

if [[ -L "$PLIST" ]]; then
  echo "Warning: LaunchAgent plist is a symlink ($PLIST); skipping automatic removal." >&2
elif [[ -f "$PLIST" ]]; then
  rm -f "$PLIST"
  echo "Removed LaunchAgent plist: $PLIST"
else
  echo "LaunchAgent plist not present: $PLIST"
fi

# Only remove the installer-managed standard token file; never blindly delete user-custom tokenFile paths.
if [[ -L "$DEFAULT_TOKEN_FILE" ]]; then
  echo "Warning: standard token path is a symlink ($DEFAULT_TOKEN_FILE); skipping automatic removal." >&2
elif [[ -f "$DEFAULT_TOKEN_FILE" ]]; then
  rm -f "$DEFAULT_TOKEN_FILE"
  echo "Removed bearer token: $DEFAULT_TOKEN_FILE"
fi

if ! paths_equal "$CONFIGURED_TOKEN_FILE" "$DEFAULT_TOKEN_FILE"; then
  echo "Note: custom shellProxy.tokenFile detected ($CONFIGURED_TOKEN_FILE); skipping automatic deletion. Remove it manually if no longer needed."
fi

if [[ "$PURGE" -eq 1 ]]; then
  STANDARD_CONFIG_FILE="$CONFIG_DIR/config.json"

  if [[ -L "$STANDARD_CONFIG_FILE" ]]; then
    echo "Warning: config file is a symlink ($STANDARD_CONFIG_FILE); skipping automatic removal." >&2
  elif [[ -f "$STANDARD_CONFIG_FILE" ]]; then
    if is_managed_config_file "$STANDARD_CONFIG_FILE"; then
      rm -f "$STANDARD_CONFIG_FILE"
      echo "Removed config file: $STANDARD_CONFIG_FILE"
    else
      echo "Note: $STANDARD_CONFIG_FILE does not look like a verified $APP_NAME config in a safe directory; skipping automatic deletion. Remove it manually if no longer needed."
    fi
  fi

  if ! paths_equal "$CONFIG_FILE" "$STANDARD_CONFIG_FILE"; then
    echo "Note: custom GEMINI_DEVSPACE_CONFIG detected ($CONFIG_FILE); skipping automatic deletion. Remove it manually if no longer needed."
  fi

  if [[ ! -L "$CONFIG_DIR" && -f "$PYTHON_PATH_FILE" && ! -L "$PYTHON_PATH_FILE" ]]; then
    rm -f "$PYTHON_PATH_FILE"
    echo "Removed recorded Python path: $PYTHON_PATH_FILE"
  fi

  if [[ -f "$DEFAULT_AUDIT_LOG_FILE" && ! -L "$DEFAULT_AUDIT_LOG_FILE" ]]; then
    rm -f "$DEFAULT_AUDIT_LOG_FILE"
    echo "Removed audit log: $DEFAULT_AUDIT_LOG_FILE"
  fi

  if ! paths_equal "$CONFIGURED_AUDIT_LOG" "$DEFAULT_AUDIT_LOG_FILE"; then
    echo "Note: custom auditLog detected ($CONFIGURED_AUDIT_LOG); skipping automatic deletion. Remove it manually if no longer needed."
  fi

  if [[ -f "$PROXY_LOG_FILE" && ! -L "$PROXY_LOG_FILE" ]]; then
    rm -f "$PROXY_LOG_FILE"
    echo "Removed proxy log: $PROXY_LOG_FILE"
  fi

  # Remove config/state directories ONLY if completely empty (never rm -rf user directories).
  if [[ -d "$CONFIG_DIR" && ! -L "$CONFIG_DIR" ]]; then
    if ! rmdir "$CONFIG_DIR" 2>/dev/null; then
      echo "Note: kept non-empty config directory: $CONFIG_DIR"
    fi
  fi
  if [[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]]; then
    if ! rmdir "$STATE_DIR" 2>/dev/null; then
      echo "Note: kept non-empty state directory: $STATE_DIR"
    fi
  fi
  echo "Purge complete."
else
  # Remove empty state directory if nothing else remains.
  if [[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]]; then
    rmdir "$STATE_DIR" 2>/dev/null || true
  fi
  echo "Uninstalled $LABEL (kept $CONFIG_FILE; pass --purge to remove managed config and logs)."
fi
