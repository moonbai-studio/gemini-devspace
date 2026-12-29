#!/usr/bin/env bash
# Shared naming, path defaults, and helpers for gemini-devspace scripts.

APP_NAME="gemini-devspace"
LABEL="${GEMINI_DEVSPACE_LABEL:-io.gemini-devspace.shell-proxy}"
PORT="${GEMINI_DEVSPACE_PORT:-18796}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_CONFIG_DIR="$HOME/.config/$APP_NAME"
DEFAULT_STATE_DIR="$HOME/.local/state/$APP_NAME"
CONFIG_DIR="${GEMINI_DEVSPACE_CONFIG_DIR:-$DEFAULT_CONFIG_DIR}"
CONFIG_FILE="${GEMINI_DEVSPACE_CONFIG:-$CONFIG_DIR/config.json}"
PYTHON_PATH_FILE="$CONFIG_DIR/python-path"
STATE_DIR="${GEMINI_DEVSPACE_STATE_DIR:-$DEFAULT_STATE_DIR}"
DEFAULT_TOKEN_FILE="$STATE_DIR/shell-proxy.token"
DEFAULT_AUDIT_LOG_FILE="$STATE_DIR/audit.log"

LAUNCH_AGENTS_DIR="${GEMINI_DEVSPACE_LAUNCH_AGENTS_DIR:-$HOME/Library/LaunchAgents}"
PLIST="$LAUNCH_AGENTS_DIR/$LABEL.plist"
LOGS_DIR="${GEMINI_DEVSPACE_LOGS_DIR:-$HOME/Library/Logs}"
PROXY_LOG_FILE="$LOGS_DIR/$LABEL.log"

MCP_BIN="$REPO_ROOT/bin/mcp-stdio"
PROXY_BIN="$REPO_ROOT/bin/shell-proxy"
UID_="$(id -u)"

find_python3() {
  local candidates=()
  if [[ -n "${GEMINI_DEVSPACE_PYTHON:-}" ]]; then
    candidates+=("$GEMINI_DEVSPACE_PYTHON")
  fi
  if command -v python3 >/dev/null 2>&1; then
    candidates+=("$(command -v python3)")
  fi
  candidates+=("/opt/homebrew/bin/python3" "/usr/local/bin/python3" "/usr/bin/python3")

  local cand
  for cand in "${candidates[@]}"; do
    if [[ -x "$cand" ]] && "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  echo "Error: Python 3.9+ is required but was not found." >&2
  return 1
}

resolve_token_file() {
  local py="$1"
  "$py" -c '
import json, os, pathlib, sys
cfg = pathlib.Path(sys.argv[1]).expanduser()
default = pathlib.Path(sys.argv[2]).expanduser()
try:
    data = json.loads(cfg.read_text(encoding="utf-8"))
    tf = (data.get("shellProxy") or {}).get("tokenFile")
    if isinstance(tf, str) and tf.strip():
        print(os.path.abspath(pathlib.Path(tf.strip()).expanduser()))
        raise SystemExit(0)
except Exception:
    pass
print(os.path.abspath(default))
' "$CONFIG_FILE" "$DEFAULT_TOKEN_FILE"
}

resolve_proxy_url() {
  local py="$1"
  local port_override="${GEMINI_DEVSPACE_PORT:-}"
  "$py" -c '
import json, pathlib, sys
repo_root, cfg_raw, default_url, port_override = sys.argv[1:5]
sys.path.insert(0, repo_root)
from src.config import ConfigError, validate_loopback_url

if port_override:
    candidate = f"http://127.0.0.1:{port_override}"
    try:
        print(validate_loopback_url(candidate, field_name="GEMINI_DEVSPACE_PORT"))
        raise SystemExit(0)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)

cfg = pathlib.Path(cfg_raw).expanduser()
candidate = default_url
if cfg.exists():
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"Error: failed to read or parse {cfg}: {exc}", file=sys.stderr)
        raise SystemExit(1)
    if not isinstance(data, dict):
        print(f"Error: top-level JSON in {cfg} must be an object", file=sys.stderr)
        raise SystemExit(1)
    sp = data.get("shellProxy")
    if sp is not None:
        if not isinstance(sp, dict):
            print(f"Error: shellProxy in {cfg} must be a JSON object", file=sys.stderr)
            raise SystemExit(1)
        url = sp.get("url")
        if url is not None:
            if not isinstance(url, str) or not url.strip():
                print("Error: shellProxy.url must be a non-empty string", file=sys.stderr)
                raise SystemExit(1)
            candidate = url

try:
    print(validate_loopback_url(candidate, field_name="shellProxy.url"))
except ConfigError as exc:
    print(f"Error: {exc}", file=sys.stderr)
    raise SystemExit(1)
' "$REPO_ROOT" "$CONFIG_FILE" "http://127.0.0.1:$PORT" "$port_override"
}

validate_config_file() {
  local py="$1"
  "$py" -c '
import os, pathlib, stat, sys

repo_root, cfg_raw = sys.argv[1:3]
sys.path.insert(0, repo_root)
from src.config import ConfigError, load_config

cfg_path = pathlib.Path(os.path.abspath(pathlib.Path(cfg_raw).expanduser()))
try:
    st = os.lstat(cfg_path)
except FileNotFoundError:
    print(f"Error: configuration file not found: {cfg_path}. Run scripts/install.sh first.", file=sys.stderr)
    raise SystemExit(1)
except OSError as exc:
    print(f"Error: cannot inspect configuration file {cfg_path}: {exc}", file=sys.stderr)
    raise SystemExit(1)

if stat.S_ISLNK(st.st_mode):
    print(f"Error: refusing to modify symlinked configuration file: {cfg_path}", file=sys.stderr)
    raise SystemExit(1)
if not stat.S_ISREG(st.st_mode):
    print(f"Error: configuration path is not a regular file: {cfg_path}", file=sys.stderr)
    raise SystemExit(1)

try:
    load_config(cfg_path)
except ConfigError as exc:
    print(f"Error: {exc}", file=sys.stderr)
    raise SystemExit(1)
' "$REPO_ROOT" "$CONFIG_FILE"
}

proxy_port_listening() {
  local py="$1"
  local proxy_url="${2:-}"
  if [[ -z "$proxy_url" ]]; then
    proxy_url="$(resolve_proxy_url "$py")" || return 2
  fi
  "$py" -c '
import errno, socket, sys, urllib.parse

parsed = urllib.parse.urlsplit(sys.argv[1])
host = parsed.hostname or "127.0.0.1"
port = parsed.port or 80

try:
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
except OSError as exc:
    print(f"Error: failed to resolve {host}:{port}: {exc}", file=sys.stderr)
    raise SystemExit(2)

if not infos:
    print(f"Error: no IPv4 address resolved for {host}:{port}", file=sys.stderr)
    raise SystemExit(2)

refused_count = 0
for family, socktype, proto, _, sockaddr in infos:
    sock = None
    try:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(0.5)
        sock.connect(sockaddr)
        raise SystemExit(0)
    except ConnectionRefusedError:
        refused_count += 1
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            refused_count += 1
        else:
            print(f"Error: port probe failed for {host}:{port}: {exc}", file=sys.stderr)
            raise SystemExit(2)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

if refused_count > 0:
    raise SystemExit(1)
print(f"Error: unable to determine listener state for {host}:{port}", file=sys.stderr)
raise SystemExit(2)
' "$proxy_url"
}

health_check() {
  local py="$1"
  local proxy_url token_file
  proxy_url="$(resolve_proxy_url "$py")" || return 1
  token_file="$(resolve_token_file "$py")"
  "$py" -c '
import errno, http.client, json, pathlib, sys, urllib.parse

repo_root, proxy_url, token_path = sys.argv[1:4]
sys.path.insert(0, repo_root)
from src.config import ConfigError, validate_loopback_url
from src.shell_proxy import TokenError, read_valid_token

try:
    validated = validate_loopback_url(proxy_url, field_name="shellProxy.url")
except ConfigError as exc:
    print(f"Error: {exc}", file=sys.stderr)
    raise SystemExit(1)

try:
    token = read_valid_token(pathlib.Path(token_path))
except TokenError as exc:
    print(f"Error: {exc}: {token_path}", file=sys.stderr)
    raise SystemExit(1)

parsed = urllib.parse.urlsplit(validated)
host = parsed.hostname or "127.0.0.1"
port = parsed.port or 80
base_path = parsed.path.rstrip("/")
endpoint = f"{base_path}/health"

conn = http.client.HTTPConnection(host, port, timeout=3.0)
try:
    conn.request(
        "GET",
        endpoint,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Connection": "close",
        },
    )
    resp = conn.getresponse()
    body = resp.read(65536)
except ConnectionRefusedError as exc:
    print(f"Error: health check connection refused on {validated}{endpoint}: {exc}", file=sys.stderr)
    raise SystemExit(3)
except OSError as exc:
    if exc.errno == errno.ECONNREFUSED:
        print(f"Error: health check connection refused on {validated}{endpoint}: {exc}", file=sys.stderr)
        raise SystemExit(3)
    print(f"Error: health check request failed on {validated}{endpoint}: {exc}", file=sys.stderr)
    raise SystemExit(1)
except (http.client.HTTPException, TimeoutError) as exc:
    print(f"Error: health check request failed on {validated}{endpoint}: {exc}", file=sys.stderr)
    raise SystemExit(1)
finally:
    try:
        conn.close()
    except OSError:
        pass

if not (200 <= resp.status < 300):
    print(f"Error: health check returned HTTP {resp.status} from {validated}{endpoint}", file=sys.stderr)
    raise SystemExit(1)

try:
    payload = json.loads(body.decode("utf-8"))
except (UnicodeDecodeError, ValueError):
    print(f"Error: health check returned non-JSON response from {validated}{endpoint}", file=sys.stderr)
    raise SystemExit(1)

if not isinstance(payload, dict) or payload.get("ok") is not True:
    print(f"Error: health check payload did not report ok=true from {validated}{endpoint}", file=sys.stderr)
    raise SystemExit(1)

text = body.decode("utf-8")
sys.stdout.write(text)
if not text.endswith("\n"):
    sys.stdout.write("\n")
' "$REPO_ROOT" "$proxy_url" "$token_file"
}

wait_healthy() {
  local py="$1"
  local proxy_url out=""
  proxy_url="$(resolve_proxy_url "$py")" || return 1
  for _ in $(seq 1 20); do
    if out="$(health_check "$py" 2>/dev/null)"; then
      printf '%s\n' "$out"
      return 0
    fi
    sleep 0.25
  done
  echo "Health check failed on $proxy_url/health (check $PROXY_LOG_FILE)" >&2
  return 1
}

set_shell_mode() {
  local py="$1"
  local enabled="$2"
  "$py" -c '
import json, os, pathlib, secrets, stat, sys

cfg_path = pathlib.Path(os.path.abspath(pathlib.Path(sys.argv[1]).expanduser()))
target_state = sys.argv[2] == "true"

try:
    st = os.lstat(cfg_path)
except FileNotFoundError:
    print(f"Error: configuration file not found: {cfg_path}. Run scripts/install.sh first.", file=sys.stderr)
    raise SystemExit(1)
except OSError as exc:
    print(f"Error: cannot inspect configuration file {cfg_path}: {exc}", file=sys.stderr)
    raise SystemExit(1)

if stat.S_ISLNK(st.st_mode):
    print(f"Error: refusing to modify symlinked configuration file: {cfg_path}", file=sys.stderr)
    raise SystemExit(1)
if not stat.S_ISREG(st.st_mode):
    print(f"Error: configuration path is not a regular file: {cfg_path}", file=sys.stderr)
    raise SystemExit(1)

try:
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    print(f"Error: failed to read or parse {cfg_path}: {exc}", file=sys.stderr)
    raise SystemExit(1)

if not isinstance(data, dict):
    print(f"Error: top-level JSON in {cfg_path} must be an object.", file=sys.stderr)
    raise SystemExit(1)

sp = data.get("shellProxy")
if sp is None:
    sp = {}
    data["shellProxy"] = sp
elif not isinstance(sp, dict):
    print(f"Error: shellProxy in {cfg_path} must be a JSON object.", file=sys.stderr)
    raise SystemExit(1)

data["allowShell"] = target_state
sp["enabled"] = target_state

tmp_path = cfg_path.parent / f".{cfg_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, cfg_path)
except BaseException:
    try:
        tmp_path.unlink()
    except OSError:
        pass
    raise
' "$CONFIG_FILE" "$enabled"
}
