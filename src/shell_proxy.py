"""Out-of-sandbox loopback shell proxy daemon (127.0.0.1 only).

Runs in the user's normal macOS GUI session (outside Gemini Desktop's App Sandbox),
authenticates every request with a 0600 local bearer token, rejects browser Origin
headers and non-loopback Host headers, and re-reads config.json before every command
so disabling allowShell or shellProxy.enabled takes effect immediately.
"""
from __future__ import annotations

import argparse
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
from typing import Any

from .config import (
    APP_NAME,
    CONFIG_ENV_VAR,
    DEFAULT_BIND_HOST,
    DEFAULT_CONFIG_PATH,
    DEFAULT_PORT,
    DEFAULT_SHELL_PROXY_TOKEN_FILE,
    AuditLogger,
    ConfigError,
    MCPConfig,
    load_config,
)
from .file_tools import FileAccessError
from .redact import redact_text
from .shell_cmd import execute_local_command, validate_shell_args


MAX_REQUEST_BYTES = 256 * 1024
DEFAULT_REQUEST_TIMEOUT = 10.0
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
_LOOPBACK_HOST_RE = re.compile(r"^(127\.0\.0\.1|localhost)(?::([0-9]{1,5}))?$", re.IGNORECASE)


class TokenError(RuntimeError):
    """Raised when the local proxy bearer token file is missing, invalid, or insecure."""


def ensure_token_file(path: Path, *, rotate: bool = False) -> str:
    """Ensure a 0600 local random bearer token file exists (atomic write, rejects symlinks and broad perms)."""
    target = Path(path).expanduser()
    if target.is_symlink():
        raise TokenError(f"Token path must not be a symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass

    if not rotate and target.exists():
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode):
            raise TokenError(f"Token path is not a regular file: {target}")
        if st.st_mode & 0o077:
            mode_str = f"{stat.S_IMODE(st.st_mode):04o}"
            raise TokenError(
                f"Existing token file {target} has overly broad permissions ({mode_str}); "
                "refusing to reuse a potentially exposed token. "
                "Rotate it with scripts/proxy.sh rotate-token (or bin/shell-proxy --rotate-token)."
            )
        existing = read_valid_token(target)
        return existing

    token = secrets.token_hex(32)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return token


def read_valid_token(path: Path) -> str:
    """Read and validate the 0600 local bearer token file via O_NOFOLLOW (fail-closed)."""
    target = Path(path).expanduser()
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    try:
        if target.is_symlink():
            raise TokenError("Proxy token path must be a regular file and not a symlink")
        fd = os.open(str(target), os.O_RDONLY | no_follow)
    except TokenError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise TokenError("Proxy token path must be a regular file and not a symlink") from None
        raise TokenError("Proxy token file does not exist") from None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TokenError("Proxy token path must be a regular file and not a symlink")
        if st.st_mode & 0o077:
            raise TokenError("Proxy token file permissions are too broad (must be 0600)")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            token = handle.read().strip()
    except TokenError:
        raise
    except (OSError, UnicodeDecodeError):
        raise TokenError("Failed to read proxy token file") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if not (16 <= len(token) <= 4096):
        raise TokenError("Proxy token length is invalid")
    return token


def _is_valid_loopback_host(host_header: str) -> bool:
    val = host_header.strip()
    if not val or any(ch.isspace() or ord(ch) < 32 for ch in val):
        return False
    match = _LOOPBACK_HOST_RE.match(val)
    if not match:
        return False
    port_str = match.group(2)
    if port_str is not None:
        if len(port_str) > 1 and port_str.startswith("0"):
            return False
        port = int(port_str)
        if not (1 <= port <= 65535):
            return False
    return True


def _peek_token_file_from_config(config_path: Path) -> Path:
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            sp = data.get("shellProxy")
            if isinstance(sp, dict) and isinstance(sp.get("tokenFile"), str) and sp["tokenFile"].strip():
                return Path(os.path.abspath(Path(sp["tokenFile"].strip()).expanduser()))
    except (OSError, ValueError):
        pass
    return Path(os.path.abspath(DEFAULT_SHELL_PROXY_TOKEN_FILE.expanduser()))


class ShellProxyServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server executing run_shell commands outside the app sandbox."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        config_path: str | Path | None = None,
        token_file: str | Path | None = None,
        home: Path | None = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    ) -> None:
        bind_host, bind_port = server_address
        if bind_host != DEFAULT_BIND_HOST:
            raise ValueError(f"Security restriction: shell proxy must bind only to {DEFAULT_BIND_HOST}, got {bind_host!r}")
        raw_cfg = config_path or os.environ.get(CONFIG_ENV_VAR) or DEFAULT_CONFIG_PATH
        self.config_path = Path(raw_cfg).expanduser().resolve()
        self.token_file_override = (
            Path(os.path.abspath(Path(token_file).expanduser())) if token_file else None
        )
        self.home = (home or Path.home()).resolve()
        self.request_timeout = request_timeout
        super().__init__((bind_host, bind_port), ShellProxyHandler)

    def resolve_token_file(self, cfg: MCPConfig | None = None) -> Path:
        if self.token_file_override is not None:
            return self.token_file_override
        if cfg is not None:
            return cfg.shell_proxy_token_file
        return _peek_token_file_from_config(self.config_path)


class ShellProxyHandler(BaseHTTPRequestHandler):
    server: ShellProxyServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        self.timeout = self.server.request_timeout
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        # Never dump raw request lines to stderr; structured 0600 audit logs handle telemetry.
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _check_loopback_headers(self) -> bool:
        if self.headers.get_all("Origin"):
            self._send_json(403, {"error": "Browser requests with an Origin header are rejected", "code": "origin_forbidden"})
            return False
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1 or not _is_valid_loopback_host(host_headers[0]):
            self._send_json(
                403,
                {"error": "A single valid loopback Host header (127.0.0.1 or localhost[:port]) is required", "code": "host_forbidden"},
            )
            return False
        return True

    def _authenticate(self, cfg: MCPConfig | None) -> bool:
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            self._send_json(401, {"error": "Missing Bearer token", "code": "unauthorized"})
            return False
        provided = auth[len("Bearer ") :].strip()
        if not provided:
            self._send_json(401, {"error": "Missing Bearer token", "code": "unauthorized"})
            return False
        token_path = self.server.resolve_token_file(cfg)
        try:
            expected = read_valid_token(token_path)
        except TokenError as exc:
            self._send_json(503, {"error": str(exc), "code": "token_unavailable"})
            return False
        if not hmac.compare_digest(provided, expected):
            self._send_json(403, {"error": "Invalid Bearer token", "code": "forbidden"})
            return False
        return True

    def _load_live_config(self) -> tuple[MCPConfig | None, str | None]:
        try:
            return load_config(self.server.config_path), None
        except ConfigError as exc:
            return None, str(exc)

    def _enforce_shell_enabled(
        self,
        cfg: MCPConfig | None,
        cfg_err: str | None,
        *,
        started: float,
        cwd: str | None = None,
        command: str | None = None,
    ) -> tuple[MCPConfig, AuditLogger] | None:
        if cfg is None:
            self._send_json(
                403,
                {"error": f"Configuration missing or invalid, refusing execution: {cfg_err}", "code": "config_error"},
            )
            return None
        logger = AuditLogger(cfg.audit_log)
        if not cfg.allow_shell:
            logger.record(
                transport="shell-proxy",
                tool="run_shell",
                status="denied",
                cwd=cwd,
                command_summary=command,
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code="shell_disabled",
            )
            self._send_json(
                403,
                {"error": "Shell execution is disabled (allowShell=false)", "code": "shell_disabled"},
            )
            return None
        if not cfg.shell_proxy_enabled:
            logger.record(
                transport="shell-proxy",
                tool="run_shell",
                status="denied",
                cwd=cwd,
                command_summary=command,
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code="proxy_disabled",
            )
            self._send_json(
                403,
                {"error": "Shell proxy is disabled (shellProxy.enabled=false)", "code": "proxy_disabled"},
            )
            return None
        return cfg, logger

    def do_GET(self) -> None:
        if self.path != "/health":
            self._send_json(404, {"error": "Not found", "code": "not_found"})
            return
        if not self._check_loopback_headers():
            return
        cfg, cfg_err = self._load_live_config()
        if not self._authenticate(cfg):
            return
        self._send_json(
            200,
            {
                "ok": True,
                "service": f"{APP_NAME}-shell-proxy",
                "pid": os.getpid(),
                "configValid": cfg is not None,
                "allowShell": bool(cfg.allow_shell) if cfg else False,
                "shellProxyEnabled": bool(cfg.shell_proxy_enabled) if cfg else False,
                "configError": cfg_err,
            },
        )

    def do_POST(self) -> None:
        started = time.monotonic()
        if self.path != "/v1/run_shell":
            self._send_json(404, {"error": "Not found", "code": "not_found"})
            return
        if not self._check_loopback_headers():
            return

        cfg, cfg_err = self._load_live_config()
        if not self._authenticate(cfg):
            return

        checked = self._enforce_shell_enabled(cfg, cfg_err, started=started)
        if checked is None:
            return
        cfg, logger = checked

        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json", "code": "unsupported_media_type"})
            return

        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len) if raw_len is not None else -1
        except ValueError:
            length = -1
        if length <= 0:
            self._send_json(400, {"error": "Request body must not be empty", "code": "invalid_body"})
            return
        if length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "Request body exceeds size limit", "code": "payload_too_large"})
            return

        try:
            body_bytes = self.rfile.read(length)
        except (TimeoutError, socket.timeout):
            self._send_json(408, {"error": "Timed out reading request body", "code": "request_timeout"})
            return
        except OSError:
            self._send_json(400, {"error": "Failed to read request body", "code": "invalid_body"})
            return

        if len(body_bytes) != length:
            self._send_json(400, {"error": "Incomplete request body", "code": "invalid_body"})
            return

        try:
            body = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "Request body must be valid UTF-8 JSON", "code": "invalid_json"})
            return

        if not isinstance(body, dict):
            self._send_json(400, {"error": "Request body must be a JSON object", "code": "invalid_json"})
            return

        req_max = body.get("max_output_chars")
        if req_max is not None:
            if type(req_max) is not int or not (2000 <= req_max <= 100000):
                self._send_json(
                    400,
                    {"error": "max_output_chars must be an integer between 2000 and 100000", "code": "invalid_input"},
                )
                return

        command: str | None = None
        raw_cwd: str | None = None
        redact_stats: dict[str, int] = {"hits": 0}
        try:
            command, raw_cwd, timeout = validate_shell_args(body)

            # Re-read config immediately before spawning the child process so a disable
            # triggered while reading/parsing the request still blocks execution.
            fresh_cfg, fresh_err = self._load_live_config()
            rechecked = self._enforce_shell_enabled(
                fresh_cfg, fresh_err, started=started, cwd=raw_cwd, command=command
            )
            if rechecked is None:
                return
            cfg, logger = rechecked
            effective_max = min(req_max, cfg.max_output_chars) if req_max is not None else cfg.max_output_chars

            result = execute_local_command(
                cfg,
                command,
                raw_cwd,
                timeout,
                home=self.server.home,
                max_output_chars=effective_max,
                redact_stats=redact_stats,
            )
        except FileAccessError as exc:
            logger.record(
                transport="shell-proxy",
                tool="run_shell",
                status="error",
                cwd=raw_cwd,
                command_summary=command,
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code="invalid_input",
            )
            self._send_json(400, {"error": str(exc), "code": "invalid_input"})
            return
        except Exception:
            logger.record(
                transport="shell-proxy",
                tool="run_shell",
                status="error",
                cwd=raw_cwd,
                command_summary=command,
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code="internal_error",
            )
            self._send_json(500, {"error": "Internal error executing command", "code": "internal_error"})
            return

        total_hits = redact_stats["hits"]
        for field in ("stdout", "stderr", "note"):
            if isinstance(result.get(field), str) and result[field]:
                cleaned, hits = redact_text(result[field])
                result[field] = cleaned
                total_hits += hits

        logger.record(
            transport="shell-proxy",
            tool="run_shell",
            status="ok",
            cwd=result.get("cwd"),
            exit_code=result.get("exit_code"),
            command_summary=command,
            duration_ms=int((time.monotonic() - started) * 1000),
            redacted_hits=total_hits,
        )
        self._send_json(200, result)

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "Method not allowed", "code": "method_not_allowed"})

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME} out-of-sandbox loopback shell proxy (127.0.0.1 only)"
    )
    parser.add_argument("--bind", default=DEFAULT_BIND_HOST, help=f"Must be {DEFAULT_BIND_HOST}")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Loopback port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--config",
        help=f"Path to config.json (default: ${CONFIG_ENV_VAR} or {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--token-file", help="Override 0600 bearer token file path")
    parser.add_argument("--ensure-token", action="store_true", help="Create 0600 token file if absent and exit")
    parser.add_argument("--rotate-token", action="store_true", help="Rotate 0600 token file atomically and exit")
    args = parser.parse_args(argv)

    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    if args.bind != DEFAULT_BIND_HOST:
        print(
            f"[{APP_NAME}-shell-proxy] refusing to start: must bind only to {DEFAULT_BIND_HOST}, got {args.bind!r}",
            file=sys.stderr,
            flush=True,
        )
        return 2

    raw_cfg = args.config or os.environ.get(CONFIG_ENV_VAR) or DEFAULT_CONFIG_PATH
    cfg_path = Path(raw_cfg).expanduser().resolve()
    token_path = (
        Path(os.path.abspath(Path(args.token_file).expanduser()))
        if args.token_file
        else _peek_token_file_from_config(cfg_path)
    )

    if args.ensure_token or args.rotate_token:
        try:
            ensure_token_file(token_path, rotate=bool(args.rotate_token))
        except TokenError as exc:
            print(f"[{APP_NAME}-shell-proxy] token error: {exc}", file=sys.stderr, flush=True)
            return 2
        action = "rotated" if args.rotate_token else "ready"
        print(f"[{APP_NAME}-shell-proxy] token {action}: {token_path}", flush=True)
        return 0

    try:
        ensure_token_file(token_path, rotate=False)
    except TokenError as exc:
        print(f"[{APP_NAME}-shell-proxy] startup failed (token error): {exc}", file=sys.stderr, flush=True)
        return 2

    try:
        server = ShellProxyServer(
            (args.bind, args.port),
            config_path=cfg_path,
            token_file=args.token_file,
        )
    except (OSError, ValueError) as exc:
        print(f"[{APP_NAME}-shell-proxy] startup failed: {exc}", file=sys.stderr, flush=True)
        return 1

    stop_once = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        if not stop_once.is_set():
            stop_once.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    actual_port = server.server_address[1]
    print(
        f"[{APP_NAME}-shell-proxy] listening on http://{DEFAULT_BIND_HOST}:{actual_port} "
        f"(pid={os.getpid()}, config={cfg_path}, tokenFile={token_path})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        print(f"[{APP_NAME}-shell-proxy] stopped", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
