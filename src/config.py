"""Centralized project constants, local configuration loader, and 0600 audit logger."""
from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import json
import os
from pathlib import Path
import re
import stat
import urllib.parse
from typing import Any

from .redact import redact_text

# ---------------------------------------------------------------------------
# Centralized naming & defaults
# ---------------------------------------------------------------------------
APP_NAME = "gemini-devspace"
APP_VERSION = "0.1.0"
ENV_PREFIX = "GEMINI_DEVSPACE"
LAUNCH_AGENT_LABEL = "io.gemini-devspace.shell-proxy"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 18796

DEFAULT_CONFIG_DIR = Path(f"~/.config/{APP_NAME}")
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.json"
DEFAULT_STATE_DIR = Path(f"~/.local/state/{APP_NAME}")
DEFAULT_AUDIT_LOG = DEFAULT_STATE_DIR / "audit.log"
DEFAULT_SHELL_PROXY_TOKEN_FILE = DEFAULT_STATE_DIR / "shell-proxy.token"
DEFAULT_SHELL_PROXY_URL = f"http://{DEFAULT_BIND_HOST}:{DEFAULT_PORT}"

CONFIG_ENV_VAR = f"{ENV_PREFIX}_CONFIG"
PORT_ENV_VAR = f"{ENV_PREFIX}_PORT"

SAFE_LOG_VALUE_RE = re.compile(r"[^A-Za-z0-9._\-/ :]")
MAX_AUDIT_SUMMARY_CHARS = 200
MAX_AUDIT_CWD_CHARS = 300


class ConfigError(ValueError):
    """Raised when the local configuration file is missing or invalid."""


LOOPBACK_NETLOC_RE = re.compile(r"^(?:127\.0\.0\.1|localhost)(?::([0-9]{1,5}))?$", re.IGNORECASE)


def validate_loopback_url(url: str, *, field_name: str = "shellProxy.url") -> str:
    raw = url.strip()
    if not raw or any(ord(c) < 32 or ch.isspace() for ch in raw for c in (ch,)):
        raise ConfigError(f"{field_name} contains illegal whitespace or control characters: {url!r}")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "http":
        raise ConfigError(f"{field_name} must use http:// on loopback: {url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"{field_name} must not contain credentials or userinfo")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{field_name} must not contain query string or fragment")
    match = LOOPBACK_NETLOC_RE.match(parsed.netloc)
    if not match:
        raise ConfigError(
            f"{field_name} must point to IPv4 loopback (127.0.0.1 or localhost), got: {parsed.netloc!r}"
        )
    port_str = match.group(1)
    if port_str is not None:
        if len(port_str) > 1 and port_str.startswith("0"):
            raise ConfigError(f"{field_name} has invalid port: {port_str!r}")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ConfigError(f"{field_name} port out of range: {port}")
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        raise ConfigError(
            f"{field_name} must point to IPv4 loopback (127.0.0.1 or localhost), got: {host!r}"
        )
    return raw.rstrip("/")


_validate_loopback_url = validate_loopback_url


def _validate_str_list(raw: object, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ConfigError(f"{field_name} must be a list of non-empty path strings")
    cleaned: list[str] = []
    for item in raw:
        val = item.strip()
        if "\x00" in val or "\n" in val or "\r" in val:
            raise ConfigError(f"{field_name} contains illegal control characters")
        cleaned.append(val)
    return tuple(dict.fromkeys(cleaned))


def summarize_command(command: str | None, *, max_chars: int = MAX_AUDIT_SUMMARY_CHARS) -> str | None:
    """Produce a single-line, redacted summary of a shell command for the audit log."""
    if not isinstance(command, str) or not command.strip():
        return None
    cleaned, _ = redact_text(command)
    compact = re.sub(r"\s+", " ", cleaned).strip()
    if len(compact) > max_chars:
        return compact[: max_chars - 3] + "..."
    return compact


@dataclass(frozen=True)
class MCPConfig:
    config_path: Path | None = None
    allowed_dirs: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()
    allow_hidden_paths: tuple[str, ...] = ()
    allow_shell: bool = False  # Fail-closed unless explicitly enabled in config.json
    shell_proxy_enabled: bool = False  # Independent switch; fail-closed unless explicitly enabled
    shell_proxy_url: str = DEFAULT_SHELL_PROXY_URL
    shell_proxy_token_file: Path = field(
        default_factory=lambda: Path(os.path.abspath(DEFAULT_SHELL_PROXY_TOKEN_FILE.expanduser()))
    )
    shell_proxy_fallback_local: bool = False
    max_output_chars: int = 40000
    audit_log: Path | None = field(
        default_factory=lambda: Path(os.path.abspath(DEFAULT_AUDIT_LOG.expanduser()))
    )


def load_config(path: str | Path | None = None) -> MCPConfig:
    """Load and validate the local config.json (fail-closed if missing or invalid)."""
    raw_path = path or os.environ.get(CONFIG_ENV_VAR) or DEFAULT_CONFIG_PATH
    cfg_path = Path(raw_path).expanduser().resolve()
    if not cfg_path.is_file():
        raise ConfigError(
            f"Configuration file not found: {cfg_path}. "
            f"Copy config.example.json to {DEFAULT_CONFIG_PATH} or run scripts/install.sh."
        )
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Failed to read or parse configuration {cfg_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("Top-level configuration must be a JSON object")

    allowed_dirs = _validate_str_list(data.get("allowedDirs", []), "allowedDirs")
    exclude_paths = _validate_str_list(data.get("excludePaths", []), "excludePaths")
    allow_hidden_paths = _validate_str_list(data.get("allowHiddenPaths", []), "allowHiddenPaths")

    raw_allow_shell = data.get("allowShell", False)
    if not isinstance(raw_allow_shell, bool):
        raise ConfigError("allowShell must be a boolean")

    raw_shell_proxy = data.get("shellProxy")
    if raw_shell_proxy is None:
        raw_shell_proxy = {}
    if not isinstance(raw_shell_proxy, dict):
        raise ConfigError("shellProxy must be an object")

    raw_proxy_enabled = raw_shell_proxy.get("enabled", False)
    if not isinstance(raw_proxy_enabled, bool):
        raise ConfigError("shellProxy.enabled must be a boolean")

    raw_proxy_url = raw_shell_proxy.get("url")
    if raw_proxy_url is None:
        shell_proxy_url = DEFAULT_SHELL_PROXY_URL
    elif isinstance(raw_proxy_url, str) and raw_proxy_url.strip():
        shell_proxy_url = _validate_loopback_url(raw_proxy_url, field_name="shellProxy.url")
    else:
        raise ConfigError("shellProxy.url must be a non-empty string")

    raw_proxy_token_file = raw_shell_proxy.get("tokenFile")
    if raw_proxy_token_file is None:
        shell_proxy_token_file = Path(os.path.abspath(DEFAULT_SHELL_PROXY_TOKEN_FILE.expanduser()))
    elif isinstance(raw_proxy_token_file, str) and raw_proxy_token_file.strip():
        # Preserve symlinks with abspath (never resolve) so callers can reject symlinked token files.
        shell_proxy_token_file = Path(os.path.abspath(Path(raw_proxy_token_file.strip()).expanduser()))
    else:
        raise ConfigError("shellProxy.tokenFile must be a non-empty path string")

    raw_proxy_fallback = raw_shell_proxy.get("fallbackLocal", False)
    if not isinstance(raw_proxy_fallback, bool):
        raise ConfigError("shellProxy.fallbackLocal must be a boolean")

    max_chars = data.get("maxOutputChars", 40000)
    if type(max_chars) is not int or not (2000 <= max_chars <= 100000):
        raise ConfigError("maxOutputChars must be an integer between 2000 and 100000")

    raw_log = data.get("auditLog", str(DEFAULT_AUDIT_LOG))
    audit_log: Path | None
    if raw_log in (None, "", False):
        audit_log = None
    elif isinstance(raw_log, str) and raw_log.strip():
        # Preserve symlinks with abspath (never resolve) so AuditLogger can refuse symlink targets.
        audit_log = Path(os.path.abspath(Path(raw_log.strip()).expanduser()))
    else:
        raise ConfigError("auditLog must be a path string or null")

    return MCPConfig(
        config_path=cfg_path,
        allowed_dirs=allowed_dirs,
        exclude_paths=exclude_paths,
        allow_hidden_paths=allow_hidden_paths,
        allow_shell=raw_allow_shell,
        shell_proxy_enabled=raw_proxy_enabled,
        shell_proxy_url=shell_proxy_url,
        shell_proxy_token_file=shell_proxy_token_file,
        shell_proxy_fallback_local=raw_proxy_fallback,
        max_output_chars=max_chars,
        audit_log=audit_log,
    )


class AuditLogger:
    """Append-only 0600 local operation summary log (rejects symlinks)."""

    def __init__(self, log_file: Path | None) -> None:
        self.log_file = log_file

    def record(
        self,
        *,
        transport: str,
        tool: str,
        status: str,
        cwd: str | None = None,
        exit_code: int | None = None,
        command_summary: str | None = None,
        duration_ms: int = 0,
        redacted_hits: int = 0,
        error_code: str | None = None,
    ) -> None:
        if self.log_file is None:
            return
        safe_cwd: str | None = None
        if isinstance(cwd, str) and cwd.strip():
            redacted_cwd, _ = redact_text(cwd.strip())
            safe_cwd = re.sub(r"[\r\n\x00]+", " ", redacted_cwd)[:MAX_AUDIT_CWD_CHARS]

        safe_summary = summarize_command(command_summary) if command_summary is not None else None
        entry: dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "transport": transport,
            "tool": tool,
            "status": status,
            "cwd": safe_cwd,
            "exit_code": exit_code if type(exit_code) is int else None,
            "command_summary": safe_summary,
            "duration_ms": max(0, int(duration_ms)),
            "redacted_hits": max(0, int(redacted_hits)),
            "error_code": error_code,
        }
        self._append(entry)

    def event(self, *, transport: str, event: str, **fields: Any) -> None:
        """Record lifecycle telemetry (start / initialize / tools_list / exit / crash)."""
        if self.log_file is None:
            return
        entry: dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "transport": transport,
            "event": event,
        }
        for key, value in fields.items():
            if isinstance(value, bool) or isinstance(value, int):
                entry[key] = value
            elif isinstance(value, str):
                entry[key] = SAFE_LOG_VALUE_RE.sub("?", value)[:80]
        self._append(entry)

    def _append(self, entry: dict[str, Any]) -> None:
        if self.log_file is None:
            return
        try:
            parent = self.log_file.parent
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

            if self.log_file.is_symlink():
                return
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.log_file), flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return
                if st.st_mode & 0o077:
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
                os.write(fd, line)
            finally:
                os.close(fd)
        except OSError:
            # Never fail a tool call because of audit log I/O.
            pass
