"""General local shell command execution tool with optional out-of-sandbox loopback proxy."""
from __future__ import annotations

import errno
import http.client
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import threading
import time
import urllib.parse

from .config import LAUNCH_AGENT_LABEL, MCPConfig
from .file_tools import FileAccessError
from .redact import redact_text


DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 300
MAX_COMMAND_LEN = 100_000
MAX_CAPTURE_BYTES = 256 * 1024  # Cap in-memory capture per stream; excess is drained.
MAX_PROXY_RESPONSE_BYTES = 2 * 1024 * 1024
PROXY_TIMEOUT_GRACE = 15.0
REQUIRED_RESULT_KEYS = ("cwd", "exit_code", "timed_out", "duration_ms", "stdout", "stderr", "truncated")


def _truncate_middle(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    if limit <= 120:
        return text[:limit], True
    marker_budget = 64
    usable = limit - marker_budget
    head_len = int(usable * 0.4)
    tail_len = usable - head_len
    omitted = len(text) - head_len - tail_len
    return f"{text[:head_len]}\n... [omitted {omitted} middle chars] ...\n{text[-tail_len:]}", True


def _drain_stream(stream, buf: bytearray, flag: list[bool]) -> None:
    """Drain a subprocess pipe to EOF while capping captured bytes to avoid deadlocks."""
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            remaining = MAX_CAPTURE_BYTES - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
            if len(chunk) > remaining:
                flag[0] = True
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def validate_shell_args(args: dict) -> tuple[str, str | None, int]:
    """Validate run_shell arguments without touching the filesystem (safe inside sandbox)."""
    if not isinstance(args, dict):
        raise FileAccessError("arguments must be an object")

    command = args.get("command")
    if not isinstance(command, str) or not command.strip():
        raise FileAccessError("command must be a non-empty string")
    if len(command) > MAX_COMMAND_LEN or "\x00" in command:
        raise FileAccessError(f"command exceeds {MAX_COMMAND_LEN} chars or contains NUL bytes")

    timeout = args.get("timeout", DEFAULT_TIMEOUT)
    if type(timeout) is not int or not (1 <= timeout <= MAX_TIMEOUT):
        raise FileAccessError(f"timeout must be an integer between 1 and {MAX_TIMEOUT} seconds")

    raw_cwd = args.get("cwd")
    if raw_cwd is None:
        cwd_clean: str | None = None
    else:
        if not isinstance(raw_cwd, str) or not raw_cwd.strip():
            raise FileAccessError("cwd must be a non-empty path string")
        if "\x00" in raw_cwd or "\n" in raw_cwd or "\r" in raw_cwd:
            raise FileAccessError("cwd contains illegal control characters")
        cwd_clean = raw_cwd.strip()

    return command, cwd_clean, timeout


def build_shell_env(*, home: Path) -> dict[str, str]:
    """Construct a clean, non-interactive shell environment with standard tool paths."""
    env = dict(os.environ)
    extra_bins = [
        str(home / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
    ]
    existing = [p for p in env.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").split(os.pathsep) if p]
    env["PATH"] = os.pathsep.join(dict.fromkeys([*extra_bins, *existing]))
    env["HOME"] = str(home)
    env.setdefault("LANG", "en_US.UTF-8")
    env["PYTHONUTF8"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_PAGER"] = "cat"
    env["PAGER"] = "cat"
    return env


def _expand_path(raw: str, *, home: Path) -> Path:
    if raw == "~":
        return home
    if raw.startswith("~/"):
        return home / raw[2:]
    p = Path(raw)
    return p if p.is_absolute() else home / p


def resolve_shell_cwd(raw_cwd: str | None, *, cfg: MCPConfig | None = None, home: Path) -> Path:
    """Resolve cwd: defaults to first existing allowedDir, falling back to ~."""
    if raw_cwd is None:
        if cfg and cfg.allowed_dirs:
            for candidate_str in cfg.allowed_dirs:
                candidate = _expand_path(candidate_str, home=home)
                try:
                    resolved = candidate.resolve(strict=True)
                    if resolved.is_dir():
                        return resolved
                except OSError:
                    continue
        return home

    if not isinstance(raw_cwd, str) or not raw_cwd.strip():
        raise FileAccessError("cwd must be a non-empty path string")
    if "\x00" in raw_cwd or "\n" in raw_cwd or "\r" in raw_cwd:
        raise FileAccessError("cwd contains illegal control characters")

    path = _expand_path(raw_cwd.strip(), home=home)
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        raise FileAccessError(f"cwd does not exist or is inaccessible: {raw_cwd}") from None
    if not resolved.is_dir():
        raise FileAccessError(f"cwd is not a directory: {raw_cwd}")
    return resolved


def _killpg_safe(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def execute_local_command(
    cfg: MCPConfig,
    command: str,
    raw_cwd: str | None,
    timeout: int,
    *,
    home: Path | None = None,
    max_output_chars: int | None = None,
    redact_stats: dict[str, int] | None = None,
) -> dict:
    """Execute a shell command in its own process group with timeout cleanup, redaction, and middle truncation."""
    resolved_home = (home or Path.home()).resolve()
    cwd = resolve_shell_cwd(raw_cwd, cfg=cfg, home=resolved_home)
    shell_bin = "/bin/zsh" if os.path.exists("/bin/zsh") else "/bin/sh"

    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            [shell_bin, "-c", command],
            cwd=str(cwd),
            env=build_shell_env(home=resolved_home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise FileAccessError(f"Failed to start local shell: {exc}") from None

    out_buf = bytearray()
    err_buf = bytearray()
    out_cut = [False]
    err_cut = [False]
    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_buf, out_cut), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_buf, err_cut), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    pgid_terminated = True
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        pgid = proc.pid
        _killpg_safe(pgid, signal.SIGTERM)
        grace_deadline = time.monotonic() + 1.5
        while time.monotonic() < grace_deadline:
            proc.poll()
            if proc.returncode is not None and not _pgid_alive(pgid):
                break
            time.sleep(0.05)

        # Even if the main shell process exited on SIGTERM, escalate to SIGKILL if any
        # sibling/child process remains alive in the same process group.
        proc.poll()
        if proc.returncode is None or _pgid_alive(pgid):
            _killpg_safe(pgid, signal.SIGKILL)
            kill_deadline = time.monotonic() + 2.0
            while time.monotonic() < kill_deadline:
                proc.poll()
                if proc.returncode is not None and not _pgid_alive(pgid):
                    break
                time.sleep(0.05)

        proc.poll()
        pgid_terminated = (proc.returncode is not None) and (not _pgid_alive(pgid))

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    duration_ms = int((time.monotonic() - started) * 1000)

    stdout_raw = bytes(out_buf).decode("utf-8", errors="replace")
    stderr_raw = bytes(err_buf).decode("utf-8", errors="replace")

    # Redact BEFORE middle truncation so secrets spanning the cut point cannot leak half-redacted.
    stdout_clean, stdout_hits = redact_text(stdout_raw)
    stderr_clean, stderr_hits = redact_text(stderr_raw)
    if redact_stats is not None:
        redact_stats["hits"] = redact_stats.get("hits", 0) + stdout_hits + stderr_hits

    effective_max = cfg.max_output_chars if max_output_chars is None else min(max_output_chars, cfg.max_output_chars)
    budget = max(1200, effective_max - 1200)
    stderr_limit = min(12000, budget // 3)
    stderr_text, err_trunc = _truncate_middle(stderr_clean, stderr_limit)
    stdout_limit = max(600, budget - len(stderr_text))
    stdout_text, out_trunc = _truncate_middle(stdout_clean, stdout_limit)

    truncated = bool(out_cut[0] or err_cut[0] or out_trunc or err_trunc)
    result: dict = {
        "cwd": str(cwd),
        "exit_code": None if timed_out else proc.returncode,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "truncated": truncated,
    }
    if timed_out:
        result["process_group_terminated"] = pgid_terminated
        if pgid_terminated:
            result["note"] = f"Command timed out after {timeout}s; entire process group terminated."
        else:
            result["note"] = (
                f"Command timed out after {timeout}s; sent SIGTERM/SIGKILL to process group, "
                "but some process(es) in the group could not be confirmed terminated."
            )
    return result


class ShellCommandRunner:
    """Runs local shell commands either directly or via the out-of-sandbox loopback proxy."""

    def __init__(self, cfg: MCPConfig, *, home: Path | None = None) -> None:
        self.cfg = cfg
        self.home = (home or Path.home()).resolve()

    def _read_proxy_token(self) -> str:
        token_path = self.cfg.shell_proxy_token_file
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        try:
            if token_path.is_symlink():
                raise FileAccessError("Shell proxy token path must not be a symlink")
            fd = os.open(str(token_path), os.O_RDONLY | no_follow)
        except FileAccessError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FileAccessError("Shell proxy token path must not be a symlink") from None
            raise FileAccessError(
                f"Shell proxy token file not found: {token_path}. "
                "Run scripts/install.sh (or scripts/proxy.sh start), or set shellProxy.enabled=false in config.json."
            ) from None

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FileAccessError("Shell proxy token path must be a regular file and not a symlink")
            if st.st_mode & 0o077:
                raise FileAccessError("Shell proxy token file permissions are too broad (must be 0600)")
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                token = handle.read().strip()
        except FileAccessError:
            raise
        except (OSError, UnicodeDecodeError):
            raise FileAccessError(f"Failed to read shell proxy token file: {token_path}") from None
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if len(token) < 16 or len(token) > 4096:
            raise FileAccessError("Shell proxy token format is invalid")
        return token

    def _run_via_proxy(
        self,
        command: str,
        raw_cwd: str | None,
        timeout: int,
        *,
        redact_stats: dict[str, int] | None = None,
    ) -> dict:
        token = self._read_proxy_token()
        parsed = urllib.parse.urlsplit(self.cfg.shell_proxy_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        base_path = parsed.path.rstrip("/")
        endpoint = f"{base_path}/v1/run_shell"

        payload = json.dumps(
            {
                "command": command,
                "cwd": raw_cwd,
                "timeout": timeout,
                "max_output_chars": self.cfg.max_output_chars,
            },
            ensure_ascii=False,
        ).encode("utf-8")

        conn = http.client.HTTPConnection(host, port, timeout=timeout + PROXY_TIMEOUT_GRACE)
        try:
            # Phase 1: TCP connect only. Failures here guarantee the command was never dispatched.
            try:
                conn.connect()
            except (OSError, TimeoutError) as exc:
                if self.cfg.shell_proxy_fallback_local:
                    local_result = execute_local_command(
                        self.cfg,
                        command,
                        raw_cwd,
                        timeout,
                        home=self.home,
                        redact_stats=redact_stats,
                    )
                    prefix = "Shell proxy unreachable; fell back to local execution per shellProxy.fallbackLocal=true."
                    local_result["note"] = (
                        f"{prefix} {local_result['note']}" if local_result.get("note") else prefix
                    )
                    return local_result
                raise FileAccessError(
                    f"Cannot connect to local shell proxy ({self.cfg.shell_proxy_url}): {exc}. "
                    f"Check service {LAUNCH_AGENT_LABEL} with scripts/proxy.sh status, "
                    "or set shellProxy.enabled=false in config.json."
                ) from None

            # Phase 2: Request dispatched. Never retry or fall back if the response is lost.
            try:
                conn.request(
                    "POST",
                    endpoint,
                    body=payload,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json; charset=utf-8",
                        "Accept": "application/json",
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
                status = resp.status
                raw_body = resp.read(MAX_PROXY_RESPONSE_BYTES + 1)
            except (http.client.HTTPException, OSError, TimeoutError):
                raise FileAccessError(
                    "Command was dispatched to the local shell proxy, but the connection dropped or timed out "
                    "before receiving the result. Execution outcome is unknown; refusing to retry or fall back "
                    "to avoid duplicate side effects."
                ) from None
        finally:
            try:
                conn.close()
            except OSError:
                pass

        if len(raw_body) > MAX_PROXY_RESPONSE_BYTES:
            raise FileAccessError("Shell proxy response exceeded size limit")

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FileAccessError(f"Shell proxy returned non-JSON response (HTTP {status})") from None

        if not isinstance(data, dict):
            raise FileAccessError(f"Shell proxy returned malformed payload (HTTP {status})")

        if status == 200:
            if not all(key in data for key in REQUIRED_RESULT_KEYS):
                raise FileAccessError("Shell proxy response is missing required fields")
            return data

        err_msg = str(data.get("error") or "").strip()
        if status == 400:
            raise FileAccessError(err_msg or "Shell proxy rejected invalid arguments")
        if status in (401, 403):
            raise FileAccessError(f"Shell proxy denied execution (HTTP {status}): {err_msg or 'unauthorized or disabled'}")
        raise FileAccessError(f"Shell proxy execution failed (HTTP {status}): {err_msg or 'unknown error'}")

    def run_dict(self, args: dict, *, redact_stats: dict[str, int] | None = None) -> dict:
        if not self.cfg.allow_shell:
            raise FileAccessError("Shell execution is disabled; set allowShell=true in config.json to enable.")

        command, raw_cwd, timeout = validate_shell_args(args)
        if self.cfg.shell_proxy_enabled:
            return self._run_via_proxy(command, raw_cwd, timeout, redact_stats=redact_stats)

        return execute_local_command(
            self.cfg, command, raw_cwd, timeout, home=self.home, redact_stats=redact_stats
        )

    def run(self, args: dict) -> str:
        return json.dumps(self.run_dict(args), ensure_ascii=False)
