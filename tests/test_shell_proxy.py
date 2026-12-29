#!/usr/bin/env python3
"""Tests for run_shell, timeout process-group cleanup, middle truncation, and loopback shell proxy."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.config import load_config  # noqa: E402
from src.file_tools import FileAccessError  # noqa: E402
from src import shell_cmd  # noqa: E402
from src.shell_cmd import ShellCommandRunner, execute_local_command  # noqa: E402
from src.shell_proxy import (  # noqa: E402
    ShellProxyServer,
    TokenError,
    ensure_token_file,
    main as proxy_main,
)
from unittest import mock  # noqa: E402


SECRET = "sk-ant-1234567890abcdef123456"


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestShellAndProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-proxy-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.work = self.home / "workspace"
        self.work.mkdir(parents=True)

        self.cfg_path = self.tmp / "config.json"
        self.audit_log = self.tmp / "state" / "audit.log"
        self.token_file = self.tmp / "state" / "shell-proxy.token"
        self.token = ensure_token_file(self.token_file)

    def _write_cfg(
        self,
        *,
        allowed_dirs: list[str] | None = None,
        allow_shell: bool = True,
        proxy_enabled: bool = True,
        proxy_url: str = "http://127.0.0.1:18796",
        token_file: Path | None = None,
        fallback_local: bool = False,
        max_output_chars: int = 40000,
    ) -> None:
        self.cfg_path.write_text(
            json.dumps(
                {
                    "allowedDirs": ["~/workspace"] if allowed_dirs is None else allowed_dirs,
                    "allowShell": allow_shell,
                    "shellProxy": {
                        "enabled": proxy_enabled,
                        "url": proxy_url,
                        "tokenFile": str(token_file or self.token_file),
                        "fallbackLocal": fallback_local,
                    },
                    "maxOutputChars": max_output_chars,
                    "auditLog": str(self.audit_log),
                }
            ),
            encoding="utf-8",
        )

    def _start_proxy(self) -> tuple[ShellProxyServer, str]:
        server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=self.cfg_path,
            token_file=self.token_file,
            home=self.home,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.addCleanup(_cleanup)
        return server, f"http://127.0.0.1:{port}"

    def _raw_request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_default_cwd_uses_first_allowed_dir_or_home(self) -> None:
        self._write_cfg(allowed_dirs=["~/workspace"], proxy_enabled=False)
        cfg = load_config(self.cfg_path)
        res = execute_local_command(cfg, "pwd", None, 10, home=self.home)
        self.assertEqual(res["cwd"], str(self.work))
        self.assertEqual(res["exit_code"], 0)

        # Without allowedDirs, falls back to ~ (no hardcoded ~/Projects)
        self._write_cfg(allowed_dirs=[], proxy_enabled=False)
        cfg2 = load_config(self.cfg_path)
        res2 = execute_local_command(cfg2, "pwd", None, 10, home=self.home)
        self.assertEqual(res2["cwd"], str(self.home))

    def test_timeout_kills_process_group_and_middle_truncation_works(self) -> None:
        self._write_cfg(proxy_enabled=False, max_output_chars=2400)
        cfg = load_config(self.cfg_path)

        pid_file = self.tmp / "child.pid"
        cmd = f"sleep 30 & echo $! > {pid_file}; sleep 30"
        res = execute_local_command(cfg, cmd, None, 1, home=self.home)
        self.assertTrue(res["timed_out"])
        self.assertIsNone(res["exit_code"])

        time.sleep(0.2)
        if pid_file.exists():
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

        # Middle truncation keeps head and tail
        big = execute_local_command(
            cfg,
            "python3 -c 'print(\"HEAD_MARK\" + \"x\" * 5000 + \"TAIL_MARK\")'",
            None,
            10,
            home=self.home,
        )
        self.assertTrue(big["truncated"])
        self.assertIn("HEAD_MARK", big["stdout"])
        self.assertIn("TAIL_MARK", big["stdout"])
        self.assertIn("omitted", big["stdout"])

    def test_server_refuses_non_loopback_bind(self) -> None:
        self._write_cfg()
        with self.assertRaises(ValueError):
            ShellProxyServer(("0.0.0.0", 0), config_path=self.cfg_path, token_file=self.token_file)
        rc = proxy_main(["--bind", "0.0.0.0", "--config", str(self.cfg_path)])
        self.assertEqual(rc, 2)

    def test_auth_origin_host_and_token_symlink_checks(self) -> None:
        self._write_cfg()
        st = os.lstat(self.token_file)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

        server, _ = self._start_proxy()
        port = server.server_address[1]
        payload = json.dumps({"command": "echo hi"}).encode("utf-8")

        # Missing auth -> 401
        status, data = self._raw_request(
            port, "POST", "/v1/run_shell", body=payload, headers={"Content-Type": "application/json"}
        )
        self.assertEqual(status, 401)
        self.assertEqual(data["code"], "unauthorized")

        # Wrong token -> 403
        status, data = self._raw_request(
            port,
            "POST",
            "/v1/run_shell",
            body=payload,
            headers={"Authorization": "Bearer wrong-token-00000000000", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["code"], "forbidden")

        # Browser Origin header rejected -> 403
        status, data = self._raw_request(
            port,
            "POST",
            "/v1/run_shell",
            body=payload,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Origin": "https://evil.example",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["code"], "origin_forbidden")

        # Non-loopback Host header rejected -> 403
        status, data = self._raw_request(
            port,
            "POST",
            "/v1/run_shell",
            body=payload,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Host": "evil.example:18796",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["code"], "host_forbidden")

        # Loose token permissions (0644) -> 503 fail-closed
        os.chmod(self.token_file, 0o644)
        status, data = self._raw_request(
            port, "GET", "/health", headers={"Authorization": f"Bearer {self.token}"}
        )
        self.assertEqual(status, 503)
        self.assertEqual(data["code"], "token_unavailable")
        os.chmod(self.token_file, 0o600)

        # Symlink token file -> rejected
        real_tok = self.tmp / "real.token"
        real_tok.write_text(self.token + "\n", encoding="utf-8")
        os.chmod(real_tok, 0o600)
        link_tok = self.tmp / "link.token"
        link_tok.symlink_to(real_tok)
        self._write_cfg(proxy_url=f"http://127.0.0.1:{port}", token_file=link_tok)
        with self.assertRaises(FileAccessError):
            ShellCommandRunner(load_config(self.cfg_path), home=self.home).run({"command": "echo hi"})

    def test_hot_reload_config_and_audit_summary(self) -> None:
        self._write_cfg(allow_shell=True, proxy_enabled=True)
        server, url = self._start_proxy()
        self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=url)

        # Succeeds while enabled; redacts secret in both output and audit summary
        cfg = load_config(self.cfg_path)
        raw_out = ShellCommandRunner(cfg, home=self.home).run({"command": f"echo {SECRET}"})
        parsed = json.loads(raw_out)
        self.assertEqual(parsed["exit_code"], 0)
        self.assertNotIn(SECRET, parsed["stdout"])
        self.assertIn("[REDACTED]", parsed["stdout"])

        # Check 0600 audit log entry from proxy
        entries = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(entries), 1)
        last = entries[-1]
        self.assertEqual(last["transport"], "shell-proxy")
        self.assertEqual(last["tool"], "run_shell")
        self.assertEqual(last["exit_code"], 0)
        self.assertEqual(last["cwd"], str(self.work))
        self.assertNotIn(SECRET, last["command_summary"])
        self.assertIn("[REDACTED]", last["command_summary"])

        # Flip allowShell=false on disk -> proxy denies immediately without restart
        self._write_cfg(allow_shell=False, proxy_enabled=True, proxy_url=url)
        status, data = self._raw_request(
            server.server_address[1],
            "POST",
            "/v1/run_shell",
            body=json.dumps({"command": "echo nope"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["code"], "shell_disabled")

        # Flip shellProxy.enabled=false -> proxy denies immediately
        self._write_cfg(allow_shell=True, proxy_enabled=False, proxy_url=url)
        status, data = self._raw_request(
            server.server_address[1],
            "POST",
            "/v1/run_shell",
            body=json.dumps({"command": "echo nope"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["code"], "proxy_disabled")

    def test_unreachable_proxy_fails_unless_fallback_local_true(self) -> None:
        dead_port = _unused_loopback_port()
        self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=f"http://127.0.0.1:{dead_port}", fallback_local=False)
        with self.assertRaises(FileAccessError):
            ShellCommandRunner(load_config(self.cfg_path), home=self.home).run({"command": "echo hi"})

        self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=f"http://127.0.0.1:{dead_port}", fallback_local=True)
        out = json.loads(ShellCommandRunner(load_config(self.cfg_path), home=self.home).run({"command": "echo hi"}))
        self.assertEqual(out["stdout"].strip(), "hi")
        self.assertIn("fell back", out["note"])

    def test_client_rejects_broad_token_perms_and_startup_refuses_reuse(self) -> None:
        self._write_cfg()
        server, url = self._start_proxy()
        self._write_cfg(proxy_url=url)

        # Client (src/shell_cmd.py) must refuse to read a token file with 0644 permissions
        os.chmod(self.token_file, 0o644)
        with self.assertRaises(FileAccessError) as ctx:
            ShellCommandRunner(load_config(self.cfg_path), home=self.home).run({"command": "echo hi"})
        self.assertIn("permissions", str(ctx.exception).lower())

        # Startup ensure_token_file(rotate=False) must REFUSE to reuse an overly broad token file
        old_token = self.token
        with self.assertRaises(TokenError):
            ensure_token_file(self.token_file, rotate=False)
        # Mode must NOT have been silently chmod'd to 0600
        self.assertEqual(stat.S_IMODE(os.lstat(self.token_file).st_mode), 0o644)
        # CLI --ensure-token must also exit non-zero (code 2)
        rc = proxy_main(["--config", str(self.cfg_path), "--token-file", str(self.token_file), "--ensure-token"])
        self.assertEqual(rc, 2)

        # Explicit --rotate-token atomically replaces it with a new 0600 token
        new_token = ensure_token_file(self.token_file, rotate=True)
        self.assertNotEqual(new_token, old_token)
        self.assertEqual(stat.S_IMODE(os.lstat(self.token_file).st_mode), 0o600)

    def test_timeout_kills_sigterm_ignoring_pgid_child_and_reports_unreclaimed(self) -> None:
        self._write_cfg(proxy_enabled=False)
        cfg = load_config(self.cfg_path)

        # Main shell exits immediately on SIGTERM, while background child ignores SIGTERM.
        pid_file = self.tmp / "stubborn.pid"
        cmd = f"(trap '' TERM; sleep 30) & echo $! > {pid_file}; sleep 30"
        res = execute_local_command(cfg, cmd, None, 1, home=self.home)
        self.assertTrue(res["timed_out"])
        self.assertTrue(res["process_group_terminated"])
        self.assertIn("entire process group terminated", res["note"])

        self.assertTrue(pid_file.exists())
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pid, 0)

        # Simulate an unkillable pgid remnant -> honestly report process_group_terminated=False
        with mock.patch.object(shell_cmd, "_pgid_alive", return_value=True):
            res_remnant = execute_local_command(cfg, "sleep 10", None, 1, home=self.home)
        self.assertTrue(res_remnant["timed_out"])
        self.assertFalse(res_remnant["process_group_terminated"])
        self.assertIn("could not be confirmed terminated", res_remnant["note"])

    def test_redact_runs_before_middle_truncation(self) -> None:
        self._write_cfg(allow_shell=True, proxy_enabled=True, max_output_chars=2000)
        server, url = self._start_proxy()
        self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=url, max_output_chars=2000)

        # Place a multi-line private key and an API key right across the middle truncation cut point.
        py_script = (
            "print('A' * 400 + '\\n-----BEGIN PRIVATE KEY-----\\n' "
            "+ 'SUPER_SECRET_MIDDLE_LINE\\n' * 80 "
            "+ '-----END PRIVATE KEY-----\\n' "
            "+ 'B' * 200 + 'sk-ant-1234567890abcdef123456' + 'C' * 600)"
        )
        cmd = f"python3 -c \"{py_script}\""

        # Direct local execution
        cfg_local = load_config(self.cfg_path)
        stats: dict[str, int] = {"hits": 0}
        local_res = execute_local_command(cfg_local, cmd, None, 10, home=self.home, redact_stats=stats)
        self.assertNotIn("SUPER_SECRET_MIDDLE_LINE", local_res["stdout"])
        self.assertNotIn("1234567890abcdef123456", local_res["stdout"])
        self.assertIn("[REDACTED_PRIVATE_KEY]", local_res["stdout"])
        self.assertGreaterEqual(stats["hits"], 2)

        # Via loopback proxy
        proxy_out = json.loads(ShellCommandRunner(cfg_local, home=self.home).run({"command": cmd}))
        self.assertNotIn("SUPER_SECRET_MIDDLE_LINE", proxy_out["stdout"])
        self.assertNotIn("1234567890abcdef123456", proxy_out["stdout"])
        self.assertIn("[REDACTED_PRIVATE_KEY]", proxy_out["stdout"])

    def test_pre_spawn_config_recheck_blocks_disabled_mid_request(self) -> None:
        self._write_cfg(allow_shell=True, proxy_enabled=True)
        server, url = self._start_proxy()
        port = server.server_address[1]
        self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=url)

        marker = self.tmp / "should_not_exist.txt"
        body = json.dumps({"command": f"touch {marker}"}).encode("utf-8")
        split_at = len(body) // 2

        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            headers = (
                f"POST /v1/run_shell HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {self.token}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(headers + body[:split_at])
            # Give handler time to pass initial config check and wait on remaining body bytes
            time.sleep(0.15)
            self._write_cfg(allow_shell=False, proxy_enabled=True, proxy_url=url)
            sock.sendall(body[split_at:])
            raw_resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw_resp += chunk

        header_part, _, body_part = raw_resp.partition(b"\r\n\r\n")
        self.assertIn(b"403", header_part)
        self.assertEqual(json.loads(body_part.decode("utf-8"))["code"], "shell_disabled")
        self.assertFalse(marker.exists())

    def test_strict_host_header_and_socket_timeout(self) -> None:
        self._write_cfg(allow_shell=True, proxy_enabled=True)
        server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=self.cfg_path,
            token_file=self.token_file,
            home=self.home,
            request_timeout=0.35,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.addCleanup(_cleanup)

        def _send_raw_http(raw: bytes) -> tuple[bytes, dict]:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(raw)
                data = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            hdr, _, bdy = data.partition(b"\r\n\r\n")
            return hdr, json.loads(bdy.decode("utf-8"))

        # 1. Missing Host header -> 403 host_forbidden
        hdr, data = _send_raw_http(
            f"GET /health HTTP/1.1\r\nAuthorization: Bearer {self.token}\r\nConnection: close\r\n\r\n".encode("ascii")
        )
        self.assertIn(b"403", hdr)
        self.assertEqual(data["code"], "host_forbidden")

        # 2. Duplicate Host headers -> 403 host_forbidden
        hdr, data = _send_raw_http(
            (
                f"GET /health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Host: localhost:{port}\r\n"
                f"Authorization: Bearer {self.token}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
        )
        self.assertIn(b"403", hdr)
        self.assertEqual(data["code"], "host_forbidden")

        # 3. Malformed Host headers -> 403 host_forbidden
        for bad_host in (
            "",
            "127.0.0.1:abc",
            "127.0.0.1:99999",
            "127.0.0.1:0",
            "127.0.0.1:",
            f"localhost:{port}/extra",
            f"user@127.0.0.1:{port}",
            "127.0.0.1:080",
            f"[::1]:{port}",
            "[::1]",
        ):
            hdr, data = _send_raw_http(
                (
                    f"GET /health HTTP/1.1\r\n"
                    f"Host: {bad_host}\r\n"
                    f"Authorization: Bearer {self.token}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            self.assertIn(b"403", hdr, msg=f"expected 403 for Host={bad_host!r}")
            self.assertEqual(data["code"], "host_forbidden", msg=f"Host={bad_host!r}")

        # 4. Valid localhost Host -> 200 OK
        hdr, data = _send_raw_http(
            (
                f"GET /health HTTP/1.1\r\n"
                f"Host: localhost:{port}\r\n"
                f"Authorization: Bearer {self.token}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
        )
        self.assertIn(b"200", hdr)
        self.assertTrue(data["ok"])

        # 5. Slow body write times out promptly with 408 request_timeout
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as slow_sock:
            slow_sock.sendall(
                (
                    f"POST /v1/run_shell HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {self.token}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 100\r\n"
                    f"Connection: close\r\n\r\n"
                    f'{{"command": "echo '
                ).encode("ascii")
            )
            resp_bytes = b""
            while True:
                chunk = slow_sock.recv(4096)
                if not chunk:
                    break
                resp_bytes += chunk
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.5)
        hdr, _, bdy = resp_bytes.partition(b"\r\n\r\n")
        self.assertIn(b"408", hdr)
        self.assertEqual(json.loads(bdy.decode("utf-8"))["code"], "request_timeout")


if __name__ == "__main__":
    unittest.main()
