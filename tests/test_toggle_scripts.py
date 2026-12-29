#!/usr/bin/env python3
"""Isolated unit tests for scripts/enable-shell.sh and scripts/disable-shell.sh."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.config import load_config  # noqa: E402
from src.shell_proxy import ShellProxyServer, ensure_token_file  # noqa: E402


ENABLE_SCRIPT = str(REPO_ROOT / "scripts" / "enable-shell.sh")
DISABLE_SCRIPT = str(REPO_ROOT / "scripts" / "disable-shell.sh")


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestToggleScripts(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-toggle-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.docs = self.home / "Documents"
        self.docs.mkdir(parents=True)

        self.cfg_dir = self.tmp / "cfg"
        self.state_dir = self.tmp / "state"
        self.cfg_dir.mkdir(parents=True, mode=0o700)
        self.state_dir.mkdir(parents=True, mode=0o700)

        self.cfg_file = self.cfg_dir / "config.json"
        self.token_file = self.state_dir / "shell-proxy.token"
        self.audit_log = self.state_dir / "audit.log"
        self.token = ensure_token_file(self.token_file)
        self.dead_port = _unused_loopback_port()

    def _write_cfg(
        self,
        *,
        allow_shell: bool = False,
        proxy_enabled: bool = False,
        proxy_url: str | None = None,
        mode: int = 0o600,
    ) -> None:
        payload = {
            "allowedDirs": ["~/Documents", "~/Projects/demo"],
            "excludePaths": ["~/Documents/private"],
            "allowHiddenPaths": ["~/Documents/.meta"],
            "allowShell": allow_shell,
            "shellProxy": {
                "enabled": proxy_enabled,
                "url": proxy_url or f"http://127.0.0.1:{self.dead_port}",
                "tokenFile": str(self.token_file),
                "fallbackLocal": True,
            },
            "maxOutputChars": 32000,
            "auditLog": str(self.audit_log),
        }
        self.cfg_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.chmod(self.cfg_file, mode)

    def _env(self, *, cfg_path: Path | None = None, port: int | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env.pop("GEMINI_DEVSPACE_PORT", None)
        env.update(
            {
                "HOME": str(self.home),
                "GEMINI_DEVSPACE_CONFIG_DIR": str(self.cfg_dir),
                "GEMINI_DEVSPACE_CONFIG": str(cfg_path or self.cfg_file),
                "GEMINI_DEVSPACE_STATE_DIR": str(self.state_dir),
                "GEMINI_DEVSPACE_LAUNCH_AGENTS_DIR": str(self.tmp / "LaunchAgents"),
                "GEMINI_DEVSPACE_LOGS_DIR": str(self.tmp / "Logs"),
                "GEMINI_DEVSPACE_LABEL": "io.gemini-devspace.test-isolated",
            }
        )
        if port is not None:
            env["GEMINI_DEVSPACE_PORT"] = str(port)
        return env

    def _start_proxy(self) -> tuple[ShellProxyServer, int]:
        server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=self.cfg_file,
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
        return server, port

    def test_enable_decline_and_eof_leave_config_unchanged(self) -> None:
        self._write_cfg(allow_shell=False, proxy_enabled=False)

        for user_input in ("n\n", "\n", ""):
            proc = subprocess.run(
                [ENABLE_SCRIPT],
                input=user_input,
                env=self._env(),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected abort for input={user_input!r}")
            self.assertIn("WARNING", proc.stdout)
            self.assertIn("SECURITY.md", proc.stdout)
            cfg = load_config(self.cfg_file)
            self.assertFalse(cfg.allow_shell)
            self.assertFalse(cfg.shell_proxy_enabled)

    def test_enable_yes_and_interactive_confirm_preserve_fields_and_0600(self) -> None:
        # Start with loose 0644 permissions to confirm atomic rewrite tightens to 0600.
        self._write_cfg(allow_shell=False, proxy_enabled=False, mode=0o644)

        proc = subprocess.run(
            [ENABLE_SCRIPT, "--yes"],
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("Remove and re-add", proc.stdout)
        # Proxy is not running on dead_port -> emits clear warning on stderr.
        self.assertIn("not reachable", proc.stderr)

        st = os.lstat(self.cfg_file)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

        data = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertTrue(data["allowShell"])
        self.assertTrue(data["shellProxy"]["enabled"])
        self.assertEqual(data["allowedDirs"], ["~/Documents", "~/Projects/demo"])
        self.assertEqual(data["excludePaths"], ["~/Documents/private"])
        self.assertEqual(data["allowHiddenPaths"], ["~/Documents/.meta"])
        self.assertTrue(data["shellProxy"]["fallbackLocal"])
        self.assertEqual(data["maxOutputChars"], 32000)
        self.assertEqual(data["auditLog"], str(self.audit_log))
        # No stray temp files left behind
        self.assertEqual(sorted(p.name for p in self.cfg_dir.iterdir()), ["config.json"])

        # Interactive "y" also works
        self._write_cfg(allow_shell=False, proxy_enabled=False)
        proc2 = subprocess.run(
            [ENABLE_SCRIPT],
            input="y\n",
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
        cfg = load_config(self.cfg_file)
        self.assertTrue(cfg.allow_shell)
        self.assertTrue(cfg.shell_proxy_enabled)

    def test_enable_and_disable_with_live_isolated_proxy(self) -> None:
        self._write_cfg(allow_shell=False, proxy_enabled=False)
        server, port = self._start_proxy()
        proxy_url = f"http://127.0.0.1:{port}"
        self._write_cfg(allow_shell=False, proxy_enabled=False, proxy_url=proxy_url)

        # Enable with -y -> checks proxy health and reports healthy
        en = subprocess.run(
            [ENABLE_SCRIPT, "-y"],
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(en.returncode, 0, msg=en.stderr)
        self.assertIn("Proxy status: healthy", en.stdout)
        self.assertIn('"allowShell": true', en.stdout)

        # Live proxy now executes run_shell immediately
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(
                "POST",
                "/v1/run_shell",
                body=json.dumps({"command": "echo toggled-on"}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(body["stdout"].strip(), "toggled-on")

        # Disable -> immediate effect on live proxy without restarting
        dis = subprocess.run(
            [DISABLE_SCRIPT],
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(dis.returncode, 0, msg=dis.stderr)
        self.assertEqual(stat.S_IMODE(os.lstat(self.cfg_file).st_mode), 0o600)
        data = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertFalse(data["allowShell"])
        self.assertFalse(data["shellProxy"]["enabled"])
        self.assertEqual(data["allowedDirs"], ["~/Documents", "~/Projects/demo"])
        self.assertEqual(data["shellProxy"]["url"], proxy_url)

        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn2.request(
                "POST",
                "/v1/run_shell",
                body=json.dumps({"command": "echo should-fail"}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                },
            )
            resp2 = conn2.getresponse()
            body2 = json.loads(resp2.read().decode("utf-8"))
        finally:
            conn2.close()
        self.assertEqual(resp2.status, 403)
        self.assertEqual(body2["code"], "shell_disabled")

        # Optional --stop-proxy on macOS:
        # 1) While the unmanaged in-process server is still listening on proxy_url,
        #    disable-shell.sh still disables config.json, and proxy.sh stop must honestly
        #    report failure (non-zero) because the port is still listening.
        if platform.system() == "Darwin":
            self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=proxy_url)
            dis_still_up = subprocess.run(
                [DISABLE_SCRIPT, "--stop-proxy"],
                env=self._env(),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(dis_still_up.returncode, 0)
            self.assertIn("still listening", dis_still_up.stderr.lower())
            cfg = load_config(self.cfg_file)
            self.assertFalse(cfg.allow_shell)
            self.assertFalse(cfg.shell_proxy_enabled)

            # 2) Once the proxy port is actually closed, --stop-proxy succeeds and reports Stopped.
            self._write_cfg(allow_shell=True, proxy_enabled=True, proxy_url=f"http://127.0.0.1:{self.dead_port}")
            dis_stop = subprocess.run(
                [DISABLE_SCRIPT, "--stop-proxy"],
                env=self._env(),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(dis_stop.returncode, 0, msg=dis_stop.stderr)
            self.assertIn("Stopped: io.gemini-devspace.test-isolated", dis_stop.stdout)
            cfg2 = load_config(self.cfg_file)
            self.assertFalse(cfg2.allow_shell)
            self.assertFalse(cfg2.shell_proxy_enabled)

    def test_symlink_and_missing_config_rejected(self) -> None:
        target = self.tmp / "real-config.json"
        original_content = json.dumps({"allowShell": False, "shellProxy": {"enabled": False}})
        target.write_text(original_content, encoding="utf-8")
        link_cfg = self.cfg_dir / "symlink-config.json"
        link_cfg.symlink_to(target)

        for cmd in ([ENABLE_SCRIPT, "-y"], [DISABLE_SCRIPT]):
            proc = subprocess.run(
                cmd,
                env=self._env(cfg_path=link_cfg),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected symlink rejection for {cmd}")
            self.assertIn("symlink", proc.stderr.lower())
            self.assertEqual(target.read_text(encoding="utf-8"), original_content)

        missing = self.cfg_dir / "missing.json"
        for cmd in ([ENABLE_SCRIPT, "-y"], [DISABLE_SCRIPT]):
            proc = subprocess.run(
                cmd,
                env=self._env(cfg_path=missing),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected missing-file error for {cmd}")

    def test_enable_validates_before_writing_config(self) -> None:
        # 1. Invalid proxy URLs (including non-loopback and IPv6 [::1]) must fail BEFORE writing config
        for bad_url in ("http://evil.example:18796", "http://[::1]:18796"):
            self._write_cfg(allow_shell=False, proxy_enabled=False, proxy_url=bad_url)
            before = self.cfg_file.read_text(encoding="utf-8")
            proc = subprocess.run(
                [ENABLE_SCRIPT, "-y"],
                env=self._env(),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected failure for url={bad_url}")
            self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), before)
            raw = json.loads(self.cfg_file.read_text(encoding="utf-8"))
            self.assertFalse(raw["allowShell"])
            self.assertFalse(raw["shellProxy"]["enabled"])

        # 2. Invalid GEMINI_DEVSPACE_PORT override must fail BEFORE writing config
        self._write_cfg(allow_shell=False, proxy_enabled=False)
        before_port = self.cfg_file.read_text(encoding="utf-8")
        proc_port = subprocess.run(
            [ENABLE_SCRIPT, "-y"],
            env=self._env(port=99999),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc_port.returncode, 0)
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), before_port)

        # 3. Invalid config field (maxOutputChars out of range) must fail BEFORE writing config
        bad_cfg_payload = json.loads(before_port)
        bad_cfg_payload["maxOutputChars"] = 100
        self.cfg_file.write_text(json.dumps(bad_cfg_payload, indent=2) + "\n", encoding="utf-8")
        before_bad_cfg = self.cfg_file.read_text(encoding="utf-8")
        proc_bad_cfg = subprocess.run(
            [ENABLE_SCRIPT, "-y"],
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc_bad_cfg.returncode, 0)
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), before_bad_cfg)

        # 4. Insecure 0644 token permissions must fail BEFORE writing config
        self._write_cfg(allow_shell=False, proxy_enabled=False)
        before_tok = self.cfg_file.read_text(encoding="utf-8")
        os.chmod(self.token_file, 0o644)
        try:
            proc_tok = subprocess.run(
                [ENABLE_SCRIPT, "-y"],
                env=self._env(),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
        finally:
            os.chmod(self.token_file, 0o600)
        self.assertNotEqual(proc_tok.returncode, 0)
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), before_tok)

        # 5. Live proxy rejecting /health (403 mismatched token) must fail BEFORE writing config
        other_token_file = self.state_dir / "other.token"
        ensure_token_file(other_token_file)
        server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=self.cfg_file,
            token_file=other_token_file,
            home=self.home,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup_other() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.addCleanup(_cleanup_other)

        self._write_cfg(allow_shell=False, proxy_enabled=False, proxy_url=f"http://127.0.0.1:{port}")
        before_mismatch = self.cfg_file.read_text(encoding="utf-8")
        proc_mismatch = subprocess.run(
            [ENABLE_SCRIPT, "-y"],
            env=self._env(),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc_mismatch.returncode, 0)
        self.assertEqual(self.cfg_file.read_text(encoding="utf-8"), before_mismatch)

    def test_help_and_unknown_flags(self) -> None:
        for script in (ENABLE_SCRIPT, DISABLE_SCRIPT):
            h = subprocess.run([script, "--help"], text=True, capture_output=True, timeout=10, check=False)
            self.assertEqual(h.returncode, 0)
            bad = subprocess.run([script, "--unknown-flag"], text=True, capture_output=True, timeout=10, check=False)
            self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
