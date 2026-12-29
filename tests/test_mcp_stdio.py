#!/usr/bin/env python3
"""Tests for MCP stdio JSON-RPC 2.0 handshake, tool listing, E2E execution, and install/uninstall scripts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.config import APP_NAME, load_config  # noqa: E402
from src.server import DevSpaceKernel, StdioMCPAdapter  # noqa: E402


class TestMCPStdio(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-mcp-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.docs = self.home / "Documents"
        self.docs.mkdir(parents=True)
        (self.docs / "sample.txt").write_text("hello mcp\n", encoding="utf-8")

        self.cfg_path = self.tmp / "config.json"
        self.audit_log = self.tmp / "state" / "audit.log"

    def _write_cfg(self, *, allow_shell: bool = False) -> None:
        self.cfg_path.write_text(
            json.dumps(
                {
                    "allowedDirs": [str(self.docs)],
                    "allowShell": allow_shell,
                    "shellProxy": {"enabled": False},
                    "auditLog": str(self.audit_log),
                }
            ),
            encoding="utf-8",
        )

    def test_handshake_and_dynamic_tool_list(self) -> None:
        self._write_cfg(allow_shell=False)
        kernel = DevSpaceKernel(load_config(self.cfg_path), home=self.home)
        adapter = StdioMCPAdapter(kernel)

        # Notification produces no response
        self.assertIsNone(adapter.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        init = adapter.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "test-client", "version": "1.0"}},
            }
        )
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], APP_NAME)
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")

        ping = adapter.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping is not None
        self.assertEqual(ping["result"], {})

        # Read-only default: 3 file tools, no run_shell
        listed = adapter.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert listed is not None
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["list_dir", "read_file", "search_files"])

        # Calling run_shell while disabled returns isError=True
        denied = adapter.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "run_shell", "arguments": {"command": "echo hi"}},
            }
        )
        assert denied is not None
        self.assertTrue(denied["result"]["isError"])

        # Hot-enable allowShell -> tools/list now includes run_shell and call succeeds
        self._write_cfg(allow_shell=True)
        listed2 = adapter.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        assert listed2 is not None
        names2 = [t["name"] for t in listed2["result"]["tools"]]
        self.assertEqual(names2, ["list_dir", "read_file", "search_files", "run_shell"])

        call_ok = adapter.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "run_shell", "arguments": {"command": "echo ok"}},
            }
        )
        assert call_ok is not None
        self.assertNotIn("isError", call_ok["result"])
        payload = json.loads(call_ok["result"]["content"][0]["text"])
        self.assertEqual(payload["stdout"].strip(), "ok")

    def test_bin_mcp_stdio_subprocess_e2e(self) -> None:
        self._write_cfg(allow_shell=False)
        requests = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": str(self.docs / "sample.txt")}},
                    }
                ),
            ]
        ) + "\n"

        proc = subprocess.run(
            [str(REPO_ROOT / "bin" / "mcp-stdio"), "--config", str(self.cfg_path)],
            input=requests,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], APP_NAME)
        self.assertEqual([t["name"] for t in responses[1]["result"]["tools"]], ["list_dir", "read_file", "search_files"])
        read_res = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(read_res["text"], "hello mcp")

        # Audit log created with 0600 permissions
        self.assertEqual(stat.S_IMODE(os.lstat(self.audit_log).st_mode), 0o600)

    def test_install_and_uninstall_scripts_isolated(self) -> None:
        fake_cfg_dir = self.tmp / "cfg"
        fake_state_dir = self.tmp / "state_dir"
        fake_la_dir = self.tmp / "LaunchAgents"
        fake_logs_dir = self.tmp / "Logs"
        env = dict(os.environ)
        env.update(
            {
                "HOME": str(self.home),
                "GEMINI_DEVSPACE_CONFIG_DIR": str(fake_cfg_dir),
                "GEMINI_DEVSPACE_CONFIG": str(fake_cfg_dir / "config.json"),
                "GEMINI_DEVSPACE_STATE_DIR": str(fake_state_dir),
                "GEMINI_DEVSPACE_LAUNCH_AGENTS_DIR": str(fake_la_dir),
                "GEMINI_DEVSPACE_LOGS_DIR": str(fake_logs_dir),
                "GEMINI_DEVSPACE_LABEL": "io.gemini-devspace.test-isolated",
            }
        )

        inst = subprocess.run(
            [str(REPO_ROOT / "scripts" / "install.sh"), "--no-launchagent"],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(inst.returncode, 0, msg=inst.stderr)
        self.assertIn(str(REPO_ROOT / "bin" / "mcp-stdio"), inst.stdout)
        cfg_file = fake_cfg_dir / "config.json"
        token_file = fake_state_dir / "shell-proxy.token"
        self.assertTrue(cfg_file.is_file())
        self.assertTrue(token_file.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(cfg_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(token_file).st_mode), 0o600)

        uninst = subprocess.run(
            [str(REPO_ROOT / "scripts" / "uninstall.sh"), "--purge"],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(uninst.returncode, 0, msg=uninst.stderr)
        self.assertFalse(token_file.exists())
        self.assertFalse(fake_cfg_dir.exists())
        self.assertFalse(fake_state_dir.exists())


if __name__ == "__main__":
    unittest.main()
