#!/usr/bin/env python3
"""Isolated unit tests for scripts/_common.sh, proxy.sh, install.sh, uninstall.sh, and bin/mcp-stdio."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import plistlib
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

from src.shell_proxy import ShellProxyServer, ensure_token_file  # noqa: E402


COMMON_SH = str(REPO_ROOT / "scripts" / "_common.sh")
INSTALL_SH = str(REPO_ROOT / "scripts" / "install.sh")
UNINSTALL_SH = str(REPO_ROOT / "scripts" / "uninstall.sh")
PROXY_SH = str(REPO_ROOT / "scripts" / "proxy.sh")
MCP_STDIO = str(REPO_ROOT / "bin" / "mcp-stdio")


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o755)


class TestScriptsSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-scripts-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.docs = self.home / "Documents"
        self.docs.mkdir(parents=True)
        self.cfg_dir = self.tmp / "cfg"
        self.state_dir = self.tmp / "state"
        self.la_dir = self.tmp / "LaunchAgents"
        self.logs_dir = self.tmp / "Logs"
        self.cfg_dir.mkdir(parents=True, mode=0o700)
        self.state_dir.mkdir(parents=True, mode=0o700)
        self.cfg_file = self.cfg_dir / "config.json"
        self.token_file = self.state_dir / "shell-proxy.token"
        self.token = ensure_token_file(self.token_file)

    def _base_env(self, *, extra_path: Path | None = None, port: int | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env.pop("GEMINI_DEVSPACE_PORT", None)
        env.pop("GEMINI_DEVSPACE_PYTHON", None)
        env.update(
            {
                "HOME": str(self.home),
                "GEMINI_DEVSPACE_CONFIG_DIR": str(self.cfg_dir),
                "GEMINI_DEVSPACE_CONFIG": str(self.cfg_file),
                "GEMINI_DEVSPACE_STATE_DIR": str(self.state_dir),
                "GEMINI_DEVSPACE_LAUNCH_AGENTS_DIR": str(self.la_dir),
                "GEMINI_DEVSPACE_LOGS_DIR": str(self.logs_dir),
                "GEMINI_DEVSPACE_LABEL": "io.gemini-devspace.test-scripts",
            }
        )
        if port is not None:
            env["GEMINI_DEVSPACE_PORT"] = str(port)
        if extra_path is not None:
            env["PATH"] = f"{extra_path}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
        return env

    def test_common_health_check_uses_http_client_without_exposing_token_in_argv(self) -> None:
        mock_bin = self.tmp / "mock_bin"
        mock_bin.mkdir()
        curl_spy = self.tmp / "curl_called.log"
        _write_exec(
            mock_bin / "curl",
            f"#!/bin/sh\necho \"$@\" >> '{curl_spy}'\nexit 0\n",
        )
        py_argv_log = self.tmp / "py_argv.log"
        py_spy = mock_bin / "spy-python3"
        _write_exec(
            py_spy,
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{py_argv_log}'\nexec '{sys.executable}' \"$@\"\n",
        )

        bad_urls = [
            "http://evil.example:18796",
            "http://0.0.0.0:18796",
            "https://127.0.0.1:18796",
            "http://[::1]:18796",
            "http://user@127.0.0.1:18796",
            "http://127.0.0.1:18796?x=1",
            "http://127.0.0.1:99999",
        ]
        env = self._base_env(extra_path=mock_bin)
        env["GEMINI_DEVSPACE_PYTHON"] = str(py_spy)

        for bad_url in bad_urls:
            self.cfg_file.write_text(
                json.dumps({"shellProxy": {"enabled": True, "url": bad_url, "tokenFile": str(self.token_file)}}),
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", "-c", f'source "{COMMON_SH}"; PY="$(find_python3)"; health_check "$PY"'],
                env=env,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected health_check failure for {bad_url}")
            self.assertFalse(curl_spy.exists(), msg=f"curl MUST NOT be invoked for {bad_url}")

        # Broad token permissions (0644) must fail before connecting
        self.cfg_file.write_text(
            json.dumps(
                {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:18796", "tokenFile": str(self.token_file)}}
            ),
            encoding="utf-8",
        )
        os.chmod(self.token_file, 0o644)
        proc_perm = subprocess.run(
            ["bash", "-c", f'source "{COMMON_SH}"; PY="$(find_python3)"; health_check "$PY"'],
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(proc_perm.returncode, 0)
        self.assertFalse(curl_spy.exists(), msg="curl MUST NOT be invoked when token permissions are 0644")
        os.chmod(self.token_file, 0o600)

        # Valid live loopback proxy: succeeds via Python http.client, never calls curl, never puts token in argv
        server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=self.cfg_file,
            token_file=self.token_file,
            home=self.home,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup_srv() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.addCleanup(_cleanup_srv)

        self.cfg_file.write_text(
            json.dumps(
                {
                    "allowedDirs": [str(self.docs)],
                    "allowShell": False,
                    "shellProxy": {"enabled": False, "url": f"http://127.0.0.1:{port}", "tokenFile": str(self.token_file)},
                }
            ),
            encoding="utf-8",
        )
        if py_argv_log.exists():
            py_argv_log.unlink()
        proc_ok = subprocess.run(
            ["bash", "-c", f'source "{COMMON_SH}"; PY="$(find_python3)"; health_check "$PY"'],
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)
        payload = json.loads(proc_ok.stdout.strip())
        self.assertTrue(payload["ok"])
        self.assertFalse(curl_spy.exists(), "health_check must not invoke curl")
        self.assertTrue(py_argv_log.exists())
        self.assertNotIn(
            self.token,
            py_argv_log.read_text(encoding="utf-8"),
            "Bearer token must NEVER appear in subprocess command-line arguments",
        )

    def test_proxy_stop_verifies_launchctl_exit_code_and_port_closed(self) -> None:
        if platform.system() != "Darwin":
            self.skipTest("launchctl stop tests are macOS-only")

        dead_port = _unused_loopback_port()
        self.cfg_file.write_text(
            json.dumps({"shellProxy": {"enabled": True, "url": f"http://127.0.0.1:{dead_port}", "tokenFile": str(self.token_file)}}),
            encoding="utf-8",
        )

        # Case 1: launchctl bootout fails and service remains loaded -> non-zero, no false "Stopped"
        mock_fail = self.tmp / "mock_launchctl_fail"
        mock_fail.mkdir()
        _write_exec(
            mock_fail / "launchctl",
            "#!/bin/sh\n"
            "if [ \"$1\" = \"print\" ]; then echo 'state = running'; exit 0; fi\n"
            "if [ \"$1\" = \"bootout\" ]; then echo 'bootout refused' >&2; exit 1; fi\n"
            "exit 0\n",
        )
        res_fail = subprocess.run(
            [PROXY_SH, "stop"],
            env=self._base_env(extra_path=mock_fail),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertNotIn("Stopped:", res_fail.stdout)
        self.assertIn("failed to stop", res_fail.stderr.lower())

        # Case 2: launchctl bootout succeeds and unloads, but port is still listening -> non-zero
        mock_ok = self.tmp / "mock_launchctl_ok"
        mock_ok.mkdir()
        loaded_flag = self.tmp / "service_loaded"
        loaded_flag.write_text("1", encoding="utf-8")
        _write_exec(
            mock_ok / "launchctl",
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"print\" ]; then [ -f '{loaded_flag}' ] && exit 0 || exit 113; fi\n"
            f"if [ \"$1\" = \"bootout\" ]; then rm -f '{loaded_flag}'; exit 0; fi\n"
            f"exit 0\n",
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(64)
            busy_port = int(listener.getsockname()[1])
            self.cfg_file.write_text(
                json.dumps(
                    {"shellProxy": {"enabled": True, "url": f"http://127.0.0.1:{busy_port}", "tokenFile": str(self.token_file)}}
                ),
                encoding="utf-8",
            )
            res_busy = subprocess.run(
                [PROXY_SH, "stop"],
                env=self._base_env(extra_path=mock_ok),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_busy.returncode, 0)
            self.assertIn("still listening", res_busy.stderr.lower())

        # Case 3: launchctl bootout unloads cleanly and port is closed -> exit 0 + "Stopped:"
        loaded_flag.write_text("1", encoding="utf-8")
        self.cfg_file.write_text(
            json.dumps(
                {"shellProxy": {"enabled": True, "url": f"http://127.0.0.1:{dead_port}", "tokenFile": str(self.token_file)}}
            ),
            encoding="utf-8",
        )
        res_ok = subprocess.run(
            [PROXY_SH, "stop"],
            env=self._base_env(extra_path=mock_ok),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
        self.assertIn("Stopped: io.gemini-devspace.test-scripts", res_ok.stdout)

        # Case 4: Invalid proxy URL in config.json MUST STILL run launchctl bootout first,
        # then exit non-zero without falsely claiming "Stopped:"
        loaded_flag.write_text("1", encoding="utf-8")
        self.cfg_file.write_text(
            json.dumps(
                {"shellProxy": {"enabled": True, "url": "http://evil.example:18796", "tokenFile": str(self.token_file)}}
            ),
            encoding="utf-8",
        )
        res_bad_url = subprocess.run(
            [PROXY_SH, "stop"],
            env=self._base_env(extra_path=mock_ok),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertFalse(loaded_flag.exists(), "launchctl bootout must run even when shellProxy.url is invalid")
        self.assertNotEqual(res_bad_url.returncode, 0)
        self.assertNotIn("Stopped:", res_bad_url.stdout)

        # Case 5: Port probe fails with non-ECONNREFUSED error (e.g. TimeoutError / EPERM) ->
        # must NOT be treated as "port closed"; must exit non-zero without printing "Stopped:"
        loaded_flag.write_text("1", encoding="utf-8")
        self.cfg_file.write_text(
            json.dumps(
                {"shellProxy": {"enabled": True, "url": f"http://127.0.0.1:{dead_port}", "tokenFile": str(self.token_file)}}
            ),
            encoding="utf-8",
        )
        py_probe_err = self.tmp / "py_probe_err"
        _write_exec(
            py_probe_err,
            f"#!{sys.executable}\n"
            "import socket, sys\n"
            "if len(sys.argv) >= 3 and sys.argv[1] == '-c' and 'socket.getaddrinfo' in sys.argv[2]:\n"
            "    def _boom(self, *a, **kw):\n"
            "        raise TimeoutError('simulated probe timeout')\n"
            "    socket.socket.connect = _boom\n"
            "    code = sys.argv[2]\n"
            "    sys.argv = ['-c', *sys.argv[3:]]\n"
            "    exec(compile(code, '<probe>', 'exec'), {'__name__': '__main__'})\n"
            "else:\n"
            "    import os\n"
            f"    os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n",
        )
        env_probe_err = self._base_env(extra_path=mock_ok)
        env_probe_err["GEMINI_DEVSPACE_PYTHON"] = str(py_probe_err)
        res_probe_err = subprocess.run(
            [PROXY_SH, "stop"],
            env=env_probe_err,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertFalse(loaded_flag.exists())
        self.assertNotEqual(res_probe_err.returncode, 0)
        self.assertNotIn("Stopped:", res_probe_err.stdout)
        self.assertIn("failed to verify", res_probe_err.stderr.lower())

    def test_install_plistlib_xml_special_chars_and_recorded_python(self) -> None:
        special_root = self.tmp / "dir&with<special>chars"
        cfg_dir = special_root / "cfg&1"
        state_dir = special_root / "state&1"
        la_dir = special_root / "Launch&Agents"
        logs_dir = special_root / "Logs&1"
        mock_bin = self.tmp / "mock_install_bin"
        mock_bin.mkdir()

        # Wrapper Python to verify install.sh records it and bin/mcp-stdio actually invokes it
        py_invoked_log = self.tmp / "py_wrapper_used.log"
        py_wrapper = mock_bin / "custom-python3"
        _write_exec(
            py_wrapper,
            f"#!/bin/sh\necho \"invoked\" >> '{py_invoked_log}'\nexec '{sys.executable}' \"$@\"\n",
        )
        _write_exec(mock_bin / "launchctl", "#!/bin/sh\nexit 0\n")
        _write_exec(mock_bin / "lsof", "#!/bin/sh\nexit 1\n")

        # Start an isolated ShellProxyServer so install.sh's wait_healthy exercises real http.client /health
        state_dir.mkdir(parents=True, mode=0o700)
        inst_token_file = state_dir / "shell-proxy.token"
        ensure_token_file(inst_token_file)
        inst_server = ShellProxyServer(
            ("127.0.0.1", 0),
            config_path=cfg_dir / "config.json",
            token_file=inst_token_file,
            home=self.home,
        )
        port = inst_server.server_address[1]
        inst_thread = threading.Thread(target=inst_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        inst_thread.start()

        def _cleanup_inst_srv() -> None:
            inst_server.shutdown()
            inst_server.server_close()
            inst_thread.join(timeout=3.0)

        self.addCleanup(_cleanup_inst_srv)
        env = self._base_env(extra_path=mock_bin, port=port)
        env.update(
            {
                "GEMINI_DEVSPACE_CONFIG_DIR": str(cfg_dir),
                "GEMINI_DEVSPACE_CONFIG": str(cfg_dir / "config.json"),
                "GEMINI_DEVSPACE_STATE_DIR": str(state_dir),
                "GEMINI_DEVSPACE_LAUNCH_AGENTS_DIR": str(la_dir),
                "GEMINI_DEVSPACE_LOGS_DIR": str(logs_dir),
                "GEMINI_DEVSPACE_PYTHON": str(py_wrapper),
            }
        )

        inst = subprocess.run(
            [INSTALL_SH],
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(inst.returncode, 0, msg=inst.stderr)

        # Verify recorded python-path file (0600)
        py_path_file = cfg_dir / "python-path"
        self.assertTrue(py_path_file.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(py_path_file).st_mode), 0o600)
        self.assertEqual(py_path_file.read_text(encoding="utf-8").strip(), str(py_wrapper))

        # Verify LaunchAgent plist is valid XML with uncorrupted special chars
        if platform.system() == "Darwin":
            plist_file = la_dir / "io.gemini-devspace.test-scripts.plist"
            self.assertTrue(plist_file.is_file())
            parsed = plistlib.loads(plist_file.read_bytes())
            self.assertEqual(parsed["ProgramArguments"][0], str(py_wrapper))
            self.assertEqual(parsed["ProgramArguments"][-1], str(cfg_dir / "config.json"))
            self.assertEqual(parsed["StandardOutPath"], str(logs_dir / "io.gemini-devspace.test-scripts.plist".replace(".plist", ".log")))

        # Verify bin/mcp-stdio uses the recorded Python path even with minimal PATH (/usr/bin:/bin)
        if py_invoked_log.exists():
            py_invoked_log.unlink()
        minimal_env = {
            "HOME": str(self.home),
            "PATH": "/usr/bin:/bin",
            "GEMINI_DEVSPACE_CONFIG_DIR": str(cfg_dir),
        }
        ping_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        mcp = subprocess.run(
            [MCP_STDIO, "--config", str(cfg_dir / "config.json")],
            input=ping_req,
            env=minimal_env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(mcp.returncode, 0, msg=mcp.stderr)
        self.assertEqual(json.loads(mcp.stdout.strip())["result"], {})
        self.assertTrue(py_invoked_log.exists(), "bin/mcp-stdio must launch using the recorded Python interpreter")

    def test_uninstall_bootout_failure_and_strict_custom_config_checks(self) -> None:
        mock_bin = self.tmp / "mock_uninstall_bin"
        mock_bin.mkdir()
        loaded_flag = self.tmp / "uninstall_loaded"
        _write_exec(
            mock_bin / "launchctl",
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"print\" ]; then [ -f '{loaded_flag}' ] && exit 0 || exit 113; fi\n"
            f"if [ \"$1\" = \"bootout\" ]; then rm -f '{loaded_flag}'; exit 0; fi\n"
            f"exit 0\n",
        )

        # Case 0 (macOS): launchctl bootout failure must abort uninstall with non-zero exit
        if platform.system() == "Darwin":
            mock_fail = self.tmp / "mock_uninstall_fail"
            mock_fail.mkdir()
            _write_exec(
                mock_fail / "launchctl",
                "#!/bin/sh\n"
                "if [ \"$1\" = \"print\" ]; then exit 0; fi\n"
                "if [ \"$1\" = \"bootout\" ]; then echo 'bootout denied' >&2; exit 1; fi\n"
                "exit 0\n",
            )
            self.la_dir.mkdir(parents=True, exist_ok=True)
            plist_path = self.la_dir / "io.gemini-devspace.test-scripts.plist"
            plist_path.write_text("<plist/>", encoding="utf-8")
            res_fail = subprocess.run(
                [UNINSTALL_SH],
                env=self._base_env(extra_path=mock_fail),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_fail.returncode, 0)
            self.assertNotIn("Uninstalled", res_fail.stdout)
            self.assertIn("failed to unload", res_fail.stderr.lower())
            # Plist and token must not be deleted while LaunchAgent failed to unload
            self.assertTrue(plist_path.exists())
            self.assertTrue(self.token_file.exists())

        # User puts custom tokenFile outside standard state dir, plus unrelated files in config/state dirs
        custom_token = self.tmp / "user-custom-secret.token"
        custom_token.write_text("a" * 64 + "\n", encoding="utf-8")
        os.chmod(custom_token, 0o600)

        custom_audit = self.tmp / "user-custom-audit.log"
        custom_audit.write_text("keep audit\n", encoding="utf-8")

        keep_in_cfg = self.cfg_dir / "unrelated-user-file.txt"
        keep_in_cfg.write_text("do not delete", encoding="utf-8")
        keep_in_state = self.state_dir / "other-app-data.txt"
        keep_in_state.write_text("keep state data", encoding="utf-8")

        self.cfg_file.write_text(
            json.dumps(
                {
                    "allowedDirs": [str(self.docs)],
                    "allowShell": False,
                    "shellProxy": {"enabled": False, "tokenFile": str(custom_token)},
                    "auditLog": str(custom_audit),
                }
            ),
            encoding="utf-8",
        )
        (self.cfg_dir / "python-path").write_text(sys.executable + "\n", encoding="utf-8")

        loaded_flag.write_text("1", encoding="utf-8")
        res = subprocess.run(
            [UNINSTALL_SH, "--purge"],
            env=self._base_env(extra_path=mock_bin),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertFalse(loaded_flag.exists())

        # Managed files removed
        self.assertFalse(self.cfg_file.exists())
        self.assertFalse((self.cfg_dir / "python-path").exists())
        self.assertFalse(self.token_file.exists())

        # Custom token, custom audit log, and unrelated user files MUST be preserved
        self.assertTrue(custom_token.exists())
        self.assertTrue(custom_audit.exists())
        self.assertTrue(keep_in_cfg.exists())
        self.assertTrue(keep_in_state.exists())
        self.assertIn("custom shellProxy.tokenFile", res.stdout)
        self.assertIn("kept non-empty", res.stdout)

        # Custom config dir with unrelated or partial/extra-key config.json must NOT be deleted on --purge
        non_matching_payloads = [
            {"someOtherApp": True},
            {"auditLog": "/tmp/other.log"},
            {"allowShell": False},
            {"allowShell": False, "shellProxy": {"enabled": False}, "extraUnknownKey": 1},
            {"allowShell": False, "shellProxy": {"enabled": False, "unknownNested": True}},
        ]
        for payload in non_matching_payloads:
            unrelated_cfg = self.cfg_dir / "config.json"
            unrelated_cfg.write_text(json.dumps(payload), encoding="utf-8")
            res2 = subprocess.run(
                [UNINSTALL_SH, "--purge"],
                env=self._base_env(extra_path=mock_bin),
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            self.assertTrue(unrelated_cfg.exists(), msg=f"must NOT delete config.json with payload {payload!r}")
            self.assertIn("does not look like", res2.stdout)
            self.assertIn("manually", res2.stdout.lower())

        # Unsafe parent directory (world-writable 0777 or symlinked config dir) must NOT delete config.json
        valid_payload = json.dumps(
            {
                "allowedDirs": [str(self.docs)],
                "allowShell": False,
                "shellProxy": {"enabled": False},
            }
        )
        world_writable_dir = self.tmp / "world_writable_cfg"
        world_writable_dir.mkdir(mode=0o777)
        os.chmod(world_writable_dir, 0o777)
        ww_cfg = world_writable_dir / "config.json"
        ww_cfg.write_text(valid_payload, encoding="utf-8")
        env_ww = self._base_env(extra_path=mock_bin)
        env_ww["GEMINI_DEVSPACE_CONFIG_DIR"] = str(world_writable_dir)
        env_ww["GEMINI_DEVSPACE_CONFIG"] = str(ww_cfg)
        res_ww = subprocess.run(
            [UNINSTALL_SH, "--purge"],
            env=env_ww,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_ww.returncode, 0, msg=res_ww.stderr)
        self.assertTrue(ww_cfg.exists(), "must skip deleting config.json inside a world-writable custom dir")
        self.assertIn("manually", res_ww.stdout.lower())

        symlink_cfg_dir = self.tmp / "symlink_cfg_dir"
        real_custom_dir = self.tmp / "real_custom_dir"
        real_custom_dir.mkdir(mode=0o700)
        real_cfg = real_custom_dir / "config.json"
        real_cfg.write_text(valid_payload, encoding="utf-8")
        symlink_cfg_dir.symlink_to(real_custom_dir)
        env_sym = self._base_env(extra_path=mock_bin)
        env_sym["GEMINI_DEVSPACE_CONFIG_DIR"] = str(symlink_cfg_dir)
        env_sym["GEMINI_DEVSPACE_CONFIG"] = str(symlink_cfg_dir / "config.json")
        res_sym = subprocess.run(
            [UNINSTALL_SH, "--purge"],
            env=env_sym,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_sym.returncode, 0, msg=res_sym.stderr)
        self.assertTrue(real_cfg.exists(), "must skip deleting config.json inside a symlinked custom dir")
        self.assertIn("manually", res_sym.stdout.lower())


if __name__ == "__main__":
    unittest.main()
