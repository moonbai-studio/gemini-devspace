#!/usr/bin/env python3
"""Tests for configuration loading, defaults, validation, and 0600 audit logging."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.config import (  # noqa: E402
    APP_NAME,
    DEFAULT_PORT,
    LAUNCH_AGENT_LABEL,
    AuditLogger,
    ConfigError,
    load_config,
    summarize_command,
)


class TestConfigAndAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-cfg-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg_path = self.tmp / "config.json"

    def test_example_config_is_valid_and_safe_by_default(self) -> None:
        example = REPO_ROOT / "config.example.json"
        cfg = load_config(example)
        self.assertEqual(APP_NAME, "gemini-devspace")
        self.assertEqual(LAUNCH_AGENT_LABEL, "io.gemini-devspace.shell-proxy")
        self.assertEqual(DEFAULT_PORT, 18796)
        self.assertEqual(cfg.allowed_dirs, ("~/Documents",))
        self.assertFalse(cfg.allow_shell)
        self.assertFalse(cfg.shell_proxy_enabled)
        self.assertFalse(cfg.shell_proxy_fallback_local)
        self.assertEqual(cfg.shell_proxy_url, "http://127.0.0.1:18796")
        self.assertEqual(cfg.max_output_chars, 40000)

    def test_missing_config_fails_closed(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(self.tmp / "nonexistent.json")

    def test_minimal_empty_object_defaults_fail_closed(self) -> None:
        self.cfg_path.write_text("{}", encoding="utf-8")
        cfg = load_config(self.cfg_path)
        self.assertEqual(cfg.allowed_dirs, ())
        self.assertFalse(cfg.allow_shell)
        self.assertFalse(cfg.shell_proxy_enabled)
        self.assertFalse(cfg.shell_proxy_fallback_local)

    def test_license_and_notice_are_official_apache_2_0(self) -> None:
        license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        normalized = " ".join(license_text.split())
        # Verify canonical Apache 2.0 clauses that previously diverged
        self.assertIn("Version 2.0, January 2004", normalized)
        self.assertIn("constitutes direct or contributory patent infringement", normalized)
        self.assertIn("all copyright, patent, trademark, and attribution notices", normalized)
        self.assertIn("direct, indirect, special, incidental, or consequential damages", normalized)
        self.assertIn("END OF TERMS AND CONDITIONS", normalized)

        notice_text = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("Copyright 2026 moonbai-studio", notice_text)

    def test_invalid_config_fields_rejected(self) -> None:
        bad_payloads = [
            {"allowShell": "true"},
            {"allowedDirs": "~/Documents"},
            {"allowedDirs": ["bad\npath"]},
            {"shellProxy": "enabled"},
            {"shellProxy": {"enabled": "yes"}},
            {"shellProxy": {"enabled": True, "url": "http://0.0.0.0:18796"}},
            {"shellProxy": {"enabled": True, "url": "http://example.com:18796"}},
            {"shellProxy": {"enabled": True, "url": "https://127.0.0.1:18796"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:18796?x=1"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:18796#frag"}},
            {"shellProxy": {"enabled": True, "url": "http://user@127.0.0.1:18796"}},
            {"shellProxy": {"enabled": True, "url": "http://@127.0.0.1:18796"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:abc"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:99999"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:0"}},
            {"shellProxy": {"enabled": True, "url": "http://127.0.0.1:080"}},
            {"shellProxy": {"enabled": True, "url": "http://[::1]:18796"}},
            {"shellProxy": {"enabled": True, "url": "http://[::1]"}},
            {"shellProxy": {"enabled": True, "tokenFile": "   "}},
            {"shellProxy": {"enabled": True, "fallbackLocal": "no"}},
            {"maxOutputChars": 500},
            {"maxOutputChars": True},
            {"auditLog": 123},
        ]
        for payload in bad_payloads:
            self.cfg_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ConfigError, msg=f"expected ConfigError for {payload!r}"):
                load_config(self.cfg_path)

        # Valid IPv4 loopback variants (127.0.0.1 and localhost only; IPv6 [::1] is rejected)
        for good_url in ("http://127.0.0.1:18796", "http://localhost:18796"):
            self.cfg_path.write_text(json.dumps({"shellProxy": {"enabled": True, "url": good_url}}), encoding="utf-8")
            cfg = load_config(self.cfg_path)
            self.assertEqual(cfg.shell_proxy_url, good_url)

    def test_audit_log_permissions_redaction_and_symlink_rejection(self) -> None:
        log_path = self.tmp / "state" / "audit.log"
        logger = AuditLogger(log_path)
        logger.record(
            transport="stdio",
            tool="run_shell",
            status="ok",
            cwd="/tmp/work",
            exit_code=0,
            command_summary="curl -H 'Authorization: Bearer sk-ant-1234567890abcdef123456'\n  https://api.example.com",
            duration_ms=42,
            redacted_hits=1,
        )

        st = os.lstat(log_path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        dir_st = os.lstat(log_path.parent)
        self.assertEqual(stat.S_IMODE(dir_st.st_mode), 0o700)

        entry = json.loads(log_path.read_text(encoding="utf-8").strip())
        self.assertEqual(entry["tool"], "run_shell")
        self.assertEqual(entry["cwd"], "/tmp/work")
        self.assertEqual(entry["exit_code"], 0)
        self.assertNotIn("sk-ant-", entry["command_summary"])
        self.assertNotIn("\n", entry["command_summary"])
        self.assertIn("[REDACTED]", entry["command_summary"])

        # Command summary truncation (use non-hex letters so hex redaction does not collapse it)
        long_summary = summarize_command("echo " + "z" * 400)
        self.assertIsNotNone(long_summary)
        self.assertLessEqual(len(long_summary), 200)
        self.assertTrue(long_summary.endswith("..."))

        # Symlink target must be ignored (never overwritten via symlink)
        victim = self.tmp / "victim.txt"
        victim.write_text("original", encoding="utf-8")
        symlink_log = self.tmp / "symlink.log"
        symlink_log.symlink_to(victim)
        AuditLogger(symlink_log).record(transport="stdio", tool="list_dir", status="ok")
        self.assertEqual(victim.read_text(encoding="utf-8"), "original")


if __name__ == "__main__":
    unittest.main()
