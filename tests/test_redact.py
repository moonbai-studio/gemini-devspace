#!/usr/bin/env python3
"""Tests for credential and secret redaction."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.redact import redact_text  # noqa: E402


class TestRedact(unittest.TestCase):
    def test_private_key_block_redacted(self) -> None:
        raw = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----\nafter"
        cleaned, hits = redact_text(raw)
        self.assertGreaterEqual(hits, 1)
        self.assertIn("[REDACTED_PRIVATE_KEY]", cleaned)
        self.assertNotIn("MIIEowIBAAKCAQEA", cleaned)
        self.assertIn("before", cleaned)
        self.assertIn("after", cleaned)

    def test_common_api_tokens_redacted(self) -> None:
        samples = [
            "sk-ant-1234567890abcdef123456",
            "sk-proj-abcdef1234567890abcd",
            "ghp_1234567890abcdefghij1234567890",
            "github_pat_11AAAAAA_bbbbbbbbbbbbbbbbbbbb",
            "xoxb-1234567890-abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
        ]
        for secret in samples:
            cleaned, hits = redact_text(f"token={secret}")
            self.assertGreaterEqual(hits, 1, msg=f"failed to redact {secret}")
            self.assertNotIn(secret, cleaned)
            self.assertIn("[REDACTED]", cleaned)

    def test_headers_env_json_cookie_and_long_hex_redacted(self) -> None:
        raw = "\n".join(
            [
                "Authorization: Bearer abcdef1234567890_secret_token",
                "MY_API_KEY=supersecretvalue123456",
                '{"access_token": "very-secret-access-token"}',
                "Cookie: sessionid=1234567890abcdef123456",
                "hex=" + "a1b2c3d4" * 8,
            ]
        )
        cleaned, hits = redact_text(raw)
        self.assertGreaterEqual(hits, 5)
        self.assertNotIn("abcdef1234567890_secret_token", cleaned)
        self.assertNotIn("supersecretvalue123456", cleaned)
        self.assertNotIn("very-secret-access-token", cleaned)
        self.assertNotIn("sessionid=1234567890", cleaned)
        self.assertNotIn("a1b2c3d4" * 8, cleaned)

    def test_plain_text_untouched(self) -> None:
        raw = "Hello world, version 0.1.0 at /Users/alice/Documents/readme.md"
        cleaned, hits = redact_text(raw)
        self.assertEqual(cleaned, raw)
        self.assertEqual(hits, 0)


if __name__ == "__main__":
    unittest.main()
