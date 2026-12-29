"""Best-effort credential and secret redaction for outgoing tool responses and audit logs."""
from __future__ import annotations

import re

_SECRET_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r'(--nonce\s+|"nonce"\s*:\s*")[a-f0-9]{32,}', re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|xox[abpr]-[A-Za-z0-9-]{10,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|AIza[0-9A-Za-z_-]{30,})"
        ),
        "[REDACTED]",
    ),
    (
        re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
        r"\1 [REDACTED]",
    ),
    (
        re.compile(
            r"""\b([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PROOF|CREDENTIAL)[A-Z0-9_]*\s*[=:]\s*)("?)[^\s"']{12,}\2"""
        ),
        r"\1\2[REDACTED]\2",
    ),
    (
        re.compile(
            r'("(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|ownerToken|secret|password|token)"\s*:\s*")[^"]{8,}"',
            re.IGNORECASE,
        ),
        r'\1[REDACTED]"',
    ),
    (
        re.compile(r"(?i)\b(Cookie|Set-Cookie)\s*:\s*[^\r\n]{12,}"),
        r"\1: [REDACTED]",
    ),
    (
        re.compile(r"\b[a-f0-9]{48,}\b", re.IGNORECASE),
        "[REDACTED]",
    ),
)


def redact_text(text: str | None) -> tuple[str, int]:
    """Redact credentials and long secret tokens from outgoing text."""
    out = "" if text is None else str(text)
    hits = 0
    for pattern, replacement in _SECRET_RULES:
        out, count = pattern.subn(replacement, out)
        hits += count
    return out, hits
