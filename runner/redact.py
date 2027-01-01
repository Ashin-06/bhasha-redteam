"""Centralized secret/credential redaction helper for transcripts and HTTP error responses."""

from __future__ import annotations

import re

_SECRET_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_-]{16,}|AQ\.[A-Za-z0-9._-]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]+|key=[A-Za-z0-9_-]{16,})"
)


def redact_secrets(text: str) -> str:
    """Scrub API keys, bearer tokens, and URL query keys from error or trace strings."""
    if not text:
        return text
    return _SECRET_RE.sub("[REDACTED]", text)
