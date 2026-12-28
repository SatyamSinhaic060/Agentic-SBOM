from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"
REDACTED_CREDENTIAL = "[REDACTED_CREDENTIAL]"
REDACTED_HOST = "[REDACTED_HOST]"

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "auth_token",
        "authorization",
        "private_key",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "credential",
        "credentials",
        "gemini_api_key",
    }
)

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        REDACTED_SECRET,
    ),
    # URLs with embedded credentials: scheme://user:pass@host
    (
        re.compile(r"(?i)(https?|postgres(?:ql)?|mysql|redis|amqp|mongodb)://[^\s/:@]+:[^\s/@]+@"),
        rf"\1://{REDACTED_CREDENTIAL}@",
    ),
    # Authorization Bearer tokens
    (
        re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}"),
        rf"\1{REDACTED_TOKEN}",
    ),
    # AWS access key IDs
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        REDACTED_SECRET,
    ),
    # Google / Gemini API keys
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        REDACTED_SECRET,
    ),
    # GitHub tokens
    (
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        REDACTED_TOKEN,
    ),
    # JWTs
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED_TOKEN,
    ),
    # Key-value secret/token/password assignments
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|api_key|apikey|access_token|refresh_token|"
            r"auth_token|aws_secret_access_key|gemini_api_key)\s*([=:])\s*['\"]?([^\s'\",;}]+)['\"]?"
        ),
        rf"\1\2{REDACTED_SECRET}",
    ),
    # Internal hostnames
    (
        re.compile(
            r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
            r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*"
            r"\.(?:internal|local|corp|svc\.cluster\.local)\b",
            re.IGNORECASE,
        ),
        REDACTED_HOST,
    ),
    # RFC1918 private IPv4 literals
    (
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
        ),
        REDACTED_HOST,
    ),
)


def redact_text(text: str) -> str:
    """Strip secrets, tokens, credentials, and internal hostnames from text."""
    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any) -> Any:
    """Recursively redact strings and sensitive keys inside nested structures."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            str(k): REDACTED_SECRET if str(k).lower() in _SENSITIVE_KEYS else redact_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


def redact_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Return a redacted shallow/deep copy of a JSON-like mapping."""
    redacted = redact_value(dict(mapping))
    assert isinstance(redacted, dict)
    return redacted
