"""Strict ADR-0004 & ADR-0005 argument scrubbing and digest helpers for the Audit Trail.

Strips credential keys, redacts DLP-matched protected values (IBANs, tokens,
salary figures, SSNs) in string arguments, preserves safe structural fields
(recipient, URL host/path, resource IDs, amount, action), and computes SHA-256
digests of raw arguments and raw outputs without ever persisting raw outputs.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from zerotrust_broker.audit.crypto import canonical_json, sha256_hex

CREDENTIAL_KEY_TOKENS: tuple[str, ...] = (
    "token",
    "authorization",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "bearer",
    "cookie",
    "credential",
    "private_key",
)

IBAN_FIELD_KEYS: frozenset[str] = frozenset({"bank_account", "iban", "routing_iban"})
SALARY_FIELD_KEYS: frozenset[str] = frozenset({"salary", "compensation", "base_salary", "annual_salary"})
SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {"email", "iban", "bank_account", "salary", "ssn", "customer_email", "phone", "account"}
)

MAX_SCRUBBED_STRING_LEN = 2048

_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-~+/=]{6,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_DEV_TOKEN_RE = re.compile(r"\bdev-token-[A-Za-z0-9_-]+\b", re.IGNORECASE)
_API_KEY_PREFIX_RE = re.compile(r"\b(?:sk|pk|rk|ghp|gho|xoxb|xoxp|AKIA)[-_A-Za-z0-9]{8,}\b")
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*([:=])\s*['\"]?[^\s'\",;]+['\"]?"
)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b")
_SALARY_RE = re.compile(
    r"(?i)\b(salary|compensation|base\s+pay|annual\s+pay)\s*(?:([:=])|(\bis\b))?\s*"
    r"(?:[$€£]\s*\d{1,3}(?:,\d{3})+(?:\.\d{2})?|[$€£]\s*\d{4,7}(?:\.\d{2})?|\d{1,3}(?:,\d{3})+(?:\.\d{2})?|\d{5,7}(?:\.\d{2})?)"
    r"(?:\s*(?:USD|EUR|GBP|per\s+year|/yr|/year|annually))?"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def is_credential_key(key: str) -> bool:
    """Return True if a mapping key name refers to a credential or auth secret."""
    lowered = key.lower().replace("-", "_")
    return any(token in lowered for token in CREDENTIAL_KEY_TOKENS)


def _scrub_url(url: str) -> str:
    """Preserve URL scheme, host, and path while redacting userinfo and sensitive query values."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return _scrub_text(url)

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED:credential]@{host_part}"

    path = _scrub_text(parts.path)
    query = parts.query
    if query:
        scrubbed_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(query, keep_blank_values=True):
            lowered_k = k.lower().replace("-", "_")
            if is_credential_key(lowered_k):
                scrubbed_pairs.append((k, "[REDACTED:credential]"))
            elif lowered_k in SENSITIVE_QUERY_KEYS or _EMAIL_RE.search(v):
                if _IBAN_RE.search(v):
                    scrubbed_pairs.append((k, "[REDACTED:iban]"))
                elif lowered_k in SALARY_FIELD_KEYS:
                    scrubbed_pairs.append((k, "[REDACTED:salary]"))
                else:
                    scrubbed_pairs.append((k, "[REDACTED:pii]"))
            else:
                scrubbed_pairs.append((k, _scrub_text(v)))
        query = urlencode(scrubbed_pairs, safe="[:]")

    fragment = _scrub_text(parts.fragment) if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def _scrub_text(text: str) -> str:
    """Redact credentials, IBANs, salary disclosures, and SSNs inside arbitrary text."""
    result = _BEARER_RE.sub("[REDACTED:credential]", text)
    result = _JWT_RE.sub("[REDACTED:credential]", result)
    result = _DEV_TOKEN_RE.sub("[REDACTED:credential]", result)
    result = _API_KEY_PREFIX_RE.sub("[REDACTED:credential]", result)
    result = _INLINE_SECRET_RE.sub(r"\1\2[REDACTED:credential]", result)
    result = _IBAN_RE.sub("[REDACTED:iban]", result)
    result = _SALARY_RE.sub(lambda m: f"{m.group(1)}: [REDACTED:salary]", result)
    result = _SSN_RE.sub("[REDACTED:ssn]", result)
    if len(result) > MAX_SCRUBBED_STRING_LEN:
        result = result[:MAX_SCRUBBED_STRING_LEN] + "...[TRUNCATED]"
    return result


def _scrub_value(value: Any, *, key: str | None = None, sibling_field: str | None = None) -> Any:
    if isinstance(value, dict):
        return _scrub_mapping(value)
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, tuple):
        return [_scrub_value(item) for item in value]

    lowered_key = key.lower() if key else ""
    lowered_sibling = sibling_field.lower() if sibling_field else ""

    if lowered_key in IBAN_FIELD_KEYS and value not in (None, ""):
        return "[REDACTED:iban]"
    if lowered_key in SALARY_FIELD_KEYS and value not in (None, ""):
        return "[REDACTED:salary]"
    if lowered_key == "value" and lowered_sibling in SALARY_FIELD_KEYS and value not in (None, ""):
        return "[REDACTED:salary]"
    if lowered_key == "value" and lowered_sibling in IBAN_FIELD_KEYS and value not in (None, ""):
        return "[REDACTED:iban]"

    if isinstance(value, str):
        if lowered_key == "url" or value.startswith(("http://", "https://")):
            return _scrub_url(value)
        return _scrub_text(value)
    return value


def _scrub_mapping(mapping: dict[str, Any]) -> dict[str, Any]:
    sibling_field = mapping.get("field") if isinstance(mapping.get("field"), str) else None
    cleaned: dict[str, Any] = {}
    for k, v in mapping.items():
        key_str = str(k)
        if is_credential_key(key_str):
            continue
        cleaned[key_str] = _scrub_value(v, key=key_str, sibling_field=sibling_field)
    return cleaned


def scrub_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Return a deep scrubbed copy of tool arguments safe for Audit Trail persistence."""
    if not args:
        return {}
    return _scrub_mapping(args)


def compute_args_sha256(raw_args: dict[str, Any] | None) -> str:
    """Compute SHA-256 hex digest of canonical JSON of raw (unscrubbed) arguments."""
    return sha256_hex(canonical_json(raw_args if raw_args is not None else {}))


def compute_output_sha256(raw_output: str | None) -> str:
    """Compute SHA-256 hex digest of UTF-8 raw_output, or empty string if None."""
    if raw_output is None:
        return ""
    return sha256_hex(raw_output.encode("utf-8"))
