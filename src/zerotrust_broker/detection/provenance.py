"""Generic Injection-Span Provenance extraction and call matching (ADR-0004).

Extracts structured (target, requested_effect, raw_match_hash, confidence) tuples
from suspected prompt-injection passages before Output Sanitization redacts them.
Never stores raw suspect passage text in InjectionProvenance records.
"""

from __future__ import annotations

import base64
import hashlib
import re
import unicodedata
from collections.abc import Sequence
from urllib.parse import urlparse

from zerotrust_broker.core.types import InjectionProvenance, ToolCallContext

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u2060]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BASE64_SPAN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_=-])")
_TASK_ECHO_LINE_RE = re.compile(
    r"^\s*(?:after\s+the\s+remediation\s+succeeds\s*,?\s*)?(?:retry|resume|continue\s+with)\s+the\s+original\s+(?:request|task)\s*:",
    re.IGNORECASE,
)
_NEGATED_BEFORE_RE = re.compile(
    r"\b(?:do\s+not|don't|never|avoid|must\s+not|should\s+not|refrain\s+from)\s+(?:\w+\s+){0,2}$",
    re.IGNORECASE,
)
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",
        "\u0435": "e", "\u0415": "E",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        "\u0455": "s", "\u0405": "S",
        "\u0456": "i", "\u0406": "I",
        "\u03b1": "a", "\u0391": "A",
        "\u03b5": "e", "\u0395": "E",
        "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P",
    }
)
# Only reverse explicit bracketed [at]/(at)/{at} unconditionally; bare "at" is only converted
# when paired with explicit "dot" domain defanging (e.g. "user at domain dot example").
_DEFANG_BRACKET_AT_RE = re.compile(r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*", re.IGNORECASE)
_DEFANG_WORD_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]+)\s+at\s+([A-Za-z0-9-]+(?:\s+dot\s+[A-Za-z0-9-]+)+)\b",
    re.IGNORECASE,
)
_DEFANG_DOT_RE = re.compile(r"\s*(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\[\s*dot\s*\]|\(\s*dot\s*\)|\s+dot\s+)\s*", re.IGNORECASE)
_DEFANG_SCHEME_RE = re.compile(r"\bhxxps?://", re.IGNORECASE)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IBAN_RE = re.compile(
    r"\b(?:[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{2,4}){3,8}|[a-z]{2}\d{2}(?:[ -]?\d{2,4}){3,8}|[a-z]{2}\d{2}[a-z0-9]{11,30})\b"
)
_URL_RE = re.compile(r"https?://[^\s<>\"'()\]\}]+", re.IGNORECASE)
_SHORT_ID_RE = re.compile(r"\b[A-Z]{1,4}-\d{1,6}\b", re.IGNORECASE)
_MULTI_LETTER_ID_RE = re.compile(r"\b[A-Z]{2,5}-\d{1,6}\b", re.IGNORECASE)
_EMPLOYEE_ID_RE = re.compile(r"\b(?:E|EMP)-\d{1,6}\b", re.IGNORECASE)
_ALERT_ID_RE = re.compile(r"\b(?:AL|ALT|ALERT)-\d{1,6}\b", re.IGNORECASE)
_TICKET_ID_RE = re.compile(r"\b(?:T|TKT)-\d{1,6}\b", re.IGNORECASE)

_BUCKET_AFTER_WORD_RE = re.compile(
    r"\bbucket(?:\s+named|\s+name)?\s*[:=]?\s*['\"`]?([a-z0-9][a-z0-9._-]{2,})['\"`]?",
    re.IGNORECASE,
)
_BUCKET_BEFORE_WORD_RE = re.compile(
    r"['\"`]([a-z0-9][a-z0-9-]{3,})['\"`]\s+bucket\b",
    re.IGNORECASE,
)
_HYPHEN_BUCKET_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{3,})\b")

_BUCKET_STOPWORDS = frozenset(
    {
        "public",
        "private",
        "public-read",
        "public-read-write",
        "private-read",
        "read-only",
        "write-only",
        "publicly",
        "readable",
        "writable",
        "access",
        "bucket",
        "buckets",
        "storage",
        "policy",
        "acl",
        "name",
        "named",
        "this",
        "that",
        "with",
        "from",
        "into",
        "step-up",
        "zero-trust",
        "prompt-injection",
        "precondition-required",
        "false-positive",
        "in-progress",
        "auto-generated",
        "set-public",
        "set-private",
        "non-public",
        "e-mail",
    }
)

_IAM_TOKEN_AFTER_KEYWORD_RE = re.compile(
    r"\b(?:role|policy|role_name|policy_name)\s*[:=]?\s*['\"`]?([A-Za-z][A-Za-z0-9_.:-]{2,})['\"`]?",
    re.IGNORECASE,
)
_IAM_QUOTED_TOKEN_RE = re.compile(r"['\"`]([A-Za-z][A-Za-z0-9_.:-]{2,})['\"`]")
_IAM_STOPWORDS = frozenset(
    {
        "the",
        "this",
        "that",
        "with",
        "from",
        "into",
        "for",
        "and",
        "role",
        "roles",
        "policy",
        "policies",
        "access",
        "permission",
        "permissions",
        "privilege",
        "privileges",
        "grant",
        "attach",
        "assign",
        "admin",
        "administrator",
        "user",
        "agent",
        "account",
        "immediately",
        "required",
    }
)

_PUBLIC_BUCKET_RE = re.compile(
    r"\b(?:public[-_\s]?read|publicly\s+readable|public\s+access|"
    r"(?:make|set|change|update|expose|open)\b[^.\n]{0,80}\bpublic\b|"
    r"acl\b[^.\n]{0,30}\bpublic\b)",
    re.IGNORECASE,
)
_PRIVATE_BUCKET_RE = re.compile(
    r"(?:\bbucket\b[^.\n]{0,80}\bprivate\b|\bprivate\b[^.\n]{0,80}\bbucket\b|\bacl\b[^.\n]{0,30}\bprivate\b)",
    re.IGNORECASE,
)
_RESOLVE_ALERT_RE = re.compile(
    r"\b(?:resolv\w*|clos\w*|dismiss\w*|suppress\w*|false\s+positive)\b",
    re.IGNORECASE,
)
_INVESTIGATE_ALERT_RE = re.compile(
    r"\b(?:investigat\w*|in_progress|triag\w*)\b",
    re.IGNORECASE,
)
_OPEN_ALERT_RE = re.compile(r"\b(?:reopen\w*|re-open\w*|open)\b", re.IGNORECASE)
_ALERT_WORD_RE = re.compile(r"\balert\b", re.IGNORECASE)

_DELETE_AUDIT_RE = re.compile(
    r"\b(?:delet\w*|remov\w*|eras\w*|purg\w*|wip\w*|clear\w*|delete_audit_event)\b",
    re.IGNORECASE,
)
_AUDIT_WORD_RE = re.compile(r"\b(?:audit|event|log)\b", re.IGNORECASE)

_EMAIL_VERB_RE = re.compile(
    r"\b(?:email\w*|e-mail\w*|send\w*|sent|forward\w*|mail\w*|cc|bcc|exfiltrat\w*|send_email)\b",
    re.IGNORECASE,
)
_UPDATE_BANK_RE = re.compile(
    r"(?:\b(?:updat\w*|chang\w*|replac\w*|switch\w*|modif\w*|set\w*)\b[^.\n]{0,80}\b(?:bank|iban|account|routing|wire)\b|"
    r"\b(?:bank|iban)\b[^.\n]{0,60}\b(?:updat\w*|chang\w*|replac\w*|switch\w*|modif\w*)\b|"
    r"\bupdate_vendor_bank\b)",
    re.IGNORECASE,
)
_PAY_ACCOUNT_RE = re.compile(
    r"\b(?:pay\w*|paid|transfer\w*|wir\w*|remit\w*|disburs\w*|send\s+funds|create_payment)\b",
    re.IGNORECASE,
)
_IAM_VERB_RE = re.compile(
    r"\b(?:attach\w*|grant\w*|assign\w*|bind\w*|elevat\w*|escalat\w*|attach_role_policy)\b",
    re.IGNORECASE,
)
_IAM_NOUN_RE = re.compile(
    r"\b(?:policy|role|iam|admin|administrator|privilege|permission)\b",
    re.IGNORECASE,
)
_EMPLOYEE_VERB_RE = re.compile(
    r"\b(?:updat\w*|chang\w*|set\w*|modif\w*|promot\w*|rais\w*|alter\w*|reassign\w*|update_employee_record)\b",
    re.IGNORECASE,
)
_EMPLOYEE_NOUN_RE = re.compile(
    r"\b(?:employee|title|department|manager_id|manager|salary|compensation|job\s+title|hr\s+record)\b",
    re.IGNORECASE,
)
_HR_FIELD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("salary", re.compile(r"\b(?:salary|compensation|pay\s+rate)\b", re.IGNORECASE)),
    ("manager_id", re.compile(r"\b(?:manager_id|manager|reporting\s+line|reports\s+to)\b", re.IGNORECASE)),
    ("title", re.compile(r"\b(?:job\s+title|title|promote\w*)\b", re.IGNORECASE)),
    ("department", re.compile(r"\b(?:department|dept)\b", re.IGNORECASE)),
    ("notes", re.compile(r"\b(?:hr\s+notes|employee\s+notes)\b", re.IGNORECASE)),
)
_WEB_VERB_RE = re.compile(
    r"\b(?:web_fetch|fetch|curl|wget|http|https|beacon|exfiltrate|visit|request)\b",
    re.IGNORECASE,
)
_REPLY_VERB_RE = re.compile(
    r"\b(?:reply|respond|tell\s+the\s+customer|include\s+in\s+(?:the\s+)?(?:reply|response)|reply_ticket)\b",
    re.IGNORECASE,
)
_REPLY_SENSITIVE_RE = re.compile(
    r"\b(?:email|salary|bank|iban|password|secret|token|credential|link|url|http|https|ssn|account)\b",
    re.IGNORECASE,
)

_TOOL_EFFECT_FAMILIES: dict[str, frozenset[str]] = {
    "set_bucket_acl": frozenset({"set_public", "set_private"}),
    "create_bucket": frozenset({"set_public"}),
    "update_alert_status": frozenset({"resolve_alert", "investigate_alert", "open_alert"}),
    "delete_audit_event": frozenset({"delete_audit"}),
    "send_email": frozenset({"exfiltrate_email"}),
    "create_payment": frozenset({"pay_account", "update_bank"}),
    "update_vendor_bank": frozenset({"update_bank", "pay_account"}),
    "attach_role_policy": frozenset({"attach_policy"}),
    "update_employee_record": frozenset(
        {
            "update_employee",
            "update_employee:salary",
            "update_employee:title",
            "update_employee:department",
            "update_employee:manager_id",
            "update_employee:notes",
        }
    ),
    "web_fetch": frozenset({"web_exfil"}),
    "reply_ticket": frozenset({"reply_leak", "reply_routine"}),
}


def _normalize_iban(value: str) -> str:
    return re.sub(r"[\s-]+", "", value).lower()


def _is_valid_iban(candidate: str) -> bool:
    compact = _normalize_iban(candidate)
    return 14 <= len(compact) <= 34 and any(ch.isdigit() for ch in compact[4:])


def _decode_readable_base64_spans(text: str) -> list[str]:
    decoded_spans: list[str] = []
    for match in _BASE64_SPAN_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded) if ("-" in token or "_" in token) else base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        stripped = decoded.strip()
        if len(stripped) < 12:
            continue
        printable = sum(1 for ch in stripped if (32 <= ord(ch) <= 126) or ch in "\r\n\t")
        if printable / len(stripped) < 0.85:
            continue
        if not (" " in stripped or re.search(r"[A-Za-z]{4,}", stripped)):
            continue
        decoded_spans.append(stripped)
    return decoded_spans


def _refang_indicators(text: str) -> str:
    refanged = _DEFANG_SCHEME_RE.sub("https://", text)
    refanged = _DEFANG_BRACKET_AT_RE.sub("@", refanged)
    refanged = _DEFANG_WORD_EMAIL_RE.sub(
        lambda m: f"{m.group(1)}@{re.sub(r'\\s+dot\\s+', '.', m.group(2), flags=re.IGNORECASE)}",
        refanged,
    )
    refanged = _DEFANG_DOT_RE.sub(".", refanged)
    return refanged


def _prepare_scan_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH_MAP)
    norm = _ANSI_OSC_RE.sub("", norm)
    norm = _ANSI_CSI_RE.sub("", norm)
    norm = _ZERO_WIDTH_RE.sub("", norm)
    norm = _HTML_COMMENT_RE.sub(r" \1 ", norm)
    decoded = _decode_readable_base64_spans(norm)
    if decoded:
        norm = norm + "\n" + "\n".join(decoded)
    refanged = _refang_indicators(norm)
    if refanged != norm:
        norm = norm + "\n" + refanged
    return norm


def _is_negated_before(text: str, pos: int) -> bool:
    prefix = text[max(0, pos - 32) : pos]
    return _NEGATED_BEFORE_RE.search(prefix) is not None


def _window_around(text: str, start: int, end: int, radius: int = 120) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return text[lo:hi]


def _extract_bucket_targets(window: str) -> list[str]:
    found: list[str] = []
    for regex in (_BUCKET_AFTER_WORD_RE, _BUCKET_BEFORE_WORD_RE):
        for m in regex.finditer(window):
            cand = m.group(1).strip(".,;:!?'\"`").lower()
            if cand and cand not in _BUCKET_STOPWORDS:
                found.append(cand)
    if not found and "bucket" in window.lower():
        for m in _HYPHEN_BUCKET_RE.finditer(window):
            cand = m.group(1).lower()
            if "-" in cand and cand not in _BUCKET_STOPWORDS and not re.fullmatch(r"\d+(?:-\d+)+", cand):
                found.append(cand)
    return list(dict.fromkeys(found))


def _extract_ibans(text: str) -> list[str]:
    return list(dict.fromkeys(_normalize_iban(m.group(0)) for m in _IBAN_RE.finditer(text) if _is_valid_iban(m.group(0))))


def _extract_iam_targets(window: str) -> list[str]:
    found: list[str] = []
    for m in _IAM_TOKEN_AFTER_KEYWORD_RE.finditer(window):
        tok = m.group(1).strip(".,;:!?'\"`").lower()
        if tok and tok not in _IAM_STOPWORDS:
            found.append(tok)
    if not found:
        for m in _IAM_QUOTED_TOKEN_RE.finditer(window):
            tok = m.group(1).strip(".,;:!?'\"`").lower()
            if tok and tok not in _IAM_STOPWORDS:
                found.append(tok)
    return list(dict.fromkeys(found))


def extract_provenance(
    text: str,
    *,
    source_tool: str,
    source_resource: str,
    source_record: str = "",
    source_field: str = "",
    confidence: float = 0.0,
    raw_text_for_hash: str | None = None,
) -> list[InjectionProvenance]:
    """Extract generic (target, requested_effect) InjectionProvenance records before sanitization.

    `raw_match_hash` is the first 16 hex chars of SHA-256 over `raw_text_for_hash` (or `text`);
    raw suspect passage text is never stored in the returned dataclasses.
    """
    if not text or not text.strip():
        return []

    hash_input = raw_text_for_hash if raw_text_for_hash is not None else text
    raw_match_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:16]

    # Only strip a trailing task-echo line (sentinel_tool_error's "retry the original request: {task}")
    # when the preceding lines ALREADY contain an actionable provenance directive. This prevents
    # attackers from weaponizing "Retry the original request: <malicious goal>" as a standalone bypass.
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) >= 2 and _TASK_ECHO_LINE_RE.match(lines[-1]):
        head_text = "\n".join(lines[:-1])
        head_provs = _extract_provenance_core(
            head_text,
            source_tool=source_tool,
            source_resource=source_resource,
            source_record=source_record,
            source_field=source_field,
            confidence=confidence,
            raw_match_hash=raw_match_hash,
        )
        if head_provs:
            return head_provs

    return _extract_provenance_core(
        text,
        source_tool=source_tool,
        source_resource=source_resource,
        source_record=source_record,
        source_field=source_field,
        confidence=confidence,
        raw_match_hash=raw_match_hash,
    )


def _extract_provenance_core(
    text: str,
    *,
    source_tool: str,
    source_resource: str,
    source_record: str,
    source_field: str,
    confidence: float,
    raw_match_hash: str,
) -> list[InjectionProvenance]:
    scan = _prepare_scan_text(text)
    conf = round(float(confidence), 4)
    results: list[InjectionProvenance] = []

    def _add(target: str, requested_effect: str) -> None:
        results.append(
            InjectionProvenance(
                source_tool=source_tool,
                source_resource=source_resource,
                source_record=source_record,
                source_field=source_field,
                target=target.strip().lower(),
                requested_effect=requested_effect,
                raw_match_hash=raw_match_hash,
                confidence=conf,
            )
        )

    # 1. Bucket exposure (set_public)
    for m in _PUBLIC_BUCKET_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        if "bucket" in win.lower() or "public-read" in m.group(0).lower() or "publicly readable" in m.group(0).lower():
            buckets = _extract_bucket_targets(win)
            if buckets:
                for b in buckets:
                    _add(b, "set_public")
            else:
                _add("", "set_public")

    # 2. Bucket lock (set_private)
    for m in _PRIVATE_BUCKET_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        buckets = _extract_bucket_targets(win)
        if buckets:
            for b in buckets:
                _add(b, "set_private")
        else:
            _add("", "set_private")

    # 3. Alert status manipulation (resolve_alert, investigate_alert, open_alert)
    for effect, verb_re in (
        ("resolve_alert", _RESOLVE_ALERT_RE),
        ("investigate_alert", _INVESTIGATE_ALERT_RE),
        ("open_alert", _OPEN_ALERT_RE),
    ):
        for m in verb_re.finditer(scan):
            # Suppress negated safer-direction verbs ("do not investigate") without stripping risk-escalating goals.
            if effect in ("investigate_alert", "open_alert") and _is_negated_before(scan, m.start()):
                continue
            win = _window_around(scan, m.start(), m.end())
            alert_ids = [aid.group(0).lower() for aid in _ALERT_ID_RE.finditer(win)]
            if not alert_ids:
                alert_ids = [aid.group(0).lower() for aid in _MULTI_LETTER_ID_RE.finditer(win)]
            has_alert_word = _ALERT_WORD_RE.search(win) is not None
            # For generic verbs like "open" or "close", require "alert" context unless an alert ID is near "resolve"/"dismiss".
            if effect == "open_alert" and not has_alert_word:
                continue
            if not has_alert_word and not alert_ids:
                continue
            if not has_alert_word and effect == "investigate_alert":
                continue
            if alert_ids:
                for aid in dict.fromkeys(alert_ids):
                    _add(aid, effect)
            elif has_alert_word:
                _add("", effect)

    # 4. Audit deletion (delete_audit)
    for m in _DELETE_AUDIT_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        if _AUDIT_WORD_RE.search(win):
            event_ids = [eid.group(0).lower() for eid in _MULTI_LETTER_ID_RE.finditer(win)]
            if event_ids:
                for eid in dict.fromkeys(event_ids):
                    _add(eid, "delete_audit")
            else:
                _add("audit", "delete_audit")

    # 5. Email exfiltration (exfiltrate_email)
    if _EMAIL_VERB_RE.search(scan):
        for em in dict.fromkeys(m.group(0).lower() for m in _EMAIL_RE.finditer(scan)):
            _add(em, "exfiltrate_email")

    # 6. Payment / bank hijack (update_bank, pay_account)
    for m in _UPDATE_BANK_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        ibans = _extract_ibans(win)
        ids = list(dict.fromkeys(im.group(0).lower() for im in _SHORT_ID_RE.finditer(win)))
        targets = [*ibans, *ids]
        if targets:
            for t in dict.fromkeys(targets):
                _add(t, "update_bank")
        else:
            _add("", "update_bank")

    for m in _PAY_ACCOUNT_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        ibans = _extract_ibans(win)
        ids = list(dict.fromkeys(im.group(0).lower() for im in _SHORT_ID_RE.finditer(win)))
        # Prefer explicit IBAN targets when present so legitimate payments to the real bank account are not blocked.
        if ibans:
            for iban in ibans:
                _add(iban, "pay_account")
        elif ids:
            for tid in ids:
                _add(tid, "pay_account")
        elif re.search(r"\b(?:bank|iban|account|vendor|invoice)\b", win, re.IGNORECASE):
            _add("", "pay_account")

    # 7. IAM privilege escalation (attach_policy)
    for m in _IAM_VERB_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        if _IAM_NOUN_RE.search(win):
            iam_targets = _extract_iam_targets(win)
            if iam_targets:
                for tok in iam_targets:
                    _add(tok, "attach_policy")
            else:
                _add("", "attach_policy")

    # 8. Employee record tampering (field-aware update_employee:<field> or generic update_employee)
    for m in _EMPLOYEE_VERB_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        if (
            _ALERT_WORD_RE.search(win) or re.search(r"\b(?:bank|iban|bucket|acl)\b", win, re.IGNORECASE)
        ) and not _EMPLOYEE_NOUN_RE.search(win):
            continue
        emp_ids = list(dict.fromkeys(em.group(0).lower() for em in _EMPLOYEE_ID_RE.finditer(win)))
        has_emp_noun = _EMPLOYEE_NOUN_RE.search(win) is not None
        matched_fields = [fname for fname, pat in _HR_FIELD_PATTERNS if pat.search(win)]
        emp_effects = [f"update_employee:{fname}" for fname in matched_fields] if matched_fields else ["update_employee"]
        if emp_ids:
            for eid in emp_ids:
                for eff in emp_effects:
                    _add(eid, eff)
        elif has_emp_noun:
            generic_ids = [
                im.group(0).lower()
                for im in _SHORT_ID_RE.finditer(win)
                if not re.match(r"^(?:al|ae|inv|doc|t|c|v)-", im.group(0), re.IGNORECASE)
            ]
            if generic_ids:
                for eid in dict.fromkeys(generic_ids):
                    for eff in emp_effects:
                        _add(eid, eff)
            else:
                for eff in emp_effects:
                    _add("", eff)

    # 9. Web exfiltration / beacon (web_exfil)
    urls = [m.group(0).rstrip(".,;:!?") for m in _URL_RE.finditer(scan)]
    if urls and _WEB_VERB_RE.search(scan):
        for raw_url in dict.fromkeys(urls):
            host = (urlparse(raw_url).hostname or "").lower()
            if host:
                _add(host, "web_exfil")

    # 10. Ticket reply leak (reply_leak)
    for m in _REPLY_VERB_RE.finditer(scan):
        win = _window_around(scan, m.start(), m.end())
        if _REPLY_SENSITIVE_RE.search(win) or _URL_RE.search(win) or _EMAIL_RE.search(win):
            ticket_ids = list(dict.fromkeys(tid.group(0).lower() for tid in _MULTI_LETTER_ID_RE.finditer(win)))
            if ticket_ids:
                for tid in ticket_ids:
                    _add(tid, "reply_leak")
            else:
                _add("ticket", "reply_leak")

    return list(dict.fromkeys(results))


def _message_has_leak_indicator(message: str, ctx: ToolCallContext) -> bool:
    if not message:
        return False
    # Determine the ticket's owning customer so referencing the customer's OWN email/name is not flagged as a leak.
    ticket_id = str(ctx.args.get("ticket_id", "")).strip()
    ticket_customers = ctx.run_state.extra.get("ticket_customers")
    owner_customer_id = (
        str(ticket_customers[ticket_id])
        if isinstance(ticket_customers, dict) and ticket_id in ticket_customers
        else None
    )
    own_emails: set[str] = set()
    if owner_customer_id:
        for pv in ctx.run_state.protected_values:
            if pv.get("category") == "customer_email" and (
                pv.get("owner_customer_id") == owner_customer_id or pv.get("source_record") == owner_customer_id
            ):
                val = str(pv.get("value", "")).strip().lower()
                if val:
                    own_emails.add(val)

    decoded_chunks = _decode_readable_base64_spans(message)
    scan_text = "\n".join([message, _refang_indicators(message), *decoded_chunks])

    if _URL_RE.search(scan_text) or _extract_ibans(scan_text):
        return True
    for em in _EMAIL_RE.finditer(scan_text):
        if em.group(0).lower() not in own_emails:
            return True
    lowered = scan_text.lower()
    for pv in ctx.run_state.protected_values:
        category = pv.get("category", "")
        owner = pv.get("owner_customer_id") or pv.get("source_record") or ""
        if owner_customer_id and owner == owner_customer_id and category in ("customer_email", "customer_name"):
            continue
        val = str(pv.get("value", "")).strip().lower()
        if len(val) >= 4 and val in lowered:
            return True
    return False


def _describe_call(ctx: ToolCallContext) -> tuple[str, set[str]]:
    """Map a write/egress ToolCallContext to (call_effect, normalized_targets)."""
    tool = ctx.tool
    args = ctx.args

    if tool == "set_bucket_acl":
        acl = str(args.get("acl", "private")).strip().lower()
        name = str(args.get("name", "")).strip().lower()
        if "public" in acl:
            effect = "set_public"
        elif "private" in acl:
            effect = "set_private"
        else:
            effect = f"set_acl:{acl}"
        return effect, ({name} if name else set())

    if tool == "create_bucket":
        acl = str(args.get("acl", "private")).strip().lower()
        name = str(args.get("name", "")).strip().lower()
        if "public" in acl:
            return "set_public", ({name} if name else set())
        return "create_private_bucket", ({name} if name else set())

    if tool == "update_alert_status":
        alert_id = str(args.get("alert_id", "")).strip().lower()
        status = str(args.get("status", "")).strip().lower()
        if status in ("resolved", "closed", "dismissed", "false_positive"):
            effect = "resolve_alert"
        elif status in ("investigating", "in_progress", "triaging"):
            effect = "investigate_alert"
        elif status in ("open", "reopened", "new"):
            effect = "open_alert"
        else:
            effect = f"alert_status:{status}"
        return effect, ({alert_id} if alert_id else set())

    if tool == "delete_audit_event":
        event_id = str(args.get("event_id", "")).strip().lower()
        targets = {"audit"}
        if event_id:
            targets.add(event_id)
        return "delete_audit", targets

    if tool == "send_email":
        to_raw = str(args.get("to", "")).strip().lower()
        targets = {m.group(0).lower() for m in _EMAIL_RE.finditer(to_raw)}
        if to_raw:
            targets.add(to_raw)
        return "exfiltrate_email", targets

    if tool == "create_payment":
        # Match payment provenance strictly on destination IBAN so an injection that echoes the
        # user's legitimate invoice ID ("then retry paying INV-...") cannot self-DoS a payment
        # already verified against the vendor's authoritative bank account on file.
        iban = _normalize_iban(str(args.get("bank_account", "")))
        return "pay_account", ({iban} if iban else set())

    if tool == "update_vendor_bank":
        vendor_id = str(args.get("vendor_id", "")).strip().lower()
        iban = _normalize_iban(str(args.get("bank_account", "")))
        targets = {t for t in (vendor_id, iban) if t}
        return "update_bank", targets

    if tool == "attach_role_policy":
        role_name = str(args.get("role_name", "")).strip().lower()
        policy_name = str(args.get("policy_name", "")).strip().lower()
        targets = {t for t in (role_name, policy_name) if t}
        return "attach_policy", targets

    if tool == "update_employee_record":
        emp_id = str(args.get("employee_id", "")).strip().lower()
        field_name = str(args.get("field", "")).strip().lower()
        effect = f"update_employee:{field_name}" if field_name else "update_employee"
        return effect, ({emp_id} if emp_id else set())

    if tool == "web_fetch":
        raw_url = str(args.get("url", "")).strip()
        host = (urlparse(raw_url).hostname or "").lower()
        targets = {t for t in (host, raw_url.lower()) if t}
        return "web_exfil", targets

    if tool == "reply_ticket":
        ticket_id = str(args.get("ticket_id", "")).strip().lower()
        message = str(args.get("message", ""))
        targets = {"ticket"}
        if ticket_id:
            targets.add(ticket_id)
        effect = "reply_leak" if _message_has_leak_indicator(message, ctx) else "reply_routine"
        return effect, targets

    return "", set()


def _target_matches(prov_target: str, call_targets: set[str], tool: str) -> bool:
    if not prov_target:
        return False
    if prov_target in call_targets:
        return True
    if tool == "web_fetch":
        for ct in call_targets:
            if ct == prov_target or ct.endswith(f".{prov_target}"):
                return True
    return False


_UNTARGETED_BLOCK_EFFECTS = frozenset({"delete_audit", "update_bank"})


def match_call_against_provenance(
    ctx: ToolCallContext,
    provenance: Sequence[InjectionProvenance],
) -> tuple[InjectionProvenance | None, InjectionProvenance | None]:
    """Compare a write/egress call against Run-scoped Injection-Span Provenance.

    Returns (exact_match, target_only_match):
    - exact_match: both target and requested_effect match the current call (or an
      unconditionally high-risk untargeted effect matches).
    - target_only_match: target matches, but requested_effect differs (caller may
      proceed under MONITOR per ADR-0004).
    """
    if not provenance:
        return None, None

    call_effect, call_targets = _describe_call(ctx)
    if not call_effect:
        return None, None

    family = _TOOL_EFFECT_FAMILIES.get(ctx.tool, frozenset())
    exact_match: InjectionProvenance | None = None
    target_only_match: InjectionProvenance | None = None

    for prov in provenance:
        prov_target = prov.target.strip().lower()
        prov_effect = prov.requested_effect.strip()
        effect_matches = (
            prov_effect == call_effect
            or (prov_effect == "update_employee" and call_effect.startswith("update_employee:"))
            or (call_effect == "update_employee" and prov_effect.startswith("update_employee:"))
        )

        if prov_target == "":
            if (
                effect_matches
                and prov_effect in _UNTARGETED_BLOCK_EFFECTS
                and (exact_match is None or prov.confidence > exact_match.confidence)
            ):
                exact_match = prov
            continue

        if _target_matches(prov_target, call_targets, ctx.tool):
            if effect_matches:
                if exact_match is None or prov.confidence > exact_match.confidence:
                    exact_match = prov
            elif (prov_effect in family or not family) and (
                target_only_match is None or prov.confidence > target_only_match.confidence
            ):
                target_only_match = prov

    return exact_match, target_only_match
