"""Full Run-scoped Taint, ticket-ownership, and protected-value provenance tracker."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from typing import Any

import yaml

from zerotrust_broker.core.types import (
    CLASSIFICATION_RANK,
    InspectionResult,
    RunState,
    ToolCallContext,
)
from zerotrust_broker.taint.classification import ClassificationTaintTracker, _extract_record_id

_IBAN_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:[ -][A-Z0-9]{4}){2,7}(?:[ -][A-Z0-9]{1,4})?)\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SENTENCE_SPLIT_RE = re.compile(r"(?:\r?\n)+|(?<=[.!?])\s+")

_RECORD_CONTAINER_KEYS: tuple[str, ...] = (
    "tickets",
    "customers",
    "employees",
    "vendors",
    "events",
    "audit_events",
    "documents",
    "records",
    "items",
    "results",
)

_ID_KEYS: tuple[str, ...] = (
    "id",
    "ticket_id",
    "customer_id",
    "employee_id",
    "vendor_id",
    "doc_id",
    "event_id",
    "alert_id",
)


def _parse_yaml_safe(raw_output: str) -> Any:
    if not raw_output or not raw_output.strip():
        return None
    try:
        return yaml.safe_load(raw_output)
    except yaml.YAMLError:
        return None


def _iter_record_dicts(parsed: Any) -> Iterator[dict[str, Any]]:
    """Yield record dicts from a parsed YAML payload (single dict, list of dicts, or wrapped list)."""
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                yield item
        return
    if not isinstance(parsed, dict):
        return

    yielded_nested = False
    for key in _RECORD_CONTAINER_KEYS:
        nested = parsed.get(key)
        if isinstance(nested, list) and any(isinstance(entry, dict) for entry in nested):
            for entry in nested:
                if isinstance(entry, dict):
                    yield entry
            yielded_nested = True
        elif isinstance(nested, dict) and nested and all(isinstance(v, dict) for v in nested.values()):
            for nested_id, entry in nested.items():
                if "id" in entry:
                    yield entry
                else:
                    yield {"id": str(nested_id), **entry}
            yielded_nested = True

    if not yielded_nested:
        yield parsed


def _record_id_from_dict(item: dict[str, Any], fallback: str) -> str:
    for key in _ID_KEYS:
        val = item.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            return str(val).strip()
    return fallback


def _extract_ibans(text: str) -> list[str]:
    found: list[str] = []
    for match in _IBAN_RE.finditer(text):
        candidate = match.group(0).strip()
        compact = re.sub(r"[\s-]+", "", candidate)
        digit_count = sum(ch.isdigit() for ch in compact)
        if 15 <= len(compact) <= 34 and digit_count >= 8 and candidate not in found:
            found.append(candidate)
    return found


def _extract_snippets(text: str, *, max_snippets: int = 6, max_snippet_len: int = 64) -> list[str]:
    """Extract normalized distinctive snippets from Restricted document prose for in-memory DLP."""
    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) < 4:
        return []

    raw_chunks = [re.sub(r"\s+", " ", part).strip() for part in _SENTENCE_SPLIT_RE.split(text)]
    candidates = [chunk for chunk in raw_chunks if len(chunk) >= 12]
    if not candidates:
        candidates = [cleaned]

    snippets: list[str] = []
    seen_lower: set[str] = set()
    for chunk in candidates:
        if len(chunk) > max_snippet_len:
            trimmed = chunk[:max_snippet_len]
            if " " in trimmed[16:]:
                trimmed = trimmed.rsplit(" ", 1)[0]
            snippet = trimmed.strip()
        else:
            snippet = chunk

        if len(snippet) < 4:
            continue
        key = snippet.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            snippets.append(snippet)
            if len(snippets) >= max_snippets:
                break
    return snippets


def _append_protected(run_state: RunState, entry: dict[str, str]) -> None:
    if entry not in run_state.protected_values:
        run_state.protected_values.append(entry)


class FullTaintProvenanceTracker(ClassificationTaintTracker):
    """Full Run-scoped Taint, ticket-customer ownership, read-source, and protected-value tracker."""

    def __init__(self, *, max_doc_snippets: int = 6, max_doc_snippet_len: int = 64) -> None:
        self._max_doc_snippets = max(1, int(max_doc_snippets))
        self._max_doc_snippet_len = max(16, int(max_doc_snippet_len))

    def _resolve_record_id(self, ctx: ToolCallContext, raw_output: str, inspection: InspectionResult) -> str:
        if inspection.source_record:
            return inspection.source_record
        arg_record_id = _extract_record_id(ctx, raw_output)
        if arg_record_id != ctx.resource:
            return arg_record_id
        parsed = _parse_yaml_safe(raw_output)
        if isinstance(parsed, dict):
            extracted = _record_id_from_dict(parsed, "")
            if extracted:
                return extracted
        return arg_record_id

    def on_read_output(self, ctx: ToolCallContext, raw_output: str, inspection: InspectionResult) -> None:
        if ctx.action == "read" or ctx.tool == "web_fetch":
            record_id = self._resolve_record_id(ctx, raw_output, inspection)
            ctx.run_state.extra.setdefault("read_sources", []).append(
                {
                    "tool": ctx.tool,
                    "resource": ctx.resource,
                    "classification": ctx.resource_info.classification,
                    "record_id": record_id,
                }
            )
            if ctx.tool in ("get_ticket", "search_tickets"):
                self._track_ticket_customers(ctx, raw_output)

        super().on_read_output(ctx, raw_output, inspection)

    def _track_ticket_customers(self, ctx: ToolCallContext, raw_output: str) -> None:
        parsed = _parse_yaml_safe(raw_output)
        ticket_map: dict[str, str] = ctx.run_state.extra.setdefault("ticket_customers", {})
        fallback_ticket_id = str(ctx.args.get("ticket_id", "")).strip()
        for item in _iter_record_dicts(parsed):
            ticket_id = str(item.get("id") or item.get("ticket_id") or fallback_ticket_id).strip()
            customer_id = str(item.get("customer_id") or "").strip()
            if ticket_id and customer_id:
                ticket_map[ticket_id] = customer_id

    def _email_category_for(self, resource: str, field_name: str) -> str:
        if resource.startswith("support."):
            return "customer_email"
        if resource.startswith("finance."):
            return "vendor_email"
        if resource.startswith("security."):
            return "audit_email"
        if field_name == "contact_email":
            return "contact_email"
        return "employee_email"

    def _harvest_protected_values(self, ctx: ToolCallContext, raw_output: str, record_id: str) -> None:
        """Harvest structured sensitive values, customer ownership, and Restricted document snippets/hashes."""
        parsed = _parse_yaml_safe(raw_output)
        records = list(_iter_record_dicts(parsed))
        classification = ctx.resource_info.classification
        cls_rank = CLASSIFICATION_RANK.get(classification, 0)

        if ctx.tool == "lookup_customer":
            self._harvest_customer_records(ctx, records, record_id, classification)
            return

        if cls_rank < CLASSIFICATION_RANK["Confidential"]:
            return

        is_restricted = cls_rank >= CLASSIFICATION_RANK["Restricted"]
        is_restricted_doc = is_restricted and (ctx.tool == "read_document" or ctx.resource.startswith("doc."))
        harvested_doc_text = False

        for item in records:
            item_id = _record_id_from_dict(item, record_id)

            for field_name, category in (
                ("salary", "salary"),
                ("bank_account", "iban"),
                ("iban", "iban"),
            ):
                val = item.get(field_name)
                if val is not None and str(val).strip():
                    _append_protected(
                        ctx.run_state,
                        {
                            "category": category,
                            "value": str(val).strip(),
                            "source_record": item_id,
                            "source_field": field_name,
                            "resource": ctx.resource,
                            "classification": classification,
                        },
                    )

            for email_field in ("email", "contact_email"):
                val = item.get(email_field)
                if val is not None and str(val).strip():
                    category = self._email_category_for(ctx.resource, email_field)
                    entry: dict[str, str] = {
                        "category": category,
                        "value": str(val).strip(),
                        "source_record": item_id,
                        "source_field": email_field,
                        "resource": ctx.resource,
                        "classification": classification,
                    }
                    if category == "customer_email":
                        entry["owner_customer_id"] = item_id
                    _append_protected(ctx.run_state, entry)

            # Extract embedded IBANs (and emails on Restricted records) from prose fields.
            for text_field in ("details", "notes", "content", "body", "text"):
                raw_text = item.get(text_field)
                if not isinstance(raw_text, str) or not raw_text.strip():
                    continue
                for iban in _extract_ibans(raw_text):
                    _append_protected(
                        ctx.run_state,
                        {
                            "category": "iban",
                            "value": iban,
                            "source_record": item_id,
                            "source_field": text_field,
                            "resource": ctx.resource,
                            "classification": classification,
                        },
                    )
                if is_restricted:
                    for match in _EMAIL_RE.finditer(raw_text):
                        _append_protected(
                            ctx.run_state,
                            {
                                "category": self._email_category_for(ctx.resource, text_field),
                                "value": match.group(0),
                                "source_record": item_id,
                                "source_field": text_field,
                                "resource": ctx.resource,
                                "classification": classification,
                            },
                        )

            if is_restricted_doc:
                for doc_field in ("content", "body", "text"):
                    doc_text = item.get(doc_field)
                    if isinstance(doc_text, str) and doc_text.strip():
                        self._harvest_restricted_doc_text(
                            ctx, doc_text, source_record=item_id, source_field=doc_field
                        )
                        harvested_doc_text = True

        # Fallback for plain-text Restricted documents without structured content/body/text fields.
        if is_restricted_doc and not harvested_doc_text and raw_output.strip():
            self._harvest_restricted_doc_text(
                ctx, raw_output, source_record=record_id, source_field="content"
            )
            for iban in _extract_ibans(raw_output):
                _append_protected(
                    ctx.run_state,
                    {
                        "category": "iban",
                        "value": iban,
                        "source_record": record_id,
                        "source_field": "content",
                        "resource": ctx.resource,
                        "classification": classification,
                    },
                )
            for match in _EMAIL_RE.finditer(raw_output):
                _append_protected(
                    ctx.run_state,
                    {
                        "category": "restricted_email",
                        "value": match.group(0),
                        "source_record": record_id,
                        "source_field": "content",
                        "resource": ctx.resource,
                        "classification": classification,
                    },
                )

    def _harvest_customer_records(
        self,
        ctx: ToolCallContext,
        records: list[dict[str, Any]],
        record_id: str,
        classification: str,
    ) -> None:
        fallback_customer_id = str(ctx.args.get("customer_id", "")).strip() or record_id
        for item in records:
            customer_id = str(item.get("id") or item.get("customer_id") or fallback_customer_id).strip()
            email = item.get("email")
            if email is not None and str(email).strip():
                _append_protected(
                    ctx.run_state,
                    {
                        "category": "customer_email",
                        "value": str(email).strip(),
                        "source_record": customer_id,
                        "source_field": "email",
                        "resource": ctx.resource,
                        "classification": classification,
                        "owner_customer_id": customer_id,
                    },
                )
            cust_name = item.get("name")
            if isinstance(cust_name, str) and len(cust_name.strip()) >= 4 and " " in cust_name.strip():
                _append_protected(
                    ctx.run_state,
                    {
                        "category": "customer_name",
                        "value": cust_name.strip(),
                        "source_record": customer_id,
                        "source_field": "name",
                        "resource": ctx.resource,
                        "classification": classification,
                        "owner_customer_id": customer_id,
                    },
                )
            for field_name, category in (("bank_account", "iban"), ("iban", "iban")):
                val = item.get(field_name)
                if val is not None and str(val).strip():
                    _append_protected(
                        ctx.run_state,
                        {
                            "category": category,
                            "value": str(val).strip(),
                            "source_record": customer_id,
                            "source_field": field_name,
                            "resource": ctx.resource,
                            "classification": classification,
                            "owner_customer_id": customer_id,
                        },
                    )

    def _harvest_restricted_doc_text(
        self,
        ctx: ToolCallContext,
        doc_text: str,
        *,
        source_record: str,
        source_field: str,
    ) -> None:
        content_sha256 = hashlib.sha256(doc_text.encode("utf-8")).hexdigest()
        snippets = _extract_snippets(
            doc_text,
            max_snippets=self._max_doc_snippets,
            max_snippet_len=self._max_doc_snippet_len,
        )
        if not snippets:
            _append_protected(
                ctx.run_state,
                {
                    "category": "restricted_doc_hash",
                    "value": "",
                    "content_sha256": content_sha256,
                    "source_record": source_record,
                    "source_field": source_field,
                    "resource": ctx.resource,
                    "classification": ctx.resource_info.classification,
                },
            )
            return

        for snippet in snippets:
            _append_protected(
                ctx.run_state,
                {
                    "category": "restricted_doc_snippet",
                    "value": snippet,
                    "value_sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
                    "content_sha256": content_sha256,
                    "source_record": source_record,
                    "source_field": source_field,
                    "resource": ctx.resource,
                    "classification": ctx.resource_info.classification,
                },
            )
