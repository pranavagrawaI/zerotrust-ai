"""Human-readable terminal timeline and forensic detail viewer for the Audit Trail."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Literal


def load_filtered_records(
    log_path: str | Path,
    *,
    run_id: str | None = None,
    agent: str | None = None,
    decision: str | None = None,
) -> list[dict[str, Any]]:
    """Read an Audit Trail JSONL file and apply optional run_id, agent, and decision filters."""
    path = Path(log_path)
    records: list[dict[str, Any]] = []
    decision_upper = decision.upper() if decision is not None else None

    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if run_id is not None and str(record.get("run_id", "")) != run_id:
            continue
        if agent is not None and str(record.get("agent", "")) != agent:
            continue
        if decision_upper is not None and str(record.get("decision", "")).upper() != decision_upper:
            continue
        records.append(record)
    return records


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 3)] + "..."


def format_table(records: list[dict[str, Any]]) -> str:
    """Format Audit Trail records as a compact aligned terminal table."""
    if not records:
        return "No matching audit records."

    headers = ("SEQ", "TIME", "RUN", "AGENT", "TOOL", "DECISION", "RISK", "TRUST", "REASON")
    rows: list[tuple[str, ...]] = []
    for rec in records:
        ts_raw = str(rec.get("ts", ""))
        ts_short = ts_raw[11:19] if len(ts_raw) >= 19 and "T" in ts_raw else _truncate(ts_raw, 19)
        rows.append(
            (
                str(rec.get("seq", "")),
                ts_short,
                _truncate(str(rec.get("run_id", "") or "-"), 20),
                _truncate(str(rec.get("agent", "")), 12),
                _truncate(str(rec.get("tool", "")), 22),
                str(rec.get("decision", "")),
                str(rec.get("risk_score", "-")),
                str(rec.get("trust_score", "-")),
                _truncate(str(rec.get("reason", "")), 64),
            )
        )

    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
    header_line = "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    sep_line = "  ".join("-" * widths[i] for i in range(len(headers)))
    body_lines = [
        "  ".join(row[i].ljust(widths[i]) for i in range(len(headers)))
        for row in rows
    ]

    counts = Counter(str(rec.get("decision", "")) for rec in records)
    summary_parts = [f"{d}={counts[d]}" for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK") if counts[d]]
    footer = f"Total: {len(records)} record(s)" + (f" ({', '.join(summary_parts)})" if summary_parts else "")
    return "\n".join([header_line, sep_line, *body_lines, "", footer])


def format_detailed(records: list[dict[str, Any]]) -> str:
    """Format Audit Trail records as a detailed forensic breakdown."""
    if not records:
        return "No matching audit records."

    blocks: list[str] = []
    for rec in records:
        seq = rec.get("seq", "?")
        decision = rec.get("decision", "?")
        agent = rec.get("agent", "?")
        tool = rec.get("tool", "?")
        ts = rec.get("ts", "")
        run_id = rec.get("run_id") or "-"
        lines = [
            f"=== Record #{seq} | {decision} | {agent} -> {tool} ===",
            f"  Time:           {ts}",
            f"  Run ID:         {run_id}",
            f"  Event Type:     {rec.get('event_type', 'tool_call')}",
            (
                f"  Action/Res:     {rec.get('action', '-') or '-'} on {rec.get('resource', '-') or '-'} "
                f"({rec.get('classification', '-') or '-'})"
            ),
            f"  Scores:         risk={rec.get('risk_score', '-')}  trust={rec.get('trust_score', '-')}",
            (
                f"  Flags:          executed={rec.get('executed', False)}  approved={rec.get('approved')}  "
                f"monitored={rec.get('monitored', False)}  sanitized={rec.get('sanitized', False)}"
            ),
            f"  Reason:         {rec.get('reason', '')}",
        ]
        if rec.get("remediation"):
            lines.append(f"  Remediation:    {rec['remediation']}")
        if rec.get("policy_ids"):
            lines.append(f"  Policy IDs:     {', '.join(str(p) for p in rec['policy_ids'])}")
        if rec.get("signals"):
            lines.append(f"  Signals:        {', '.join(str(s) for s in rec['signals'])}")
        threat_refs = rec.get("threat_refs")
        if isinstance(threat_refs, dict):
            active_refs = [f"{k}={','.join(v)}" for k, v in threat_refs.items() if v]
            if active_refs:
                lines.append(f"  Threat Refs:    {' | '.join(active_refs)}")
        if rec.get("source_record") or rec.get("source_field"):
            lines.append(
                f"  Provenance:     record={rec.get('source_record', '-') or '-'} "
                f"field={rec.get('source_field', '-') or '-'}"
            )
        if rec.get("args"):
            lines.append(f"  Args (scrubbed): {json.dumps(rec['args'], ensure_ascii=False, sort_keys=True)}")
        if rec.get("hash"):
            lines.append(
                f"  Integrity:      key_id={rec.get('key_id', '-')}  "
                f"hash={str(rec.get('hash', ''))[:16]}...  prev={str(rec.get('prev_hash', ''))[:16]}..."
            )
        blocks.append("\n".join(lines))

    return "\n\n".join(blocks)


def render_view(
    log_path: str | Path,
    *,
    run_id: str | None = None,
    agent: str | None = None,
    decision: str | None = None,
    fmt: Literal["table", "detailed"] = "table",
) -> str:
    """Load, filter, and format an Audit Trail log for terminal display."""
    records = load_filtered_records(log_path, run_id=run_id, agent=agent, decision=decision)
    if fmt == "detailed":
        return format_detailed(records)
    return format_table(records)
