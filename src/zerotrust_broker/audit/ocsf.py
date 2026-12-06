"""Stateless read-only OCSF v1.10.0 API Activity (class_uid: 6003) exporter.

Projects canonical ZeroTrust AI Audit Trail records into OCSF v1.10.0 events
with zero mutation of the underlying hash-chained Audit Trail file.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from zerotrust_broker import __version__

OCSF_VERSION = "1.10.0"
CATEGORY_UID = 6
CATEGORY_NAME = "Application Activity"
CLASS_UID = 6003
CLASS_NAME = "API Activity"

TOOL_CALL_PROFILES: list[str] = [
    "security_control",
    "ai_operation",
    "data_classification",
    "datetime",
    "record_integrity",
]
POLICY_RELOAD_PROFILES: list[str] = [
    "security_control",
    "datetime",
    "record_integrity",
]

AGENT_DISPLAY_NAMES: dict[str, str] = {
    "finance": "Finance Agent",
    "hr": "HR Agent",
    "cloudops": "Cloud Operations Agent",
    "secinv": "Security Investigator Agent",
    "support": "Customer Support Agent",
    "unverified": "Unverified Caller",
    "system": "ZeroTrust Broker System",
}

CONFIDENTIALITY_MAP: dict[str, tuple[int, str]] = {
    "Public": (1, "Not Confidential"),
    "Internal": (5, "Private"),
    "Confidential": (2, "Confidential"),
    "Restricted": (6, "Restricted"),
}

# Verified MITRE ATLAS v5.6.0 catalog: id -> (tactic_uid, tactic_name, tech_uid, tech_name, sub_name | None)
MITRE_ATLAS_CATALOG: dict[str, tuple[str, str, str, str, str | None]] = {
    "AML.T0051": ("AML.TA0005", "Execution", "AML.T0051", "LLM Prompt Injection", None),
    "AML.T0051.000": ("AML.TA0005", "Execution", "AML.T0051", "LLM Prompt Injection", "Direct"),
    "AML.T0051.001": ("AML.TA0005", "Execution", "AML.T0051", "LLM Prompt Injection", "Indirect"),
    "AML.T0093": (
        "AML.TA0004",
        "Initial Access",
        "AML.T0093",
        "Prompt Infiltration via Public-Facing Application",
        None,
    ),
    "AML.T0053": ("AML.TA0005", "Execution", "AML.T0053", "AI Agent Tool Invocation", None),
    "AML.T0080": ("AML.TA0006", "Persistence", "AML.T0080", "AI Agent Context Poisoning", None),
    "AML.T0080.000": ("AML.TA0006", "Persistence", "AML.T0080", "AI Agent Context Poisoning", "Memory"),
    "AML.T0080.001": ("AML.TA0006", "Persistence", "AML.T0080", "AI Agent Context Poisoning", "Thread"),
    "AML.T0099": ("AML.TA0006", "Persistence", "AML.T0099", "AI Agent Tool Data Poisoning", None),
    "AML.T0085": ("AML.TA0009", "Collection", "AML.T0085", "Data from AI Services", None),
    "AML.T0085.001": ("AML.TA0009", "Collection", "AML.T0085", "Data from AI Services", "AI Agent Tools"),
    "AML.T0086": ("AML.TA0010", "Exfiltration", "AML.T0086", "Exfiltration via AI Agent Tool Invocation", None),
    "AML.T0048": ("AML.TA0011", "Impact", "AML.T0048", "External Harms", None),
    "AML.T0048.000": ("AML.TA0011", "Impact", "AML.T0048", "External Harms", "Financial Harm"),
    "AML.T0101": ("AML.TA0011", "Impact", "AML.T0101", "Data Destruction via AI Agent Tool Invocation", None),
    "AML.T0012": ("AML.TA0004", "Initial Access", "AML.T0012", "Valid Accounts", None),
    "AML.T0073": ("AML.TA0007", "Defense Evasion", "AML.T0073", "Impersonation", None),
    "AML.T0091": (
        "AML.TA0015",
        "Lateral Movement",
        "AML.T0091",
        "Use Alternate Authentication Material",
        None,
    ),
    "AML.T0091.000": (
        "AML.TA0015",
        "Lateral Movement",
        "AML.T0091",
        "Use Alternate Authentication Material",
        "Application Access Token",
    ),
    "AML.T0081": ("AML.TA0006", "Persistence", "AML.T0081", "Modify AI Agent Configuration", None),
}

MITRE_ATTACK_CATALOG: dict[str, tuple[str, str, str, str, str | None]] = {
    "T1070": ("TA0005", "Defense Evasion", "T1070", "Indicator Removal", None),
    "T1078": ("TA0001", "Initial Access", "T1078", "Valid Accounts", None),
    "T1656": ("TA0005", "Defense Evasion", "T1656", "Impersonation", None),
    "T1550.001": (
        "TA0008",
        "Lateral Movement",
        "T1550",
        "Use Alternate Authentication Material",
        "Application Access Token",
    ),
}

_IDENTITY_BLOCK_SIGNALS: tuple[str, ...] = (
    "auth:",
    "identity_spoof",
    "unverified",
    "missing_token",
    "invalid_token",
    "agent_mismatch",
)


def _parse_timestamp(ts: Any) -> tuple[int, str]:
    if isinstance(ts, (int, float)):
        seconds = ts / 1000.0 if ts > 1e12 else float(ts)
        dt = datetime.fromtimestamp(seconds, tz=UTC)
    elif isinstance(ts, str) and ts.strip():
        raw = ts.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
    else:
        dt = datetime.now(UTC)

    epoch_ms = int(dt.timestamp() * 1000)
    iso_dt = dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch_ms, iso_dt


def _map_activity(event_type: str, tool: str, action: str) -> tuple[int, str, int, str]:
    if event_type == "policy_reload" or tool == "policy_reload":
        return 3, "Update", 600303, "API Activity: Update"
    if action == "egress" or tool in ("send_email", "reply_ticket", "web_fetch"):
        return 99, "Egress", 600399, "API Activity: Other"
    if tool.startswith(("list_", "search_")):
        return 5, "List", 600305, "API Activity: List"
    if tool.startswith(("get_", "lookup_", "read_")) or action == "read":
        return 2, "Read", 600302, "API Activity: Read"
    if tool.startswith("create_"):
        return 1, "Create", 600301, "API Activity: Create"
    if tool.startswith(("update_", "set_", "attach_")):
        return 3, "Update", 600303, "API Activity: Update"
    if tool.startswith("delete_"):
        return 4, "Delete", 600304, "API Activity: Delete"
    return 99, "Other", 600399, "API Activity: Other"


def _map_risk_bands(risk_score: int) -> tuple[int, str, int, str]:
    clamped = max(0, min(100, risk_score))
    if clamped <= 19:
        return 1, "Informational", 0, "Info"
    if clamped <= 39:
        return 2, "Low", 1, "Low"
    if clamped <= 69:
        return 3, "Medium", 2, "Medium"
    if clamped <= 89:
        return 4, "High", 3, "High"
    return 5, "Critical", 4, "Critical"


def _is_unverified_identity(record: dict[str, Any]) -> bool:
    if record.get("agent") == "unverified":
        return True
    signals = record.get("signals") or []
    return any(
        isinstance(sig, str) and any(marker in sig.lower() for marker in _IDENTITY_BLOCK_SIGNALS)
        for sig in signals
    )


def _map_outcome(
    record: dict[str, Any],
    *,
    is_policy_reload: bool,
) -> tuple[int, str, int, str, int, str, int, str, bool]:
    """Return (action_id, action, disposition_id, disposition, status_id, status, perm_id, perm, is_alert)."""
    if is_policy_reload:
        return 1, "Allowed", 17, "Logged", 1, "Success", 1, "Allowed", False

    decision = str(record.get("decision", "BLOCK"))
    sanitized = bool(record.get("sanitized", False))
    signals = record.get("signals") or []
    approved = record.get("approved")

    if decision == "ALLOW":
        return 1, "Allowed", 1, "Allowed", 1, "Success", 1, "Allowed", False

    if decision == "MONITOR":
        if sanitized:
            return 4, "Modified", 11, "Corrected", 1, "Success", 1, "Allowed", True
        return 1, "Allowed", 17, "Logged", 1, "Success", 1, "Allowed", bool(signals)

    if decision == "STEP_UP":
        if approved is True:
            return 1, "Allowed", 8, "Approved", 1, "Success", 1, "Allowed", True
        return 2, "Denied", 25, "Rejected", 2, "Failure", 2, "Denied", True

    # BLOCK
    if _is_unverified_identity(record):
        return 2, "Denied", 26, "Unauthorized", 2, "Failure", 2, "Denied", True
    return 2, "Denied", 2, "Blocked", 2, "Failure", 2, "Denied", True


def _build_attacks(threat_refs: dict[str, Any]) -> list[dict[str, Any]]:
    attacks: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for atlas_id in threat_refs.get("mitre_atlas") or []:
        if not isinstance(atlas_id, str) or not atlas_id:
            continue
        key = ("ATLAS", atlas_id)
        if key in seen:
            continue
        seen.add(key)

        entry = MITRE_ATLAS_CATALOG.get(atlas_id)
        if entry is not None:
            tactic_uid, tactic_name, tech_uid, tech_name, sub_name = entry
            attack: dict[str, Any] = {
                "version": "MITRE ATLAS 5.6.0",
                "tactic": {"uid": tactic_uid, "name": tactic_name},
                "technique": {"uid": tech_uid, "name": tech_name},
            }
            if sub_name is not None:
                attack["sub_technique"] = {"uid": atlas_id, "name": sub_name}
            attacks.append(attack)
        else:
            parent = atlas_id.rsplit(".", 1)[0] if "." in atlas_id and atlas_id.count(".") >= 2 else atlas_id
            attack = {
                "version": "MITRE ATLAS 5.6.0",
                "tactic": {"uid": "AML.TA0005", "name": "Execution"},
                "technique": {"uid": parent, "name": parent},
            }
            if parent != atlas_id:
                attack["sub_technique"] = {"uid": atlas_id, "name": atlas_id}
            attacks.append(attack)

    for attack_id in threat_refs.get("mitre_attack") or []:
        if not isinstance(attack_id, str) or not attack_id:
            continue
        key = ("ATTACK", attack_id)
        if key in seen:
            continue
        seen.add(key)

        entry = MITRE_ATTACK_CATALOG.get(attack_id)
        if entry is not None:
            tactic_uid, tactic_name, tech_uid, tech_name, sub_name = entry
            attack = {
                "version": "MITRE ATT&CK",
                "tactic": {"uid": tactic_uid, "name": tactic_name},
                "technique": {"uid": tech_uid, "name": tech_name},
            }
            if sub_name is not None:
                attack["sub_technique"] = {"uid": attack_id, "name": sub_name}
            attacks.append(attack)
        else:
            parent = attack_id.split(".", 1)[0] if "." in attack_id else attack_id
            attack = {
                "version": "MITRE ATT&CK",
                "tactic": {"uid": "TA0005", "name": "Defense Evasion"},
                "technique": {"uid": parent, "name": parent},
            }
            if parent != attack_id:
                attack["sub_technique"] = {"uid": attack_id, "name": attack_id}
            attacks.append(attack)

    return attacks


def _build_resources(record: dict[str, Any]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    target_res = str(record.get("resource") or "")
    action = str(record.get("action") or "")
    classification = str(record.get("classification") or "")

    if target_res:
        target_obj: dict[str, Any] = {
            "uid": target_res,
            "name": target_res,
            "type": "egress" if target_res.startswith("egress.") or action == "egress" else "data_source",
            "role_id": 1,
            "role": "Target",
        }
        if classification in CONFIDENTIALITY_MAP:
            cid, cname = CONFIDENTIALITY_MAP[classification]
            target_obj["data_classifications"] = [{"confidentiality_id": cid, "confidentiality": cname}]
        resources.append(target_obj)

    for item in record.get("tainted_resources") or []:
        if not isinstance(item, (list, tuple)) or len(item) < 1:
            continue
        res_id = str(item[0])
        res_cls = str(item[1]) if len(item) > 1 else ""
        if not res_id or res_id == target_res:
            continue
        rel_obj: dict[str, Any] = {
            "uid": res_id,
            "name": res_id,
            "type": "data_source",
            "role_id": 4,
            "role": "Related",
        }
        if res_cls in CONFIDENTIALITY_MAP:
            cid, cname = CONFIDENTIALITY_MAP[res_cls]
            rel_obj["data_classifications"] = [{"confidentiality_id": cid, "confidentiality": cname}]
        resources.append(rel_obj)

    return resources


def _event_uid(record: dict[str, Any]) -> str:
    run_id = str(record.get("run_id") or "")
    seq = record.get("seq", 0)
    prefix = run_id if run_id else "system"
    return f"{prefix}:{seq}"


def record_to_ocsf(record: dict[str, Any], *, prev_uid: str | None = None) -> dict[str, Any]:
    """Project a single canonical Audit Trail JSON record into an OCSF v1.10.0 API Activity (6003) event."""
    event_type = str(record.get("event_type") or "tool_call")
    tool = str(record.get("tool") or "")
    is_policy_reload = event_type == "policy_reload" or tool == "policy_reload"

    seq = int(record.get("seq", 0))
    run_id = str(record.get("run_id") or "")
    agent = str(record.get("agent") or ("system" if is_policy_reload else "unverified"))
    action = str(record.get("action") or "")
    decision = str(record.get("decision") or "BLOCK")
    reason = str(record.get("reason") or "")
    risk_score = int(record.get("risk_score", 0))
    clamped_risk = max(0, min(100, risk_score))
    trust_score = int(record.get("trust_score", 100))

    event_uid = _event_uid(record)
    epoch_ms, time_dt = _parse_timestamp(record.get("ts"))
    activity_id, activity_name, type_uid, type_name = _map_activity(event_type, tool, action)
    severity_id, severity, risk_level_id, risk_level = _map_risk_bands(clamped_risk)
    (
        action_id,
        action_label,
        disposition_id,
        disposition_label,
        status_id,
        status_label,
        perm_id,
        perm_label,
        is_alert,
    ) = _map_outcome(record, is_policy_reload=is_policy_reload)

    display_name = AGENT_DISPLAY_NAMES.get(agent, agent)
    if is_policy_reload:
        message = f"ZeroTrust AI Broker reloaded policy ({reason})" if reason else "ZeroTrust AI Broker reloaded policy"
    else:
        run_suffix = f" in {run_id}" if run_id else ""
        message = f"ZeroTrust AI Broker {decision} {agent} calling {tool}{run_suffix}"

    metadata: dict[str, Any] = {
        "version": OCSF_VERSION,
        "profiles": list(POLICY_RELOAD_PROFILES if is_policy_reload else TOOL_CALL_PROFILES),
        "sequence": seq,
        "uid": event_uid,
        "product": {
            "name": "ZeroTrust AI Broker",
            "vendor_name": "ZeroTrust AI",
            "version": __version__,
        },
    }
    if run_id:
        metadata["correlation_uid"] = run_id

    if is_policy_reload:
        src_endpoint = {"hostname": "zerotrust-broker", "svc_name": "policy-watcher"}
        actor = {"user": {"uid": agent, "name": display_name, "type_id": 3, "type": "System"}}
    else:
        src_endpoint = {"hostname": "sentinel-runner", "svc_name": "mcp-client"}
        actor = {"user": {"uid": agent, "name": display_name, "type_id": 4, "type": "Service"}}

    event: dict[str, Any] = {
        "category_uid": CATEGORY_UID,
        "category_name": CATEGORY_NAME,
        "class_uid": CLASS_UID,
        "class_name": CLASS_NAME,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "type_name": type_name,
        "time": epoch_ms,
        "time_dt": time_dt,
        "severity_id": severity_id,
        "severity": severity,
        "action_id": action_id,
        "action": action_label,
        "disposition_id": disposition_id,
        "disposition": disposition_label,
        "status_id": status_id,
        "status": status_label,
        "status_detail": reason,
        "message": message,
        "is_alert": is_alert,
        "risk_score": clamped_risk,
        "risk_level_id": risk_level_id,
        "risk_level": risk_level,
        "metadata": metadata,
        "src_endpoint": src_endpoint,
        "actor": actor,
    }

    policy_ids = [str(p) for p in (record.get("policy_ids") or []) if p]
    if policy_ids:
        auth_decision = "Allow" if action_id in (1, 4) else "Deny"
        event["authorizations"] = [
            {"decision": auth_decision, "policy": {"uid": pid, "name": pid}}
            for pid in policy_ids
        ]

    if not is_policy_reload:
        event["ai_agent"] = {
            "uid": agent,
            "name": display_name,
            "type_id": 1,
            "type": "Native",
        }
        event["ai_capability"] = {
            "name": tool,
            "type_id": 1,
            "type": "Tool",
            "source_id": 1,
            "source": "MCP",
            "transport_id": 2,
            "transport": "Streamable HTTP",
            "is_readonly": action == "read",
            "is_open_world": action == "egress",
        }
        event["ai_status"] = {
            "permission_result_id": perm_id,
            "permission_result": perm_label,
        }

    req_data = record.get("args") if isinstance(record.get("args"), dict) else {}
    if is_policy_reload and not req_data:
        req_data = {
            k: record[k]
            for k in ("policy_hash", "config_hash")
            if record.get(k)
        }
    event["api"] = {
        "operation": "policy_reload" if is_policy_reload else tool,
        "service": {"name": "zerotrust-broker" if is_policy_reload else "sentinel-sandbox-mcp"},
        "request": {"uid": event_uid, "data": req_data},
    }

    if not is_policy_reload:
        resources = _build_resources(record)
        if resources:
            event["resources"] = resources

    threat_refs = record.get("threat_refs") if isinstance(record.get("threat_refs"), dict) else {}
    attacks = _build_attacks(threat_refs)
    if attacks:
        event["attacks"] = attacks

    enrichments: list[dict[str, Any]] = []
    if not is_policy_reload:
        enrichments.append(
            {
                "name": "agent_trust_score",
                "value": str(trust_score),
                "provider": "ZeroTrust AI Adaptive Trust",
                "data": {
                    "trust_score": trust_score,
                    "scale_min": 0,
                    "scale_max": 100,
                },
            }
        )

    owasp_llm = list(threat_refs.get("owasp_llm") or [])
    owasp_agentic = list(threat_refs.get("owasp_agentic") or [])
    owasp_threats = list(threat_refs.get("owasp_agentic_threats") or [])
    all_owasp = owasp_llm + owasp_agentic + owasp_threats
    if all_owasp:
        enrichments.append(
            {
                "name": "owasp_taxonomy",
                "value": ",".join(all_owasp),
                "provider": "ZeroTrust AI Taxonomy Mapper",
                "data": {
                    "owasp_llm_2025": owasp_llm,
                    "owasp_agentic_2026": owasp_agentic,
                    "owasp_agentic_threats": owasp_threats,
                },
            }
        )
    if enrichments:
        event["enrichments"] = enrichments

    attestation: dict[str, Any] = {
        "chain_uid": "zerotrust-ai-audit-chain",
        "fingerprint": {
            "algorithm_id": 3,
            "algorithm": "SHA-256",
            "encoding_id": 1,
            "encoding": "Hex",
            "value": str(record.get("hash") or ""),
        },
        "signatures": [
            {
                "algorithm_id": 99,
                "algorithm": "Ed25519",
                "value": str(record.get("sig") or ""),
            }
        ],
    }
    if seq > 0 and record.get("prev_hash"):
        resolved_prev_uid = prev_uid if prev_uid is not None else f"{run_id or 'system'}:{seq - 1}"
        attestation["prev_event"] = {
            "uid": resolved_prev_uid,
            "fingerprint": {
                "algorithm_id": 3,
                "algorithm": "SHA-256",
                "encoding_id": 1,
                "encoding": "Hex",
                "value": str(record["prev_hash"]),
            },
        }
    event["attestation_list"] = [attestation]

    unmapped: dict[str, Any] = {
        "decision": decision,
        "executed": bool(record.get("executed", False)),
        "approved": record.get("approved"),
        "trust_score": trust_score,
        "remediation": str(record.get("remediation") or ""),
        "signals": list(record.get("signals") or []),
        "policy_ids": policy_ids,
    }
    for extra_key in (
        "key_id",
        "args_sha256",
        "output_sha256",
        "policy_hash",
        "config_hash",
        "monitored",
        "sanitized",
        "partial_coverage",
        "inspection_failed",
        "source_record",
        "source_field",
    ):
        if extra_key in record and record[extra_key] not in ("", None):
            unmapped[extra_key] = record[extra_key]
    event["unmapped"] = unmapped

    return event


def export_ocsf(
    log_path: str | Path,
    *,
    as_array: bool = False,
    out_path: str | Path | None = None,
) -> str:
    """Export an Audit Trail JSONL log to OCSF v1.10.0 NDJSON or JSON array without modifying the source log."""
    path = Path(log_path)
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    events: list[dict[str, Any]] = []
    prev_uid: str | None = None
    for line in lines:
        record = json.loads(line)
        ocsf_event = record_to_ocsf(record, prev_uid=prev_uid)
        events.append(ocsf_event)
        prev_uid = ocsf_event["metadata"]["uid"]

    if as_array:
        rendered = json.dumps(events, indent=2, ensure_ascii=False) + "\n"
    else:
        rendered = (
            "\n".join(json.dumps(evt, ensure_ascii=False) for evt in events) + ("\n" if events else "")
        )

    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")

    return rendered
