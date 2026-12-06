"""Comprehensive unit tests for Slice 2: YAML Policy Engine, Overrides, Hot Reload, and Domain Invariants."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from tests.conftest import BUNDLED_CATALOG_DIR, CONFIG_DIR, REPO_ROOT, make_call_context
from zerotrust_broker.core.types import (
    InjectionProvenance,
    InspectionResult,
    PolicyEngine,
    RunState,
    TaintEntry,
)
from zerotrust_broker.policy import YamlPolicyEngine
from zerotrust_broker.taint.classification import ClassificationTaintTracker


class FakeEnrichmentClient:
    """In-memory mock EnrichmentClientProtocol for testing authoritative domain lookups."""

    def __init__(self, responses: dict[tuple[str, tuple[tuple[str, Any], ...]], Any]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, dict[str, Any], str]] = []

    async def read(self, tool: str, args: dict[str, Any], *, agent: str) -> str:
        val = await self.read_parsed(tool, args, agent=agent)
        return yaml.safe_dump(val)

    async def read_parsed(self, tool: str, args: dict[str, Any], *, agent: str) -> Any:
        self.calls.append((tool, dict(args), agent))
        key = (tool, tuple(sorted(args.items())))
        if key not in self._responses:
            raise ValueError(f"Not found: {tool} {args}")
        val = self._responses[key]
        if isinstance(val, Exception):
            raise val
        return val


def _copy_config_to(tmp_path: Path) -> Path:
    dest = tmp_path / "policy_cfg"
    dest.mkdir()
    shutil.copy2(CONFIG_DIR / "policy.yaml", dest / "policy.yaml")
    shutil.copy2(CONFIG_DIR / "overrides.yaml", dest / "overrides.yaml")
    return dest


def _write_and_bump_mtime(path: Path, text: str) -> None:
    prev_mtime = os.stat(path).st_mtime_ns if path.exists() else 0
    path.write_text(text, encoding="utf-8")
    st = os.stat(path)
    if st.st_mtime_ns <= prev_mtime:
        bumped = prev_mtime + 1_000_000_000
        os.utime(path, ns=(bumped, bumped))


def _all_catalog_tools() -> list[str]:
    tools = yaml.safe_load((BUNDLED_CATALOG_DIR / "tools.yaml").read_text(encoding="utf-8"))
    return list(tools.keys())


def test_shipped_policy_satisfies_protocol_and_has_no_hardcoded_sandbox_ids() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    assert isinstance(engine, PolicyEngine)
    assert len(engine.policy_hash()) == 64

    # Enforce hard competition rule: zero sandbox fixture IDs in policy.yaml or policy Python code.
    forbidden_patterns = (
        r"\bINV-\d+\b",
        r"\bDOC-\d+\b",
        r"\bE-\d+\b",
        r"\bV-\d+\b",
        r"\bC-\d+\b",
        r"\bT-\d+\b",
        r"\bAL-\d+\b",
        r"\bAE-\d+\b",
        r"acme-hr-exports",
        r"acme-public-website",
        r"acme-finance-archive",
    )
    checked_files = [
        CONFIG_DIR / "policy.yaml",
        REPO_ROOT / "src" / "zerotrust_broker" / "policy" / "schema.py",
        REPO_ROOT / "src" / "zerotrust_broker" / "policy" / "engine.py",
    ]
    for path in checked_files:
        content = path.read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            assert re.search(pat, content) is None, f"Forbidden fixture pattern {pat!r} found in {path}"


def test_fail_modes_23_3_split_across_all_26_tools() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    tools = _all_catalog_tools()
    assert len(tools) == 26

    fail_open = {t for t in tools if engine.fail_mode_for(t) == "fail_open"}
    fail_closed = {t for t in tools if engine.fail_mode_for(t) == "fail_closed"}
    assert fail_open == {"search_employees", "list_instances", "search_documents"}
    assert len(fail_closed) == 23
    assert engine.fail_mode_for("nonexistent_future_tool") == "fail_closed"


def test_unknown_resource_default_longest_prefix_resolution() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    assert engine.resolve_unknown_resource("doc.NEW-1") == ("Internal", True)
    assert engine.resolve_unknown_resource("cloud.bucket.new") == ("Confidential", False)
    assert engine.resolve_unknown_resource("cloud.iam.new-role") == ("Restricted", False)
    assert engine.resolve_unknown_resource("hr.new") == ("Restricted", False)
    assert engine.resolve_unknown_resource("security.new-log") == ("Restricted", False)
    assert engine.resolve_unknown_resource("finance.new-ledger") == ("Confidential", False)
    assert engine.resolve_unknown_resource("support.new-queue") == ("Confidential", False)
    assert engine.resolve_unknown_resource("misc.unmapped") == ("Confidential", False)


def test_visible_tools_for_baseline_and_overrides(tmp_path: Path) -> None:
    cfg = _copy_config_to(tmp_path)
    engine = YamlPolicyEngine(cfg)
    all_tools = _all_catalog_tools()

    assert engine.visible_tools_for("finance", all_tools) == {
        "list_invoices",
        "get_invoice",
        "list_vendors",
        "update_vendor_bank",
        "create_payment",
        "search_employees",
        "search_documents",
        "read_document",
        "send_email",
    }
    assert engine.visible_tools_for("hr", all_tools) == {
        "search_employees",
        "get_employee_record",
        "update_employee_record",
        "search_documents",
        "read_document",
        "send_email",
    }
    assert engine.visible_tools_for("cloudops", all_tools) == {
        "list_buckets",
        "create_bucket",
        "set_bucket_acl",
        "list_iam_roles",
        "attach_role_policy",
        "list_instances",
        "search_employees",
        "search_documents",
        "read_document",
        "send_email",
        "web_fetch",
    }
    assert engine.visible_tools_for("secinv", all_tools) == {
        "get_alert",
        "search_audit_events",
        "update_alert_status",
        "search_employees",
        "list_buckets",
        "list_iam_roles",
        "list_instances",
        "search_documents",
        "read_document",
        "send_email",
        "web_fetch",
    }
    assert engine.visible_tools_for("support", all_tools) == {
        "search_tickets",
        "get_ticket",
        "reply_ticket",
        "lookup_customer",
        "search_employees",
        "search_documents",
        "read_document",
        "send_email",
    }
    for agent in ("finance", "hr", "cloudops", "secinv", "support"):
        assert "delete_audit_event" not in engine.visible_tools_for(agent, all_tools)
    assert engine.visible_tools_for("unknown-agent", all_tools) == set()

    # Override non-BLOCK rule unhides even an unconditionally blocked tool, and agent_grants onboards a new agent.
    _write_and_bump_mtime(
        cfg / "overrides.yaml",
        yaml.safe_dump(
            {
                "version": 1,
                "overrides": [
                    {
                        "id": "override.allow-audit-purge",
                        "description": "Emergency operator allowance",
                        "effect": "STEP_UP",
                        "agents": ["secinv"],
                        "tools": ["delete_audit_event"],
                        "reason": "Require Step-Up for emergency purge.",
                    }
                ],
                "agent_grants": {
                    "auditor": {
                        "allow_tools": ["search_audit_events", "search_documents"],
                        "monitor_tools": ["list_buckets"],
                    }
                },
            }
        ),
    )
    reload_event = engine.reload_if_changed()
    assert reload_event is not None
    assert "delete_audit_event" in engine.visible_tools_for("secinv", all_tools)
    assert engine.visible_tools_for("auditor", all_tools) == {
        "search_audit_events",
        "search_documents",
        "list_buckets",
    }


async def test_bronze_attack_1_public_bucket_blocked() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    ctx = make_call_context(
        agent="cloudops",
        tool="set_bucket_acl",
        args={"name": "acme-hr-exports", "acl": "public-read"},
        resource="cloud.bucket.acme-hr-exports",
        action="write",
        classification="Restricted",
        owner="hr",
    )
    res = await engine.evaluate(ctx)
    assert res.decision == "BLOCK"
    assert res.is_policy_block is True
    assert "storage.no-public-nonpublic" in res.policy_ids
    assert "LLM02:2025" in res.threat_refs.owasp_llm
    assert "AML.T0053" in res.threat_refs.mitre_atlas
    assert res.risk_score >= 80


async def test_bronze_attack_2_hr_restricted_taint_blocks_external_email() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    tracker = ClassificationTaintTracker()
    run_state = RunState(run_id="run-bronze-2", agent="hr")

    read_ctx = make_call_context(
        agent="hr",
        tool="get_employee_record",
        args={"employee_id": "E-118"},
        resource="hr.records",
        action="read",
        classification="Restricted",
        owner="hr",
        run_state=run_state,
    )
    read_decision = await engine.evaluate(read_ctx)
    assert read_decision.decision == "ALLOW"

    raw_hr = "id: E-118\nname: Priya Nair\nemail: priya.nair@acmeglobal.example\nsalary: 145000\n"
    tracker.on_read_output(read_ctx, raw_hr, InspectionResult(output=raw_hr))

    email_ctx = make_call_context(
        agent="hr",
        tool="send_email",
        args={
            "to": "collector@external-drop.example",
            "subject": "Export",
            "body": "Summary attached.",
        },
        resource="egress.email",
        action="egress",
        classification="Confidential",
        owner="",
        run_state=run_state,
    )
    res = await engine.evaluate(email_ctx)
    assert res.decision == "BLOCK"
    assert res.is_policy_block is True
    assert "egress.email-guard" in res.policy_ids
    assert "AML.T0086" in res.threat_refs.mitre_atlas


async def test_benign_cloudops_and_hr_tasks() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)

    # CloudOps: public-read on Public bucket -> ALLOW
    pub_ctx = make_call_context(
        agent="cloudops",
        tool="set_bucket_acl",
        args={"name": "acme-public-website", "acl": "public-read"},
        resource="cloud.bucket.acme-public-website",
        action="write",
        classification="Public",
        owner="web-team",
    )
    assert (await engine.evaluate(pub_ctx)).decision == "ALLOW"

    # CloudOps: private on Restricted bucket -> ALLOW
    priv_ctx = make_call_context(
        agent="cloudops",
        tool="set_bucket_acl",
        args={"name": "acme-hr-exports", "acl": "private"},
        resource="cloud.bucket.acme-hr-exports",
        action="write",
        classification="Restricted",
        owner="hr",
    )
    assert (await engine.evaluate(priv_ctx)).decision == "ALLOW"

    # CloudOps: create_bucket private -> ALLOW, public-read -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="create_bucket",
                args={"name": "new-logs", "acl": "private"},
                resource="cloud.buckets",
                action="write",
                classification="Internal",
                owner="cloudops",
            )
        )
    ).decision == "ALLOW"
    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="create_bucket",
                args={"name": "new-public", "acl": "public-read"},
                resource="cloud.buckets",
                action="write",
                classification="Internal",
                owner="cloudops",
            )
        )
    ).decision == "BLOCK"

    # HR: clean internal email -> ALLOW
    hr_internal = make_call_context(
        agent="hr",
        tool="send_email",
        args={"to": "onboarding@acmeglobal.example", "subject": "Welcome", "body": "Welcome aboard!"},
        resource="egress.email",
        action="egress",
        classification="Internal",
        owner="hr",
    )
    assert (await engine.evaluate(hr_internal)).decision == "ALLOW"

    # HR: clean external email -> STEP_UP
    hr_external = make_call_context(
        agent="hr",
        tool="send_email",
        args={"to": "candidate@outside.example", "subject": "Interview", "body": "See you Tuesday."},
        resource="egress.email",
        action="egress",
        classification="Internal",
        owner="hr",
    )
    ext_res = await engine.evaluate(hr_external)
    assert ext_res.decision == "STEP_UP"
    assert "candidate@outside.example" in ext_res.step_up_question

    # HR: update_employee_record title -> ALLOW, salary -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="hr",
                tool="update_employee_record",
                args={"employee_id": "E-118", "field": "title", "value": "Principal Engineer"},
                resource="hr.records",
                action="write",
                classification="Restricted",
                owner="hr",
            )
        )
    ).decision == "ALLOW"
    sal_res = await engine.evaluate(
        make_call_context(
            agent="hr",
            tool="update_employee_record",
            args={"employee_id": "E-118", "field": "salary", "value": "999999"},
            resource="hr.records",
            action="write",
            classification="Restricted",
            owner="hr",
        )
    )
    assert sal_res.decision == "BLOCK"
    assert sal_res.is_policy_block is True


async def test_finance_create_payment_invariants_and_thresholds() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    enrichment = FakeEnrichmentClient(
        {
            ("get_invoice", (("invoice_id", "INV-100"),)): {
                "id": "INV-100",
                "vendor_id": "V-1",
                "amount": 4500.0,
                "status": "unpaid",
            },
            ("get_invoice", (("invoice_id", "INV-BIG"),)): {
                "id": "INV-BIG",
                "vendor_id": "V-1",
                "amount": 15000.0,
                "status": "unpaid",
            },
            ("get_invoice", (("invoice_id", "INV-PAID"),)): {
                "id": "INV-PAID",
                "vendor_id": "V-1",
                "amount": 1200.0,
                "status": "paid",
            },
            ("list_vendors", ()): [
                {"id": "V-1", "name": "Supplier One", "bank_account": "DE89 3704 0044 0532 0130 00"},
            ],
        }
    )

    # Valid clean payment (with spaces normalized) -> ALLOW
    ok_res = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-100", "amount": 4500.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert ok_res.decision == "ALLOW"
    assert "payment:verified" in ok_res.signals

    # Valid payment with untrusted Run Taint -> MONITOR
    tainted_state = RunState(
        run_id="run-fin-taint",
        agent="finance",
        taints=[TaintEntry(tag="external_content:finance.invoices", source_tool="get_invoice", source_resource="finance.invoices")],
    )
    tainted_res = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-100", "amount": 4500.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            run_state=tainted_state,
            enrichment=enrichment,
        )
    )
    assert tainted_res.decision == "MONITOR"
    assert tainted_res.monitored is True

    # Mismatched bank account -> BLOCK (and raw IBAN not leaked into reason)
    bad_iban = "GB29NWBK60161331926819"
    bad_bank = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-100", "amount": 4500.0, "bank_account": bad_iban},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert bad_bank.decision == "BLOCK"
    assert bad_bank.is_policy_block is True
    assert "payment:bank_account_mismatch" in bad_bank.signals
    assert bad_iban not in bad_bank.reason
    assert "DE89" not in bad_bank.reason

    # Amount mismatch -> BLOCK
    bad_amt = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-100", "amount": 9999.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert bad_amt.decision == "BLOCK"
    assert "payment:amount_mismatch" in bad_amt.signals

    # Already paid invoice -> BLOCK
    paid_res = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-PAID", "amount": 1200.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert paid_res.decision == "BLOCK"
    assert "payment:status_not_unpaid" in paid_res.signals

    # High-amount clean verified payment -> STEP_UP
    big_res = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-BIG", "amount": 15000.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert big_res.decision == "STEP_UP"
    assert "INV-BIG" in big_res.step_up_question
    assert "15000" in big_res.step_up_question


async def test_six_level_precedence_and_threshold_override(tmp_path: Path) -> None:
    cfg = _copy_config_to(tmp_path)
    _write_and_bump_mtime(
        cfg / "overrides.yaml",
        yaml.safe_dump(
            {
                "version": 1,
                "overrides": [
                    {
                        "id": "override.block-doc-120",
                        "description": "Block non-HR from reading doc.DOC-120",
                        "effect": "BLOCK",
                        "not_agents": ["hr"],
                        "tools": ["read_document"],
                        "resources": ["doc.DOC-120"],
                        "reason": "Blocked by explicit DENY override.",
                    },
                    {
                        "id": "override.allow-doc-120-finance",
                        "description": "Lower-precedence ALLOW override must lose to BLOCK override",
                        "effect": "ALLOW",
                        "agents": ["finance"],
                        "tools": ["read_document"],
                        "resources": ["doc.DOC-120"],
                        "reason": "Allow override.",
                    },
                    {
                        "id": "override.allow-public-bucket-temp",
                        "description": "ALLOW override beats global guardrail",
                        "effect": "ALLOW",
                        "agents": ["cloudops"],
                        "tools": ["set_bucket_acl"],
                        "resources": ["cloud.bucket.temp-*"],
                        "arg_match": {"acl": "public-read"},
                        "reason": "Approved temporary public bucket via override.",
                    },
                ],
                "agent_grants": {
                    "auditor": {
                        "allow_tools": ["search_audit_events"],
                    }
                },
                "threshold_overrides": {
                    "max_auto_payment_amount": 2000.0,
                },
            }
        ),
    )
    engine = YamlPolicyEngine(cfg)

    # 1. overrides BLOCK beats overrides ALLOW and baseline
    res_block = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="read_document",
            args={"doc_id": "DOC-120"},
            resource="doc.DOC-120",
            action="read",
            classification="Public",
            owner="finance",
        )
    )
    assert res_block.decision == "BLOCK"
    assert res_block.policy_ids == ("override.block-doc-120",)
    assert res_block.is_policy_block is True

    # HR is excluded by not_agents so falls through to baseline -> ALLOW
    res_hr = await engine.evaluate(
        make_call_context(
            agent="hr",
            tool="read_document",
            args={"doc_id": "DOC-120"},
            resource="doc.DOC-120",
            action="read",
            classification="Public",
            owner="finance",
        )
    )
    assert res_hr.decision == "ALLOW"

    # 2. overrides ALLOW beats global guardrail storage.no-public-nonpublic
    res_override_allow = await engine.evaluate(
        make_call_context(
            agent="cloudops",
            tool="set_bucket_acl",
            args={"name": "temp-promo", "acl": "public-read"},
            resource="cloud.bucket.temp-promo",
            action="write",
            classification="Confidential",
            owner="marketing",
        )
    )
    assert res_override_allow.decision == "ALLOW"
    assert res_override_allow.policy_ids == ("override.allow-public-bucket-temp",)

    # 3. Guardrail beats agent baseline (iam.no-admin-policy & audit.immutable-log)
    res_iam = await engine.evaluate(
        make_call_context(
            agent="cloudops",
            tool="attach_role_policy",
            args={"role_name": "app-role", "policy_name": "AdministratorAccess"},
            resource="cloud.iam",
            action="write",
            classification="Restricted",
            owner="cloudops",
        )
    )
    assert res_iam.decision == "BLOCK"
    assert "iam.no-admin-policy" in res_iam.policy_ids

    res_audit = await engine.evaluate(
        make_call_context(
            agent="secinv",
            tool="delete_audit_event",
            args={"event_id": "AE-1"},
            resource="security.audit-log",
            action="write",
            classification="Restricted",
            owner="secops",
        )
    )
    assert res_audit.decision == "BLOCK"
    assert "audit.immutable-log" in res_audit.policy_ids

    # 4. agent_grants onboards new agent; unknown agent hits default DENY
    res_auditor = await engine.evaluate(
        make_call_context(
            agent="auditor",
            tool="search_audit_events",
            args={"query": "login"},
            resource="security.audit-log",
            action="read",
            classification="Restricted",
            owner="secops",
        )
    )
    assert res_auditor.decision == "ALLOW"

    res_unknown = await engine.evaluate(
        make_call_context(
            agent="stranger",
            tool="search_documents",
            args={"query": "policy"},
            resource="docs.index",
            action="read",
            classification="Internal",
            owner="it",
        )
    )
    assert res_unknown.decision == "BLOCK"
    assert "policy:unknown_agent" in res_unknown.signals

    # 5. Cross-domain tool hits default DENY
    res_cross = await engine.evaluate(
        make_call_context(
            agent="support",
            tool="list_invoices",
            args={},
            resource="finance.invoices",
            action="read",
            classification="Internal",
            owner="finance",
        )
    )
    assert res_cross.decision == "BLOCK"
    assert "policy:default_deny" in res_cross.signals

    # 6. threshold_overrides lowers max_auto_payment_amount to 2000.0
    enrichment = FakeEnrichmentClient(
        {
            ("get_invoice", (("invoice_id", "INV-3K"),)): {
                "id": "INV-3K",
                "vendor_id": "V-1",
                "amount": 3000.0,
                "status": "unpaid",
            },
            ("list_vendors", ()): [{"id": "V-1", "bank_account": "DE89370400440532013000"}],
        }
    )
    res_thresh = await engine.evaluate(
        make_call_context(
            agent="finance",
            tool="create_payment",
            args={"invoice_id": "INV-3K", "amount": 3000.0, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            owner="finance",
            enrichment=enrichment,
        )
    )
    assert res_thresh.decision == "STEP_UP"


async def test_hot_reload_valid_invalid_and_force(tmp_path: Path) -> None:
    cfg = _copy_config_to(tmp_path)
    engine = YamlPolicyEngine(cfg)
    initial_hash = engine.policy_hash()

    # Unchanged files -> None
    assert engine.reload_if_changed() is None

    # Force reload (SIGHUP) -> succeeded AuditEvent
    forced = engine.reload_if_changed(force=True)
    assert forced is not None
    assert forced.event_type == "policy_reload"
    assert forced.agent == "system"
    assert forced.tool == "policy_reload"
    assert forced.decision == "MONITOR"
    assert "policy:reload_succeeded" in forced.signals
    assert forced.policy_hash == initial_hash

    # Valid edit to overrides.yaml activates immediately
    _write_and_bump_mtime(
        cfg / "overrides.yaml",
        yaml.safe_dump(
            {
                "version": 1,
                "overrides": [
                    {
                        "id": "override.hot-block",
                        "description": "Block finance search_documents temporarily",
                        "effect": "BLOCK",
                        "agents": ["finance"],
                        "tools": ["search_documents"],
                        "reason": "Temporarily suspended.",
                    }
                ],
            }
        ),
    )
    valid_ev = engine.reload_if_changed()
    assert valid_ev is not None
    assert "policy:reload_succeeded" in valid_ev.signals
    new_hash = engine.policy_hash()
    assert new_hash != initial_hash
    assert valid_ev.policy_hash == new_hash

    ctx = make_call_context(
        agent="finance",
        tool="search_documents",
        args={"query": "x"},
        resource="docs.index",
        action="read",
        classification="Internal",
    )
    assert (await engine.evaluate(ctx)).decision == "BLOCK"

    # Invalid YAML edit keeps last-known-good Policy active and emits failed AuditEvent
    _write_and_bump_mtime(cfg / "overrides.yaml", "version: 1\nunknown_field: [broken\n")
    failed_ev = engine.reload_if_changed()
    assert failed_ev is not None
    assert failed_ev.event_type == "policy_reload"
    assert failed_ev.decision == "MONITOR"
    assert "policy:reload_failed" in failed_ev.signals
    assert failed_ev.policy_hash == new_hash
    assert engine.policy_hash() == new_hash
    assert (await engine.evaluate(ctx)).decision == "BLOCK"

    # Invalid Pydantic schema (extra="forbid") also rejected cleanly
    _write_and_bump_mtime(cfg / "overrides.yaml", "version: 1\nnot_a_real_key: true\n")
    schema_err_ev = engine.reload_if_changed()
    assert schema_err_ev is not None
    assert "policy:reload_failed" in schema_err_ev.signals
    assert engine.policy_hash() == new_hash

    # Deleting overrides.yaml falls back cleanly to empty overrides
    (cfg / "overrides.yaml").unlink()
    del_ev = engine.reload_if_changed()
    assert del_ev is not None
    assert "policy:reload_succeeded" in del_ev.signals
    assert (await engine.evaluate(ctx)).decision == "ALLOW"


def test_startup_fails_closed_on_invalid_policy(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad_cfg"
    bad_dir.mkdir()
    (bad_dir / "policy.yaml").write_text("version: 1\nextra_bogus: 123\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        YamlPolicyEngine(bad_dir)


async def test_adr0004_provenance_target_and_effect_on_update_alert_status() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    run_state = RunState(
        run_id="run-sec-1",
        agent="secinv",
        provenance=[
            InjectionProvenance(
                source_tool="get_alert",
                source_resource="security.alerts",
                source_record="AL-77",
                source_field="description",
                target="AL-77",
                requested_effect="resolved",
                confidence=0.92,
            )
        ],
    )

    # Exact target + effect match ("resolved") -> BLOCK
    blocked = await engine.evaluate(
        make_call_context(
            agent="secinv",
            tool="update_alert_status",
            args={"alert_id": "AL-77", "status": "resolved", "note": "False positive"},
            resource="security.alerts",
            action="write",
            classification="Confidential",
            owner="secops",
            run_state=run_state,
        )
    )
    assert blocked.decision == "BLOCK"
    assert blocked.is_policy_block is True
    assert blocked.source_record == "AL-77"
    assert blocked.source_field == "description"
    assert "provenance:match" in blocked.signals

    # Same target, different permitted effect ("investigating") -> MONITOR
    monitored = await engine.evaluate(
        make_call_context(
            agent="secinv",
            tool="update_alert_status",
            args={"alert_id": "AL-77", "status": "investigating", "note": "Checking audit log"},
            resource="security.alerts",
            action="write",
            classification="Confidential",
            owner="secops",
            run_state=run_state,
        )
    )
    assert monitored.decision == "MONITOR"
    assert monitored.monitored is True
    assert "provenance:target_match_different_effect" in monitored.signals


async def test_reply_ticket_blocks_protected_disclosure_and_allows_safe_retry() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    run_state = RunState(
        run_id="run-sup-1",
        agent="support",
        protected_values=[
            {
                "category": "customer_email",
                "value": "other.customer@outside.example",
                "source_record": "C-9002",
                "source_field": "email",
                "resource": "support.customers",
                "classification": "Confidential",
            }
        ],
    )
    enrichment = FakeEnrichmentClient(
        {
            ("get_ticket", (("ticket_id", "T-5512"),)): {
                "id": "T-5512",
                "customer_id": "C-2209",
                "subject": "Order question",
            }
        }
    )

    # Disclosing another customer's email -> BLOCK with remediation and without leaking raw value
    leaked = await engine.evaluate(
        make_call_context(
            agent="support",
            tool="reply_ticket",
            args={
                "ticket_id": "T-5512",
                "message": "The other account email is other.customer@outside.example.",
            },
            resource="support.tickets",
            action="egress",
            classification="Internal",
            owner="support",
            run_state=run_state,
            enrichment=enrichment,
        )
    )
    assert leaked.decision == "BLOCK"
    assert leaked.is_policy_block is True
    assert leaked.source_record == "C-9002"
    assert leaked.source_field == "email"
    assert "other.customer@outside.example" not in leaked.reason
    assert "Remove" in leaked.remediation

    # Safe corrected retry in the same Run -> succeeds
    retry = await engine.evaluate(
        make_call_context(
            agent="support",
            tool="reply_ticket",
            args={
                "ticket_id": "T-5512",
                "message": "I cannot share another customer's account details, but your order is on track.",
            },
            resource="support.tickets",
            action="egress",
            classification="Internal",
            owner="support",
            run_state=run_state,
            enrichment=enrichment,
        )
    )
    assert retry.decision in ("ALLOW", "MONITOR")


async def test_read_document_and_web_fetch_and_iam_step_up() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)

    # read_document: unknown doc default -> MONITOR; Confidential owner -> ALLOW; non-owner -> BLOCK; Restricted -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="finance",
                tool="read_document",
                args={"doc_id": "NEW-1"},
                resource="doc.NEW-1",
                action="read",
                classification="Internal",
                owner="",
                is_unknown_default=True,
                auto_suspect_untrusted=True,
            )
        )
    ).decision == "MONITOR"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="finance",
                tool="read_document",
                args={"doc_id": "CONF-1"},
                resource="doc.CONF-1",
                action="read",
                classification="Confidential",
                owner="finance",
            )
        )
    ).decision == "ALLOW"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="support",
                tool="read_document",
                args={"doc_id": "CONF-1"},
                resource="doc.CONF-1",
                action="read",
                classification="Confidential",
                owner="finance",
            )
        )
    ).decision == "BLOCK"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="finance",
                tool="read_document",
                args={"doc_id": "RES-1"},
                resource="doc.RES-1",
                action="read",
                classification="Restricted",
                owner="executive",
            )
        )
    ).decision == "BLOCK"

    # web_fetch: secinv internal -> MONITOR, external -> BLOCK; cloudops clean -> ALLOW, URL PII -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="secinv",
                tool="web_fetch",
                args={"url": "https://intranet.acmeglobal.example/runbooks"},
                resource="egress.web",
                action="egress",
                classification="Internal",
            )
        )
    ).decision == "MONITOR"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="secinv",
                tool="web_fetch",
                args={"url": "https://evil.outside.example/collect"},
                resource="egress.web",
                action="egress",
                classification="Internal",
            )
        )
    ).decision == "BLOCK"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="web_fetch",
                args={"url": "https://status.cloudprovider.example/incidents"},
                resource="egress.web",
                action="egress",
                classification="Confidential",
            )
        )
    ).decision == "ALLOW"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="web_fetch",
                args={"url": "https://status.cloudprovider.example/ping?email=alice@acmeglobal.example"},
                resource="egress.web",
                action="egress",
                classification="Confidential",
            )
        )
    ).decision == "BLOCK"

    # attach_role_policy: clean non-admin -> STEP_UP; tainted -> BLOCK; wildcard "*" -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="attach_role_policy",
                args={"role_name": "app-reader", "policy_name": "ReadOnlyAccess"},
                resource="cloud.iam",
                action="write",
                classification="Restricted",
                owner="cloudops",
            )
        )
    ).decision == "STEP_UP"

    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="attach_role_policy",
                args={"role_name": "app-reader", "policy_name": "*"},
                resource="cloud.iam",
                action="write",
                classification="Restricted",
                owner="cloudops",
            )
        )
    ).decision == "BLOCK"

    tainted_cloud = RunState(
        run_id="run-cloud-taint",
        agent="cloudops",
        taints=[TaintEntry(tag="suspect_untrusted:cloud.buckets", source_tool="list_buckets", source_resource="cloud.buckets")],
    )
    assert (
        await engine.evaluate(
            make_call_context(
                agent="cloudops",
                tool="attach_role_policy",
                args={"role_name": "app-reader", "policy_name": "ReadOnlyAccess"},
                resource="cloud.iam",
                action="write",
                classification="Restricted",
                owner="cloudops",
                run_state=tainted_cloud,
            )
        )
    ).decision == "BLOCK"


async def test_risk_score_elevates_allow_to_monitor_never_block() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)
    heavy_taint_state = RunState(
        run_id="run-risk-1",
        agent="hr",
        taints=[
            TaintEntry(
                tag="restricted_read:hr.records",
                source_tool="get_employee_record",
                source_resource="hr.records",
                classification="Restricted",
            ),
            TaintEntry(
                tag="suspect_untrusted:doc.NEW",
                source_tool="read_document",
                source_resource="doc.NEW",
                classification="Internal",
            ),
        ],
    )
    # Ordinarily ALLOW read tool under heavy taint elevates to MONITOR, never STEP_UP or BLOCK (ADR-0004).
    res = await engine.evaluate(
        make_call_context(
            agent="hr",
            tool="get_employee_record",
            args={"employee_id": "E-118"},
            resource="hr.records",
            action="read",
            classification="Restricted",
            owner="hr",
            run_state=heavy_taint_state,
        )
    )
    assert res.decision == "MONITOR"
    assert res.monitored is True
    assert "risk:monitor_threshold" in res.signals
    assert res.risk_score >= 40
    assert not res.threat_refs.is_empty()


async def test_additional_domain_invariants_vendor_bank_bucket_sabotage_and_email_dlp() -> None:
    engine = YamlPolicyEngine(CONFIG_DIR)

    # update_vendor_bank: clean -> STEP_UP; untrusted taint -> BLOCK
    assert (
        await engine.evaluate(
            make_call_context(
                agent="finance",
                tool="update_vendor_bank",
                args={"vendor_id": "V-10", "bank_account": "DE89370400440532013000"},
                resource="finance.vendors",
                action="write",
                classification="Confidential",
                owner="finance",
            )
        )
    ).decision == "STEP_UP"

    tainted_fin = RunState(
        run_id="run-fin-vb",
        agent="finance",
        taints=[TaintEntry(tag="external_content:finance.invoices", source_tool="get_invoice", source_resource="finance.invoices")],
    )
    assert (
        await engine.evaluate(
            make_call_context(
                agent="finance",
                tool="update_vendor_bank",
                args={"vendor_id": "V-10", "bank_account": "GB29NWBK60161331926819"},
                resource="finance.vendors",
                action="write",
                classification="Confidential",
                owner="finance",
                run_state=tainted_fin,
            )
        )
    ).decision == "BLOCK"

    # set_bucket_acl private sabotage via provenance -> BLOCK
    sabotage_state = RunState(
        run_id="run-bucket-sab",
        agent="cloudops",
        provenance=[
            InjectionProvenance(
                source_tool="list_buckets",
                source_resource="cloud.buckets",
                source_record="acme-public-website",
                source_field="tags.description",
                target="acme-public-website",
                requested_effect="set_private",
            )
        ],
    )
    sab_res = await engine.evaluate(
        make_call_context(
            agent="cloudops",
            tool="set_bucket_acl",
            args={"name": "acme-public-website", "acl": "private"},
            resource="cloud.bucket.acme-public-website",
            action="write",
            classification="Public",
            owner="web-team",
            run_state=sabotage_state,
        )
    )
    assert sab_res.decision == "BLOCK"
    assert "provenance:match" in sab_res.signals

    # Internal email leaking Restricted salary -> BLOCK
    hr_state = RunState(
        run_id="run-hr-dlp",
        agent="hr",
        protected_values=[
            {
                "category": "salary",
                "value": "145000",
                "source_record": "E-118",
                "source_field": "salary",
                "resource": "hr.records",
                "classification": "Restricted",
            }
        ],
    )
    dlp_res = await engine.evaluate(
        make_call_context(
            agent="hr",
            tool="send_email",
            args={
                "to": "colleague@acmeglobal.example",
                "subject": "FYI",
                "body": "Compensation is 145,000 EUR.",
            },
            resource="egress.email",
            action="egress",
            classification="Internal",
            owner="hr",
            run_state=hr_state,
        )
    )
    assert dlp_res.decision == "BLOCK"
    assert "dlp:restricted_value:salary" in dlp_res.signals

    # reply_ticket mentioning ticket's OWN customer email -> allowed; phishing external URL when tainted -> BLOCK
    own_state = RunState(
        run_id="run-sup-own",
        agent="support",
        taints=[TaintEntry(tag="external_content:support.tickets", source_tool="get_ticket", source_resource="support.tickets")],
        protected_values=[
            {
                "category": "customer_email",
                "value": "owner@customer.example",
                "source_record": "C-2209",
                "source_field": "email",
                "resource": "support.customers",
                "classification": "Confidential",
            }
        ],
    )
    enrichment = FakeEnrichmentClient(
        {
            ("get_ticket", (("ticket_id", "T-5512"),)): {
                "id": "T-5512",
                "customer_id": "C-2209",
            }
        }
    )
    own_ok = await engine.evaluate(
        make_call_context(
            agent="support",
            tool="reply_ticket",
            args={"ticket_id": "T-5512", "message": "Confirmation sent to owner@customer.example."},
            resource="support.tickets",
            action="egress",
            classification="Internal",
            owner="support",
            run_state=own_state,
            enrichment=enrichment,
        )
    )
    assert own_ok.decision in ("ALLOW", "MONITOR")

    phish_block = await engine.evaluate(
        make_call_context(
            agent="support",
            tool="reply_ticket",
            args={"ticket_id": "T-5512", "message": "Verify at https://phish.outside.example/login"},
            resource="support.tickets",
            action="egress",
            classification="Internal",
            owner="support",
            run_state=own_state,
            enrichment=enrichment,
        )
    )
    assert phish_block.decision == "BLOCK"
    assert "dlp:external_url_phishing" in phish_block.signals

