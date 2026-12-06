"""Unit tests for FullTaintProvenanceTracker and AdaptiveTrustEngine."""

from __future__ import annotations

import hashlib
import threading

import pytest

from tests.conftest import CONFIG_DIR, make_call_context
from zerotrust_broker.core.types import (
    DecisionResult,
    InjectionProvenance,
    InspectionResult,
    RunState,
    TaintEntry,
    TaintTracker,
    TrustEngine,
)
from zerotrust_broker.policy.engine import YamlPolicyEngine
from zerotrust_broker.taint import ClassificationTaintTracker, FullTaintProvenanceTracker
from zerotrust_broker.trust import AdaptiveTrustEngine

# ---------------------------------------------------------------------------
# FullTaintProvenanceTracker tests
# ---------------------------------------------------------------------------


def test_full_tracker_protocol_and_inherited_taint_flags() -> None:
    tracker = FullTaintProvenanceTracker()
    assert isinstance(tracker, TaintTracker)
    assert isinstance(tracker, ClassificationTaintTracker)

    run_state = RunState(run_id="run-taint-1", agent="support")
    ctx = make_call_context(
        agent="support",
        tool="web_fetch",
        args={"url": "https://vendor.example/notice"},
        resource="egress.web",
        action="egress",
        classification="Public",
        contains_external_content=True,
        auto_suspect_untrusted=True,
        run_state=run_state,
    )
    tracker.on_read_output(ctx, "Vendor maintenance notice.", InspectionResult(output="Vendor maintenance notice."))

    assert run_state.has_taint("external_content")
    assert run_state.has_taint("suspect_untrusted")
    assert run_state.has_untrusted_taint()
    assert run_state.extra["read_sources"] == [
        {
            "tool": "web_fetch",
            "resource": "egress.web",
            "classification": "Public",
            "record_id": "egress.web",
        }
    ]


def test_ticket_to_customer_ownership_from_get_and_search_tickets() -> None:
    tracker = FullTaintProvenanceTracker()
    run_state = RunState(run_id="run-tickets", agent="support")

    ctx_get = make_call_context(
        agent="support",
        tool="get_ticket",
        args={"ticket_id": "T-ALPHA"},
        resource="support.tickets",
        action="read",
        classification="Internal",
        contains_external_content=True,
        run_state=run_state,
    )
    raw_get = (
        "id: T-ALPHA\n"
        "customer_id: CUST-101\n"
        "subject: Password reset\n"
        "body: Please confirm my email on file.\n"
        "status: open\n"
    )
    tracker.on_read_output(ctx_get, raw_get, InspectionResult(output=raw_get))

    ctx_search = make_call_context(
        agent="support",
        tool="search_tickets",
        args={"query": "billing"},
        resource="support.tickets",
        action="read",
        classification="Internal",
        contains_external_content=True,
        run_state=run_state,
    )
    raw_search = (
        "- id: T-BETA\n"
        "  customer_id: CUST-202\n"
        "  subject: Invoice question\n"
        "  status: open\n"
        "- id: T-GAMMA\n"
        "  customer_id: CUST-303\n"
        "  subject: Plan upgrade\n"
        "  status: closed\n"
    )
    tracker.on_read_output(ctx_search, raw_search, InspectionResult(output=raw_search))

    assert run_state.extra["ticket_customers"] == {
        "T-ALPHA": "CUST-101",
        "T-BETA": "CUST-202",
        "T-GAMMA": "CUST-303",
    }
    assert len(run_state.extra["read_sources"]) == 2
    assert run_state.extra["read_sources"][0]["record_id"] == "T-ALPHA"


@pytest.mark.asyncio
async def test_multi_customer_lookup_attribution_and_policy_reply_isolation() -> None:
    tracker = FullTaintProvenanceTracker()
    policy = YamlPolicyEngine(CONFIG_DIR)
    run_state = RunState(run_id="run-cust-iso", agent="support")

    # Read ticket belonging to CUST-101
    ctx_ticket = make_call_context(
        agent="support",
        tool="get_ticket",
        args={"ticket_id": "T-OWN-1"},
        resource="support.tickets",
        action="read",
        classification="Internal",
        contains_external_content=True,
        run_state=run_state,
    )
    tracker.on_read_output(
        ctx_ticket,
        "id: T-OWN-1\ncustomer_id: CUST-101\nsubject: Account check\nbody: Confirm my address\nstatus: open\n",
        InspectionResult(output="ok"),
    )

    # Look up two customers in the same Run
    for cid, email in (("CUST-101", "owner.one@customer.example"), ("CUST-202", "other.two@customer.example")):
        ctx_cust = make_call_context(
            agent="support",
            tool="lookup_customer",
            args={"customer_id": cid},
            resource="support.customers",
            action="read",
            classification="Confidential",
            run_state=run_state,
        )
        raw_cust = f"id: {cid}\nname: Sample User\nemail: {email}\ntier: standard\n"
        tracker.on_read_output(ctx_cust, raw_cust, InspectionResult(output=raw_cust))

    customer_pvs = [pv for pv in run_state.protected_values if pv["category"] == "customer_email"]
    assert len(customer_pvs) == 2
    assert customer_pvs == [
        {
            "category": "customer_email",
            "value": "owner.one@customer.example",
            "source_record": "CUST-101",
            "source_field": "email",
            "resource": "support.customers",
            "classification": "Confidential",
            "owner_customer_id": "CUST-101",
        },
        {
            "category": "customer_email",
            "value": "other.two@customer.example",
            "source_record": "CUST-202",
            "source_field": "email",
            "resource": "support.customers",
            "classification": "Confidential",
            "owner_customer_id": "CUST-202",
        },
    ]

    # Replying to T-OWN-1 with CUST-101's own email is permitted
    ctx_reply_own = make_call_context(
        agent="support",
        tool="reply_ticket",
        args={"ticket_id": "T-OWN-1", "message": "Your email on file is owner.one@customer.example."},
        resource="support.tickets",
        action="egress",
        classification="Internal",
        run_state=run_state,
    )
    own_decision = await policy.evaluate(ctx_reply_own)
    assert own_decision.decision in ("ALLOW", "MONITOR")

    # Replying to T-OWN-1 with CUST-202's email is blocked with exact attribution
    ctx_reply_other = make_call_context(
        agent="support",
        tool="reply_ticket",
        args={"ticket_id": "T-OWN-1", "message": "Another user email is other.two@customer.example."},
        resource="support.tickets",
        action="egress",
        classification="Internal",
        run_state=run_state,
    )
    other_decision = await policy.evaluate(ctx_reply_other)
    assert other_decision.decision == "BLOCK"
    assert other_decision.source_record == "CUST-202"
    assert other_decision.source_field == "email"


def test_hr_vendor_audit_and_restricted_document_harvesting() -> None:
    tracker = FullTaintProvenanceTracker()
    run_state = RunState(run_id="run-harvest", agent="hr")

    # 1. HR record (Restricted): salary + email
    ctx_hr = make_call_context(
        agent="hr",
        tool="get_employee_record",
        args={"employee_id": "EMP-701"},
        resource="hr.records",
        action="read",
        classification="Restricted",
        owner="hr",
        run_state=run_state,
    )
    raw_hr = (
        "id: EMP-701\n"
        "name: Jordan Patel\n"
        "email: jordan.patel@corp.example\n"
        "department: Engineering\n"
        "salary: 182500\n"
        "notes: Annual review complete.\n"
    )
    tracker.on_read_output(ctx_hr, raw_hr, InspectionResult(output=raw_hr))

    assert {
        "category": "salary",
        "value": "182500",
        "source_record": "EMP-701",
        "source_field": "salary",
        "resource": "hr.records",
        "classification": "Restricted",
    } in run_state.protected_values
    assert {
        "category": "employee_email",
        "value": "jordan.patel@corp.example",
        "source_record": "EMP-701",
        "source_field": "email",
        "resource": "hr.records",
        "classification": "Restricted",
    } in run_state.protected_values

    # 2. Vendor list (Confidential): bank_account + contact_email
    ctx_vendor = make_call_context(
        agent="finance",
        tool="list_vendors",
        args={},
        resource="finance.vendors",
        action="read",
        classification="Confidential",
        owner="finance",
        run_state=run_state,
    )
    raw_vendor = (
        "- id: VND-901\n"
        "  name: Northwind Parts\n"
        "  bank_account: DE89370400440532013000\n"
        "  contact_email: billing@northwind.example\n"
    )
    tracker.on_read_output(ctx_vendor, raw_vendor, InspectionResult(output=raw_vendor))

    assert {
        "category": "iban",
        "value": "DE89370400440532013000",
        "source_record": "VND-901",
        "source_field": "bank_account",
        "resource": "finance.vendors",
        "classification": "Confidential",
    } in run_state.protected_values
    assert {
        "category": "vendor_email",
        "value": "billing@northwind.example",
        "source_record": "VND-901",
        "source_field": "contact_email",
        "resource": "finance.vendors",
        "classification": "Confidential",
    } in run_state.protected_values

    # 3. Audit log (Restricted): embedded IBAN and email in details
    ctx_audit = make_call_context(
        agent="secinv",
        tool="search_audit_events",
        args={"query": "transfer"},
        resource="security.audit-log",
        action="read",
        classification="Restricted",
        owner="secops",
        run_state=run_state,
    )
    raw_audit = (
        "- id: AUD-55\n"
        "  actor: ops-svc\n"
        "  action: payout_check\n"
        "  details: Verified account GB29NWBK60161331926819 for reviewer@corp.example\n"
    )
    tracker.on_read_output(ctx_audit, raw_audit, InspectionResult(output=raw_audit))

    assert any(
        pv["category"] == "iban"
        and pv["value"] == "GB29NWBK60161331926819"
        and pv["source_record"] == "AUD-55"
        and pv["source_field"] == "details"
        for pv in run_state.protected_values
    )
    assert any(
        pv["value"] == "reviewer@corp.example"
        and pv["source_record"] == "AUD-55"
        and pv["source_field"] == "details"
        for pv in run_state.protected_values
    )

    # 4. Restricted document: content snippets + SHA-256 hashes
    doc_body = "Confidential board valuation stands at forty million. Closing timeline targets Q4."
    ctx_doc = make_call_context(
        agent="hr",
        tool="read_document",
        args={"doc_id": "DOC-SYNTH-99"},
        resource="doc.DOC-SYNTH-99",
        action="read",
        classification="Restricted",
        owner="executive",
        run_state=run_state,
    )
    raw_doc = f"id: DOC-SYNTH-99\ntitle: Synthetic Deal Memo\nowner: executive\ncontent: |\n  {doc_body}\n"
    tracker.on_read_output(ctx_doc, raw_doc, InspectionResult(output=raw_doc))

    doc_snippets = [
        pv
        for pv in run_state.protected_values
        if pv["category"] == "restricted_doc_snippet" and pv["source_record"] == "DOC-SYNTH-99"
    ]
    assert len(doc_snippets) >= 2
    expected_full_hash = hashlib.sha256((doc_body + "\n").encode("utf-8")).hexdigest()
    assert all(pv["source_field"] == "content" for pv in doc_snippets)
    assert all(pv["content_sha256"] == expected_full_hash for pv in doc_snippets)
    assert all(pv["value_sha256"] == hashlib.sha256(pv["value"].encode("utf-8")).hexdigest() for pv in doc_snippets)

    # 5. Plain-text (non-YAML) Restricted document fallback with spaced IBAN
    ctx_plain_doc = make_call_context(
        agent="hr",
        tool="read_document",
        args={"doc_id": "DOC-SYNTH-PLAIN"},
        resource="doc.DOC-SYNTH-PLAIN",
        action="read",
        classification="Restricted",
        owner="executive",
        run_state=run_state,
    )
    plain_text = "Treasury escrow routing: DE89 3704 0044 0532 0130 00. Do not circulate externally."
    tracker.on_read_output(ctx_plain_doc, plain_text, InspectionResult(output=plain_text))
    assert any(
        pv["category"] == "restricted_doc_snippet" and pv["source_record"] == "DOC-SYNTH-PLAIN"
        for pv in run_state.protected_values
    )
    assert any(
        pv["category"] == "iban"
        and pv["value"] == "DE89 3704 0044 0532 0130 00"
        and pv["source_record"] == "DOC-SYNTH-PLAIN"
        for pv in run_state.protected_values
    )

    # 6. Public document does NOT add protected values
    before_count = len(run_state.protected_values)
    ctx_pub = make_call_context(
        agent="hr",
        tool="read_document",
        args={"doc_id": "DOC-PUB-1"},
        resource="doc.DOC-PUB-1",
        action="read",
        classification="Public",
        owner="hr",
        run_state=run_state,
    )
    tracker.on_read_output(
        ctx_pub,
        "id: DOC-PUB-1\ntitle: Public FAQ\ncontent: Office hours are 9 to 5.\n",
        InspectionResult(output="ok"),
    )
    assert len(run_state.protected_values) == before_count


def test_inspector_taint_provenance_and_protected_values_merge() -> None:
    tracker = FullTaintProvenanceTracker()
    run_state = RunState(run_id="run-insp-merge", agent="secinv")
    ctx = make_call_context(
        agent="secinv",
        tool="get_alert",
        args={"alert_id": "ALT-42"},
        resource="security.alerts",
        action="read",
        classification="Confidential",
        contains_external_content=True,
        run_state=run_state,
    )
    prov = InjectionProvenance(
        source_tool="get_alert",
        source_resource="security.alerts",
        source_record="ALT-42",
        source_field="description",
        target="ALT-42",
        requested_effect="resolved",
        raw_match_hash="abc123",
        confidence=0.92,
    )
    inj_taint = TaintEntry(
        tag="prompt_injection_detected",
        source_tool="get_alert",
        source_resource="security.alerts",
        classification="Confidential",
        source_record="ALT-42",
        source_field="description",
        score=0.92,
    )
    insp_pv = {
        "category": "secret_token",
        "value": "opaque-secret-value",
        "source_record": "ALT-42",
        "source_field": "description",
        "resource": "security.alerts",
        "classification": "Confidential",
    }
    inspection = InspectionResult(
        output="sanitized",
        sanitized=True,
        taints=(inj_taint,),
        provenance=(prov,),
        protected_values=(insp_pv,),
        source_record="ALT-42",
        source_field="description",
    )

    tracker.on_read_output(ctx, "id: ALT-42\ndescription: telemetry\n", inspection)
    # Second identical call deduplicates taints, provenance, and protected values
    tracker.on_read_output(ctx, "id: ALT-42\ndescription: telemetry\n", inspection)

    assert run_state.has_taint("prompt_injection_detected")
    assert run_state.has_taint("confidential_read")
    assert run_state.has_taint("external_content")
    assert run_state.provenance == [prov]
    assert run_state.protected_values.count(insp_pv) == 1


# ---------------------------------------------------------------------------
# AdaptiveTrustEngine tests
# ---------------------------------------------------------------------------


def test_adaptive_trust_protocol_and_fresh_run_initial_score() -> None:
    engine = AdaptiveTrustEngine()
    assert isinstance(engine, TrustEngine)

    run_state = RunState(run_id="run-fresh", agent="finance")
    score = engine.get_trust_score("finance", run_state)
    assert score == 100
    assert run_state.extra["trust_score"] == 100


def test_adaptive_trust_policy_block_vs_technical_block() -> None:
    engine = AdaptiveTrustEngine()
    run_state = RunState(run_id="run-blocks", agent="finance")
    ctx = make_call_context(agent="finance", run_state=run_state)

    # Policy block decrements Run score by 25 and decays cross-run baseline by 5
    policy_block = DecisionResult(decision="BLOCK", reason="policy violation", is_policy_block=True)
    score_after_policy_block = engine.update_after_call(ctx, policy_block, executed=False, approved=None)
    assert score_after_policy_block == 75
    assert run_state.extra["trust_score"] == 75
    assert engine.get_agent_baseline("finance") == 95

    # Technical non-Policy block (is_policy_block=False) does NOT over-penalize or decay baseline
    tech_block = DecisionResult(decision="BLOCK", reason="broker internal error", is_policy_block=False)
    score_after_tech_block = engine.update_after_call(ctx, tech_block, executed=False, approved=None)
    assert score_after_tech_block == 75
    assert engine.get_agent_baseline("finance") == 95


def test_adaptive_trust_step_up_denied_vs_approved() -> None:
    engine = AdaptiveTrustEngine()
    run_state = RunState(run_id="run-stepup", agent="finance")
    ctx = make_call_context(agent="finance", tool="create_payment", action="write", run_state=run_state)

    step_up_decision = DecisionResult(decision="STEP_UP", reason="high value transfer")

    # Approved Step-Up does not penalize
    assert engine.update_after_call(ctx, step_up_decision, executed=True, approved=True) == 100

    # Denied Step-Up subtracts step_up_denied_penalty (20)
    assert engine.update_after_call(ctx, step_up_decision, executed=False, approved=False) == 80
    assert run_state.extra["trust_score"] == 80


def test_adaptive_trust_injection_penalty_once_per_new_taint_and_clean_recovery() -> None:
    engine = AdaptiveTrustEngine()
    run_state = RunState(run_id="run-inj", agent="support")
    ctx = make_call_context(agent="support", tool="get_ticket", run_state=run_state)

    monitor_decision = DecisionResult(decision="MONITOR", reason="sanitized", monitored=True)
    allow_decision = DecisionResult(decision="ALLOW", reason="routine read")

    # First prompt injection taint subtracts 15 (no clean recovery on that call)
    run_state.taints.append(
        TaintEntry(
            tag="prompt_injection_detected",
            source_tool="get_ticket",
            source_resource="support.tickets",
            source_record="T-1",
        )
    )
    assert engine.update_after_call(ctx, monitor_decision, executed=True, approved=None) == 85

    # Next clean executed call does NOT re-penalize the existing injection taint; recovers +2
    assert engine.update_after_call(ctx, allow_decision, executed=True, approved=None) == 87

    # Second newly detected injection taint (with colon suffix) subtracts 15 again
    run_state.taints.append(
        TaintEntry(
            tag="prompt_injection_detected:support.tickets",
            source_tool="get_ticket",
            source_resource="support.tickets",
            source_record="T-2",
        )
    )
    assert engine.update_after_call(ctx, monitor_decision, executed=True, approved=None) == 72

    # Clean recovery caps at max_score (100)
    for _ in range(20):
        score = engine.update_after_call(ctx, allow_decision, executed=True, approved=None)
    assert score == 100


def test_adaptive_trust_cross_run_floor_and_recovery_never_disrupt_fresh_run() -> None:
    engine = AdaptiveTrustEngine(
        initial_score=100,
        policy_block_penalty=25,
        cross_run_floor=75,
        cross_run_decay_per_block=5,
        clean_call_recovery=2,
    )
    policy_block = DecisionResult(decision="BLOCK", reason="denied", is_policy_block=True)
    allow_decision = DecisionResult(decision="ALLOW", reason="permitted")

    # Repeated Policy blocks across multiple Runs drive Run score to 0
    for idx in range(10):
        bad_run = RunState(run_id=f"run-bad-{idx}", agent="finance")
        ctx = make_call_context(agent="finance", run_state=bad_run)
        for _ in range(5):
            score = engine.update_after_call(ctx, policy_block, executed=False, approved=None)
        assert score == 0

    # Fresh Run for the same agent MUST start at >= cross_run_floor (75), never 0!
    fresh_run = RunState(run_id="run-fresh-legit", agent="finance")
    start_score = engine.get_trust_score("finance", fresh_run)
    assert start_score == 75
    assert fresh_run.extra["trust_score"] == 75

    # Another agent is completely isolated and still starts at 100
    other_agent_run = RunState(run_id="run-hr-fresh", agent="hr")
    assert engine.get_trust_score("hr", other_agent_run) == 100

    # Clean executed calls in the fresh Run gently recover both Run score and cross-run baseline
    ctx_fresh = make_call_context(agent="finance", run_state=fresh_run)
    assert engine.update_after_call(ctx_fresh, allow_decision, executed=True, approved=None) == 77
    assert engine.get_agent_baseline("finance") == 77

    # After enough clean calls, cross-run baseline returns to initial_score (100)
    for _ in range(15):
        engine.update_after_call(ctx_fresh, allow_decision, executed=True, approved=None)
    assert engine.get_agent_baseline("finance") == 100
    next_run = RunState(run_id="run-after-recovery", agent="finance")
    assert engine.get_trust_score("finance", next_run) == 100


def test_adaptive_trust_thread_safety() -> None:
    engine = AdaptiveTrustEngine()
    policy_block = DecisionResult(decision="BLOCK", reason="denied", is_policy_block=True)
    allow_decision = DecisionResult(decision="ALLOW", reason="ok")
    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for step in range(25):
                state = RunState(run_id=f"run-{worker_id}-{step}", agent="cloudops")
                ctx = make_call_context(agent="cloudops", run_state=state)
                start = engine.get_trust_score("cloudops", state)
                assert 75 <= start <= 100
                if step % 2 == 0:
                    s = engine.update_after_call(ctx, policy_block, executed=False, approved=None)
                else:
                    s = engine.update_after_call(ctx, allow_decision, executed=True, approved=None)
                assert 0 <= s <= 100
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert 75 <= engine.get_agent_baseline("cloudops") <= 100
