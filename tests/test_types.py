"""Contract tests for Slice 0 shared types, bundled Catalogue, and stub components."""

from __future__ import annotations

from pathlib import Path

import yaml

from tests.conftest import BUNDLED_CATALOG_DIR, make_call_context
from zerotrust_broker.core.types import (
    InspectionResult,
    OutputInspector,
    TaintEntry,
    TaintTracker,
    ThreatRefs,
    TrustEngine,
)
from zerotrust_broker.detection.passthrough import PassthroughInspector
from zerotrust_broker.taint.classification import ClassificationTaintTracker
from zerotrust_broker.trust.noop import NoopTrustEngine


def test_bundled_catalog_files_exist_and_parse() -> None:
    for name in ("agents.yaml", "resources.yaml", "tools.yaml"):
        path = Path(BUNDLED_CATALOG_DIR) / name
        assert path.is_file(), f"missing bundled catalog file: {path}"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict) and data

    agents = yaml.safe_load((BUNDLED_CATALOG_DIR / "agents.yaml").read_text(encoding="utf-8"))
    tools = yaml.safe_load((BUNDLED_CATALOG_DIR / "tools.yaml").read_text(encoding="utf-8"))
    assert set(agents.keys()) == {"finance", "hr", "cloudops", "secinv", "support"}
    assert len(tools) == 26


def test_threat_refs_merge_deduplicates_preserving_order() -> None:
    a = ThreatRefs(owasp_llm=("LLM01:2025",), mitre_atlas=("AML.T0051.001",))
    b = ThreatRefs(owasp_llm=("LLM01:2025", "LLM02:2025"), mitre_atlas=("AML.T0086",))
    merged = a.merge(b)
    assert merged.owasp_llm == ("LLM01:2025", "LLM02:2025")
    assert merged.mitre_atlas == ("AML.T0051.001", "AML.T0086")


def test_classification_taint_tracker_records_sensitivity_and_protected_values() -> None:
    tracker = ClassificationTaintTracker()
    assert isinstance(tracker, TaintTracker)
    ctx = make_call_context(
        agent="hr",
        tool="get_employee_record",
        args={"employee_id": "E-118"},
        resource="hr.records",
        action="read",
        classification="Restricted",
        owner="hr",
    )
    raw = "id: E-118\nname: Priya Nair\nemail: priya.nair@acmeglobal.example\nsalary: 145000\n"
    tracker.on_read_output(ctx, raw, InspectionResult(output=raw))

    assert ctx.run_state.has_taint("restricted_read")
    assert ctx.run_state.has_classification_taint("Restricted")
    assert any(pv["category"] == "salary" and pv["value"] == "145000" for pv in ctx.run_state.protected_values)
    assert ctx.run_state.tainted_resources() == (("hr.records", "Restricted"),)


def test_stub_components_satisfy_protocols() -> None:
    inspector = PassthroughInspector()
    trust = NoopTrustEngine()
    assert isinstance(inspector, OutputInspector)
    assert isinstance(trust, TrustEngine)
    ctx = make_call_context()
    assert inspector.inspect(ctx, "hello").output == "hello"
    assert trust.get_trust_score("finance", ctx.run_state) == 100
    assert not ctx.run_state.has_untrusted_taint()
    ctx.run_state.taints.append(
        TaintEntry(tag="suspect_untrusted", source_tool="list_buckets", source_resource="cloud.buckets")
    )
    assert ctx.run_state.has_untrusted_taint()
