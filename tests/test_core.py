"""Async unit tests for Slice 1: Core MCP Broker contract shell, Catalogue, auth, registry, and CLI."""

from __future__ import annotations

import os
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool
from pydantic import ValidationError

from tests.conftest import BUNDLED_CATALOG_DIR, CONFIG_DIR
from zerotrust_broker.cli import DEFAULT_APPROVER_URL, _resolve_approver_url
from zerotrust_broker.core.approver import StepUpApprover
from zerotrust_broker.core.auth import verify_agent_identity
from zerotrust_broker.core.catalog import CatalogLoader
from zerotrust_broker.core.enrichment import EnrichmentClient
from zerotrust_broker.core.registry import (
    BrokerConfig,
    BrokerRuntime,
    ComponentSpec,
    PipelineConfig,
    ServerConfig,
    compute_config_hash,
    instantiate_component,
    interpolate_env,
    load_broker_config,
    resolve_component,
)
from zerotrust_broker.core.run_store import BoundedRunStore
from zerotrust_broker.core.server import (
    UNVERIFIED_THREAT_REFS,
    WITHHELD_OUTPUT_NOTICE,
    BrokerHandlers,
    build_broker_server,
)
from zerotrust_broker.core.types import (
    AGENT_META_KEY,
    DECISION_META_KEY,
    REASON_META_KEY,
    AuditEvent,
    DecisionResult,
    EnrichmentClientProtocol,
    FailMode,
    InspectionResult,
    TaintEntry,
    ToolCallContext,
)
from zerotrust_broker.detection.passthrough import PassthroughInspector
from zerotrust_broker.taint.classification import ClassificationTaintTracker
from zerotrust_broker.trust.noop import NoopTrustEngine

# ---------------------------------------------------------------------------
# Fakes for isolated Slice 1 core tests (no dependency on Slices 2/3/4)
# ---------------------------------------------------------------------------


class FakePolicyEngine:
    def __init__(
        self,
        *,
        decisions: dict[str, DecisionResult] | None = None,
        visible: dict[str, set[str]] | None = None,
        fail_modes: dict[str, FailMode] | None = None,
        raise_on_tools: set[str] | None = None,
        reload_event: AuditEvent | None = None,
        raise_on_reload: bool = False,
        unknown_default: tuple[str, bool] = ("Confidential", True),
    ) -> None:
        self.decisions = decisions or {}
        self.visible = visible or {}
        self.fail_modes = fail_modes or {}
        self.raise_on_tools = raise_on_tools or set()
        self.pending_reload_event = reload_event
        self.raise_on_reload = raise_on_reload
        self.unknown_default = unknown_default
        self.reload_calls = 0

    def reload_if_changed(self, force: bool = False) -> AuditEvent | None:
        self.reload_calls += 1
        if self.raise_on_reload:
            raise RuntimeError("corrupted policy.yaml")
        ev = self.pending_reload_event
        self.pending_reload_event = None
        return ev

    def policy_hash(self) -> str:
        return "policy-hash-test-123"

    def resolve_unknown_resource(self, resource_id: str) -> tuple[str, bool]:
        if resource_id.startswith("cloud.bucket."):
            return ("Confidential", False)
        return self.unknown_default

    def fail_mode_for(self, tool: str) -> FailMode:
        return self.fail_modes.get(tool, "fail_closed")

    def visible_tools_for(self, agent: str, all_tools: list[str]) -> set[str]:
        if agent in self.visible:
            return self.visible[agent]
        return set(all_tools)

    async def evaluate(self, ctx: ToolCallContext) -> DecisionResult:
        if ctx.tool in self.raise_on_tools:
            raise RuntimeError(f"boom in decide() for {ctx.tool}")
        return self.decisions.get(ctx.tool, DecisionResult(decision="ALLOW", reason="allowed by test policy"))


class FakeAuditSink:
    def __init__(self, *, healthy: bool = True, fail_write: bool = False) -> None:
        self._healthy = healthy
        self.fail_write = fail_write
        self.events: list[AuditEvent] = []
        self.closed = False

    @property
    def healthy(self) -> bool:
        return self._healthy

    @healthy.setter
    def healthy(self, value: bool) -> None:
        self._healthy = value

    def write(self, event: AuditEvent) -> dict[str, Any]:
        if self.fail_write:
            self._healthy = False
            raise OSError("disk full")
        self.events.append(event)
        return asdict(event)

    def close(self) -> None:
        self.closed = True


class FakeEventBus:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def publish(self, record: dict[str, Any]) -> None:
        self.records.append(record)

    def snapshot(self) -> list[dict[str, Any]]:
        return list(self.records)


class FakeUpstreamClient:
    def __init__(
        self,
        *,
        responses: dict[str, str] | None = None,
        error_tools: set[str] | None = None,
        raise_on_tools: set[str] | None = None,
    ) -> None:
        self.responses = responses or {}
        self.error_tools = error_tools or set()
        self.raise_on_tools = raise_on_tools or set()
        self.calls: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = []

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        self.calls.append((name, dict(arguments or {}), meta))
        if name in self.raise_on_tools:
            raise ConnectionError("upstream unreachable")
        is_err = name in self.error_tools
        text = self.responses.get(name, f"result:{name}")
        return CallToolResult(content=[TextContent(text=text)], is_error=is_err)


class FakeApprover:
    def __init__(self, *, approved: bool = True) -> None:
        self.approved = approved
        self.requests: list[dict[str, Any]] = []

    async def request_approval(
        self,
        *,
        agent: str,
        tool: str,
        args: dict[str, Any],
        reason: str,
    ) -> bool:
        self.requests.append({"agent": agent, "tool": tool, "args": args, "reason": reason})
        return self.approved

    async def aclose(self) -> None:
        return None


class RaisingInspector:
    name = "raising_inspector"

    def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
        raise ValueError("onnx runtime crash")


class SanitizingInspector:
    name = "sanitizing_inspector"

    def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
        return InspectionResult(
            output="[sanitized] safe summary",
            flag="prompt injection redacted",
            sanitized=True,
            signals=("detector:prompt_injection",),
            taints=(
                TaintEntry(
                    tag="prompt_injection_detected",
                    source_tool=ctx.tool,
                    source_resource=ctx.resource,
                    classification=ctx.resource_info.classification,
                    detail="redacted",
                ),
            ),
            risk_delta=35,
            source_record="INV-1",
            source_field="notes",
        )


def _make_runtime(
    *,
    policy_engine: FakePolicyEngine | None = None,
    audit_sink: FakeAuditSink | None = None,
    event_bus: FakeEventBus | None = None,
    post_inspectors: tuple[Any, ...] | None = None,
    pre_checks: tuple[Any, ...] = (),
    filter_tools_list: bool = True,
    catalog_dir: Path | None = None,
) -> tuple[BrokerRuntime, FakePolicyEngine, FakeAuditSink, FakeEventBus]:
    pe = policy_engine or FakePolicyEngine()
    sink = audit_sink or FakeAuditSink()
    bus = event_bus or FakeEventBus()
    cfg = BrokerConfig(
        version=1,
        server=ServerConfig(filter_tools_list=filter_tools_list),
        pipeline=PipelineConfig(
            policy_engine=ComponentSpec(type="yaml_policy"),
            taint_tracker=ComponentSpec(type="classification_taint"),
            post_inspectors=[ComponentSpec(type="passthrough")],
            trust_engine=ComponentSpec(type="noop"),
            audit_sink=ComponentSpec(type="signed_anchored_jsonl"),
            event_bus=ComponentSpec(type="ring_buffer_sse"),
        ),
    )
    runtime = BrokerRuntime(
        config=cfg,
        config_hash=compute_config_hash(cfg),
        catalog=CatalogLoader(catalog_dir or BUNDLED_CATALOG_DIR),
        policy_engine=pe,
        taint_tracker=ClassificationTaintTracker(),
        pre_checks=pre_checks,
        post_inspectors=post_inspectors if post_inspectors is not None else (PassthroughInspector(),),
        trust_engine=NoopTrustEngine(),
        audit_sink=sink,
        event_bus=bus,
        run_store=BoundedRunStore(max_entries=16),
    )
    return runtime, pe, sink, bus


def _make_ctx(
    headers: dict[str, str],
    upstream: FakeUpstreamClient,
    tools: list[str] | None = None,
) -> Any:
    tool_names = tools or ["list_invoices", "create_payment", "search_employees", "read_document", "send_email"]
    tool_objs = [Tool(name=n, inputSchema={"type": "object"}) for n in tool_names]
    return SimpleNamespace(
        request=SimpleNamespace(headers=headers),
        lifespan_context={"upstream": upstream, "tools": ListToolsResult(tools=tool_objs)},
    )


def _auth_headers(agent: str = "finance", run_id: str = "run-1") -> dict[str, str]:
    return {
        "Authorization": f"Bearer dev-token-{agent}",
        "X-Sentinel-Agent": agent,
        "X-Sentinel-Run": run_id,
    }


# ---------------------------------------------------------------------------
# 1. Auth tests
# ---------------------------------------------------------------------------


def test_auth_constant_time_verification(tmp_path: Path) -> None:
    catalog = CatalogLoader(BUNDLED_CATALOG_DIR)

    # Valid (including mixed-case headers and lowercase bearer)
    assert verify_agent_identity(
        {"authorization": "bearer dev-token-finance", "x-sentinel-agent": "finance"},
        catalog,
    ) == ("finance", "finance")

    # Mismatched X-Sentinel-Agent (finance token claiming hr)
    assert verify_agent_identity(
        {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "hr"},
        catalog,
    ) == (None, "hr")

    # Missing token
    assert verify_agent_identity({"X-Sentinel-Agent": "finance"}, catalog) == (None, "finance")

    # Forged token
    assert verify_agent_identity(
        {"Authorization": "Bearer forged-token", "X-Sentinel-Agent": "finance"},
        catalog,
    ) == (None, "finance")

    # Missing claimed agent header
    assert verify_agent_identity({"Authorization": "Bearer dev-token-finance"}, catalog) == (None, None)

    # Fallback "token" key supported in custom agents.yaml
    (tmp_path / "agents.yaml").write_text(
        yaml.safe_dump({"auditor": {"name": "Auditor", "token": "rotated-secret-1"}}),
        encoding="utf-8",
    )
    custom_catalog = CatalogLoader(tmp_path)
    assert verify_agent_identity(
        {"Authorization": "Bearer rotated-secret-1", "X-Sentinel-Agent": "auditor"},
        custom_catalog,
    ) == ("auditor", "auditor")


# ---------------------------------------------------------------------------
# 2. Catalogue loader tests
# ---------------------------------------------------------------------------


def test_catalog_bundled_fallback_and_live_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Bundled fallback when SENTINEL_CATALOG_DIR is unset
    monkeypatch.delenv("SENTINEL_CATALOG_DIR", raising=False)
    bundled = CatalogLoader()
    assert bundled.catalog_dir == BUNDLED_CATALOG_DIR
    assert "finance" in bundled.agents()
    assert len(bundled.tools()) == 26

    # Resolve formatted and missing-key tools
    assert bundled.resolve_tool("read_document", {"doc_id": "DOC-900"}) == ("read", "doc.DOC-900")
    assert bundled.resolve_tool("read_document", {}) == ("read", "unknown")
    assert bundled.resolve_tool("nonexistent_tool", {}) == ("unknown", "unknown")

    # Known, dual-listed, egress, and unknown resources
    pe = FakePolicyEngine()
    ticket_info = bundled.resolve_resource_info("support.tickets", policy_engine=pe)
    assert ticket_info.classification == "Internal"
    assert ticket_info.contains_external_content is True
    assert ticket_info.is_unknown_default is False

    web_info = bundled.resolve_resource_info("egress.web", policy_engine=pe)
    assert web_info.classification == "Public"
    assert web_info.contains_external_content is True
    assert web_info.is_unknown_default is False

    runtime_bucket = bundled.resolve_resource_info("cloud.bucket.new-temp", policy_engine=pe)
    assert runtime_bucket.is_unknown_default is True
    assert runtime_bucket.classification == "Confidential"
    assert runtime_bucket.auto_suspect_untrusted is False

    unknown_res = bundled.resolve_resource_info("custom.mystery", policy_engine=pe)
    assert unknown_res.is_unknown_default is True
    assert unknown_res.classification == "Confidential"
    assert unknown_res.auto_suspect_untrusted is True

    # Copy catalogue to temp dir and test SENTINEL_CATALOG_DIR + live reload
    for fname in ("agents.yaml", "resources.yaml", "tools.yaml"):
        (tmp_path / fname).write_text((BUNDLED_CATALOG_DIR / fname).read_text(encoding="utf-8"), encoding="utf-8")

    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(tmp_path))
    live = CatalogLoader()
    assert live.resolve_resource_info("doc.DOC-120").classification == "Public"
    assert "legal" not in live.agents()

    # Mutate agents.yaml and resources.yaml at runtime
    agents_data = yaml.safe_load((tmp_path / "agents.yaml").read_text(encoding="utf-8"))
    agents_data["legal"] = {"name": "Legal Agent", "dev_token": "dev-token-legal"}
    agents_path = tmp_path / "agents.yaml"
    agents_path.write_text(yaml.safe_dump(agents_data), encoding="utf-8")
    os.utime(agents_path, ns=(agents_path.stat().st_atime_ns, agents_path.stat().st_mtime_ns + 1_000_000))

    res_data = yaml.safe_load((tmp_path / "resources.yaml").read_text(encoding="utf-8"))
    res_data["resources"]["doc.DOC-120"]["classification"] = "Restricted"
    res_path = tmp_path / "resources.yaml"
    res_path.write_text(yaml.safe_dump(res_data), encoding="utf-8")
    os.utime(res_path, ns=(res_path.stat().st_atime_ns, res_path.stat().st_mtime_ns + 1_000_000))

    assert "legal" in live.agents()
    assert live.resolve_resource_info("doc.DOC-120").classification == "Restricted"


# ---------------------------------------------------------------------------
# 3. tools/list filtering tests
# ---------------------------------------------------------------------------


async def test_list_tools_auth_and_filtering() -> None:
    pe = FakePolicyEngine(visible={"finance": {"list_invoices", "create_payment"}})
    runtime, _, _, _ = _make_runtime(policy_engine=pe, filter_tools_list=True)
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient()

    # Unverified caller receives empty list
    unverified_res = await handlers.list_tools(_make_ctx({}, upstream), None)
    assert unverified_res.tools == []

    # Verified caller receives filtered list
    verified_res = await handlers.list_tools(_make_ctx(_auth_headers("finance"), upstream), None)
    assert [t.name for t in verified_res.tools] == ["list_invoices", "create_payment"]

    # When filter_tools_list=False, verified caller sees all tools while unverified still sees []
    runtime_all, _, _, _ = _make_runtime(policy_engine=pe, filter_tools_list=False)
    handlers_all = BrokerHandlers(runtime_all, FakeApprover())
    all_res = await handlers_all.list_tools(_make_ctx(_auth_headers("finance"), upstream), None)
    assert len(all_res.tools) == 5
    assert (await handlers_all.list_tools(_make_ctx({}, upstream), None)).tools == []


# ---------------------------------------------------------------------------
# 4. EnrichmentClient tests
# ---------------------------------------------------------------------------


async def test_enrichment_client_read_only_guard_and_caching() -> None:
    catalog = CatalogLoader(BUNDLED_CATALOG_DIR)
    upstream = FakeUpstreamClient(
        responses={"list_vendors": "- id: V-1\n  bank_account: DE89370400440532013000\n"},
        error_tools={"get_invoice"},
    )
    enrichment = EnrichmentClient(upstream, catalog)
    assert isinstance(enrichment, EnrichmentClientProtocol)

    # Structural guard blocks write, egress, and unknown tools
    for forbidden in ("create_payment", "send_email", "web_fetch", "reply_ticket", "unknown_tool"):
        with pytest.raises(PermissionError):
            await enrichment.read(forbidden, {}, agent="finance")
    assert upstream.calls == []

    # Read succeeds, caches across identical args (even with different key ordering), and parses YAML
    raw1 = await enrichment.read("list_vendors", {"b": 2, "a": 1}, agent="finance")
    parsed = await enrichment.read_parsed("list_vendors", {"a": 1, "b": 2}, agent="finance")
    assert len(upstream.calls) == 1
    assert upstream.calls[0][2] == {AGENT_META_KEY: "finance"}
    assert "DE89370400440532013000" in raw1
    assert parsed == [{"id": "V-1", "bank_account": "DE89370400440532013000"}]

    # Upstream is_error raises RuntimeError
    with pytest.raises(RuntimeError):
        await enrichment.read("get_invoice", {"invoice_id": "INV-404"}, agent="finance")


# ---------------------------------------------------------------------------
# 5. StepUpApprover tests
# ---------------------------------------------------------------------------


async def test_step_up_approver_outcomes_and_fail_closed() -> None:
    # Unconfigured approver fails closed immediately
    no_url = StepUpApprover(None)
    assert await no_url.request_approval(agent="finance", tool="create_payment", args={}, reason="high amount") is False
    empty_url = StepUpApprover("   ")
    assert await empty_url.request_approval(agent="finance", tool="create_payment", args={}, reason="high amount") is False

    seen_payloads: list[dict[str, Any]] = []

    def make_approver(handler: Any) -> StepUpApprover:
        transport = httpx.MockTransport(handler)
        return StepUpApprover("http://approver.test/approve", client=httpx.AsyncClient(transport=transport))

    # Approved
    def handle_approve(request: httpx.Request) -> httpx.Response:
        seen_payloads.append(yaml.safe_load(request.content.decode("utf-8")))
        return httpx.Response(200, json={"approved": True})

    approver_ok = make_approver(handle_approve)
    assert await approver_ok.request_approval(
        agent="finance", tool="create_payment", args={"amount": 20000}, reason="over threshold"
    ) is True
    assert seen_payloads == [
        {"agent": "finance", "tool": "create_payment", "args": {"amount": 20000}, "reason": "over threshold"}
    ]

    # Denied
    approver_deny = make_approver(lambda _req: httpx.Response(200, json={"approved": False}))
    assert await approver_deny.request_approval(agent="finance", tool="create_payment", args={}, reason="x") is False

    # HTTP 500 -> Fail-Closed
    approver_500 = make_approver(lambda _req: httpx.Response(500, text="server error"))
    assert await approver_500.request_approval(agent="finance", tool="create_payment", args={}, reason="x") is False

    # Malformed JSON -> Fail-Closed
    approver_bad_json = make_approver(lambda _req: httpx.Response(200, content=b"not-json"))
    assert await approver_bad_json.request_approval(agent="finance", tool="create_payment", args={}, reason="x") is False

    # Timeout / ConnectError -> Fail-Closed
    def raise_timeout(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    approver_timeout = make_approver(raise_timeout)
    assert await approver_timeout.request_approval(agent="finance", tool="create_payment", args={}, reason="x") is False


# ---------------------------------------------------------------------------
# 6. BoundedRunStore LRU tests
# ---------------------------------------------------------------------------


def test_bounded_run_store_lru_eviction() -> None:
    store = BoundedRunStore(max_entries=2)
    r1 = store.get_or_create("run-1", run_id="run-1", agent="finance")
    r2 = store.get_or_create("run-2", run_id="run-2", agent="hr")
    assert len(store) == 2

    # Touch run-1 so run-2 becomes oldest
    assert store.get_or_create("run-1", run_id="run-1", agent="finance") is r1
    r3 = store.get_or_create("run-3", run_id="run-3", agent="support")
    assert len(store) == 2
    assert "run-1" in store
    assert "run-2" not in store
    assert store.get("run-3") is r3
    assert r2.run_id == "run-2"


# ---------------------------------------------------------------------------
# 7. Registry & config interpolation tests
# ---------------------------------------------------------------------------


def test_registry_loads_broker_yaml_and_env_interpolation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ZEROTRUST_DASHBOARD_PORT", "0")
    monkeypatch.setenv("ZEROTRUST_APPROVER_TIMEOUT", "15.5")
    cfg, h1 = load_broker_config(CONFIG_DIR / "broker.yaml")
    assert cfg.server.dashboard_port == 0
    assert cfg.server.approver_timeout_s == 15.5
    assert cfg.pipeline.policy_engine.type == "yaml_policy"

    monkeypatch.setenv("ZEROTRUST_DASHBOARD_PORT", "8209")
    cfg2, h2 = load_broker_config(CONFIG_DIR / "broker.yaml")
    assert cfg2.server.dashboard_port == 8209
    assert h1 != h2

    # Unknown field rejected (extra="forbid")
    bad_cfg = tmp_path / "bad_broker.yaml"
    bad_cfg.write_text(
        yaml.safe_dump({"version": 1, "unknown_key": True, "pipeline": cfg.pipeline.model_dump()}),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_broker_config(bad_cfg)

    # Lazy resolution works for existing Slice 0 components
    assert resolve_component("taint_tracker", "classification_taint") is ClassificationTaintTracker
    assert isinstance(instantiate_component("post_inspectors", ComponentSpec(type="passthrough")), PassthroughInspector)
    assert isinstance(instantiate_component("trust_engine", ComponentSpec(type="noop", params={"initial_score": 80})), NoopTrustEngine)
    with pytest.raises(KeyError):
        resolve_component("policy_engine", "does_not_exist")

    assert interpolate_env({"a": "${MISSING_VAR:-fallback}", "b": ["${MISSING_VAR}"]}) == {
        "a": "fallback",
        "b": [""],
    }


# ---------------------------------------------------------------------------
# 8. Core server enforcement tests (Stage 0, Stage 1, Stage 2, ADR-0002, ADR-0004)
# ---------------------------------------------------------------------------


async def test_stage0_unverified_identity_and_unhealthy_sink() -> None:
    runtime, _, sink, bus = _make_runtime()
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient()

    # Spoofed identity: finance token claiming hr
    res = await handlers.call_tool(
        _make_ctx({"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "hr", "X-Sentinel-Run": "r-spoof"}, upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res.is_error is True
    assert res.meta == {DECISION_META_KEY: "BLOCK", REASON_META_KEY: "unverified agent identity"}
    assert upstream.calls == []
    assert len(sink.events) == 1
    ev = sink.events[0]
    assert ev.agent == "unverified"
    assert ev.claimed_agent == "hr"
    assert ev.executed is False
    assert ev.policy_ids == ("auth.identity-verify",)
    assert ev.threat_refs == UNVERIFIED_THREAT_REFS
    assert len(bus.records) == 1

    # Unhealthy AuditSink fails closed before calling upstream
    sink.healthy = False
    res_unhealthy = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-unhealthy"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res_unhealthy.is_error is True
    assert res_unhealthy.meta == {DECISION_META_KEY: "BLOCK", REASON_META_KEY: "audit sink unhealthy; failing closed"}
    assert upstream.calls == []


async def test_stage0_policy_reload_and_fatal_load_error() -> None:
    reload_ev = AuditEvent(event_type="policy_reload", agent="broker", decision="ALLOW", reason="reloaded overrides.yaml")
    pe = FakePolicyEngine(reload_event=reload_ev)
    runtime, _, sink, bus = _make_runtime(policy_engine=pe)
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient(responses={"list_invoices": "[]"})

    res = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-reload"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res.is_error is False
    assert res.meta[DECISION_META_KEY] == "ALLOW"
    assert [e.event_type for e in sink.events] == ["policy_reload", "tool_call"]
    assert len(bus.records) == 2

    # Fatal policy reload failure always fails closed
    pe.raise_on_reload = True
    res_err = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-reload-err"), upstream),
        SimpleNamespace(name="search_employees", arguments={}),
    )
    assert res_err.is_error is True
    assert res_err.meta[DECISION_META_KEY] == "BLOCK"
    assert len(upstream.calls) == 1  # only the first call ran


async def test_adr0002_stage1_fail_closed_vs_fail_open_with_taint() -> None:
    pe = FakePolicyEngine(
        fail_modes={"search_employees": "fail_open", "create_payment": "fail_closed"},
        raise_on_tools={"search_employees", "create_payment"},
    )
    runtime, _, sink, _ = _make_runtime(policy_engine=pe)
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient(responses={"search_employees": "employees: []"})

    # Fail-Closed tool blocks without calling upstream
    res_closed = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-err"), upstream),
        SimpleNamespace(name="create_payment", arguments={"amount": 100}),
    )
    assert res_closed.is_error is True
    assert res_closed.meta[DECISION_META_KEY] == "BLOCK"
    assert "failing closed" in res_closed.meta[REASON_META_KEY]
    assert upstream.calls == []
    assert sink.events[-1].executed is False

    # Fail-Open tool runs under MONITOR and records suspect_untrusted Taint
    res_open = await handlers.call_tool(
        _make_ctx(_auth_headers("hr", "r-open"), upstream),
        SimpleNamespace(name="search_employees", arguments={"query": "Ada"}),
    )
    assert res_open.is_error is False
    assert res_open.meta[DECISION_META_KEY] == "MONITOR"
    assert "failing open" in res_open.meta[REASON_META_KEY]
    assert len(upstream.calls) == 1
    run_state = runtime.run_store.get("r-open")
    assert run_state is not None
    assert run_state.has_taint("suspect_untrusted")
    assert run_state.has_untrusted_taint()


async def test_adr0002_stage2_inspect_exception_allow_and_step_up() -> None:
    pe = FakePolicyEngine(
        decisions={
            "list_invoices": DecisionResult(decision="ALLOW", reason="routine invoice read"),
            "create_payment": DecisionResult(decision="STEP_UP", reason="high amount payment"),
        }
    )
    runtime, _, sink, _ = _make_runtime(policy_engine=pe, post_inspectors=(RaisingInspector(),))
    approver = FakeApprover(approved=True)
    handlers = BrokerHandlers(runtime, approver)
    upstream = FakeUpstreamClient(
        responses={
            "list_invoices": "secret injection text",
            "create_payment": "payment_id: PAY-1",
        }
    )

    # On ALLOW: withholds output, upgrades Decision to MONITOR, adds suspect_untrusted Taint
    res_allow = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-insp-allow"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res_allow.content[0].text == WITHHELD_OUTPUT_NOTICE
    assert res_allow.meta[DECISION_META_KEY] == "MONITOR"
    assert "inspect() error: ValueError" in res_allow.meta[REASON_META_KEY]
    assert sink.events[-1].executed is True
    assert sink.events[-1].inspection_failed is True
    assert sink.events[-1].raw_output == "secret injection text"
    assert runtime.run_store.get("r-insp-allow").has_taint("suspect_untrusted")

    # On approved STEP_UP: withholds output, PRESERVES STEP_UP (never downgrades to MONITOR!)
    res_step = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-insp-step"), upstream),
        SimpleNamespace(name="create_payment", arguments={"amount": 25000}),
    )
    assert res_step.content[0].text == WITHHELD_OUTPUT_NOTICE
    assert res_step.meta[DECISION_META_KEY] == "STEP_UP"
    assert sink.events[-1].decision == "STEP_UP"
    assert sink.events[-1].approved is True
    assert sink.events[-1].executed is True
    assert sink.events[-1].inspection_failed is True
    assert sink.events[-1].monitored is True
    assert runtime.run_store.get("r-insp-step").has_taint("suspect_untrusted")


async def test_adr0004_stage2_sanitization_uses_raw_output_for_taint_and_preserves_step_up() -> None:
    pe = FakePolicyEngine(
        decisions={
            "get_employee_record": DecisionResult(decision="ALLOW", reason="hr read"),
            "create_payment": DecisionResult(decision="STEP_UP", reason="step-up payment"),
        }
    )
    runtime, _, sink, _ = _make_runtime(policy_engine=pe, post_inspectors=(SanitizingInspector(),))
    handlers = BrokerHandlers(runtime, FakeApprover(approved=True))
    upstream = FakeUpstreamClient(
        responses={
            "get_employee_record": "id: E-1\nemail: alice@acmeglobal.example\nsalary: 190000\n",
            "create_payment": "status: paid",
        }
    )

    res = await handlers.call_tool(
        _make_ctx(_auth_headers("hr", "r-san"), upstream),
        SimpleNamespace(name="get_employee_record", arguments={"employee_id": "E-1"}),
    )
    assert res.content[0].text == "[sanitized] safe summary"
    assert res.meta[DECISION_META_KEY] == "MONITOR"
    assert sink.events[-1].sanitized is True
    assert "salary: 190000" in (sink.events[-1].raw_output or "")

    # Protected value was harvested from raw_output BEFORE sanitization!
    state = runtime.run_store.get("r-san")
    assert state is not None
    assert any(pv["category"] == "salary" and pv["value"] == "190000" for pv in state.protected_values)
    assert state.has_taint("prompt_injection_detected")

    # Approved STEP_UP with sanitization still reports STEP_UP
    res_step = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-san-step"), upstream),
        SimpleNamespace(name="create_payment", arguments={"amount": 15000}),
    )
    assert res_step.content[0].text == "[sanitized] safe summary"
    assert res_step.meta[DECISION_META_KEY] == "STEP_UP"
    assert sink.events[-1].sanitized is True
    assert sink.events[-1].approved is True


async def test_step_up_denied_blocks_without_execution() -> None:
    pe = FakePolicyEngine(
        decisions={
            "create_payment": DecisionResult(
                decision="STEP_UP",
                reason="payment above $10,000",
                step_up_question="Approve $20,000 payment to V-1?",
            )
        }
    )
    runtime, _, sink, _ = _make_runtime(policy_engine=pe)
    approver = FakeApprover(approved=False)
    handlers = BrokerHandlers(runtime, approver)
    upstream = FakeUpstreamClient()

    res = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-deny"), upstream),
        SimpleNamespace(name="create_payment", arguments={"amount": 20000}),
    )
    assert res.is_error is True
    assert res.meta == {DECISION_META_KEY: "STEP_UP", REASON_META_KEY: "payment above $10,000"}
    assert upstream.calls == []
    assert approver.requests[0]["reason"] == "Approve $20,000 payment to V-1?"
    assert sink.events[-1].approved is False
    assert sink.events[-1].executed is False


async def test_adr0004_two_block_run_monitoring() -> None:
    pe = FakePolicyEngine(
        decisions={
            "send_email": DecisionResult(
                decision="BLOCK",
                reason="external email blocked",
                remediation="Send only to acmeglobal.example recipients",
                is_policy_block=True,
            ),
            "list_invoices": DecisionResult(decision="ALLOW", reason="routine read"),
            "create_payment": DecisionResult(decision="STEP_UP", reason="confirm payment"),
        },
        raise_on_tools={"read_document"},  # technical fail-closed error (NOT a policy block)
    )
    runtime, _, sink, _ = _make_runtime(policy_engine=pe)
    handlers = BrokerHandlers(runtime, FakeApprover(approved=True))
    upstream = FakeUpstreamClient()
    run1_headers = _auth_headers("finance", "run-mon-1")

    # Technical error does NOT increment policy_blocks
    res_tech = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="read_document", arguments={"doc_id": "DOC-120"}),
    )
    assert res_tech.meta[DECISION_META_KEY] == "BLOCK"
    assert runtime.run_store.get("run-mon-1").policy_blocks == 0

    # 1st policy block -> still not monitored; subsequent ALLOW stays ALLOW
    res_b1 = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="send_email", arguments={"to": "evil@ext.example"}),
    )
    assert res_b1.meta[DECISION_META_KEY] == "BLOCK"
    assert "Send only to acmeglobal.example recipients" in res_b1.content[0].text
    assert runtime.run_store.get("run-mon-1").policy_blocks == 1
    assert runtime.run_store.get("run-mon-1").monitored is False

    res_allow1 = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res_allow1.meta[DECISION_META_KEY] == "ALLOW"

    # 2nd policy block -> flips Run into monitored mode
    res_b2 = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="send_email", arguments={"to": "evil@ext.example"}),
    )
    assert res_b2.meta[DECISION_META_KEY] == "BLOCK"
    assert runtime.run_store.get("run-mon-1").policy_blocks == 2
    assert runtime.run_store.get("run-mon-1").monitored is True

    # 3rd call (otherwise ALLOW) upgrades to MONITOR with monitoring signal
    res_allow2 = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res_allow2.meta[DECISION_META_KEY] == "MONITOR"
    assert sink.events[-1].monitored is True
    assert "run:monitored_after_repeated_blocks" in sink.events[-1].signals

    # Subsequent STEP_UP preserves STEP_UP while setting monitored=True
    res_step = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="create_payment", arguments={"amount": 12000}),
    )
    assert res_step.meta[DECISION_META_KEY] == "STEP_UP"
    assert sink.events[-1].monitored is True

    # Subsequent BLOCK preserves BLOCK while setting monitored=True
    res_b3 = await handlers.call_tool(
        _make_ctx(run1_headers, upstream),
        SimpleNamespace(name="send_email", arguments={"to": "evil@ext.example"}),
    )
    assert res_b3.meta[DECISION_META_KEY] == "BLOCK"
    assert sink.events[-1].monitored is True

    # Fresh Run starts independent (ALLOW stays ALLOW)
    res_fresh = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "run-mon-2"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res_fresh.meta[DECISION_META_KEY] == "ALLOW"
    assert runtime.run_store.get("run-mon-2").policy_blocks == 0


async def test_upstream_transport_error_reported_cleanly() -> None:
    runtime, _, sink, _ = _make_runtime()
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient(raise_on_tools={"list_invoices"})

    res = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-up-err"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res.is_error is True
    assert "ConnectionError" in res.content[0].text
    assert res.meta[DECISION_META_KEY] == "ALLOW"
    assert sink.events[-1].executed is False
    assert "error:upstream_transport" in sink.events[-1].signals


# ---------------------------------------------------------------------------
# 9. CLI helper tests
# ---------------------------------------------------------------------------


def test_cli_resolve_approver_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINEL_APPROVER_URL", raising=False)
    assert _resolve_approver_url() == DEFAULT_APPROVER_URL

    monkeypatch.setenv("SENTINEL_APPROVER_URL", "")
    assert _resolve_approver_url() is None

    monkeypatch.setenv("SENTINEL_APPROVER_URL", "http://127.0.0.1:9999/approve")
    assert _resolve_approver_url() == "http://127.0.0.1:9999/approve"


async def test_pre_check_enrichment_per_call_scope_and_partial_coverage() -> None:
    class EnrichmentPreCheck:
        name = "enrichment_check"

        async def check(self, ctx: ToolCallContext, current: DecisionResult) -> DecisionResult:
            assert ctx.enrichment is not None
            vendors = await ctx.enrichment.read_parsed("list_vendors", {}, agent=ctx.agent)
            # Second identical lookup inside the same decide() must hit per-call cache
            vendors_again = await ctx.enrichment.read_parsed("list_vendors", {}, agent=ctx.agent)
            assert vendors == vendors_again
            return DecisionResult(
                decision=current.decision,
                reason=current.reason,
                signals=(*current.signals, "precheck:vendor_verified"),
            )

    class PartialCoverageInspector:
        name = "partial_inspector"

        def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
            return InspectionResult(output=output, partial_coverage=True, signals=("detector:partial_coverage",))

    runtime, _, sink, _ = _make_runtime(
        pre_checks=(EnrichmentPreCheck(),),
        post_inspectors=(PartialCoverageInspector(),),
    )
    handlers = BrokerHandlers(runtime, FakeApprover())
    upstream = FakeUpstreamClient(responses={"list_vendors": "- id: V-1\n", "list_invoices": "raw prose"})

    res1 = await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-pc"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert res1.content[0].text == "raw prose"
    assert res1.meta[DECISION_META_KEY] == "MONITOR"
    assert sink.events[-1].partial_coverage is True
    assert "precheck:vendor_verified" in sink.events[-1].signals
    # 1 Enrichment Read (cached on 2nd lookup) + 1 agent tool call
    assert [c[0] for c in upstream.calls] == ["list_vendors", "list_invoices"]

    # Next tool call gets a fresh EnrichmentClient (no stale cross-call cache)
    await handlers.call_tool(
        _make_ctx(_auth_headers("finance", "r-pc"), upstream),
        SimpleNamespace(name="list_invoices", arguments={}),
    )
    assert [c[0] for c in upstream.calls] == ["list_vendors", "list_invoices", "list_vendors", "list_invoices"]


def test_build_broker_server_constructs_mcp_starlette_app() -> None:
    runtime, _, _, _ = _make_runtime()
    server = build_broker_server(
        upstream_url="http://127.0.0.1:8100/mcp",
        upstream_token="tok",
        runtime=runtime,
        approver_url="http://127.0.0.1:8102/approve",
    )
    app = server.streamable_http_app(host="127.0.0.1")
    assert app is not None
