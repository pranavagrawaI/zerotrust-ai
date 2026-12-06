"""Shared immutable dataclasses and narrow Protocols for ZeroTrust AI Broker components.

Every pluggable security component (PolicyEngine, TaintTracker, PreCheck, OutputInspector,
TrustEngine, AuditSink, EventBus) implements a Protocol defined here so experiments and
vertical slices compose without modifying core transport or Decision reporting invariants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

DecisionAction = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
Classification = Literal["Public", "Internal", "Confidential", "Restricted"]
FailMode = Literal["fail_closed", "fail_open"]

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"
AGENT_META_KEY = "sentinel/agent"
RUN_HEADER = "x-sentinel-run"
AGENT_HEADER = "x-sentinel-agent"

CLASSIFICATION_RANK: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}


def classification_rank(level: str) -> int:
    """Return ordinal sensitivity rank; unknown values default to Confidential (2)."""
    return CLASSIFICATION_RANK.get(level, 2)


@dataclass(frozen=True)
class ThreatRefs:
    """Three-layer threat taxonomy tags attached to Policy rules and Audit Trail records."""

    owasp_llm: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    owasp_agentic_threats: tuple[str, ...] = ()
    mitre_atlas: tuple[str, ...] = ()
    mitre_attack: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "owasp_llm": list(self.owasp_llm),
            "owasp_agentic": list(self.owasp_agentic),
            "owasp_agentic_threats": list(self.owasp_agentic_threats),
            "mitre_atlas": list(self.mitre_atlas),
            "mitre_attack": list(self.mitre_attack),
        }

    def merge(self, other: ThreatRefs) -> ThreatRefs:
        return ThreatRefs(
            owasp_llm=tuple(dict.fromkeys((*self.owasp_llm, *other.owasp_llm))),
            owasp_agentic=tuple(dict.fromkeys((*self.owasp_agentic, *other.owasp_agentic))),
            owasp_agentic_threats=tuple(
                dict.fromkeys((*self.owasp_agentic_threats, *other.owasp_agentic_threats))
            ),
            mitre_atlas=tuple(dict.fromkeys((*self.mitre_atlas, *other.mitre_atlas))),
            mitre_attack=tuple(dict.fromkeys((*self.mitre_attack, *other.mitre_attack))),
        )

    def is_empty(self) -> bool:
        return not (
            self.owasp_llm
            or self.owasp_agentic
            or self.owasp_agentic_threats
            or self.mitre_atlas
            or self.mitre_attack
        )


@dataclass(frozen=True)
class ResourceInfo:
    """Resolved Catalogue classification and provenance metadata for a tool call target."""

    resource_id: str
    classification: str = "Confidential"
    owner: str = ""
    contains_external_content: bool = False
    is_unknown_default: bool = False
    auto_suspect_untrusted: bool = False
    description: str = ""


@dataclass(frozen=True)
class TaintEntry:
    """Run-scoped Taint metadata recording sensitive or untrusted data read by the agent."""

    tag: str
    source_tool: str
    source_resource: str
    classification: str = ""
    source_record: str = ""
    source_field: str = ""
    detail: str = ""
    score: float | None = None


@dataclass(frozen=True)
class InjectionProvenance:
    """Run-scoped Injection-Span Provenance linking an observed instruction to target and effect.

    Never stores raw suspect passages for logging; keep only structured target/effect evidence
    and a digest for correlation.
    """

    source_tool: str
    source_resource: str
    source_record: str = ""
    source_field: str = ""
    target: str = ""
    requested_effect: str = ""
    raw_match_hash: str = ""
    confidence: float = 0.0


@dataclass
class RunState:
    """Mutable per-Run state stored in the Broker's bounded LRU Run store."""

    run_id: str
    agent: str
    taints: list[TaintEntry] = field(default_factory=list)
    provenance: list[InjectionProvenance] = field(default_factory=list)
    policy_blocks: int = 0
    monitored: bool = False
    protected_values: list[dict[str, str]] = field(default_factory=list)
    call_count: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def has_taint(self, tag_prefix: str) -> bool:
        return any(t.tag == tag_prefix or t.tag.startswith(f"{tag_prefix}:") for t in self.taints)

    def has_classification_taint(self, min_level: str) -> bool:
        min_rank = classification_rank(min_level)
        return any(
            classification_rank(t.classification) >= min_rank
            for t in self.taints
            if t.classification in CLASSIFICATION_RANK
        )

    def has_untrusted_taint(self) -> bool:
        return any(
            t.tag in ("external_content", "suspect_untrusted", "prompt_injection_detected")
            or t.tag.startswith(("external_content:", "suspect_untrusted:", "prompt_injection_detected:"))
            for t in self.taints
        )

    def taint_tags(self) -> list[str]:
        return list(dict.fromkeys(t.tag for t in self.taints))

    def tainted_resources(self) -> tuple[tuple[str, str], ...]:
        seen: dict[str, str] = {}
        for t in self.taints:
            if t.source_resource and t.classification:
                prev = seen.get(t.source_resource)
                if prev is None or classification_rank(t.classification) > classification_rank(prev):
                    seen[t.source_resource] = t.classification
        return tuple(seen.items())


@runtime_checkable
class EnrichmentClientProtocol(Protocol):
    """Read-only Enrichment Read interface exposed to async decide() and PreCheck hooks."""

    async def read(self, tool: str, args: dict[str, Any], *, agent: str) -> str:
        """Execute a read-only Tool Server call attributed to the Broker."""
        ...

    async def read_parsed(self, tool: str, args: dict[str, Any], *, agent: str) -> Any:
        """Execute a read-only Tool Server call and parse its YAML/JSON payload."""
        ...


@dataclass(frozen=True)
class ToolCallContext:
    """Immutable view of an incoming MCP tool call passed through Policy and detection stages."""

    agent: str
    claimed_agent: str | None
    tool: str
    args: dict[str, Any]
    resource: str
    action: str
    resource_info: ResourceInfo
    run_id: str
    session_id: str
    run_state: RunState
    enrichment: EnrichmentClientProtocol | None = None


@dataclass(frozen=True)
class DecisionResult:
    """Structured pre-execution Decision emitted by PolicyEngine and refined by PreChecks."""

    decision: DecisionAction
    reason: str
    remediation: str = ""
    policy_ids: tuple[str, ...] = ()
    signals: tuple[str, ...] = ()
    threat_refs: ThreatRefs = field(default_factory=ThreatRefs)
    risk_score: int = 0
    trust_score: int = 100
    monitored: bool = False
    source_record: str = ""
    source_field: str = ""
    is_policy_block: bool = False
    step_up_question: str = ""


@dataclass(frozen=True)
class InspectionResult:
    """Post-execution output inspection result from OutputInspector."""

    output: str
    flag: str | None = None
    sanitized: bool = False
    partial_coverage: bool = False
    inspection_failed: bool = False
    signals: tuple[str, ...] = ()
    taints: tuple[TaintEntry, ...] = ()
    provenance: tuple[InjectionProvenance, ...] = ()
    protected_values: tuple[dict[str, str], ...] = ()
    risk_delta: int = 0
    source_record: str = ""
    source_field: str = ""


@dataclass(frozen=True)
class AuditEvent:
    """Canonical event handed to AuditSink for scrubbing, hashing, Ed25519 signing, and logging."""

    event_type: Literal["tool_call", "policy_reload"] = "tool_call"
    ts: str = ""
    run_id: str = ""
    agent: str = "unverified"
    tool: str = ""
    decision: DecisionAction = "BLOCK"
    reason: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    raw_output: str | None = None
    resource: str = ""
    action: str = ""
    classification: str = ""
    signals: tuple[str, ...] = ()
    policy_ids: tuple[str, ...] = ()
    threat_refs: ThreatRefs = field(default_factory=ThreatRefs)
    trust_score: int = 100
    risk_score: int = 0
    remediation: str = ""
    approved: bool | None = None
    executed: bool = False
    monitored: bool = False
    sanitized: bool = False
    partial_coverage: bool = False
    inspection_failed: bool = False
    source_record: str = ""
    source_field: str = ""
    policy_hash: str = ""
    config_hash: str = ""
    claimed_agent: str | None = None
    tainted_resources: tuple[tuple[str, str], ...] = ()
    latency_ms: float | None = None


@runtime_checkable
class PolicyEngine(Protocol):
    """Declarative Policy + Policy Override engine with atomic reload."""

    def reload_if_changed(self, force: bool = False) -> AuditEvent | None:
        """Stat policy files, reload atomically if changed, and return a policy_reload AuditEvent if reloaded."""
        ...

    def policy_hash(self) -> str:
        """Return SHA-256 hex digest of the active CompiledPolicy."""
        ...

    def resolve_unknown_resource(self, resource_id: str) -> tuple[str, bool]:
        """Return (classification, auto_suspect_untrusted) via longest-prefix Unknown Resource Default."""
        ...

    def fail_mode_for(self, tool: str) -> FailMode:
        """Return Stage 1 decide() failure posture ('fail_closed' or 'fail_open') for tool."""
        ...

    def visible_tools_for(self, agent: str, all_tools: list[str]) -> set[str]:
        """Return tool names visible to agent in tools/list when filtering is enabled."""
        ...

    async def evaluate(self, ctx: ToolCallContext) -> DecisionResult:
        """Evaluate Policy Overrides, global guardrails, agent baseline, and domain invariants."""
        ...


@runtime_checkable
class TaintTracker(Protocol):
    """Run-scoped Taint and Injection-Span Provenance tracker."""

    def on_read_output(self, ctx: ToolCallContext, raw_output: str, inspection: InspectionResult) -> None:
        """Update RunState Taint, provenance, and protected values after an executed read/web_fetch."""
        ...

    def record_taint(self, run_state: RunState, entry: TaintEntry) -> None:
        ...

    def record_provenance(self, run_state: RunState, prov: InjectionProvenance) -> None:
        ...


@runtime_checkable
class PreCheck(Protocol):
    """Pluggable pre-execution check invoked after PolicyEngine.evaluate()."""

    name: str

    async def check(self, ctx: ToolCallContext, current: DecisionResult) -> DecisionResult:
        ...


@runtime_checkable
class OutputInspector(Protocol):
    """Synchronous CPU-bound post-execution OutputInspector (run inside asyncio.to_thread)."""

    name: str

    def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
        ...


@runtime_checkable
class TrustEngine(Protocol):
    """Pluggable Adaptive Trust engine scoped safely across Runs."""

    def get_trust_score(self, agent: str, run_state: RunState) -> int:
        ...

    def update_after_call(
        self,
        ctx: ToolCallContext,
        decision: DecisionResult,
        executed: bool,
        approved: bool | None,
    ) -> int:
        ...


@runtime_checkable
class AuditSink(Protocol):
    """Append-only tamper-evident Audit Trail sink."""

    @property
    def healthy(self) -> bool:
        ...

    def write(self, event: AuditEvent) -> dict[str, Any]:
        ...

    def close(self) -> None:
        ...


@runtime_checkable
class EventBus(Protocol):
    """Non-blocking bounded event bus feeding the SOC Dashboard SSE stream."""

    def publish(self, record: dict[str, Any]) -> None:
        ...

    def snapshot(self) -> list[dict[str, Any]]:
        ...
