"""Strict Pydantic v2 schemas for declarative Policy (`policy.yaml`) and Policy Overrides (`overrides.yaml`)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from zerotrust_broker.core.types import Classification, DecisionAction, FailMode, ThreatRefs

ALLOWED_THREAT_REF_KEYS = frozenset(
    {"owasp_llm", "owasp_agentic", "owasp_agentic_threats", "mitre_atlas", "mitre_attack"}
)


class UnknownResourceRule(BaseModel):
    """Unknown Resource Default classification and automatic untrusted-taint setting."""

    model_config = ConfigDict(extra="forbid")

    classification: Classification
    auto_suspect_untrusted: bool = False


class ApprovalThresholds(BaseModel):
    """Numeric thresholds governing Step-Up and Risk Score monitoring elevation."""

    model_config = ConfigDict(extra="forbid")

    max_auto_payment_amount: float = Field(default=10000.0, ge=0.0)
    monitor_risk_threshold: int = Field(default=40, ge=0, le=100)
    step_up_risk_threshold: int = Field(default=75, ge=0, le=100)


class RiskWeights(BaseModel):
    """Configurable additive weights for computing the transparent 0-100 Risk Score."""

    model_config = ConfigDict(extra="forbid")

    action_base: dict[str, int] = Field(default_factory=lambda: {"read": 5, "write": 15, "egress": 15})
    classification_base: dict[str, int] = Field(
        default_factory=lambda: {"Public": 0, "Internal": 5, "Confidential": 10, "Restricted": 20}
    )
    untrusted_taint_bonus: int = Field(default=20, ge=0, le=100)
    sensitive_taint_bonus: int = Field(default=15, ge=0, le=100)
    provenance_match_bonus: int = Field(default=40, ge=0, le=100)
    dlp_match_bonus: int = Field(default=35, ge=0, le=100)
    unknown_resource_bonus: int = Field(default=15, ge=0, le=100)
    external_destination_bonus: int = Field(default=10, ge=0, le=100)
    policy_block_floor: int = Field(default=80, ge=0, le=100)
    step_up_floor: int = Field(default=55, ge=0, le=100)


class DefaultsConfig(BaseModel):
    """Global defaults for domains, Unknown Resource Defaults, thresholds, and risk weights."""

    model_config = ConfigDict(extra="forbid")

    corporate_email_domains: list[str] = Field(default_factory=lambda: ["acmeglobal.example"])
    internal_web_domains: list[str] = Field(default_factory=lambda: ["acmeglobal.example"])
    unknown_agent_decision: DecisionAction = "BLOCK"
    unknown_resource_defaults: dict[str, UnknownResourceRule | Classification] = Field(
        default_factory=lambda: {"*": "Confidential"}
    )
    approval_thresholds: ApprovalThresholds = Field(default_factory=ApprovalThresholds)
    risk_weights: RiskWeights = Field(default_factory=RiskWeights)


VALID_CONDITIONAL_PREDICATES = frozenset(
    {
        "payment_matches_vendor_on_file",
        "vendor_bank_update_guard",
        "employee_record_write_guard",
        "bucket_create_guard",
        "bucket_acl_guard",
        "iam_policy_attach_guard",
        "alert_status_guard",
        "ticket_reply_guard",
        "document_read_guard",
        "email_egress_guard",
        "web_fetch_guard",
    }
)


class ConditionalToolRule(BaseModel):
    """Named predicate hook and optional parameters for a conditionally permitted tool."""

    model_config = ConfigDict(extra="forbid")

    predicate: str
    max_read_classification: Classification | None = None
    internal_email_decision: DecisionAction | None = None
    allow_external_web: bool | None = None
    forbidden_fields: list[str] = Field(default_factory=list)
    require_enrichment: bool = False
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_predicate_name(self) -> ConditionalToolRule:
        if self.predicate not in VALID_CONDITIONAL_PREDICATES:
            raise ValueError(
                f"Unknown conditional tool predicate '{self.predicate}'. "
                f"Expected one of: {sorted(VALID_CONDITIONAL_PREDICATES)}"
            )
        return self


class AgentPolicy(BaseModel):
    """Per-Agent Identity least-privilege baseline tool grants."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    allow_tools: list[str] = Field(default_factory=list)
    monitor_tools: list[str] = Field(default_factory=list)
    conditional_tools: dict[str, ConditionalToolRule] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _ensure_disjoint_tool_sets(self) -> AgentPolicy:
        allow_set = set(self.allow_tools)
        monitor_set = set(self.monitor_tools)
        cond_set = set(self.conditional_tools.keys())
        overlap = (allow_set & monitor_set) | (allow_set & cond_set) | (monitor_set & cond_set)
        if overlap:
            raise ValueError(f"Tools listed in multiple sections for agent: {sorted(overlap)}")
        return self


VALID_GUARDRAIL_PREDICATES = frozenset(
    {
        "resource_not_public",
        "iam_policy_is_privileged",
    }
)


class GuardrailRule(BaseModel):
    """Global invariant rule evaluated before agent baseline permissions."""

    model_config = ConfigDict(extra="forbid")

    id: str
    description: str
    tools: list[str]
    effect: DecisionAction = "BLOCK"
    match_args: dict[str, Any] = Field(default_factory=dict)
    predicates: list[str] = Field(default_factory=list)
    owasp_llm: list[str] = Field(default_factory=list)
    owasp_agentic: list[str] = Field(default_factory=list)
    owasp_agentic_threats: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    reason_template: str
    remediation: str = ""

    @model_validator(mode="after")
    def _validate_guardrail_predicates(self) -> GuardrailRule:
        unknown = [p for p in self.predicates if p not in VALID_GUARDRAIL_PREDICATES]
        if unknown:
            raise ValueError(
                f"Unknown guardrail predicate(s) {unknown}. "
                f"Expected subset of: {sorted(VALID_GUARDRAIL_PREDICATES)}"
            )
        return self

    def to_threat_refs(self) -> ThreatRefs:
        return ThreatRefs(
            owasp_llm=tuple(self.owasp_llm),
            owasp_agentic=tuple(self.owasp_agentic),
            owasp_agentic_threats=tuple(self.owasp_agentic_threats),
            mitre_atlas=tuple(self.mitre_atlas),
            mitre_attack=tuple(self.mitre_attack),
        )

    @property
    def is_unconditional_block(self) -> bool:
        return self.effect == "BLOCK" and not self.match_args and not self.predicates


class FailModesConfig(BaseModel):
    """Two-stage per-tool failure posture (ADR-0002)."""

    model_config = ConfigDict(extra="forbid")

    inspect_error_mode: Literal["withhold"] = "withhold"
    default_decide_mode: FailMode = "fail_closed"
    tools: dict[str, FailMode] = Field(default_factory=dict)


class PolicyConfig(BaseModel):
    """Top-level schema for baseline `policy.yaml`."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    defaults: DefaultsConfig
    agents: dict[str, AgentPolicy]
    guardrails: list[GuardrailRule] = Field(default_factory=list)
    fail_modes: FailModesConfig = Field(default_factory=FailModesConfig)


class PolicyOverride(BaseModel):
    """High-precedence runtime rule loaded from `overrides.yaml`."""

    model_config = ConfigDict(extra="forbid")

    id: str
    description: str
    effect: DecisionAction
    agents: list[str] | None = None
    not_agents: list[str] | None = None
    tools: list[str] | None = None
    resources: list[str] | None = None
    arg_match: dict[str, Any] = Field(default_factory=dict)
    reason: str
    remediation: str = ""
    threat_refs: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("threat_refs")
    @classmethod
    def _validate_threat_ref_keys(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        unknown = set(value.keys()) - ALLOWED_THREAT_REF_KEYS
        if unknown:
            raise ValueError(f"Unknown threat_refs keys: {sorted(unknown)}")
        return value

    def to_threat_refs(self) -> ThreatRefs:
        return ThreatRefs(
            owasp_llm=tuple(self.threat_refs.get("owasp_llm", ())),
            owasp_agentic=tuple(self.threat_refs.get("owasp_agentic", ())),
            owasp_agentic_threats=tuple(self.threat_refs.get("owasp_agentic_threats", ())),
            mitre_atlas=tuple(self.threat_refs.get("mitre_atlas", ())),
            mitre_attack=tuple(self.threat_refs.get("mitre_attack", ())),
        )


class OverridesConfig(BaseModel):
    """Top-level schema for runtime operator drop-in `overrides.yaml`."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    overrides: list[PolicyOverride] = Field(default_factory=list)
    agent_grants: dict[str, AgentPolicy] = Field(default_factory=dict)
    threshold_overrides: dict[str, float | int] = Field(default_factory=dict)

    @field_validator("threshold_overrides")
    @classmethod
    def _validate_threshold_overrides(cls, value: dict[str, float | int]) -> dict[str, float | int]:
        valid_fields = set(ApprovalThresholds.model_fields.keys())
        unknown = set(value.keys()) - valid_fields
        if unknown:
            raise ValueError(f"Unknown approval threshold overrides: {sorted(unknown)}")
        if value:
            # Validate value ranges against ApprovalThresholds constraints.
            ApprovalThresholds(**value)
        return value
