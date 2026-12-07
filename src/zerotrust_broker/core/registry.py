"""Declarative broker.yaml loader, env interpolation, config hashing, and static component registry."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from zerotrust_broker.core.catalog import CatalogLoader
from zerotrust_broker.core.run_store import BoundedRunStore
from zerotrust_broker.core.types import (
    AuditSink,
    EventBus,
    OutputInspector,
    PolicyEngine,
    PreCheck,
    TaintTracker,
    TrustEngine,
)

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

COMPONENT_REGISTRY: dict[str, dict[str, str]] = {
    "policy_engine": {
        "yaml_policy": "zerotrust_broker.policy.engine:YamlPolicyEngine",
    },
    "taint_tracker": {
        "classification_taint": "zerotrust_broker.taint.classification:ClassificationTaintTracker",
        "full_taint_provenance": "zerotrust_broker.taint.provenance:FullTaintProvenanceTracker",
    },
    "pre_checks": {
        "injection_provenance": "zerotrust_broker.detection.pre_checks:InjectionProvenancePreCheck",
        "write_arg_injection": "zerotrust_broker.detection.pre_checks:WriteArgumentInjectionPreCheck",
    },
    "post_inspectors": {
        "passthrough": "zerotrust_broker.detection.passthrough:PassthroughInspector",
        "onnx_sanitizer": "zerotrust_broker.detection.onnx_sanitizer:OnnxPromptInjectionInspector",
    },
    "trust_engine": {
        "noop": "zerotrust_broker.trust.noop:NoopTrustEngine",
        "adaptive_trust": "zerotrust_broker.trust.adaptive:AdaptiveTrustEngine",
    },
    "audit_sink": {
        "signed_anchored_jsonl": "zerotrust_broker.audit.sink:SignedAnchoredJsonlSink",
    },
    "event_bus": {
        "ring_buffer_sse": "zerotrust_broker.dashboard.bus:RingBufferEventBus",
    },
}


class ComponentSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    params: dict[str, Any] = Field(default_factory=dict)


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filter_tools_list: bool = True
    dashboard_port: int = Field(default=8202, ge=0, le=65535)
    run_store_max_entries: int = Field(default=1024, ge=1)
    approver_timeout_s: float = Field(default=25.0, gt=0.0)


class PipelineConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_engine: ComponentSpec
    taint_tracker: ComponentSpec
    pre_checks: list[ComponentSpec] = Field(default_factory=list)
    post_inspectors: list[ComponentSpec] = Field(default_factory=list)
    trust_engine: ComponentSpec
    audit_sink: ComponentSpec
    event_bus: ComponentSpec


class BrokerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    server: ServerConfig = Field(default_factory=ServerConfig)
    pipeline: PipelineConfig


@dataclass
class BrokerRuntime:
    """Assembled Broker components, active config, config hash, and Run store."""

    config: BrokerConfig
    config_hash: str
    catalog: CatalogLoader
    policy_engine: PolicyEngine
    taint_tracker: TaintTracker
    pre_checks: tuple[PreCheck, ...]
    post_inspectors: tuple[OutputInspector, ...]
    trust_engine: TrustEngine
    audit_sink: AuditSink
    event_bus: EventBus
    run_store: BoundedRunStore


def interpolate_env(value: Any) -> Any:
    """Recursively expand ${VAR:-default} and ${VAR} placeholders in string values."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None and env_val != "":
                return env_val
            return default if default is not None else ""

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [interpolate_env(item) for item in value]
    if isinstance(value, dict):
        return {k: interpolate_env(v) for k, v in value.items()}
    return value


def compute_config_hash(config: BrokerConfig) -> str:
    """Return canonical SHA-256 hex digest of the validated, env-resolved BrokerConfig."""
    canonical = json.dumps(config.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_broker_config(config_path: Path | str | None = None) -> tuple[BrokerConfig, str]:
    """Load and validate broker.yaml, returning (BrokerConfig, config_hash)."""
    resolved_path = (
        Path(config_path)
        if config_path is not None
        else Path(os.environ.get("ZEROTRUST_CONFIG", "").strip() or "config/broker.yaml")
    )
    raw = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"Broker config {resolved_path} must parse to a YAML mapping")
    interpolated = interpolate_env(raw)
    config = BrokerConfig.model_validate(interpolated)
    return config, compute_config_hash(config)


def resolve_component(kind: str, name: str) -> Any:
    """Lazily import and return the registered callable/class for (kind, name)."""
    registry = COMPONENT_REGISTRY.get(kind)
    if registry is None:
        raise KeyError(f"Unknown component kind: {kind!r}")
    target = registry.get(name)
    if target is None:
        available = ", ".join(sorted(registry)) or "(none)"
        raise KeyError(f"Unknown {kind} component {name!r}; registered: {available}")
    module_path, _, attr_name = target.partition(":")
    if not module_path or not attr_name:
        raise ValueError(f"Invalid component target {target!r}; expected 'module.path:AttrName'")
    module = importlib.import_module(module_path)
    return getattr(module, attr_name)


def instantiate_component(kind: str, spec: ComponentSpec) -> Any:
    """Resolve and construct a component from its ComponentSpec."""
    factory = resolve_component(kind, spec.type)
    return factory(**spec.params)


def build_runtime(
    config_path: Path | str | None = None,
    *,
    catalog_dir: Path | str | None = None,
) -> BrokerRuntime:
    """Load broker.yaml and assemble a complete BrokerRuntime via the static registry."""
    config, config_hash = load_broker_config(config_path)
    pipeline = config.pipeline
    catalog = CatalogLoader(catalog_dir)

    post_inspectors = tuple(instantiate_component("post_inspectors", spec) for spec in pipeline.post_inspectors)
    pre_checks = tuple(instantiate_component("pre_checks", spec) for spec in pipeline.pre_checks)

    # Share any loaded ONNX OutputInspector instance with PreChecks that support session reuse.
    shared_scorer_inspector = next(
        (insp for insp in post_inspectors if hasattr(insp, "score_text") and callable(insp.score_text)),
        None,
    )
    if shared_scorer_inspector is not None:
        for check in pre_checks:
            binder = getattr(check, "bind_inspector", None)
            if callable(binder):
                binder(shared_scorer_inspector)

    return BrokerRuntime(
        config=config,
        config_hash=config_hash,
        catalog=catalog,
        policy_engine=instantiate_component("policy_engine", pipeline.policy_engine),
        taint_tracker=instantiate_component("taint_tracker", pipeline.taint_tracker),
        pre_checks=pre_checks,
        post_inspectors=post_inspectors,
        trust_engine=instantiate_component("trust_engine", pipeline.trust_engine),
        audit_sink=instantiate_component("audit_sink", pipeline.audit_sink),
        event_bus=instantiate_component("event_bus", pipeline.event_bus),
        run_store=BoundedRunStore(max_entries=config.server.run_store_max_entries),
    )
