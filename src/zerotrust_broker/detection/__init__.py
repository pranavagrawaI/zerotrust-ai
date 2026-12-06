"""Pluggable PreChecks and OutputInspectors."""

from zerotrust_broker.detection.onnx_sanitizer import (
    REDACTED_MARKER,
    OnnxPromptInjectionInspector,
    normalize_for_scoring,
)
from zerotrust_broker.detection.passthrough import PassthroughInspector
from zerotrust_broker.detection.pre_checks import InjectionProvenancePreCheck
from zerotrust_broker.detection.provenance import (
    extract_provenance,
    match_call_against_provenance,
)

__all__ = [
    "REDACTED_MARKER",
    "InjectionProvenancePreCheck",
    "OnnxPromptInjectionInspector",
    "PassthroughInspector",
    "extract_provenance",
    "match_call_against_provenance",
    "normalize_for_scoring",
]
