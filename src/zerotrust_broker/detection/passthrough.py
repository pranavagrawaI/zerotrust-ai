"""Tracer passthrough OutputInspector."""

from __future__ import annotations

from zerotrust_broker.core.types import InspectionResult, ToolCallContext


class PassthroughInspector:
    """Returns tool output unmodified while preserving the OutputInspector contract."""

    name = "passthrough"

    def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
        return InspectionResult(output=output)
