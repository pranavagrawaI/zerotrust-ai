"""Tracer no-op TrustEngine returning a constant neutral Trust Score."""

from __future__ import annotations

from zerotrust_broker.core.types import DecisionResult, RunState, ToolCallContext


class NoopTrustEngine:
    """Returns a constant Trust Score of 100 (replaced by Adaptive Trust post-tracer)."""

    def __init__(self, initial_score: int = 100) -> None:
        self._score = max(0, min(100, int(initial_score)))

    def get_trust_score(self, agent: str, run_state: RunState) -> int:
        return self._score

    def update_after_call(
        self,
        ctx: ToolCallContext,
        decision: DecisionResult,
        executed: bool,
        approved: bool | None,
    ) -> int:
        return self._score
