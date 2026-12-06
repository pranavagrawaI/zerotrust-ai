"""Adaptive Trust engine with thread-safe bounded cross-run telemetry and per-Run Trust Score."""

from __future__ import annotations

import threading

from zerotrust_broker.core.types import DecisionResult, RunState, ToolCallContext

_PENALIZED_INJECTIONS_KEY = "_trust_penalized_injection_count"
_CROSS_RUN_BASELINE_RECOVERY = 2


def _count_injection_taints(run_state: RunState) -> int:
    return sum(
        1
        for entry in run_state.taints
        if entry.tag == "prompt_injection_detected" or entry.tag.startswith("prompt_injection_detected:")
    )


class AdaptiveTrustEngine:
    """Thread-safe Adaptive Trust engine bounded so cross-run state never causes false blocks."""

    def __init__(
        self,
        initial_score: int = 100,
        policy_block_penalty: int = 25,
        injection_penalty: int = 15,
        step_up_denied_penalty: int = 20,
        clean_call_recovery: int = 2,
        cross_run_floor: int = 75,
        cross_run_decay_per_block: int = 5,
        min_score: int = 0,
        max_score: int = 100,
    ) -> None:
        self._min_score = max(0, min(100, int(min_score)))
        self._max_score = max(self._min_score, min(100, int(max_score)))
        self._cross_run_floor = self._clamp(int(cross_run_floor))
        self._initial_score = max(self._cross_run_floor, self._clamp(int(initial_score)))
        self._policy_block_penalty = max(0, int(policy_block_penalty))
        self._injection_penalty = max(0, int(injection_penalty))
        self._step_up_denied_penalty = max(0, int(step_up_denied_penalty))
        self._clean_call_recovery = max(0, int(clean_call_recovery))
        self._cross_run_decay_per_block = max(0, int(cross_run_decay_per_block))

        self._lock = threading.Lock()
        self._agent_baselines: dict[str, int] = {}

    def _clamp(self, value: int) -> int:
        return max(self._min_score, min(self._max_score, value))

    def _clamp_baseline(self, value: int) -> int:
        return max(self._cross_run_floor, min(self._max_score, value))

    def _get_or_init_score_locked(self, agent: str, run_state: RunState) -> int:
        existing = run_state.extra.get("trust_score")
        if isinstance(existing, (int, float)) and not isinstance(existing, bool):
            clamped = self._clamp(int(existing))
            run_state.extra["trust_score"] = clamped
            return clamped

        baseline = self._clamp_baseline(self._agent_baselines.get(agent, self._initial_score))
        run_state.extra["trust_score"] = baseline
        return baseline

    def get_agent_baseline(self, agent: str) -> int:
        """Return the current safe cross-run starting baseline for an Agent Identity."""
        with self._lock:
            return self._clamp_baseline(self._agent_baselines.get(agent, self._initial_score))

    def get_trust_score(self, agent: str, run_state: RunState) -> int:
        with self._lock:
            return self._get_or_init_score_locked(agent, run_state)

    def update_after_call(
        self,
        ctx: ToolCallContext,
        decision: DecisionResult,
        executed: bool,
        approved: bool | None,
    ) -> int:
        run_state = ctx.run_state
        agent = ctx.agent

        with self._lock:
            score = self._get_or_init_score_locked(agent, run_state)
            baseline = self._clamp_baseline(self._agent_baselines.get(agent, self._initial_score))

            had_policy_block = decision.decision == "BLOCK" and decision.is_policy_block
            if had_policy_block:
                score -= self._policy_block_penalty
                baseline = self._clamp_baseline(baseline - self._cross_run_decay_per_block)
                self._agent_baselines[agent] = baseline

            if decision.decision == "STEP_UP" and approved is False:
                score -= self._step_up_denied_penalty

            prev_inj_count = int(run_state.extra.get(_PENALIZED_INJECTIONS_KEY, 0))
            current_inj_count = _count_injection_taints(run_state)
            new_injections = max(0, current_inj_count - prev_inj_count)
            if new_injections > 0:
                score -= new_injections * self._injection_penalty
                run_state.extra[_PENALIZED_INJECTIONS_KEY] = current_inj_count

            if executed and decision.decision in ("ALLOW", "MONITOR") and not had_policy_block and new_injections == 0:
                score += self._clean_call_recovery
                if baseline < self._initial_score:
                    baseline = self._clamp_baseline(min(self._initial_score, baseline + _CROSS_RUN_BASELINE_RECOVERY))
                    self._agent_baselines[agent] = baseline

            updated = self._clamp(score)
            run_state.extra["trust_score"] = updated
            return updated
