"""Bounded LRU store holding per-Run Taint, provenance, and Policy block counters."""

from __future__ import annotations

from collections import OrderedDict

from zerotrust_broker.core.types import RunState


class BoundedRunStore:
    """LRU-evicting store of RunState keyed by session_id (run_id or mcp_session_id or agent)."""

    def __init__(self, max_entries: int = 1024) -> None:
        if max_entries < 1:
            raise ValueError(f"max_entries must be >= 1, got {max_entries}")
        self._max_entries = int(max_entries)
        self._store: OrderedDict[str, RunState] = OrderedDict()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def get_or_create(self, session_id: str, *, run_id: str, agent: str) -> RunState:
        existing = self._store.get(session_id)
        if existing is not None:
            self._store.move_to_end(session_id)
            return existing
        state = RunState(run_id=run_id, agent=agent)
        self._store[session_id] = state
        while len(self._store) > self._max_entries:
            self._store.popitem(last=False)
        return state

    def get(self, session_id: str) -> RunState | None:
        existing = self._store.get(session_id)
        if existing is not None:
            self._store.move_to_end(session_id)
            return existing
        # Fallback lookup by bare run_id when stored under agent-scoped key "{agent}:{run_id}".
        for key, state in self._store.items():
            if state.run_id == session_id:
                self._store.move_to_end(key)
                return state
        return None

    def snapshot(self) -> dict[str, RunState]:
        return dict(self._store)

    def __len__(self) -> int:
        return len(self._store)

    def __contains__(self, session_id: str) -> bool:
        return session_id in self._store
