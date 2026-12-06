"""Thread-safe, non-blocking bounded ring buffer event bus for the SOC Dashboard."""

from __future__ import annotations

import asyncio
import threading
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any


@dataclass(eq=False)
class _Subscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[dict[str, Any]]


def _enqueue_drop_oldest(queue: asyncio.Queue[dict[str, Any]], event: dict[str, Any]) -> None:
    """Insert event into a bounded queue, evicting the oldest item if full."""
    if queue.full():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        queue.put_nowait(event)
    except asyncio.QueueFull:
        pass


class RingBufferEventBus:
    """Non-blocking bounded event bus implementing core.types.EventBus.

    publish() is strictly O(1) with respect to buffer capacity, thread-safe, and never awaits
    or blocks MCP tool calls. Slow subscribers have their oldest queued events evicted.
    """

    def __init__(self, capacity: int = 500, subscriber_queue_size: int = 200) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        if subscriber_queue_size < 1:
            raise ValueError("subscriber_queue_size must be >= 1")
        self._capacity = capacity
        self._subscriber_queue_size = subscriber_queue_size
        self._buffer: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._subscribers: set[_Subscriber] = set()
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def subscriber_queue_size(self) -> int:
        return self._subscriber_queue_size

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, record: dict[str, Any]) -> None:
        """Append record to the ring buffer and fan out to active subscribers without blocking."""
        item = dict(record)
        with self._lock:
            self._buffer.append(item)
            subscribers = tuple(self._subscribers)

        if not subscribers:
            return

        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        stale: list[_Subscriber] = []
        for sub in subscribers:
            if sub.loop.is_closed():
                stale.append(sub)
                continue
            if sub.loop is running_loop:
                _enqueue_drop_oldest(sub.queue, item)
            else:
                try:
                    sub.loop.call_soon_threadsafe(_enqueue_drop_oldest, sub.queue, item)
                except RuntimeError:
                    stale.append(sub)

        if stale:
            with self._lock:
                for sub in stale:
                    self._subscribers.discard(sub)

    def snapshot(self) -> list[dict[str, Any]]:
        """Return a shallow copy of buffered events in chronological order."""
        with self._lock:
            return [dict(item) for item in self._buffer]

    async def subscribe(self, *, replay_snapshot: bool = False) -> AsyncIterator[dict[str, Any]]:
        """Yield live events (and optionally an atomic initial snapshot) until cancelled."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._subscriber_queue_size)
        sub = _Subscriber(loop=loop, queue=queue)

        with self._lock:
            initial = [dict(item) for item in self._buffer] if replay_snapshot else []
            self._subscribers.add(sub)

        try:
            for item in initial:
                yield item
            while True:
                yield await queue.get()
        finally:
            with self._lock:
                self._subscribers.discard(sub)
