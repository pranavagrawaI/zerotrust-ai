"""Starlette ASGI application for the optional Real-Time SOC Dashboard (port 8202)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

from zerotrust_broker.dashboard.bus import RingBufferEventBus

_STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
_LOGO_PATH = _STATIC_INDEX.with_name("cerebras_logo.png")
_DEFAULT_KEEPALIVE_S = 15.0


def _format_sse(event: dict[str, Any]) -> str:
    payload = json.dumps(event, separators=(",", ":"), default=str)
    return f"data: {payload}\n\n"


def _resolve_event_bus(event_bus: RingBufferEventBus | Any) -> RingBufferEventBus:
    """Accept either a RingBufferEventBus directly or a runtime object exposing .event_bus."""
    resolved = getattr(event_bus, "event_bus", event_bus)
    if not isinstance(resolved, RingBufferEventBus):
        raise TypeError(
            f"Expected RingBufferEventBus or object with RingBufferEventBus .event_bus, got {type(resolved).__name__}"
        )
    return resolved


def build_dashboard_app(
    event_bus: RingBufferEventBus | Any,
    *,
    keepalive_interval: float = _DEFAULT_KEEPALIVE_S,
) -> Starlette:
    """Build the Starlette SOC Dashboard app backed by an in-process RingBufferEventBus."""
    if keepalive_interval <= 0:
        raise ValueError("keepalive_interval must be > 0")

    bus = _resolve_event_bus(event_bus)
    index_html = _STATIC_INDEX.read_text(encoding="utf-8").replace("__SOC_EVENT_WINDOW__", str(bus.capacity))

    async def index(_request: Request) -> HTMLResponse:
        return HTMLResponse(content=index_html, media_type="text/html; charset=utf-8")

    async def logo(_request: Request) -> FileResponse:
        return FileResponse(_LOGO_PATH, media_type="image/png")

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "buffered_events": len(bus.snapshot())})

    async def snapshot(_request: Request) -> JSONResponse:
        return JSONResponse(bus.snapshot())

    async def events(request: Request) -> StreamingResponse:
        async def event_stream() -> AsyncIterator[str]:
            stream = bus.subscribe(replay_snapshot=True)
            next_event_task: asyncio.Task[dict[str, Any]] | None = None
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    if next_event_task is None:
                        next_event_task = asyncio.create_task(anext(stream))
                    # Use asyncio.wait instead of wait_for so keepalive timeouts do not cancel
                    # anext(stream) and prematurely close the async generator.
                    done, _ = await asyncio.wait({next_event_task}, timeout=keepalive_interval)
                    if done:
                        try:
                            event = next_event_task.result()
                        except StopAsyncIteration:
                            break
                        finally:
                            next_event_task = None
                        yield _format_sse(event)
                    else:
                        if await request.is_disconnected():
                            break
                        yield ": keepalive\n\n"
            finally:
                with anyio.CancelScope(shield=True):
                    if next_event_task is not None and not next_event_task.done():
                        next_event_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, StopAsyncIteration):
                            await next_event_task
                    with contextlib.suppress(Exception):
                        await stream.aclose()

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    return Starlette(
        routes=[
            Route("/", index, methods=["GET"]),
            Route("/assets/cerebras_logo.png", logo, methods=["GET"]),
            Route("/health", health, methods=["GET"]),
            Route("/api/snapshot", snapshot, methods=["GET"]),
            Route("/api/events", events, methods=["GET"]),
        ]
    )
