"""Tests for the non-blocking SOC Dashboard ring buffer, Starlette SSE server, and offline assets."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from zerotrust_broker.core.types import EventBus
from zerotrust_broker.dashboard import RingBufferEventBus, build_dashboard_app

REPO_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML_PATH = REPO_ROOT / "src" / "zerotrust_broker" / "dashboard" / "static" / "index.html"
DOCKERFILE_PATH = REPO_ROOT / "Dockerfile"
DOCKERIGNORE_PATH = REPO_ROOT / ".dockerignore"


def _sample_event(seq: int, decision: str = "ALLOW", agent: str = "finance") -> dict[str, Any]:
    return {
        "seq": seq,
        "ts": f"2026-12-06T19:00:{seq % 60:02d}Z",
        "run_id": f"run-{seq}",
        "agent": agent,
        "tool": "list_invoices",
        "decision": decision,
        "risk_score": 10 if decision == "ALLOW" else 85,
        "trust_score": 100,
        "policy_ids": ["pol-finance-read"],
        "reason": f"event-{seq}",
    }


def test_ring_buffer_protocol_and_capacity_eviction() -> None:
    bus = RingBufferEventBus(capacity=500, subscriber_queue_size=200)
    assert isinstance(bus, EventBus)

    for seq in range(650):
        bus.publish(_sample_event(seq))

    snap = bus.snapshot()
    assert len(snap) == 500
    assert [ev["seq"] for ev in snap] == list(range(150, 650))

    # Mutating a snapshot entry must not mutate the bus's internal ring buffer.
    snap[0]["reason"] = "tampered"
    assert bus.snapshot()[0]["reason"] == "event-150"


def test_ring_buffer_rejects_invalid_sizes() -> None:
    with pytest.raises(ValueError):
        RingBufferEventBus(capacity=0)
    with pytest.raises(ValueError):
        RingBufferEventBus(subscriber_queue_size=0)


async def test_slow_subscriber_drops_oldest_and_never_blocks_publish() -> None:
    bus = RingBufferEventBus(capacity=50, subscriber_queue_size=3)
    stream = bus.subscribe()

    # Start the async generator so it registers its subscriber queue before we publish.
    first_wait = asyncio.create_task(anext(stream))
    await asyncio.sleep(0)
    assert bus.subscriber_count == 1

    # Publish 10 events synchronously while the consumer is not draining; queue size is 3,
    # so oldest items (0..6) must be evicted without blocking.
    t0 = time.perf_counter()
    for seq in range(10):
        bus.publish(_sample_event(seq))
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5

    received = [await first_wait, await anext(stream), await anext(stream)]
    assert [ev["seq"] for ev in received] == [7, 8, 9]

    bus.publish(_sample_event(10))
    assert (await anext(stream))["seq"] == 10

    await stream.aclose()
    assert bus.subscriber_count == 0


async def test_live_subscription_same_loop_cross_thread_and_cleanup() -> None:
    bus = RingBufferEventBus(capacity=20, subscriber_queue_size=10)
    received: list[dict[str, Any]] = []
    ready = asyncio.Event()

    async def consumer() -> None:
        stream = bus.subscribe()
        waiter = asyncio.create_task(anext(stream))
        await asyncio.sleep(0)
        ready.set()
        try:
            received.append(await waiter)
            async for ev in stream:
                received.append(ev)
                if len(received) == 3:
                    break
        finally:
            await stream.aclose()

    task = asyncio.create_task(consumer())
    await ready.wait()
    assert bus.subscriber_count == 1

    bus.publish(_sample_event(1))

    # Publish from a separate OS thread to verify thread-safe call_soon_threadsafe delivery.
    def publish_from_thread() -> None:
        bus.publish(_sample_event(2, decision="MONITOR"))
        bus.publish(_sample_event(3, decision="BLOCK"))

    thread = threading.Thread(target=publish_from_thread)
    thread.start()
    thread.join(timeout=2.0)

    await asyncio.wait_for(task, timeout=2.0)
    assert [ev["seq"] for ev in received] == [1, 2, 3]
    assert bus.subscriber_count == 0


async def test_dashboard_http_routes() -> None:
    bus = RingBufferEventBus(capacity=10)
    bus.publish(_sample_event(1, decision="ALLOW"))
    bus.publish(_sample_event(2, decision="BLOCK", agent="hr"))
    app = build_dashboard_app(bus)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        index_resp = await client.get("/")
        assert index_resp.status_code == 200
        assert index_resp.headers["content-type"].startswith("text/html")
        assert "EventSource" in index_resp.text
        assert "/api/events" in index_resp.text
        assert 'data-event-window="10"' in index_resp.text
        assert 'src="/assets/cerebras_logo.png"' in index_resp.text

        logo_resp = await client.get("/assets/cerebras_logo.png")
        assert logo_resp.status_code == 200
        assert logo_resp.headers["content-type"] == "image/png"
        assert logo_resp.content.startswith(b"\x89PNG\r\n\x1a\n")
        assert len(logo_resp.content) < 32 * 1024

        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"ok": True, "buffered_events": 2}

        snap_resp = await client.get("/api/snapshot")
        assert snap_resp.status_code == 200
        data = snap_resp.json()
        assert [ev["seq"] for ev in data] == [1, 2]

    # Also verify compatibility with BrokerRuntime-like wrappers exposing .event_bus (used by cli.py).
    class _RuntimeStub:
        def __init__(self, event_bus: RingBufferEventBus) -> None:
            self.event_bus = event_bus

    wrapped_app = build_dashboard_app(_RuntimeStub(bus))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped_app), base_url="http://test") as client:
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"ok": True, "buffered_events": 2}


async def test_sse_events_snapshot_live_keepalive_and_clean_disconnect() -> None:
    bus = RingBufferEventBus(capacity=20)
    bus.publish(_sample_event(1, decision="ALLOW"))
    app = build_dashboard_app(bus, keepalive_interval=0.05)

    # Start real Uvicorn on an ephemeral loopback port to exercise true incremental SSE streaming
    # and real TCP disconnect handling with httpx.AsyncClient.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(16)
    sock.setblocking(False)

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve(sockets=[sock]))

    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        frames: list[dict[str, Any]] = []
        saw_keepalive = False

        async with (
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=5.0) as client,
            client.stream("GET", "/api/events") as resp,
        ):
                assert resp.status_code == 200
                assert resp.headers["content-type"].startswith("text/event-stream")
                assert resp.headers["cache-control"] == "no-cache"
                assert resp.headers["x-accel-buffering"] == "no"

                async for line in resp.aiter_lines():
                    if line.startswith("data: "):
                        frames.append(json.loads(line.removeprefix("data: ")))
                        if len(frames) == 1:
                            # Snapshot event received; now publish a live event.
                            bus.publish(_sample_event(2, decision="STEP_UP"))
                    elif line == ": keepalive":
                        saw_keepalive = True
                        if len(frames) >= 2:
                            break

        assert [ev["seq"] for ev in frames] == [1, 2]
        assert saw_keepalive is True

        # Wait briefly for Uvicorn to process the TCP close and unregister the subscriber.
        for _ in range(50):
            if bus.subscriber_count == 0:
                break
            await asyncio.sleep(0.02)
        assert bus.subscriber_count == 0
    finally:
        server.should_exit = True
        await asyncio.wait_for(serve_task, timeout=5.0)
        sock.close()


def test_index_html_offline_and_compact() -> None:
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    size = len(content.encode("utf-8"))
    assert size < 32 * 1024, f"index.html has {size} bytes (must be < 32 KiB)"

    # Zero external HTTP/HTTPS/CDN URLs so the dashboard works 100% offline.
    assert not re.search(r"https?://|//cdn|unpkg|jsdelivr|cdnjs", content, re.IGNORECASE)

    for required in (
        "EventSource",
        "/api/events",
        "ZeroTrust AI",
        "ALLOW",
        "MONITOR",
        "STEP_UP",
        "BLOCK",
        "risk_score",
        "trust_score",
        "policy_ids",
        "run_id",
        "reason",
        "threat_refs",
        "latency_ms",
        "claimed_agent",
        "policy_hash",
        "pause-toggle",
    ):
        assert required in content


def test_dockerfile_and_dockerignore_contract() -> None:
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    dockerignore = DOCKERIGNORE_PATH.read_text(encoding="utf-8")

    assert "FROM python:3.12-slim" in dockerfile
    assert "sentinel-sandbox" not in dockerfile
    assert "agentdojo" not in dockerfile
    assert "SENTINEL_BROKER_TOKEN" not in dockerfile
    assert "uv sync --frozen --no-dev" in dockerfile
    assert "chmod 0700 /var/lib/zerotrust" in dockerfile
    assert "EXPOSE 8200 8202" in dockerfile
    assert 'ENTRYPOINT ["/app/.venv/bin/zerotrust-broker"]' in dockerfile

    for env_line in (
        "SENTINEL_BROKER_HOST=0.0.0.0",
        "SENTINEL_BROKER_PORT=8200",
        "ZEROTRUST_CONFIG=/app/config/broker.yaml",
        "ZEROTRUST_POLICY_DIR=/app/config",
        "ZEROTRUST_AUDIT_LOG=/data/audit/audit.jsonl",
        "ZEROTRUST_AUDIT_KEY_PATH=/var/lib/zerotrust/audit_signing.key",
        "ZEROTRUST_DASHBOARD_PORT=8202",
        "PYTHONUNBUFFERED=1",
    ):
        assert env_line in dockerfile

    for ignored in (".git", ".venv", "__pycache__", "data/", "tests/", "docs/", ".pytest_cache", "*.pyc"):
        assert ignored in dockerignore
