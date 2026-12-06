"""Real-Time SOC Dashboard and non-blocking SSE ring buffer."""

from zerotrust_broker.dashboard.bus import RingBufferEventBus
from zerotrust_broker.dashboard.server import build_dashboard_app

__all__ = ["RingBufferEventBus", "build_dashboard_app"]
