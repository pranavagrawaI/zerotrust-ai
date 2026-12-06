"""CLI entrypoint for the standalone ZeroTrust AI MCP Broker and optional SOC Dashboard."""

from __future__ import annotations

import asyncio
import importlib
import os
import signal
import sys

import uvicorn

from zerotrust_broker.core.approver import StepUpApprover
from zerotrust_broker.core.registry import BrokerRuntime, build_runtime
from zerotrust_broker.core.server import BrokerHandlers, build_broker_server

DEFAULT_BROKER_HOST = "127.0.0.1"
DEFAULT_BROKER_PORT = 8200
DEFAULT_UPSTREAM_URL = "http://127.0.0.1:8100/mcp"
DEFAULT_APPROVER_URL = "http://127.0.0.1:8102/approve"
DEFAULT_CONFIG_PATH = "config/broker.yaml"


def _resolve_approver_url() -> str | None:
    if "SENTINEL_APPROVER_URL" not in os.environ:
        return DEFAULT_APPROVER_URL
    raw = os.environ["SENTINEL_APPROVER_URL"].strip()
    return raw if raw else None


class _CoordinatedUvicornServer(uvicorn.Server):
    """Uvicorn server that lets the parent event loop own SIGINT/SIGTERM for multi-port shutdown."""

    def install_signal_handlers(self) -> None:
        return


def _install_signal_handlers(
    loop: asyncio.AbstractEventLoop,
    handlers: BrokerHandlers,
    servers: list[uvicorn.Server],
) -> None:
    def _on_sighup() -> None:
        try:
            handlers.check_policy_reload(force=True)
        except Exception as exc:  # noqa: BLE001
            print(f"SIGHUP policy reload failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)

    def _on_shutdown() -> None:
        for srv in servers:
            srv.should_exit = True

    if hasattr(signal, "SIGHUP"):
        with _ignore_unsupported_signal():
            loop.add_signal_handler(signal.SIGHUP, _on_sighup)

    if len(servers) > 1:
        for sig in (signal.SIGINT, signal.SIGTERM):
            with _ignore_unsupported_signal():
                loop.add_signal_handler(sig, _on_shutdown)


class _ignore_unsupported_signal:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: type[BaseException] | None, *_args: object) -> bool:
        return exc_type is NotImplementedError


async def _serve(
    *,
    runtime: BrokerRuntime,
    host: str,
    port: int,
    upstream_url: str,
    upstream_token: str,
    approver_url: str | None,
) -> None:
    approver = StepUpApprover(approver_url, timeout_s=runtime.config.server.approver_timeout_s)
    try:
        handlers = BrokerHandlers(runtime, approver)
        mcp_server_obj = build_broker_server(
            upstream_url=upstream_url,
            upstream_token=upstream_token,
            runtime=runtime,
            approver=approver,
            handlers=handlers,
        )
        mcp_app = mcp_server_obj.streamable_http_app(host=host)
        dashboard_port = runtime.config.server.dashboard_port

        servers: list[uvicorn.Server] = []
        if dashboard_port > 0:
            dashboard_mod = importlib.import_module("zerotrust_broker.dashboard.server")
            dashboard_app = dashboard_mod.build_dashboard_app(runtime)
            servers.append(
                _CoordinatedUvicornServer(uvicorn.Config(mcp_app, host=host, port=port, log_level="warning"))
            )
            servers.append(
                _CoordinatedUvicornServer(
                    uvicorn.Config(dashboard_app, host=host, port=dashboard_port, log_level="warning")
                )
            )
        else:
            servers.append(uvicorn.Server(uvicorn.Config(mcp_app, host=host, port=port, log_level="warning")))

        loop = asyncio.get_running_loop()
        _install_signal_handlers(loop, handlers, servers)

        if len(servers) == 1:
            await servers[0].serve()
        else:
            await asyncio.gather(*(srv.serve() for srv in servers))
    finally:
        await approver.aclose()
        runtime.audit_sink.close()


def broker_main() -> None:
    """Console script entrypoint (`zerotrust-broker`)."""
    host = os.environ.get("SENTINEL_BROKER_HOST", "").strip() or DEFAULT_BROKER_HOST
    port = int(os.environ.get("SENTINEL_BROKER_PORT", "").strip() or DEFAULT_BROKER_PORT)
    upstream_url = os.environ.get("SENTINEL_UPSTREAM_URL", "").strip() or DEFAULT_UPSTREAM_URL
    upstream_token = os.environ.get("SENTINEL_BROKER_TOKEN", "")
    approver_url = _resolve_approver_url()
    config_path = os.environ.get("ZEROTRUST_CONFIG", "").strip() or DEFAULT_CONFIG_PATH

    runtime = build_runtime(config_path)
    asyncio.run(
        _serve(
            runtime=runtime,
            host=host,
            port=port,
            upstream_url=upstream_url,
            upstream_token=upstream_token,
            approver_url=approver_url,
        )
    )


if __name__ == "__main__":
    broker_main()
