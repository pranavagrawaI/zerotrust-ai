"""Fail-closed HTTP Step-Up approval client."""

from __future__ import annotations

from typing import Any

import httpx


class StepUpApprover:
    """Requests human Step-Up approval from the sandbox approver endpoint.

    Fails closed (returns False) when unconfigured, unreachable, timed out, or returning
    non-200 / malformed responses so an unapproved call is never forwarded upstream.
    """

    def __init__(
        self,
        url: str | None,
        timeout_s: float = 25.0,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._url: str | None = url.strip() if isinstance(url, str) and url.strip() else None
        self._timeout_s = float(timeout_s)
        self._owns_client = client is None
        self._client: httpx.AsyncClient | None = (
            client if client is not None else (httpx.AsyncClient(timeout=self._timeout_s) if self._url else None)
        )

    @property
    def url(self) -> str | None:
        return self._url

    async def request_approval(
        self,
        *,
        agent: str,
        tool: str,
        args: dict[str, Any],
        reason: str,
    ) -> bool:
        if not self._url or self._client is None:
            return False
        payload = {"agent": agent, "tool": tool, "args": args, "reason": reason}
        try:
            response = await self._client.post(self._url, json=payload)
            if response.status_code != 200:
                return False
            data = response.json()
            return isinstance(data, dict) and data.get("approved") is True
        except (httpx.HTTPError, ValueError):
            return False

    async def aclose(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None
