"""Read-only Enrichment Read client for Policy and PreCheck invariant lookups."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import yaml
from mcp.types import TextContent

from zerotrust_broker.core.catalog import CatalogLoader
from zerotrust_broker.core.types import AGENT_META_KEY


class EnrichmentClient:
    """Executes cached read-only Tool Server calls during a single decide() evaluation.

    Enforces a structural guard that rejects any tool whose Catalogue action is not 'read'
    so Policy or PreCheck hooks can never accidentally trigger a write or egress call.
    """

    def __init__(self, upstream: Any, catalog: CatalogLoader) -> None:
        self._upstream = upstream
        self._catalog = catalog
        self._cache: dict[tuple[str, str], str] = {}

    async def read(self, tool: str, args: dict[str, Any], *, agent: str) -> str:
        tool_entry = self._catalog.tools().get(tool)
        action = tool_entry.get("action") if isinstance(tool_entry, Mapping) else None
        if action != "read":
            raise PermissionError(
                f"Enrichment Read blocked: tool {tool!r} has Catalogue action {action!r}, only 'read' is permitted"
            )

        clean_args = dict(args or {})
        cache_key = (tool, json.dumps(clean_args, sort_keys=True, separators=(",", ":"), default=str))
        if cache_key in self._cache:
            return self._cache[cache_key]

        result = await self._upstream.call_tool(tool, clean_args, meta={AGENT_META_KEY: agent})
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        if result.is_error:
            raise RuntimeError(f"Enrichment Read {tool!r} returned tool error: {text or 'unknown error'}")

        self._cache[cache_key] = text
        return text

    async def read_parsed(self, tool: str, args: dict[str, Any], *, agent: str) -> Any:
        raw = await self.read(tool, args, agent=agent)
        return yaml.safe_load(raw)
