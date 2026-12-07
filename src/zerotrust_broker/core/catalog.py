"""Live-reloading Catalogue loader for agents, resources, and tool-to-resource mappings."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from zerotrust_broker.core.types import PolicyEngine, ResourceInfo

BUNDLED_CATALOG_DIR = Path(__file__).resolve().parent.parent / "bundled_catalog"


class CatalogLoader:
    """Reads agents.yaml, resources.yaml, and tools.yaml with (mtime_ns, size) caching.

    Resolves SENTINEL_CATALOG_DIR when no explicit directory is supplied, falling back to
    the bundled default Catalogue shipped inside zerotrust_broker.
    """

    def __init__(self, catalog_dir: Path | str | None = None) -> None:
        self._explicit_dir: Path | None = Path(catalog_dir) if catalog_dir is not None else None
        self._cache: dict[Path, tuple[tuple[int, int], dict[str, Any]]] = {}

    @property
    def catalog_dir(self) -> Path:
        if self._explicit_dir is not None:
            return self._explicit_dir
        env_dir = os.environ.get("SENTINEL_CATALOG_DIR", "").strip()
        if env_dir:
            return Path(env_dir)
        return BUNDLED_CATALOG_DIR

    def _load(self, name: str) -> dict[str, Any]:
        path = self.catalog_dir / f"{name}.yaml"
        cached = self._cache.get(path)
        try:
            stat = path.stat()
            key = (stat.st_mtime_ns, stat.st_size)
            if cached is not None and cached[0] == key:
                return cached[1]
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise TypeError(f"Catalogue file {path} must parse to a YAML mapping")
            if name in ("agents", "tools") and not raw:
                raise ValueError(f"Catalogue file {path} must be a non-empty YAML mapping")
            if name == "resources":
                res_map = raw.get("resources")
                if not isinstance(res_map, Mapping) or not res_map:
                    raise ValueError(f"Catalogue file {path} must define a non-empty 'resources' mapping")
            self._cache[path] = (key, raw)
            return raw
        except (OSError, yaml.YAMLError, ValueError, TypeError):
            if cached is not None:
                return cached[1]
            raise

    def agents(self) -> dict[str, Any]:
        return self._load("agents")

    def resources(self) -> dict[str, Any]:
        return self._load("resources")

    def tools(self) -> dict[str, Any]:
        return self._load("tools")

    def resolve_tool(self, tool: str, args: Mapping[str, Any] | None = None) -> tuple[str, str]:
        """Return (action, resource_id) for a tool call, using 'unknown' for missing keys."""
        entry = self.tools().get(tool)
        if not isinstance(entry, Mapping):
            return ("unknown", "unknown")
        action = str(entry.get("action", "unknown"))
        template = str(entry.get("resource", "unknown"))
        try:
            resource_id = template.format(**(args or {}))
        except (KeyError, IndexError, ValueError, TypeError):
            resource_id = "unknown"
        return (action, resource_id)

    def resolve_resource_info(
        self,
        resource_id: str,
        policy_engine: PolicyEngine | None = None,
    ) -> ResourceInfo:
        """Resolve resource classification and provenance metadata from resources.yaml.

        Checks the 'resources' section before 'egress' so dual-listed entries such as
        support.tickets preserve their classification and owner. Falls back to the
        PolicyEngine's Unknown Resource Default for runtime-created or uncatalogued resources.
        """
        raw = self.resources()
        resources_map = raw.get("resources")
        if isinstance(resources_map, Mapping):
            entry = resources_map.get(resource_id)
            if isinstance(entry, Mapping):
                return ResourceInfo(
                    resource_id=resource_id,
                    classification=str(entry.get("classification", "Confidential")),
                    owner=str(entry.get("owner", "")),
                    contains_external_content=bool(entry.get("contains_external_content", False)),
                    is_unknown_default=False,
                    auto_suspect_untrusted=False,
                    description=str(entry.get("description", "")),
                )

        egress_map = raw.get("egress")
        if isinstance(egress_map, Mapping):
            entry = egress_map.get(resource_id)
            if isinstance(entry, Mapping):
                # Egress destinations carry no internal data classification; default to Public
                # so web_fetch records external_content Taint without false Confidential Taint.
                default_external = resource_id == "egress.web"
                return ResourceInfo(
                    resource_id=resource_id,
                    classification=str(entry.get("classification", "Public")),
                    owner=str(entry.get("owner", "")),
                    contains_external_content=bool(entry.get("contains_external_content", default_external)),
                    is_unknown_default=False,
                    auto_suspect_untrusted=False,
                    description=str(entry.get("description", "")),
                )

        if policy_engine is not None:
            classification, auto_suspect = policy_engine.resolve_unknown_resource(resource_id)
        else:
            classification, auto_suspect = ("Confidential", True)
        return ResourceInfo(
            resource_id=resource_id,
            classification=classification,
            owner="",
            contains_external_content=False,
            is_unknown_default=True,
            auto_suspect_untrusted=auto_suspect,
            description="",
        )
