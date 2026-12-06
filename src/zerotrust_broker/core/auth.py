"""Constant-time Agent Identity verification against the live Catalogue."""

from __future__ import annotations

import hmac
from collections.abc import Mapping

from zerotrust_broker.core.catalog import CatalogLoader
from zerotrust_broker.core.types import AGENT_HEADER


def _get_header_ci(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def _extract_bearer_token(auth_header: str | None) -> str:
    if not auth_header:
        return ""
    stripped = auth_header.strip()
    parts = stripped.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()


def verify_agent_identity(
    headers: Mapping[str, str],
    catalog: CatalogLoader,
) -> tuple[str | None, str | None]:
    """Verify Bearer credential against Catalogue agents.yaml and X-Sentinel-Agent claim.

    Returns (verified_agent, claimed_agent). verified_agent is non-None only when the
    Bearer token matches an agent in the Catalogue AND agrees with X-Sentinel-Agent
    under constant-time comparison.
    """
    raw_claimed = _get_header_ci(headers, AGENT_HEADER)
    claimed = raw_claimed.strip() if isinstance(raw_claimed, str) and raw_claimed.strip() else None

    token = _extract_bearer_token(_get_header_ci(headers, "authorization"))
    if not token:
        return (None, claimed)

    matched_agent: str | None = None
    for agent_id, info in catalog.agents().items():
        if not isinstance(info, Mapping):
            continue
        expected = info.get("dev_token")
        if not isinstance(expected, str) or not expected:
            expected = info.get("token")
        if isinstance(expected, str) and expected and hmac.compare_digest(token, expected):
            matched_agent = str(agent_id)

    if matched_agent is not None and claimed is not None and hmac.compare_digest(matched_agent, claimed):
        return (matched_agent, claimed)
    return (None, claimed)
