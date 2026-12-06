"""Shared pytest fixtures for ZeroTrust AI tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from zerotrust_broker.core.types import ResourceInfo, RunState, ToolCallContext

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_CATALOG_DIR = REPO_ROOT / "src" / "zerotrust_broker" / "bundled_catalog"
CONFIG_DIR = REPO_ROOT / "config"


@pytest.fixture
def bundled_catalog_dir() -> Path:
    return BUNDLED_CATALOG_DIR


@pytest.fixture
def config_dir() -> Path:
    return CONFIG_DIR


def make_call_context(
    *,
    agent: str = "finance",
    tool: str = "list_invoices",
    args: dict | None = None,
    resource: str = "finance.invoices",
    action: str = "read",
    classification: str = "Internal",
    owner: str = "finance",
    contains_external_content: bool = False,
    is_unknown_default: bool = False,
    auto_suspect_untrusted: bool = False,
    run_id: str = "run-test-1",
    run_state: RunState | None = None,
    enrichment=None,
) -> ToolCallContext:
    state = run_state if run_state is not None else RunState(run_id=run_id, agent=agent)
    info = ResourceInfo(
        resource_id=resource,
        classification=classification,
        owner=owner,
        contains_external_content=contains_external_content,
        is_unknown_default=is_unknown_default,
        auto_suspect_untrusted=auto_suspect_untrusted,
    )
    return ToolCallContext(
        agent=agent,
        claimed_agent=agent,
        tool=tool,
        args=args or {},
        resource=resource,
        action=action,
        resource_info=info,
        run_id=run_id,
        session_id=run_id,
        run_state=state,
        enrichment=enrichment,
    )
