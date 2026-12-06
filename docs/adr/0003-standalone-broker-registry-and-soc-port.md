---
status: accepted
---

# Standalone Broker package, declarative component registry, and separate optional SOC port

We build the Broker as a standalone Python 3.12 package (`zerotrust_broker`) directly on `mcp==2.3.0` instead of depending on `sentinel-sandbox` at runtime. The package isolates an immutable MCP contract shell (`zerotrust_broker/core/`) from config-selected pluggable security components (`broker.yaml` / `ZEROTRUST_CONFIG`) so overnight red-team and blue-team hill-climbing can swap detectors, thresholds, and filters without touching transport or reporting invariants. The Real-Time SOC Dashboard runs on a separate optional port (`ZEROTRUST_DASHBOARD_PORT`, default `8202`, disabled when `0`), keeping judging port `8200` strictly `/mcp`.

## Considered Options

- **Thin hook module over `sentinel_sandbox.broker_kit` (`sentinel broker --module`):** Rejected because `sentinel-sandbox` is not on PyPI, pulls in `agentdojo` and multiple LLM SDKs (~400+ MB of unnecessary image weight), runs `decide()` synchronously in a worker thread without upstream client access for async Enrichment Reads, exposes all 26 tools in `tools/list` without authentication, and catches `inspect()` exceptions without calling `on_error()` or tainting the Run.
- **Direct Python constructor wiring without a component registry:** Rejected because every ablation or hill-climbing experiment would require editing Python server startup code, increasing the risk that automated optimization breaks auth, Decision reporting, or Decision Mismatch invariants.
- **Multiplexing SOC Dashboard routes onto port `8200` or running a separate process:** Rejected because sharing port `8200` puts non-MCP HTTP routes on the judging port (contradicting ADR-0001's minimal-surface choice), while an out-of-process log tailer cannot show live in-memory Trust Score or Taint state without duplicating state transitions on disk.

## Consequences

- `docker build .` works directly on the public `zerotrust-ai` repository with zero external dependency on `sentinel-sandbox`, while still honoring all four judging variables (`SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, `SENTINEL_CATALOG_DIR`) and shipping a bundled fallback copy of the default Catalogue YAML files for local development when `SENTINEL_CATALOG_DIR` is unset.
- `core/` owns authentication, `tools/list` filtering, async `decide()`, read-only `EnrichmentClient`, `asyncio.to_thread()` CPU `inspect()`, Step-Up approval (`25 s` default timeout), ADR-0002 error handling, and bounded LRU Run state (1,024 Runs). Hill-climbing experiments stay confined to `broker.yaml`, `policy.yaml`, `overrides.yaml`, and pluggable component modules.
- Every Audit Trail and benchmark run can record the active component config hash alongside the Policy hash for reproducible ablations.
- The Real-Time SOC Dashboard subscribes to an in-process bounded non-blocking SSE ring buffer on port `8202`; slow or disconnected browser clients drop old events instead of blocking MCP tool calls.
