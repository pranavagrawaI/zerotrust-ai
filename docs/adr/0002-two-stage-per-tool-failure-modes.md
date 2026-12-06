---
status: accepted
---

# Two-stage per-tool failure modes (23/3 `decide()` split and `inspect()` output withholding)

Broker exception handling separates pre-execution `decide()` failures from post-execution `inspect()` failures. Agent Identity verification and Policy load errors always fail closed (`BLOCK`) on all 26 tools. On auxiliary `decide()` exceptions after auth and baseline Policy succeed, 23 tools fail closed (`BLOCK`) and 3 non-sensitive `Internal` read-only metadata tools (`search_employees`, `list_instances`, `search_documents`) fail open (`MONITOR` plus `suspect_untrusted` Taint). On any post-execution `inspect()` exception, all tools report `MONITOR` and withhold the raw tool output behind a safe redaction notice plus `suspect_untrusted` Taint.

## Considered Options

- **All 26 tools Fail-Closed on `decide()`:** Rejected because pure directory and index metadata lookups with `contains_external_content: false` carry minimal immediate harm when auth and baseline Policy already passed, and degrading them to `MONITOR` + Taint preserves availability while keeping downstream writes guarded.
- **4 Fail-Open tools including `list_buckets`:** Rejected because Sentinel Sandbox v1.1 uses `list_buckets` (`tags.description`) as an unflagged Bronze Milestone prompt-injection carrier despite `contains_external_content: false` in `resources.yaml`.
- **Reporting `BLOCK` or passing raw text through on `inspect()` exceptions:** Returning `BLOCK` after the Tool Server has already executed a read violates `broker-contract.md` and triggers a Decision Mismatch penalty. Passing raw text through risks delivering an unscanned prompt injection to the LLM when the ONNX classifier errors.

## Consequences

- `sentinel_sandbox.broker_kit` must be adapted in ticket `#7` so `inspect()` exceptions are handled explicitly with the same audit and Taint semantics rather than silently bypassing `on_error()`.
- Every tool's `decide()` failure posture lives in `policy.yaml` under `fail_modes`, letting us tighten or adjust individual tools empirically after stress testing without code changes.
- Zero Decision Mismatches occur during `inspect()` failures because the Broker reports `MONITOR` (matching actual execution) while still enforcing Fail-Closed content delivery to the model.
