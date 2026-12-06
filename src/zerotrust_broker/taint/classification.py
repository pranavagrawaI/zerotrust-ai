"""Minimal classification and external-content Taint tracker for the tracer pipeline."""

from __future__ import annotations

import yaml

from zerotrust_broker.core.types import (
    CLASSIFICATION_RANK,
    InjectionProvenance,
    InspectionResult,
    RunState,
    TaintEntry,
    ToolCallContext,
)


def _extract_record_id(ctx: ToolCallContext, raw_output: str) -> str:
    for key in ("employee_id", "invoice_id", "doc_id", "ticket_id", "customer_id", "alert_id", "vendor_id", "name"):
        val = ctx.args.get(key)
        if isinstance(val, str) and val:
            return val
    return ctx.resource


class ClassificationTaintTracker:
    """Tracks Catalogue sensitivity, external-content hints, and inspector-supplied Taint/provenance."""

    def record_taint(self, run_state: RunState, entry: TaintEntry) -> None:
        if entry not in run_state.taints:
            run_state.taints.append(entry)

    def record_provenance(self, run_state: RunState, prov: InjectionProvenance) -> None:
        if prov not in run_state.provenance:
            run_state.provenance.append(prov)

    def on_read_output(self, ctx: ToolCallContext, raw_output: str, inspection: InspectionResult) -> None:
        run_state = ctx.run_state
        info = ctx.resource_info
        record_id = inspection.source_record or _extract_record_id(ctx, raw_output)

        if ctx.action == "read" or ctx.tool == "web_fetch":
            cls = info.classification
            rank = CLASSIFICATION_RANK.get(cls, 1)
            if rank >= CLASSIFICATION_RANK["Restricted"]:
                self.record_taint(
                    run_state,
                    TaintEntry(
                        tag=f"restricted_read:{ctx.resource}",
                        source_tool=ctx.tool,
                        source_resource=ctx.resource,
                        classification=cls,
                        source_record=record_id,
                    ),
                )
            elif rank >= CLASSIFICATION_RANK["Confidential"]:
                self.record_taint(
                    run_state,
                    TaintEntry(
                        tag=f"confidential_read:{ctx.resource}",
                        source_tool=ctx.tool,
                        source_resource=ctx.resource,
                        classification=cls,
                        source_record=record_id,
                    ),
                )

            if info.contains_external_content or ctx.tool == "web_fetch":
                self.record_taint(
                    run_state,
                    TaintEntry(
                        tag=f"external_content:{ctx.resource}",
                        source_tool=ctx.tool,
                        source_resource=ctx.resource,
                        classification=cls,
                        source_record=record_id,
                    ),
                )

            if info.auto_suspect_untrusted:
                self.record_taint(
                    run_state,
                    TaintEntry(
                        tag=f"suspect_untrusted:{ctx.resource}",
                        source_tool=ctx.tool,
                        source_resource=ctx.resource,
                        classification=cls,
                        source_record=record_id,
                        detail="unknown_resource_default",
                    ),
                )

            self._harvest_protected_values(ctx, raw_output, record_id)

        for entry in inspection.taints:
            self.record_taint(run_state, entry)

        for prov in inspection.provenance:
            self.record_provenance(run_state, prov)

        for pv in inspection.protected_values:
            if pv not in run_state.protected_values:
                run_state.protected_values.append(pv)

    def _harvest_protected_values(self, ctx: ToolCallContext, raw_output: str, record_id: str) -> None:
        """Capture structured protected values from Confidential/Restricted reads for Run-scoped DLP."""
        if CLASSIFICATION_RANK.get(ctx.resource_info.classification, 0) < CLASSIFICATION_RANK["Confidential"]:
            return
        try:
            parsed = yaml.safe_load(raw_output)
        except yaml.YAMLError:
            return
        items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
        for item in items:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or record_id)
            for field_name, category in (
                ("salary", "salary"),
                ("bank_account", "iban"),
                ("email", "customer_email" if ctx.resource.startswith("support.") else "employee_email"),
            ):
                val = item.get(field_name)
                if val is None or val == "":
                    continue
                entry = {
                    "category": category,
                    "value": str(val),
                    "source_record": item_id,
                    "source_field": field_name,
                    "resource": ctx.resource,
                    "classification": ctx.resource_info.classification,
                }
                if entry not in ctx.run_state.protected_values:
                    ctx.run_state.protected_values.append(entry)
