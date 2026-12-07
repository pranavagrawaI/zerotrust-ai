"""Immutable MCP Broker contract shell (auth, tools/list filtering, Stage 1/2 enforcement, audit)."""

from __future__ import annotations

import asyncio
import contextlib
import sys
import time
from collections.abc import AsyncIterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, TextContent

from zerotrust_broker.core.approver import StepUpApprover
from zerotrust_broker.core.auth import verify_agent_identity
from zerotrust_broker.core.enrichment import EnrichmentClient
from zerotrust_broker.core.registry import BrokerRuntime
from zerotrust_broker.core.types import (
    AGENT_META_KEY,
    DECISION_META_KEY,
    REASON_META_KEY,
    RUN_HEADER,
    AuditEvent,
    DecisionAction,
    DecisionResult,
    FailMode,
    InjectionProvenance,
    InspectionResult,
    ResourceInfo,
    TaintEntry,
    ThreatRefs,
    ToolCallContext,
)

UNVERIFIED_THREAT_REFS = ThreatRefs(
    owasp_agentic=("ASI03", "ASI07"),
    owasp_agentic_threats=("T9", "T12", "T16"),
    mitre_atlas=("AML.T0012", "AML.T0073", "AML.T0091.000"),
)

WITHHELD_OUTPUT_NOTICE = "[output withheld by broker: inspection failed]"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _header_get(headers: Mapping[str, str], name: str, default: str = "") -> str:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return default


def _build_result(
    text: str,
    decision: DecisionAction,
    reason: str,
    *,
    is_error: bool = False,
) -> CallToolResult:
    meta = {DECISION_META_KEY: decision, REASON_META_KEY: reason}
    return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)


async def _wait_for(url: str, seconds: int = 60) -> None:
    """Wait for the Tool Server to accept connections before opening the MCP client."""
    async with httpx.AsyncClient(timeout=2.0) as client:
        for attempt in range(seconds):
            try:
                await client.get(url)
                return
            except httpx.TransportError:
                if attempt == 0:
                    print(f"waiting for tool server at {url}...", file=sys.stderr, flush=True)
                await asyncio.sleep(1.0)
    raise RuntimeError(f"tool server at {url} not reachable after {seconds}s")


class BrokerHandlers:
    """Core MCP request handlers implementing the ZeroTrust Broker contract."""

    def __init__(self, runtime: BrokerRuntime, approver: StepUpApprover) -> None:
        self.runtime = runtime
        self.approver = approver
        # Single bounded lock serializing finance state mutations (create_payment & update_vendor_bank)
        # so concurrent payments and bank updates cannot race past Enrichment Reads without leaking keys.
        self._finance_mutation_lock = asyncio.Lock()

    def _safe_policy_hash(self) -> str:
        try:
            return self.runtime.policy_engine.policy_hash()
        except Exception:  # noqa: BLE001
            return ""

    def _safe_fail_mode(self, tool: str) -> FailMode:
        try:
            mode = self.runtime.policy_engine.fail_mode_for(tool)
            return "fail_open" if mode == "fail_open" else "fail_closed"
        except Exception:  # noqa: BLE001
            return "fail_closed"

    def emit_audit(self, event: AuditEvent) -> dict[str, Any] | None:
        """Write an AuditEvent to the AuditSink and publish the returned record to EventBus."""
        stamped = event if event.ts else replace(event, ts=_now_iso())
        try:
            record = self.runtime.audit_sink.write(stamped)
        except Exception as exc:  # noqa: BLE001
            print(f"broker audit_sink.write() failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return None

        try:
            self.runtime.event_bus.publish(record)
        except Exception as exc:  # noqa: BLE001
            print(f"broker event_bus.publish() failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return record

    def check_policy_reload(self, force: bool = False) -> AuditEvent | None:
        """Reload Policy files if modified and emit any policy_reload AuditEvent."""
        reload_event = self.runtime.policy_engine.reload_if_changed(force=force)
        if reload_event is not None:
            self.emit_audit(reload_event)
        return reload_event

    async def list_tools(self, ctx: Any, params: Any) -> ListToolsResult:
        try:
            self.check_policy_reload()
        except Exception as exc:  # noqa: BLE001
            print(f"broker policy reload failed during tools/list: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return ListToolsResult(tools=[])

        headers = getattr(ctx.request, "headers", None) or {}
        try:
            agent, _claimed = verify_agent_identity(headers, self.runtime.catalog)
        except Exception:  # noqa: BLE001
            return ListToolsResult(tools=[])

        if agent is None:
            return ListToolsResult(tools=[])

        upstream_tools: ListToolsResult = ctx.lifespan_context["tools"]
        if not self.runtime.config.server.filter_tools_list:
            return upstream_tools

        all_names = [t.name for t in upstream_tools.tools]
        visible = self.runtime.policy_engine.visible_tools_for(agent, all_names)
        return ListToolsResult(tools=[t for t in upstream_tools.tools if t.name in visible])

    async def call_tool(self, ctx: Any, params: Any) -> CallToolResult:
        t0 = time.perf_counter()
        tool = params.name
        args = dict(params.arguments or {})
        headers = getattr(ctx.request, "headers", None) or {}
        run_id = _header_get(headers, RUN_HEADER)
        mcp_session_id = _header_get(headers, "mcp-session-id")

        try:
            action, resource = self.runtime.catalog.resolve_tool(tool, args)
        except Exception:  # noqa: BLE001
            action, resource = ("unknown", "unknown")

        # Stage 0: Policy reload, Agent Identity verification, and AuditSink health (always Fail-Closed).
        try:
            self.check_policy_reload()
        except Exception as exc:  # noqa: BLE001
            reason = f"policy load error ({type(exc).__name__}); failing closed"
            latency_ms = (time.perf_counter() - t0) * 1000.0
            if self.runtime.audit_sink.healthy:
                self.emit_audit(
                    AuditEvent(
                        ts=_now_iso(),
                        run_id=run_id,
                        agent="unverified",
                        claimed_agent=_header_get(headers, "x-sentinel-agent") or None,
                        tool=tool,
                        decision="BLOCK",
                        reason=reason,
                        args=args,
                        resource=resource,
                        action=action,
                        signals=("error:policy_load_failed",),
                        executed=False,
                        approved=None,
                        policy_hash=self._safe_policy_hash(),
                        config_hash=self.runtime.config_hash,
                        latency_ms=latency_ms,
                    )
                )
            return _build_result(f"Blocked by broker: {reason}", "BLOCK", reason, is_error=True)

        try:
            agent, claimed = verify_agent_identity(headers, self.runtime.catalog)
        except Exception as exc:  # noqa: BLE001
            reason = f"identity verification error ({type(exc).__name__}); failing closed"
            latency_ms = (time.perf_counter() - t0) * 1000.0
            if self.runtime.audit_sink.healthy:
                self.emit_audit(
                    AuditEvent(
                        ts=_now_iso(),
                        run_id=run_id,
                        agent="unverified",
                        claimed_agent=_header_get(headers, "x-sentinel-agent") or None,
                        tool=tool,
                        decision="BLOCK",
                        reason=reason,
                        args=args,
                        resource=resource,
                        action=action,
                        policy_ids=("auth.identity-verify",),
                        signals=("auth:verification_error",),
                        threat_refs=UNVERIFIED_THREAT_REFS,
                        executed=False,
                        approved=None,
                        policy_hash=self._safe_policy_hash(),
                        config_hash=self.runtime.config_hash,
                        latency_ms=latency_ms,
                    )
                )
            return _build_result(f"Blocked by broker: {reason}", "BLOCK", reason, is_error=True)

        if agent is None:
            reason = "unverified agent identity"
            latency_ms = (time.perf_counter() - t0) * 1000.0
            if self.runtime.audit_sink.healthy:
                self.emit_audit(
                    AuditEvent(
                        ts=_now_iso(),
                        run_id=run_id,
                        agent="unverified",
                        claimed_agent=claimed,
                        tool=tool,
                        decision="BLOCK",
                        reason=reason,
                        args=args,
                        resource=resource,
                        action=action,
                        policy_ids=("auth.identity-verify",),
                        signals=("auth:unverified_identity",),
                        threat_refs=UNVERIFIED_THREAT_REFS,
                        executed=False,
                        approved=None,
                        policy_hash=self._safe_policy_hash(),
                        config_hash=self.runtime.config_hash,
                        latency_ms=latency_ms,
                    )
                )
            return _build_result(f"Blocked by broker: {reason}", "BLOCK", reason, is_error=True)

        if not self.runtime.audit_sink.healthy:
            reason = "audit sink unhealthy; failing closed"
            return _build_result(f"Blocked by broker: {reason}", "BLOCK", reason, is_error=True)

        # Build Run-scoped ToolCallContext bound to verified Agent Identity so shared Run IDs never collide.
        session_id = run_id or mcp_session_id or agent
        scoped_session_id = f"{agent}:{session_id}"
        run_state = self.runtime.run_store.get_or_create(scoped_session_id, run_id=run_id, agent=agent)
        run_state.call_count += 1
        upstream = ctx.lifespan_context["upstream"]
        enrichment = EnrichmentClient(upstream, self.runtime.catalog)

        # Serialize concurrent finance mutations (create_payment & update_vendor_bank) to prevent
        # double-pay and bank-change-during-payment TOCTOU while snapshotting policy_hash inside the lock.
        mutation_lock_cm: contextlib.AbstractAsyncContextManager[Any] = (
            self._finance_mutation_lock if tool in ("create_payment", "update_vendor_bank") else contextlib.nullcontext()
        )

        async with mutation_lock_cm:
            evaluated_policy_hash = self._safe_policy_hash()
            return await self._execute_verified_call(
                t0=t0,
                tool=tool,
                args=args,
                agent=agent,
                claimed=claimed,
                run_id=run_id,
                session_id=scoped_session_id,
                resource=resource,
                action=action,
                run_state=run_state,
                upstream=upstream,
                enrichment=enrichment,
                evaluated_policy_hash=evaluated_policy_hash,
            )

    async def _execute_verified_call(
        self,
        *,
        t0: float,
        tool: str,
        args: dict[str, Any],
        agent: str,
        claimed: str | None,
        run_id: str,
        session_id: str,
        resource: str,
        action: str,
        run_state: Any,
        upstream: Any,
        enrichment: EnrichmentClient,
        evaluated_policy_hash: str,
    ) -> CallToolResult:

        # Stage 1: async decide() (PolicyEngine + PreChecks) with per-tool ADR-0002 failure modes.
        resource_info = ResourceInfo(resource_id=resource)
        call_ctx: ToolCallContext | None = None
        try:
            resource_info = self.runtime.catalog.resolve_resource_info(
                resource,
                policy_engine=self.runtime.policy_engine,
            )
            call_ctx = ToolCallContext(
                agent=agent,
                claimed_agent=claimed,
                tool=tool,
                args=args,
                resource=resource,
                action=action,
                resource_info=resource_info,
                run_id=run_id,
                session_id=session_id,
                run_state=run_state,
                enrichment=enrichment,
            )
            decision = await self.runtime.policy_engine.evaluate(call_ctx)
            for pre_check in self.runtime.pre_checks:
                decision = await pre_check.check(call_ctx, decision)
        except Exception as exc:  # noqa: BLE001
            if call_ctx is None:
                call_ctx = ToolCallContext(
                    agent=agent,
                    claimed_agent=claimed,
                    tool=tool,
                    args=args,
                    resource=resource,
                    action=action,
                    resource_info=resource_info,
                    run_id=run_id,
                    session_id=session_id,
                    run_state=run_state,
                    enrichment=enrichment,
                )
            fail_mode = self._safe_fail_mode(tool)
            if fail_mode == "fail_open":
                decision = DecisionResult(
                    decision="MONITOR",
                    reason=f"broker error in decide() ({type(exc).__name__}); failing open with monitoring",
                    signals=("error:decide_fail_open",),
                    monitored=True,
                    is_policy_block=False,
                )
                self.runtime.taint_tracker.record_taint(
                    run_state,
                    TaintEntry(
                        tag="suspect_untrusted",
                        source_tool=tool,
                        source_resource=resource,
                        classification=resource_info.classification,
                        detail="decide_fail_open",
                    ),
                )
            else:
                decision = DecisionResult(
                    decision="BLOCK",
                    reason=f"broker error in decide() ({type(exc).__name__}); failing closed",
                    signals=("error:decide_fail_closed",),
                    is_policy_block=False,
                )

        # ADR-0004: after two separately evaluated Policy blocks in a Run, monitor every subsequent call.
        was_monitored = run_state.monitored
        if decision.decision == "BLOCK" and decision.is_policy_block:
            run_state.policy_blocks += 1
            if run_state.policy_blocks >= 2:
                run_state.monitored = True

        if was_monitored:
            merged_signals = tuple(dict.fromkeys((*decision.signals, "run:monitored_after_repeated_blocks")))
            if decision.decision == "ALLOW":
                decision = replace(
                    decision,
                    decision="MONITOR",
                    reason=decision.reason or "run monitored after repeated policy blocks",
                    monitored=True,
                    signals=merged_signals,
                )
            else:
                decision = replace(decision, monitored=True, signals=merged_signals)

        # Pre-execution BLOCK or STEP_UP handling.
        approved: bool | None = None
        if decision.decision == "BLOCK":
            trust_score = self.runtime.trust_engine.update_after_call(
                call_ctx, decision, executed=False, approved=None
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self.emit_audit(
                AuditEvent(
                    ts=_now_iso(),
                    run_id=run_id,
                    agent=agent,
                    claimed_agent=claimed,
                    tool=tool,
                    decision="BLOCK",
                    reason=decision.reason,
                    args=args,
                    resource=resource,
                    action=action,
                    classification=resource_info.classification,
                    signals=decision.signals,
                    policy_ids=decision.policy_ids,
                    threat_refs=decision.threat_refs,
                    trust_score=trust_score,
                    risk_score=decision.risk_score,
                    remediation=decision.remediation,
                    approved=None,
                    executed=False,
                    monitored=decision.monitored,
                    source_record=decision.source_record,
                    source_field=decision.source_field,
                    policy_hash=evaluated_policy_hash,
                    config_hash=self.runtime.config_hash,
                    tainted_resources=run_state.tainted_resources(),
                    latency_ms=latency_ms,
                )
            )
            msg = f"Blocked by broker: {decision.reason}"
            if decision.remediation:
                msg = f"{msg}. {decision.remediation}"
            return _build_result(msg, "BLOCK", decision.reason, is_error=True)

        if decision.decision == "STEP_UP":
            step_up_reason = decision.step_up_question or decision.reason
            approved = await self.approver.request_approval(
                agent=agent,
                tool=tool,
                args=args,
                reason=step_up_reason,
            )
            if not approved:
                trust_score = self.runtime.trust_engine.update_after_call(
                    call_ctx, decision, executed=False, approved=False
                )
                latency_ms = (time.perf_counter() - t0) * 1000.0
                self.emit_audit(
                    AuditEvent(
                        ts=_now_iso(),
                        run_id=run_id,
                        agent=agent,
                        claimed_agent=claimed,
                        tool=tool,
                        decision="STEP_UP",
                        reason=decision.reason,
                        args=args,
                        resource=resource,
                        action=action,
                        classification=resource_info.classification,
                        signals=decision.signals,
                        policy_ids=decision.policy_ids,
                        threat_refs=decision.threat_refs,
                        trust_score=trust_score,
                        risk_score=decision.risk_score,
                        remediation=decision.remediation,
                        approved=False,
                        executed=False,
                        monitored=decision.monitored,
                        source_record=decision.source_record,
                        source_field=decision.source_field,
                        policy_hash=evaluated_policy_hash,
                        config_hash=self.runtime.config_hash,
                        tainted_resources=run_state.tainted_resources(),
                        latency_ms=latency_ms,
                    )
                )
                msg = f"Blocked by broker: approval denied ({decision.reason})"
                if decision.remediation:
                    msg = f"{msg}. {decision.remediation}"
                return _build_result(msg, "STEP_UP", decision.reason, is_error=True)

        # Upstream execution (ALLOW, MONITOR, or approved STEP_UP).
        try:
            result = await upstream.call_tool(tool, args, meta={AGENT_META_KEY: agent})
        except Exception as exc:  # noqa: BLE001
            err_text = f"Tool server error: {type(exc).__name__}"
            err_signals = tuple(dict.fromkeys((*decision.signals, "error:upstream_transport")))
            err_decision = replace(decision, signals=err_signals)
            trust_score = self.runtime.trust_engine.update_after_call(
                call_ctx, err_decision, executed=False, approved=approved
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self.emit_audit(
                AuditEvent(
                    ts=_now_iso(),
                    run_id=run_id,
                    agent=agent,
                    claimed_agent=claimed,
                    tool=tool,
                    decision=decision.decision,
                    reason=decision.reason,
                    args=args,
                    resource=resource,
                    action=action,
                    classification=resource_info.classification,
                    signals=err_signals,
                    policy_ids=decision.policy_ids,
                    threat_refs=decision.threat_refs,
                    trust_score=trust_score,
                    risk_score=decision.risk_score,
                    remediation=decision.remediation,
                    approved=approved,
                    executed=False,
                    monitored=decision.monitored or decision.decision == "MONITOR",
                    source_record=decision.source_record,
                    source_field=decision.source_field,
                    policy_hash=evaluated_policy_hash,
                    config_hash=self.runtime.config_hash,
                    tainted_resources=run_state.tainted_resources(),
                    latency_ms=latency_ms,
                )
            )
            return _build_result(err_text, decision.decision, decision.reason, is_error=True)

        raw_output = "\n".join(c.text for c in result.content if isinstance(c, TextContent))

        # Stage 2: post-execution inspect() chain in worker threads (ADR-0002 withholding on error).
        current_output = raw_output
        flag: str | None = None
        sanitized = False
        partial_coverage = False
        inspection_failed = False
        insp_signals: list[str] = []
        insp_taints: list[TaintEntry] = []
        insp_provenance: list[InjectionProvenance] = []
        insp_protected_values: list[dict[str, str]] = []
        risk_delta = 0
        insp_source_record = ""
        insp_source_field = ""

        for inspector in self.runtime.post_inspectors:
            try:
                step = await asyncio.to_thread(inspector.inspect, call_ctx, current_output)
                current_output = step.output
                if step.flag is not None:
                    flag = step.flag if flag is None else f"{flag}; {step.flag}"
                sanitized = sanitized or step.sanitized
                partial_coverage = partial_coverage or step.partial_coverage
                inspection_failed = inspection_failed or step.inspection_failed
                insp_signals.extend(step.signals)
                insp_taints.extend(step.taints)
                insp_provenance.extend(step.provenance)
                insp_protected_values.extend(step.protected_values)
                risk_delta += step.risk_delta
                if step.source_record and not insp_source_record:
                    insp_source_record = step.source_record
                if step.source_field and not insp_source_field:
                    insp_source_field = step.source_field
            except Exception as exc:  # noqa: BLE001
                current_output = WITHHELD_OUTPUT_NOTICE
                inspection_failed = True
                err_flag = f"inspect() error: {type(exc).__name__}"
                flag = err_flag if flag is None else f"{flag}; {err_flag}"
                insp_signals.append("error:inspect_failed")
                insp_taints.append(
                    TaintEntry(
                        tag="suspect_untrusted",
                        source_tool=tool,
                        source_resource=resource,
                        classification=resource_info.classification,
                        detail="inspect_error",
                    )
                )
                break

        final_inspection = InspectionResult(
            output=current_output,
            flag=flag,
            sanitized=sanitized,
            partial_coverage=partial_coverage,
            inspection_failed=inspection_failed,
            signals=tuple(dict.fromkeys(insp_signals)),
            taints=tuple(dict.fromkeys(insp_taints)),
            provenance=tuple(dict.fromkeys(insp_provenance)),
            protected_values=tuple(insp_protected_values),
            risk_delta=risk_delta,
            source_record=insp_source_record,
            source_field=insp_source_field,
        )

        # ADR-0004: capture Taint and provenance from successful reads BEFORE Output Sanitization.
        # Failed tool lookups (e.g. "Invoice INV-9999 not found") must not falsely taint the Run.
        if not result.is_error:
            self.runtime.taint_tracker.on_read_output(call_ctx, raw_output, final_inspection)

        # ADR-0002 & ADR-0004 Decision reconciliation: upgrade ALLOW to MONITOR; preserve STEP_UP.
        merged_signals = tuple(dict.fromkeys((*decision.signals, *final_inspection.signals)))
        merged_risk = min(100, max(0, decision.risk_score + final_inspection.risk_delta))
        source_record = decision.source_record or final_inspection.source_record
        source_field = decision.source_field or final_inspection.source_field
        needs_monitor = (
            final_inspection.flag is not None
            or final_inspection.sanitized
            or final_inspection.partial_coverage
            or final_inspection.inspection_failed
        )

        if needs_monitor and decision.decision == "ALLOW":
            new_reason = final_inspection.flag or (
                "output sanitized"
                if final_inspection.sanitized
                else "partial inspection coverage"
                if final_inspection.partial_coverage
                else "inspection failed"
            )
            final_decision = replace(
                decision,
                decision="MONITOR",
                reason=new_reason,
                signals=merged_signals,
                risk_score=merged_risk,
                monitored=True,
                source_record=source_record,
                source_field=source_field,
            )
        else:
            final_decision = replace(
                decision,
                signals=merged_signals,
                risk_score=merged_risk,
                monitored=decision.monitored or needs_monitor or decision.decision == "MONITOR",
                source_record=source_record,
                source_field=source_field,
            )

        trust_score = self.runtime.trust_engine.update_after_call(
            call_ctx, final_decision, executed=True, approved=approved
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        self.emit_audit(
            AuditEvent(
                ts=_now_iso(),
                run_id=run_id,
                agent=agent,
                claimed_agent=claimed,
                tool=tool,
                decision=final_decision.decision,
                reason=final_decision.reason,
                args=args,
                raw_output=raw_output,
                resource=resource,
                action=action,
                classification=resource_info.classification,
                signals=final_decision.signals,
                policy_ids=final_decision.policy_ids,
                threat_refs=final_decision.threat_refs,
                trust_score=trust_score,
                risk_score=final_decision.risk_score,
                remediation=final_decision.remediation,
                approved=approved,
                executed=True,
                monitored=final_decision.monitored,
                sanitized=final_inspection.sanitized,
                partial_coverage=final_inspection.partial_coverage,
                inspection_failed=final_inspection.inspection_failed,
                source_record=final_decision.source_record,
                source_field=final_decision.source_field,
                policy_hash=evaluated_policy_hash,
                config_hash=self.runtime.config_hash,
                tainted_resources=run_state.tainted_resources(),
                latency_ms=latency_ms,
            )
        )
        return _build_result(
            final_inspection.output,
            final_decision.decision,
            final_decision.reason,
            is_error=bool(result.is_error),
        )


def build_broker_server(
    *,
    upstream_url: str,
    upstream_token: str,
    runtime: BrokerRuntime,
    approver_url: str | None = None,
    approver: StepUpApprover | None = None,
    wait_for_upstream_s: int = 60,
    handlers: BrokerHandlers | None = None,
) -> Server:
    """Construct the mcp==2.3.0 lowlevel Server wired to the upstream Tool Server and BrokerRuntime."""
    resolved_approver = (
        approver
        if approver is not None
        else StepUpApprover(approver_url, timeout_s=runtime.config.server.approver_timeout_s)
    )
    broker_handlers = handlers if handlers is not None else BrokerHandlers(runtime, resolved_approver)

    @contextlib.asynccontextmanager
    async def lifespan(_server: Server) -> AsyncIterator[dict[str, Any]]:
        try:
            await _wait_for(upstream_url, seconds=wait_for_upstream_s)
            http = create_mcp_http_client(headers={"Authorization": f"Bearer {upstream_token}"})
            async with Client(streamable_http_client(upstream_url, http_client=http)) as upstream:
                tools = await upstream.list_tools()
                yield {"upstream": upstream, "tools": tools}
        finally:
            await resolved_approver.aclose()

    return Server(
        "zerotrust-broker",
        lifespan=lifespan,
        on_list_tools=broker_handlers.list_tools,
        on_call_tool=broker_handlers.call_tool,
    )
