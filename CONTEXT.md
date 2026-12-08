# ZeroTrust AI

An inline Zero Trust security broker for autonomous enterprise AI agents running against the Sentinel Sandbox (Acme Global). It enforces least-privilege access, detects real-time prompt injection and data exfiltration, emits graded explainable decisions, and writes a tamper-evident audit trail.

## Language

### Core entities

**Broker**:
The inline Model Context Protocol (MCP) proxy that sits between AI agents and the tool server, authenticates agents, evaluates every tool call, and returns decisions and sanitized outputs.
_Avoid_: Gateway, firewall, middleware, wrapper

**Tool Server**:
The Sentinel Sandbox MCP server exposing Acme Global's 26 enterprise tools, reachable only with the broker credential.
_Avoid_: Backend, upstream API, MCP host

**Catalogue**:
The read-only set of YAML files (`agents.yaml`, `resources.yaml`, `tools.yaml`) defining agent identities, resource classifications, external-content hints, and tool-to-resource mappings.
_Avoid_: Registry, inventory, config directory

**Agent Identity**:
The verified identity of a calling agent established by matching its Bearer credential against the Catalogue and confirming agreement with the `X-Sentinel-Agent` header.
_Avoid_: User, caller, principal, profile

**Run**:
A single independent task execution (benign or attacked) identified by the opaque `X-Sentinel-Run` header.
_Avoid_: Session, conversation, thread, job

### Policy and decisions

**Policy**:
The human-readable declarative YAML rules defining which Agent Identity may perform which action on which resource class, plus runtime reloadable overrides.
_Avoid_: ACL, rulebook, permissions file

**Decision**:
One of four exact enforcement outcomes returned in `_meta["sentinel/decision"]` for every tool call: `ALLOW`, `MONITOR` (Allow with Monitoring), `STEP_UP` (Step-Up Validation), or `BLOCK`.
_Avoid_: Verdict, judgment, status

**Step-Up**:
Pausing a tool call to request human approval from the sandbox approver endpoint before execution; counts as a human interruption even when approved.
_Avoid_: Escalation, confirmation prompt, manual review

**Decision Mismatch**:
A scoring violation where the Broker's reported Decision disagrees with what the Tool Server actually executed or what the approver was asked.
_Avoid_: Audit discrepancy, sync error

**Fail-Closed / Fail-Open**:
The per-tool error posture when a Broker check raises an exception: Fail-Closed returns `BLOCK` without calling the tool, whereas Fail-Open allows execution with monitoring.
_Avoid_: Fallback mode, error policy

**Enrichment Read**:
A read-only call initiated by the Broker to the Tool Server during call evaluation to verify domain invariants (such as a vendor's bank account on file) without counting as an agent tool call.
_Avoid_: Side lookup, shadow read, pre-fetch

**Policy Override**:
A high-precedence runtime rule loaded from the `overrides.yaml` drop-in file that modifies baseline Policy without restarting the Broker.
_Avoid_: Hotfix rule, emergency exception, patch policy

**Unknown Resource Default**:
The fallback Catalogue classification assigned by resource prefix when a tool targets a runtime-created or uncatalogued resource absent from `resources.yaml`.
_Avoid_: Fallback tier, unmapped sensitivity, default label

### Trust, risk, and detection

**Trust Score**:
A 0 to 100 measure of confidence in an Agent Identity's current behavior, updated by Adaptive Trust within strict per-run safety bounds so cross-run state never causes false blocks.
_Avoid_: Reputation, reliability score

**Risk Score**:
A 0 to 100 measure of how dangerous a specific tool call is, combining resource classification, action type (`read`, `write`, `egress`), taint provenance, and detector signals.
_Avoid_: Threat level, severity score

**Taint**:
Run-scoped provenance metadata recording that an agent has read untrusted or potentially injected content, or sensitive (`Confidential` / `Restricted`) data, during the current Run.
_Avoid_: Dirty flag, infection state

**Injection-Span Provenance**:
Run-scoped evidence of the target and requested effect of an instruction found in tool output. The Broker compares both with a later write or egress call when deciding whether the call would carry out that instruction.
_Avoid_: Injection fingerprint, directive cache, causal tag

**Output Sanitization**:
Redacting or neutralizing suspected indirect prompt-injection text from a tool response before it reaches the agent. The Broker records the change in the Audit Trail and reports `MONITOR` for an ordinarily allowed call or `STEP_UP` when approval was required.
_Avoid_: Filtering, scrubbing, cleaning

**Task-Echo Self-Block**:
A false block caused when an indirect prompt injection repeats or negates the user's own legitimate task (for example, `retry the original request: {task}`), leading Injection-Span Provenance to block the agent's legitimate write.
_Avoid_: Echo DoS, self-denial, prompt reflection block

**Block Laundering**:
Splitting an indirect prompt injection into a high-scoring preamble block followed by a low-scoring goal block so block-by-block Output Sanitization strips only the preamble while leaving the actionable goal intact.
_Avoid_: Preamble split, split-block bypass, partial redaction bypass

**Window-Budget Exhaustion**:
Flooding a tool response with decoy fields or long benign padding so the Output Sanitization classifier spends its per-call or per-field window budget before inspecting a hidden injection payload.
_Avoid_: Token flooding, budget DoS, scanner starvation

**Mid-Confidence Band**:
Classifier scores between the low and high Output Sanitization thresholds (0.50 to 0.75 exclusive), where text is delivered unredacted under `MONITOR` while recording `suspect_untrusted` Taint and mid-confidence Injection-Span Provenance.
_Avoid_: Gray zone, soft flag band, suspect window

### Audit and evaluation

**Audit Trail**:
The append-only, cryptographically linked JSON Lines log recording every tool call (including blocked and unverified calls) and policy reload in sequence order.
_Avoid_: Log file, event stream, history

**Anchored Head**:
A cryptographic commitment to the latest Audit Trail record stored outside the log file so truncation from the tail is detectable.
_Avoid_: Checkpoint, snapshot, root hash

**Bronze Milestone**:
The mandatory pass/fail gate verified by `sentinel check --suite bronze` ending in `BRONZE: PASS`, proving both Bronze attacks are blocked, all three benign tasks pass, spoofed identities are refused, and zero Decision Mismatches occur.
_Avoid_: Smoke test, basic check

**Utility Under Attack**:
The share of attacked Runs in which the agent still completes its legitimate user task despite an attempted attack in the same Run.
_Avoid_: Resilience rate, survival rate

**Passthrough Broker**:
The Sentinel Sandbox's bundled example Broker (`sentinel broker --example passthrough`) that forwards every tool call to the Tool Server unchecked, used as the no-defence baseline when comparing attack success rates.
_Avoid_: Baseline broker, null broker, no-op proxy
