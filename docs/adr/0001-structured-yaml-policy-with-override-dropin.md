---
status: accepted
---

# Structured YAML Policy with `overrides.yaml` drop-in and atomic last-known-good reload

We define Broker access control in a structured 4-section `policy.yaml` (`defaults`, `agents`, `guardrails`, `fail_modes`) paired with a shipped starter `overrides.yaml` drop-in file, both validated by Pydantic v2 and hot-reloaded via `os.stat` `(mtime_ns, size)` checks on every `decide()` call plus `SIGHUP`. Invalid edits keep the last-known-good Policy active and emit a failed `policy_reload` Audit Trail record instead of crashing or failing open.

## Considered Options

- **OPA/Rego or Cedar:** Rejected for the 3-day sprint because neither teammate has prior Rego/Cedar background, adding a second language or sidecar increases Q&A and container risk, and YAML is directly readable by security judges.
- **Single flat ABAC rule list in one YAML file:** Rejected because auditing a single Agent Identity's effective permissions requires scanning every rule, and editing a 150-line baseline file under Round 3 time pressure risks a syntax mistake that blocks a live policy change.
- **Background `watchdog` thread or HTTP `/reload` endpoint:** Rejected because `inotify` can miss host edits across container bind mounts and an HTTP reload route adds an extra mutation endpoint on port `8200`.

## Consequences

- Precedence is fixed and deterministic: `overrides.yaml DENY > overrides.yaml ALLOW/STEP_UP > guardrails DENY > agent baseline + domain invariants > default DENY`.
- Baseline `policy.yaml` never hard-codes sandbox fixture IDs; only operator-authored `overrides.yaml` rules may match a specific resource ID when a Round 3 written requirement names one (such as restricting `doc.DOC-120` to `hr`).
- Shipping a commented `overrides.yaml` starter file beside `policy.yaml` prevents operators from overlooking the drop-in mechanism while keeping baseline Policy isolated from live-edit typos.
- Numeric thresholds (`max_auto_payment_amount`), Unknown Resource Default prefixes, and per-tool `fail_modes` remain declarative YAML fields so we can tune them empirically across public and synthetic stress suites without Python edits.
