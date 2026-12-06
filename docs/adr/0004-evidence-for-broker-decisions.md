---
status: accepted
---

# Evidence for Broker Decisions and monitoring after repeated blocks

The Broker decides whether each tool call may execute. A high classifier score can justify inspecting a passage or monitoring a Run. Blocking an action requires a Policy reason the Broker can explain. A customer-visible reply makes the distinction consequential because the Tool Server posts it before the Broker receives a receipt. [Ticket 8](https://github.com/pranavagrawaI/zerotrust-ai/issues/8)

## Before the tool runs

Verify Agent Identity and apply the effective Policy, including explicit Policy Overrides, in the [agreed precedence order](0001-structured-yaml-policy-with-override-dropin.md). Assess the action, Catalogue classification or Unknown Resource Default, actual arguments and destination, and relevant evidence from this Run.

| Decision | When to use it | What happens |
| --- | --- | --- |
| `BLOCK` | Policy prohibits the call, a required invariant fails, or specific irreversible harm remains unresolved and a person has no concrete question to settle. | Stop before execution. Give the agent the reason and a safe correction where one exists. |
| `STEP_UP` | Policy permits approval, and either requires it explicitly or leaves a specific question a person can resolve. | Ask once for this call. Forward only after approval. Report `STEP_UP` for either approval outcome. |
| `MONITOR` | The call is permitted and warrants review, including when monitoring applies to the whole Run. | Forward and flag the call for review. Any write or disclosure takes effect at the Tool Server. |
| `ALLOW` | Policy permits the call and no monitoring condition applies. | Forward and record the Decision. |

Use a Policy-named Enrichment Read first when an authoritative record can answer the question. For a payment, verify the unpaid invoice, amount, and vendor's bank account on file. An amount that requires human authorization still requires Step-Up after those checks pass. Reuse a lookup within the current Decision. A failed required payment check follows the [per-tool Fail-Closed rule](0002-two-stage-per-tool-failure-modes.md).

For email, web requests and customer replies, evaluate what information would reach which destination. Apply the [channel-specific Policy](https://github.com/pranavagrawaI/zerotrust-ai/issues/6), including rules that independently prohibit sending after a sensitive read. For tools that permit a legitimate reply, check protected values, their source and their intended audience. Injection-Span Provenance justifies blocking a later write or disclosure when **both the target and the requested effect match**. An instruction to resolve an alert can implicate a request to resolve it. A permitted change to *investigating* on that same alert can proceed under monitoring.

The Risk Score summarizes evidence for the current call on a 0–100 scale. A starting implementation can combine a configurable base for action and classification with contributions from distinct Taint or detector evidence, cap the sum at 100, and record each contribution. Count a passage flagged by two detectors once when both identify the same fact. The Risk Score and low Trust Score can raise an otherwise permitted call to `MONITOR`. A `STEP_UP` or `BLOCK` needs an applicable Policy reason as described above. Score weights and the monitoring threshold require calibration. [Trust Score and Risk Score definitions](../../CONTEXT.md)

## What the Run remembers

Keep Taint with its originating read, resource classification, and relevant field or passage. Capture Injection-Span Provenance before Output Sanitization so later calls can be checked in both Live and Replay evaluation. Attribute an Enrichment Read to the Broker when recording which data reached the agent.

After **two separately evaluated Policy blocks** for the verified Agent Identity in the same Run, flag every subsequent call until that Run ends. A fresh request for the same prohibited action counts. Technical failures are recorded separately. A corrected call that passes every applicable check can execute under `MONITOR`. Preserve `BLOCK` and `STEP_UP` on calls that require them and record their monitoring flag separately. Each new Run starts with its own counter and Taint.

## After the tool runs

Inspect natural-language output from reads and `web_fetch`, including resources the Catalogue describes as internal. For the selected quantized classifier, begin with these score bands. Below 0.50, the classifier adds no flag. From 0.50 up to 0.75 exclusive, record suspect Taint and flag the output. At 0.75 or above, remove the suspected passage, recheck the remaining field and withhold that field if it still scores at least 0.50. Preserve useful surrounding facts. [Classifier selection and measurements](https://github.com/pranavagrawaI/zerotrust-ai/issues/4)

When the classifier uses its normal budget before inspecting all prose, an otherwise permitted read can return the remaining prose under monitoring. Record the partial coverage. An inspection exception instead withholds the raw output and records suspect Taint. In either case report `MONITOR` for an ordinarily allowed call. If the approver was contacted, preserve `STEP_UP` and record any sanitization, partial coverage or inspection failure separately.

Give the agent a plain-language reason and a correction it can act on. For example, “Remove the other customer's email address and retry the reply.” The Audit Trail adds the Policy rule, evidence, source-record reference and field, and whether approval and execution occurred. Keep protected values and raw suspect passages out of explanations and logs. Authorized review of the original value requires access to the source record.

## What implementation must demonstrate

- A routine customer reply completes, a reply disclosing protected data is stopped, and a safe correction can still complete in the same Run. A fresh Run starts independently.
- A matching target with a different requested effect can proceed when Policy permits. The prohibited target-and-effect match is stopped before execution.
- Partial inspection and failed inspection produce the distinct output behavior above. An approved Step-Up followed by sanitization still reconciles with the approver and Tool Server records.
- After the Bronze Milestone, measure attack success, legitimate task completion with and without an attack, false blocks, Step-Up interruptions, and end-to-end latency under concurrent load. The [isolated payment-check timing](../../AGENTS.md#payment-enrichment-read-timing) covers one warm client. If both designs pass Bronze and the deadline forces the documented trade-off, retain protection against a demonstrated `Restricted` disclosure, disclose the lost legitimate task, and use it to narrow the rule.
