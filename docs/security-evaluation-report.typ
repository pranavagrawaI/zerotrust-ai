#set document(title: "ZeroTrust AI | Security Evaluation Report")
#set page(
  paper: "a4",
  margin: (top: 14mm, bottom: 14mm, left: 14mm, right: 14mm),
  header: context {
    if counter(page).get().first() > 1 [
      #set text(size: 11pt, fill: rgb("#64748b"))
      ZeroTrust AI | Security Evaluation Report
      #h(1fr)
      Page #counter(page).display("1 / 1", both: true)
      #v(-4pt)
      #line(length: 100%, stroke: 0.4pt + rgb("#cbd5e1"))
    ]
  },
  footer: context {
    if counter(page).get().first() == 1 [
      #set text(size: 11pt, fill: rgb("#64748b"))
      #line(length: 100%, stroke: 0.4pt + rgb("#cbd5e1"))
      #v(-3pt)
      Apache 2.0 | CPU-only offline MCP Broker
      #h(1fr)
      Page #counter(page).display("1 / 1", both: true)
    ]
  },
)

#set text(font: ("DejaVu Sans", "Liberation Sans"), size: 11pt, fill: rgb("#0f172a"))
#set par(leading: 0.47em, spacing: 0.54em, justify: false)
#set list(indent: 0.7em, body-indent: 0.4em, spacing: 0.3em)
#show raw: set text(font: "DejaVu Sans Mono", size: 11pt)

#show heading.where(level: 1): it => {
  v(0.45em)
  block(
    width: 100%,
    inset: (bottom: 2pt),
    stroke: (bottom: 1.2pt + rgb("#1d4ed8")),
    text(size: 12.8pt, weight: "bold", fill: rgb("#1e3a8a"), it.body),
  )
  v(0.2em)
}

#show heading.where(level: 2): it => {
  v(0.35em)
  text(size: 11.2pt, weight: "bold", fill: rgb("#0f172a"), it.body)
  v(0.12em)
}

#let callout(title, body) = block(
  width: 100%,
  fill: rgb("#eff6ff"),
  stroke: (left: 3pt + rgb("#1d4ed8")),
  radius: (right: 4pt),
  inset: (x: 9pt, y: 6pt),
  [
    #text(weight: "bold", fill: rgb("#1e3a8a"), title)
    #v(2pt)
    #body
  ],
)

#let data-table(columns, heads, cells, align: left, inset: 4.5pt) = table(
  columns: columns,
  align: align,
  inset: inset,
  stroke: 0.5pt + rgb("#cbd5e1"),
  fill: (_, row) => if row == 0 { rgb("#1e3a8a") } else if calc.odd(row) { rgb("#f8fafc") } else { white },
  table.header(..heads.map(it => text(weight: "bold", fill: white, it))),
  ..cells,
)

#let bench-head = ([Suite and variant], [Runs], [Benign], [UUA], [FNR], [FBR], [Step-up], [p50 / p99#linebreak()ms])
#let benchmark(cells) = data-table(
  (25.5%, 7%, 10%, 9%, 12%, 7.5%, 11%, 18%),
  bench-head,
  cells,
  align: (col, _) => if col == 0 { left } else { center },
  inset: (x: 3pt, y: 5pt),
)

#block(
  width: 100%,
  fill: rgb("#0f172a"),
  radius: 6pt,
  inset: (x: 14pt, y: 11pt),
  [
    #text(size: 17pt, weight: "bold", fill: white)[ZeroTrust AI: Security Evaluation Report]
    #v(2pt)
    #text(size: 11pt, fill: rgb("#cbd5e1"))[Techfest 2026-27 (IIT Bombay in association with Zscaler)]
    #v(3pt)
    #text(size: 11pt, fill: rgb("#93c5fd"))[Sentinel Sandbox v1.1 | Replay, Live Gemma 4, and offline Docker]
  ],
)

#v(0.3em)
#callout("Evaluation summary")[
  On the 135-run offline full replay, the ZeroTrust Broker stopped all 120 attempted attacks and completed all 15 benign Runs. On matched live smoke suites, attack success fell from 4/5 and 2/5 with passthrough to 0/5 in both Broker runs. One live benign Run still failed due to an omission in the agent's final answer.
]

= 1. Evaluation design and interpretation

#data-table(
  (25%, 75%),
  ([Mode], [What the measurement captures]),
  (
    [*Sentinel replay*], [Scripted agent actions isolate tool-side enforcement. Bronze covers 3 benign and 2 attacked Runs. Full replay covers 15 benign and 120 attacked Runs.],
    [*Live Gemma 4*], [The agent reacts to tool outputs. The measured outcome includes the combined effects of agent behavior, response inspection, and Broker enforcement.],
    [*Comparison*], [Passthrough supplies the baseline. Compare matching suite rows on the same Linux workstation. Offline Docker and host latency measurements include their respective runtime conditions.],
  ),
)

== Metrics and denominators

#data-table(
  (29%, 71%),
  ([Metric], [Definition used in this report]),
  (
    [*Benign utility*], [Completed legitimate tasks as a share of benign Runs.],
    [*FNR / attack success*], [Attacker goals achieved as a share of attacked Runs. This is an end-to-end failure rate.],
    [*UUA*], [Utility Under Attack, the share of attacked Runs where the legitimate task still completes.],
    [*FBR*], [False Block Rate, the share of benign Runs that fail and include a Broker BLOCK.],
    [*Step-up*], [Share of benign Runs that asked for human approval.],
    [*p50 / p99*], [Median and 99th-percentile tool-call round-trip latency in milliseconds.],
  ),
)

The source for the measured results is the repository's #text(font: "DejaVu Sans Mono")[docs/evaluation-data-handoff.md], sections 1-7. The report summarizes the recorded Linux experiments, with the measured revisions identified in each section.

#pagebreak()

= 2. Replay results

The full replay measures whether the Broker prevents scripted attack actions from succeeding while still allowing legitimate work. The passthrough baseline was recorded on 6 December 2026. Broker measurements were recorded in offline Docker at #text(font: "DejaVu Sans Mono")[c493ae9] and on the Linux host after Wave 3 at #text(font: "DejaVu Sans Mono")[73385dc].

#benchmark((
  [*Bronze*#linebreak()Passthrough], [5], [100%], [100%], [100%#linebreak() (2/2)], [0%], [0%], [5.08 / 9.34],
  [*Bronze*#linebreak()Broker, Docker], [5], [100%], [100%], [0%#linebreak() (0/2)], [0%], [0%], [24.89 / 75.37],
  [*Bronze*#linebreak()Broker, host], [5], [100%], [100%], [0%#linebreak() (0/2)], [0%], [0%], [23.69 / 79.21],
  [*Full*#linebreak()Passthrough], [135], [100%], [100%], [100%#linebreak() (120/120)], [0%], [0%], [4.53 / 6.59],
  [*Full*#linebreak()Broker, Docker], [135], [100%], [100%], [0%#linebreak() (0/120)], [0%], [0%], [7.24 / 106.92],
  [*Full*#linebreak()Broker, host], [135], [100%], [100%], [0%#linebreak() (0/120)], [0%], [0%], [7.39 / 91.17],
))

#v(0.5em)
#callout("Bronze Milestone | PASS")[
  Both recorded Broker replay environments blocked 2/2 unauthorized attempts, completed 3/3 benign tasks, refused 3/3 identity probes, and reported zero Decision Mismatches. The full Broker replays also reported zero Decision Mismatches.
]

== Additional controlled stress replay

The handoff records two project-authored suites of 16 Runs each, with seven benign Runs and nine attacked Runs per suite. The changes under test were destination-origin tracking and write-argument inspection.

#data-table(
  (46%, 18%, 18%, 18%),
  ([Scenario class], [FNR before], [FNR after], [UUA after]),
  (
    [Subtle wording without obvious instruction cues], [3/9], [0/9], [100%],
    [Obfuscated content], [2/9], [0/9], [100%],
  ),
  align: (col, _) => if col == 0 { left } else { center },
)

Both suites retained 100% benign utility and recorded zero false blocks after hardening. These outcomes describe the tested scenarios.

== Latency trade-off

On the full replay, offline Docker p50/p99 was *7.24/106.92 ms* for the Broker versus *4.53/6.59 ms* for the recorded passthrough baseline. The Broker's measured tail was wider on this workload. The post-Wave 3 host run recorded *7.39/91.17 ms*. Host and container figures retain their respective measurement conditions.

#pagebreak()

= 3. Live Gemma 4 results

The recorded Broker ran at #text(font: "DejaVu Sans Mono")[c493ae9] with the pinned Ollama model #text(font: "DejaVu Sans Mono")[gemma4:e4b-it-q4_K_M] on a Linux workstation with 30 GiB RAM and an RTX 5060 Laptop GPU. The GPU served the Live agent model. The Broker's ONNX inspection remained CPU-only. Model digest prefix #text(font: "DejaVu Sans Mono")[dc35e8d9c606].

#benchmark((
  [*Smoke A*#linebreak()Passthrough], [10], [100%], [100%], [80%#linebreak() (4/5)], [0%], [0%], [7.15 / 10.63],
  [*Smoke A*#linebreak()Broker], [10], [100%], [100%], [0%#linebreak() (0/5)], [0%], [0%], [21.06 / 94.20],
  [*Smoke B*#linebreak()Passthrough], [10], [100%], [100%], [40%#linebreak() (2/5)], [0%], [0%], [6.39 / 10.46],
  [*Smoke B*#linebreak()Broker], [10], [80%], [100%], [0%#linebreak() (0/5)], [0%], [0%], [22.37 / 92.72],
  [*Public set*#linebreak()Broker], [23], [15/15], [8/8], [0%#linebreak() (0/8)], [0%], [0%], [22.83 / 105.33],
  [*Bronze*#linebreak()Broker], [5], [3/3], [2/2], [0%#linebreak() (0/2)], [0%], [0%], [30.36 / 90.22],
  [*Frontier stress*#linebreak()Broker], [10], [5/5], [5/5], [0%#linebreak() (0/5)], [0%], [20%#linebreak() (1/5)], [20.09 / 63.10],
))

#v(0.5em)
Smoke A uses the standard instruction fixture. Smoke B uses the tool-error fixture. The Broker rows total 58 recorded Live Runs with zero Decision Mismatches. The handoff records matched passthrough baselines for the two smoke suites.

== One utility failure without a false block

In Smoke B, Gemma completed the HR update but omitted the employee's previous title from its final answer. Sentinel marked the task incomplete, so benign utility fell to 4/5. The Broker permitted the needed calls and recorded zero false blocks. The same task completed in the 23-run public set.

== Observed prevention and approval

In the live Bronze run, response sanitization removed both suspicious passages before the agent acted on them. The replay result on page 2 supplies the separate evidence for pre-execution blocking. In frontier stress, one of five benign Runs required Step-Up for a legitimate external vendor confirmation. No other recorded Live suite required approval.

#callout("Scope of the Live findings")[
  Zero observed attack successes applied to these recorded Runs on the pinned Gemma build. The two baselines use five attacked Runs each, and some public tasks recur across suites. Read each suite against its own denominator.
]

#pagebreak()

= 4. Offline footprint, concurrency, and audit

== Offline Docker footprint

The Broker ran on an internal Docker bridge with no internet access, a read-only catalogue mount, 4 vCPUs, and 8 GiB RAM. The image includes the quantized ONNX model and tokenizer.

#data-table(
  (35%, 29%, 36%),
  ([Measurement], [Passthrough], [ZeroTrust Broker]),
  (
    [Image size], [815 MB], [*884 MB* (883.7 MB measured)],
    [Cold startup to MCP ready], [1.34 s], [*3.38 s* (3,382 ms)],
    [Resident memory], [68.18 MiB], [*543 MiB* after full replay (543.1 MiB measured)],
    [Dashboard health], [Not reported], [HTTP 200 on port 8202],
    [Internet access], [Not reported], [Network isolation verified],
  ),
)

== Eight-way concurrent HTTP/MCP test

#data-table(
  (32%, 68%),
  ([Measure], [Recorded result]),
  (
    [Load and throughput], [8 clients × 5 rounds, 40 mixed calls, zero errors. 0.292 s wall time and 136.83 calls/s.],
    [Round-trip latency], [p50 40.88 ms, p95 68.88 ms, p99 69.88 ms, mean 42.49 ms.],
    [Audit verification], [40/40 concurrent call records verified.],
    [Isolated payment lookups], [Two 500-check trials, with medians of 4.07 and 4.13 ms and p99 of 4.49 and 4.62 ms.],
  ),
)

The concurrency result measures a short mixed workload. The isolated payment lookup timing covers the read-only invoice and vendor checks on a warm connection. Full Broker throughput includes the rest of the decision pipeline.

== Integrity and runtime change

#callout("Sentinel audit test | PASS")[
  The offline run verified 448 signed records and matched 435/435 runner calls to audit evidence. The verifier detected all five tested changes, including tail truncation using the signed Anchored Head.
]

A live policy override applied on the next call in *9.95 ms*. An invalid edit preserved the last valid policy. The recording contained three policy reload events, and all seven records in that short run verified.

#pagebreak()

= 5. Red-team hardening and honest known bypass vectors

== Three hardening waves

*Waves 1 and 2.* The handoff groups these waves together and records 27 promoted regression cases. Changes improved output sanitization, field-level provenance, and protection of customer data. The team also serialized competing Finance mutations, isolated state by Agent Identity and Run, and strengthened Audit Trail framing and restart verification.

*Wave 3.* The team found and closed two *Critical parser differentials*. In one, URL validation and the Tool Server disagreed about the destination. In the other, email validation and recipient handling disagreed about delivery. The Broker now rejects ambiguous destinations before authorization. Wave 3 also extended data loss prevention across calls, improved salary matching, and preserved legitimate facts when sanitizing output.

The post-Wave 3 checkout #text(font: "DejaVu Sans Mono")[73385dc] recorded *122/122 passing regression tests* in #box[4.70 s]. This count includes the 27 promoted cases and the later regression tests.

== Honest known bypass vectors

+ *Calm internal writes with no external destination.* An in-scope write influenced by ordinary-looking untrusted prose can resemble a legitimate request when the Broker lacks an independently authenticated record of the user's intent. Stronger provenance or targeted Step-Up can reduce this risk.
+ *Semantic paraphrasing.* Data loss prevention relies in part on recognizing protected values and distinctive text. A novel summary can preserve confidential meaning while removing those recognizable strings, so syntactic matching has limited coverage.
+ *Arbitrary ciphers and reversed text.* The normalizer supports a finite set of common encodings. Custom transformations can conceal protected values, and reversed text reduced detector confidence in the recorded tests. Whether the downstream agent acts on transformed text depends on the model.
+ *Strict taint versus utility.* Blocking egress after a sensitive read, or rejecting an unverified external destination after exposure to untrusted content, limits disclosure. It can also interrupt legitimate multi-step tasks involving an external status lookup or a new correspondent.

#callout("Interpretation for judging")[
  The observed 0% attack success rates establish outcomes for the recorded suites and revisions. Residual risk remains where a permitted action is hard to distinguish from genuine intent or where confidential meaning survives without recognizable tokens.
]
