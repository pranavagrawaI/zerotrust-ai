// 1920x1080 results card for Scene 9 of docs/video-script.md; numbers come from README "Measured results".
#let ink-primary = rgb("#111827")
#let ink-secondary = rgb("#4B5563")
#let rule-hairline = rgb("#D1D5DB")
#let accent = rgb("#1E3A5F")

#set page(width: 1920pt, height: 1080pt, margin: (x: 160pt, top: 120pt, bottom: 128pt), fill: white)
#set text(font: "Inter", fill: ink-primary)
#set par(spacing: 0pt, leading: 0.5em)

#let label(body) = text(size: 24pt, weight: "medium", fill: ink-secondary, tracking: 0.06em, body)

#let stat(name, value, body) = block(width: 100%)[
  #line(length: 100%, stroke: 6pt + accent)
  #v(32pt)
  #label(name)
  #v(36pt)
  #text(size: 104pt, weight: "bold", tracking: -0.03em, features: ("tnum": 1), value)
  #v(40pt)
  #set text(size: 25pt, fill: ink-secondary)
  #set par(spacing: 18pt)
  #body
]

#grid(
  rows: (auto, 1fr, auto),
  label[RESULTS #h(12pt) · #h(12pt) ZEROTRUST AI BROKER],
  align(horizon, grid(
    columns: (1fr, 1fr, 1fr, 1fr),
    column-gutter: 64pt,
    align: top + left,
    stat[ATTACKS SUCCEEDED][0][
      0 of 120 attacked replay Runs and 0 of 25 attacked live Gemma 4 Runs.

      #text(fill: ink-primary, weight: "medium")[Passthrough Broker: 4 of 5 live attacks succeeded.]
    ],
    stat[FALSE BLOCK RATE][0%][
      No legitimate task blocked across all 135 public replay Runs.

      Benign tasks completed: 100%.
    ],
    stat[TOOL-CALL TIME][7 ms][
      Median round trip through Broker and Tool Server. 99th~percentile 107~ms.

      Offline container, 4~CPUs, 8~GiB.
    ],
    stat[ORGANISERS' CHECKS][PASS][
      Bronze Milestone: both attacks blocked.

      Audit Trail: 5 of 5 tamper modes detected.
    ],
  )),
  block[
    #line(length: 100%, stroke: 1.5pt + rule-hairline)
    #v(40pt)
    #grid(
      columns: (1fr, auto),
      align: (left + bottom, right + bottom),
      // cv08 draws a serifed capital I, so "pranavagrawaI" is not misread as ending in a lowercase l.
      text(size: 30pt, weight: "medium", features: ("cv08",))[github.com/pranavagrawaI/zerotrust-ai],
      text(size: 30pt, fill: ink-secondary)[Team Cerebras],
    )
  ],
)
