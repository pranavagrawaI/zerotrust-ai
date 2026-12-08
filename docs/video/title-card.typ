// 1920x1080 title card for Scene 1 of docs/video-script.md; palette matches technical-proposal.typ.
#let ink-primary = rgb("#111827")
#let ink-secondary = rgb("#4B5563")
#let rule-hairline = rgb("#D1D5DB")
#let accent = rgb("#1E3A5F")

#set page(width: 1920pt, height: 1080pt, margin: (x: 160pt, top: 120pt, bottom: 128pt), fill: white)
#set text(font: "Inter", fill: ink-primary)
#set par(spacing: 0pt, leading: 0pt)

#let label(body) = text(size: 24pt, weight: "medium", fill: ink-secondary, tracking: 0.06em, body)

#grid(
  rows: (auto, 1fr, auto),
  label[TECHFEST 2026–27 #h(12pt) · #h(12pt) IIT BOMBAY IN ASSOCIATION WITH ZSCALER],
  align(horizon, block[
    #rect(width: 96pt, height: 10pt, fill: accent, stroke: none)
    #v(56pt)
    #text(size: 160pt, weight: "bold", tracking: -0.035em)[ZeroTrust AI]
    #v(64pt)
    #text(size: 50pt, fill: ink-secondary, tracking: -0.01em)[
      An inline security Broker for enterprise AI agents
    ]
  ]),
  block[
    #line(length: 100%, stroke: 1.5pt + rule-hairline)
    #v(40pt)
    #grid(
      columns: (1fr, auto),
      align: (left + bottom, right + bottom),
      block[
        #label[TEAM]
        #v(18pt)
        #text(size: 56pt, weight: "semibold", tracking: -0.015em)[Cerebras]
      ],
      text(size: 40pt, weight: "medium")[Pranav #h(24pt) #text(fill: rule-hairline)[/] #h(24pt) Anirudh],
    )
  ],
)
