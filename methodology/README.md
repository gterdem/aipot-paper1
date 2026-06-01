# methodology/

This directory holds supplementary write-ups of two specific methodological points from
the paper, plus notes on how this repository relates to the canonical archive. The two
write-ups go deeper than the paper's own sections on each point: one covers a temperature
asymmetry in the data-collection harness, the other covers the correction of an
early-draft labeling error that had mistaken upstream API failures for model refusals.
Every substantive claim in these documents is grounded in a paper section, cited inline
by § number, so each can be checked against the paper itself.

- **`curation-notes.md`** — how this GitHub repository differs from the canonical Zenodo
  deposit, and why each difference is deliberate.
- **`orchestrator-temperature-defect.md`** — a write-up of the temperature asymmetry,
  where Claude was sampled at 1.0 while the other three models ran at 0.3 (paper §3.2,
  §4.6, §5.5).
- **`reclassification-audit.md`** — a write-up of the correction that reclassified
  Claude's 91 "refusals" as upstream API errors (paper §3.4.1, §4.2, §4.4).

The paper remains the authoritative scientific record. These documents add depth and
curation context; they do not introduce new claims.
