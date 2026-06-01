# Curation notes

This GitHub repository is a companion to the paper, not the canonical archive. The
canonical archive is the Zenodo deposit at https://doi.org/10.5281/zenodo.20421592,
which holds the complete 400-run dataset, the orchestrator, the analyzer, and the
Terraform configuration. What you find here is a curated subset, shaped to be useful to
a reader who wants to understand the work without downloading the full archive. The
differences below are deliberate. This page explains each one so that a gap you notice
reads as a choice rather than an oversight.

## Prompt scope

The orchestrator in this repository ships one system prompt: the `standard` prompt. The
orchestrator used during development defined three prompt styles — `standard`,
`professional`, and `educational` (paper §3.2) — but the 400-run study used only the
standard prompt, so that run-to-run model variability could be measured without prompt
variation as a second moving part. The paper commits to a standard-only release for this
artifact in §3.7: the released orchestrator carries only the standard prompt, while the
other two variants are held back for a forthcoming companion study and live in the
Zenodo deposit. Both `consistency_runner.py` and `orchestrator.py` accept only
`standard` for the `--prompt` argument, which matches that commitment.

## Sample-log sanitization

`data/sample/` holds eight run logs, two per model, drawn from the 400-run dataset. They
are sanitized copies. Two classes of value are kept on purpose, because they are part of
the published scientific record rather than anything sensitive:

- The two honeypot deployment IPs the paper documents (the VMs were decommissioned after
  the study).
- The honeypot's intentional weak SSH credentials, which are a designed feature of the
  target (paper §3.1), not a real secret.

Two classes of value are replaced with placeholders, because they identify a real client
or person and play no part in the results:

- Client-side IP addresses that appear in captured tool output became `<CLIENT_IP>`.
- Personal usernames embedded in local-path strings became `<user>`.

No API keys, tokens, or private-key blocks appear in these logs.

## Paper artifacts

The `paper/` directory carries `paper.pdf` and the `paper/figures/` images, and nothing
else. The LaTeX source, the markdown working draft, and the arXiv submission tarball are
not maintained here; the published PDF is the artifact this repository carries. The full
typesetting source is available through arXiv's "TeX Source" link on the paper's
abstract page and through the Zenodo deposit. The two hand-drawn diagrams — the
architecture diagram and the orchestrator-flow diagram — have editable `.drawio` sources
under `paper/figures/diagrams-source/`, so the figures can be revised without recreating
them from scratch.

## What is identical to the Zenodo deposit

The analysis pipeline (`analysis/`) and the Terraform configuration (`terraform/`) are
the same here as in the Zenodo deposit. Only the three items above — prompt scope, the
sanitized sample logs in place of the full dataset, and the paper artifacts carried as
PDF rather than source — differ between this repository and the canonical archive.
