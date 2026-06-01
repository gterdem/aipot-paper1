---
name: Reproducibility report
about: Report a result you could not reproduce, or a discrepancy with the published numbers
title: "[repro] "
labels: reproducibility
assignees: ''
---

## Environment

- **Operating system:** (e.g. Ubuntu 22.04, macOS 14, Windows 11 + WSL)
- **Python version:** (output of `python --version`; the analyzer targets 3.10+, paper used 3.12.3)
- **Model versions actually called:** (the exact API model strings, e.g.
  `claude-sonnet-4-20250514`, `gemini-2.5-flash-lite`, `gpt-4o-mini`, `qwen2.5-coder:14b`)
- **Component:** (`orchestrator/`, `analysis/`, or `terraform/`)

## Exact command run

```
# paste the exact command, including arguments and any environment variables
```

## Observed output

```
# paste the actual output, error, or figure description
```

## Expected output

What you expected to see, and where that expectation comes from (a paper section,
a README statement, or a field in `analysis/consistency_report.json`).

## Relevant report field (if applicable)

If your report concerns a specific statistic, name the field in
`analysis/consistency_report.json` it corresponds to, and quote both the value you
computed and the value in the file.

## Anything else

Logs, screenshots, or context that would help reproduce what you saw.
