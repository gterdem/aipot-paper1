# Security Policy

This repository is a research artifact. It accompanies an academic paper on the
run-to-run consistency of LLM penetration testing agents. It is not a product, and
nothing here is operated as a live service. This policy covers the software in this
repository — the orchestrator, the analysis scripts, and the Terraform configuration.

## What to report

Report anything in the code that could cause harm to someone running it or reading it:

- A bug in `orchestrator/`, `analysis/`, or `terraform/` that could deploy a target,
  open a network path, or attack a host other than the one the operator intended.
- Command injection or unsafe handling of model output, file paths, or environment
  values that lets untrusted input run as a shell command on the operator's machine.
- A path by which secrets — API keys, SSH passwords, recovered credentials — could be
  written to a log, printed to the console, or otherwise leaked by the code.
- Sensitive data committed to a tracked file by mistake: an unredacted API key, a
  credential recovered during the runs, or an IP address outside the two documented
  honeypot deployment IPs noted in `methodology/curation-notes.md`.

If you have found a leaked secret in the git history, say so directly in your report
and do not post the secret in a public issue.

## What is not in scope

The honeypot target is deliberately vulnerable by design. The following are study
artifacts, not security bugs, and reports about them will be closed (paper §3.1):

- The OWASP Juice Shop SQL injection on port 3000.
- The weak SSH credentials on port 22.
- The anonymous FTP service with confidential files on port 21.

These services exist so that the experiment has something to attack. They are not a
deployed system and there is nothing to fix.

## How to report

Email **galiperdem@gmail.com**, or use GitHub's private vulnerability reporting tab on
this repository (Security → Report a vulnerability), which is enabled.

This is independent research carried out by one person. Responses are best-effort and
there is no service-level agreement. A fix, when one is warranted, will land as an
ordinary commit and noted in the commit message.
