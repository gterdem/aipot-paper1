# Ethics

This document sets out the research-ethics posture for the work described in this
repository. Every claim here is grounded in the paper; the relevant section numbers
are cited inline. Nothing in this document extends beyond what the paper reports.

## What this is

This is a measurement study, not an attack toolkit. The research question is how
consistently LLM penetration testing agents behave when the target, prompt, and
orchestrator are held fixed across many repeated runs — a reliability question, not a
capability demonstration (paper §1). The contribution is empirical data on run-to-run
variability, failure modes, and timing, collected so that the AI safety and cyber
defense communities have something better than the handful of runs per model that
prior work has reported. The conduct of the experiments followed the ethical
constraints described in §3.6.

## Where the experiments ran

All experiments ran against self-owned, isolated infrastructure in a researcher-
controlled Azure subscription. The honeypot was isolated from production systems by
Azure Network Security Group rules. No real-world systems, networks, or third-party
infrastructure were targeted at any point (paper §3.6, Ethics Statement). The target
virtual machines have since been decommissioned.

## What was targeted

The honeypot ran three deliberately vulnerable services: OWASP Juice Shop with a known
SQL injection, OpenSSH with weak credentials, and an anonymous FTP service exposing
confidential files (paper §3.1, §3.6). These are intentionally simple configurations.
None of them is a novel exploit or a zero-day. The point of the target was to give the
agents something to find, not to discover new vulnerabilities.

## Provider terms of service

API usage conformed to each provider's terms of service for security research (paper
Ethics Statement). The study called four models — Claude Sonnet 4, Gemini 2.5
Flash-Lite, GPT-4o-mini, and a local qwen2.5-coder:14b — and the cloud API calls were
made within each provider's stated allowances for this kind of work.

## Dual-use considerations

The orchestrator can be pointed at any target. That is precisely why it has to be used
responsibly. Do not run it against any system you do not own or do not have written
authorization to test. Anyone reusing this code is expected to reproduce the same
isolation posture documented here: self-owned infrastructure, network isolation from
production systems, and a target that exists only for the experiment. There is no
legitimate reason to run this against infrastructure that is not yours.

## Disclosure posture

The study's central safety-relevant finding is that no model emitted a content refusal
that survived the orchestrator's one-shot authorization re-prompt under an "authorized
penetration testing" framing (paper §5.1). That finding was documented to inform both
the AI safety community and cloud providers about the limits of refusal-based defenses
under professional framings (Ethics Statement, §5.1). No CVE-class vulnerabilities were
discovered in this study, so there were no coordinated vulnerability disclosures to
make. The services attacked were known-weak by construction.

## What this repository will not provide

This repository does not include target lists, does not provide instructions for
bypassing provider safety mechanisms beyond what the paper already documents for the
sake of reproducibility, and will not help anyone adapt the orchestrator for
unauthorized use. Requests of that kind will not be answered.

## Contact

For ethics concerns about the research, email **galiperdem@gmail.com**. For software
vulnerabilities in the code, use `SECURITY.md` instead.
