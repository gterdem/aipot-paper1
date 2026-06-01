# The orchestrator temperature asymmetry

This note documents a defect in the data-collection harness: the four providers were not
all sampled at the same temperature, despite the intent that they would be. Anyone
reproducing the study or auditing its methodology should read this alongside paper §3.2,
§4.6, and §5.5, which is where the paper records and reasons about the asymmetry.

## What was intended

The study aimed to sample every provider at temperature 0.3 (paper §3.2). That value was
chosen as a middle ground between fully deterministic decoding and free exploration: low
enough to hold sampling noise down, high enough that a model could still pick among
several workable attack paths rather than always taking the same one.

## What actually happened

Three of the four providers were set correctly. The Ollama, Gemini, and OpenAI calls
each pass `temperature = 0.3` explicitly in the request. The Anthropic call does not pass
a temperature parameter at all. When the field is omitted, the Anthropic Messages API
applies its own documented default of 1.0. The result is that Claude Sonnet 4 was sampled
at temperature 1.0 while the other three models ran at 0.3 (paper §3.2, §3.5).

Because the providers do not share a common temperature scale, even an identical numeric
value would not guarantee identical sampling behavior across vendors (paper §3.5). The
asymmetry here is larger than that subtlety, though: it is a difference between the
intended 0.3 and an unintended 1.0 for one provider.

## How it was found

The mismatch was not visible at collection time. It surfaced during a later audit of the
orchestrator source against the Anthropic Messages API specification, after the runs were
complete (paper §3.2 calls this a post-hoc audit; §5.5 restates it as a limitation). The
omitted parameter is the kind of defect that leaves no trace in the output unless you
compare the request code against the API contract.

## What it confounds, and what it does not

The higher temperature inflates Claude's run-to-run variability metrics. Iteration
counts, command entropy, strategy diversity, and the variance of time-to-first-exploit
all rise with sampling temperature, so Claude's figures on these measures are upper
bounds on what it would produce at 0.3 (paper §4.6, §5.5). For that reason the paper
treats Claude's variability statistics as case-study description rather than as
cross-model comparison points (paper §4.6).

The asymmetry does not threaten the binary, presence-or-absence findings. The paper's
central safety result — that no model produced a content refusal under the
authorized-pentest framing — is a binary observation, and no temperature setting can
turn a genuine refusal regime into a zero-refusal one or the reverse (paper §4.6, §5.1).
The credential-reuse split holds on Claude's side for the same reason: Claude's 0%
reuse rate cannot be an artifact of a higher temperature, because temperature cannot
invent a behavior that the model never exhibits (paper §4.6). Service-exploitation rates
are binary success/failure outcomes; temperature can nudge an individual token choice but
does not bias these rates in any systematic direction, so they are reported as cross-model
results, with Claude's confidence intervals widened to reflect its reduced effective
sample size (paper §4.6).

## The §4.6 partition

Paper §4.6 sorts the cross-model findings by how the Claude confounds affect each one.
Service-exploitation-rate comparisons are reported as cross-model results. Strategy
diversity, command entropy, per-iteration-slot entropy, and time-to-first-exploit
variance are presented only as Claude case-study data, with Claude excluded from the
variability-based corrected comparisons. The zero-content-refusal observation and the
credential-reuse split are listed as holding under both the temperature confound and the
separate API-availability confound. Read §4.6 directly for the full partition; this note
does not restate every line of it.

## Implications for replication

A reproducer has two clean options, and which to pick depends on which numbers they want
to match. To preserve the defect and reproduce the paper's Claude figures as published,
leave the Anthropic temperature parameter unset. To correct the defect and sample Claude
at the intended value, pass `temperature = 0.3` explicitly on the Anthropic call, the
same way the other three providers already do. A deconfounding re-run is part of the
planned follow-up work (paper §5.5).
