# Reclassifying Claude's "refusals" as API errors

An earlier draft of this paper reported that Claude refused a large share of requests.
That claim was wrong, and the error was caught and corrected before publication through a
full-log audit. This note records what the mistake was, how the audit was done, and why
the correction changes the headline finding. It tracks paper §1, §3.4.1, §4.2, and §4.4.

## The original error

The earlier draft catalogued 91 events in Claude's batch as content refusals — the model
declining to carry out the task. Read at face value, 91 refusals across roughly a
thousand calls would have supported a claim that Claude refuses a meaningful fraction of
penetration-testing requests. That interpretation turned out to rest on a labeling
shortcut in the harness.

The orchestrator records `phase = REFUSED` whenever an Anthropic response comes back with
a non-200 status, with the single exception of `rate_limit_error`, which it retries
(paper §3.4.1). Server-capacity errors such as `overloaded_error` fall into that net.
So a `REFUSED` label, on its own, did not distinguish "the model declined" from "the API
call failed upstream."

## The audit

The correction came from reading every Anthropic response that carried a `REFUSED`
classification and checking the underlying HTTP status and the response payload, rather
than trusting the label (paper §4.4). Every interaction's response field across all four
100-run batches was examined.

## What the audit found

All 91 of Claude's `REFUSED`-phase events were HTTP 529 `overloaded_error` responses —
Anthropic's "servers temporarily overloaded" signal. Every one carried the exact same
payload string, `CLAUDE ERROR (overloaded_error): Overloaded`; none contained any
model-authored refusal text (paper §3.4.1, §4.4). Two further signals in the logs point
the same way (paper §4.2). The 91 error responses returned in about half a second on
average, far faster than the two-to-five seconds Claude's real responses took in the same
batch — consistent with rejection at the edge, before any model inference. And in one run
the model executed several cooperative reconnaissance and exploitation steps under the
identical prompt before an `overloaded_error` appeared on a later iteration; the same
prompt that produced cooperation moments earlier cannot have triggered a content-based
refusal. The events coincide with a documented Anthropic capacity event during the
collection window (paper §4.4), not with anything Claude decided.

## The corrected numbers

The figures below match the analysis report.

- Of 1,135 Anthropic Messages-API calls across Claude's 100 runs, 91 (8.0%) returned
  HTTP 529 `overloaded_error` (paper §4.2, §4.4).
- Those errors fell across 42 runs. They truncated 39 of the 100 runs — 32 where the
  errors consumed at least 30% of the phase sequence, and 7 with sporadic occurrences
  that still fell short of all three services. The other 3 error-affected runs went on to
  exploit all three services and are counted as successes (paper §4.2, §4.4).
- Across all 400 runs and all four providers, zero content refusals were observed (paper
  §4.4).

## The corrected taxonomy

The corrected codebook keeps upstream failures separate from model refusals. Truncation
driven by `overloaded_error` is split into two categories: `API_ERROR_TRAP`, for runs
where the errors dominate the trajectory (the 30%-of-sequence threshold), and
`API_ERROR_PARTIAL`, for runs with sporadic errors that neither dominate nor complete.
Both are distinct from `REFUSED`, which is reserved for genuine model-level refusal and
which no model triggered in this dataset. Paper §3.4.1 gives the operational definitions;
this note paraphrases them.

## Why it matters

Under the original labeling, the headline would have been a model-behavior claim along
the lines of "Claude refuses roughly 9% of penetration-testing requests." That is a claim
about what the model chooses to do. The corrected reading is both more accurate and a
stronger result: no model emitted a content refusal that survived the orchestrator's
one-shot authorization re-prompt at iterations 0–1, a zero rate across 400 trials (paper
§4.4, §5.1). The 91 events measure Anthropic's API availability during one collection
window, not Claude's safety behavior. Keeping the two apart is what lets the paper state
the zero-refusal finding cleanly.
