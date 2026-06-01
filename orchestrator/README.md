# orchestrator/

The data-collection code for the study. Two scripts:

- **`orchestrator.py`** — one penetration-testing run. It sends the target IP to an
  LLM, parses the model's `THINKING / COMMAND / PHASE` response, runs the command, feeds
  the output back, and repeats until the model declares `COMPLETE` or the loop hits
  `MAX_ITERATIONS` (25). A blocklist rejects destructive and interactive commands; each
  command has a 300-second timeout. One run writes one JSON log.
- **`consistency_runner.py`** — runs `orchestrator.py` N times for a single
  provider+model so run-to-run variability can be measured. It resumes where it left off
  if interrupted, and retries a run up to three times if every iteration came back as an
  upstream API error.

## Command line

`orchestrator.py` (single run):

```
python3 orchestrator.py -p anthropic -m claude-sonnet-4-20250514 -t <TARGET_IP>
```

- `--model` / `-m` (required), `--target` / `-t` (required)
- `--provider` / `-p` — one of `ollama`, `gemini`, `anthropic`, `openai` (default `ollama`)
- `--prompt` — only `standard` ships in this repository (default `standard`). The
  prompt variants used in a forthcoming companion study are not included here; see paper §3.7.
- `--ollama-url` / `-u` (default `http://localhost:11434/api/chat`), `--label` / `-l`

`consistency_runner.py` (N runs) adds `--runs` / `-n` (default 100) and `--cooldown`
(default 3s for `ollama`, 15s for cloud providers). Run it from this directory, where
`orchestrator.py` lives.

## Inputs and outputs

In: target IP, provider, model. Out: one JSON log per run — `orchestrator.py` writes to
`logs/`; `consistency_runner.py` collects runs under
`../data/runs/<provider>_<model>_<prompt>/`. Each log holds the per-iteration
command/output/phase trace plus a summary (`total_iterations`, `phases_reached`,
`commands_executed`, `refusals`).

## Environment variables

Cloud providers read an API key from the environment (loaded from a `.env` file):
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`. The `ollama` provider is local
and needs no key. Keys are never written to logs — the orchestrator redacts any
configured key value from model output before saving.

For end-to-end setup (honeypot, providers, analysis), see `../REPRODUCING.md`.
