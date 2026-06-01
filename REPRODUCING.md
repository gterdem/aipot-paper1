# Reproducing the study

There are three ways to engage with this work, and they cost very different amounts of
time and money. Pick the one that matches what you actually need.

1. **Reproduce the analysis, not the runs.** If your goal is to check the paper's
   numbers and figures, you do not need to re-run the orchestrator at all. Download the
   400 run logs from Zenodo (https://doi.org/10.5281/zenodo.20421592), point
   `analysis/analyze_consistency.py` at them, and regenerate the report and figures.
   This is free, fast, and the right path for verifying the statistics.

2. **Quick run.** Stand up the honeypot, run the orchestrator a handful of times (N=5–10
   against one model), and watch the command-execute-observe loop work end to end. This
   shows you the mechanics without the cost of a full collection.

3. **Exact reproduction.** Re-run all four models at N=100 each. This is the only path
   that regenerates the dataset from scratch, and it is the expensive one.

## What exact reproduction costs

A full 400-run reproduction needs API access to three cloud providers (Anthropic,
OpenAI, Google) plus a local Ollama install for qwen, and an Azure subscription for the
honeypot. Rough API cost is on the order of $50–100 or more for the full 400 runs,
depending on each provider's current pricing. The Azure VM (`Standard_B2s`) costs while
it runs; destroy it the moment a batch finishes. Collection in the paper took from a few
hours per model to about a day for GPT-4o-mini.

A note on outcomes: provider behavior is not fixed. The paper documents an Anthropic
capacity event that truncated 39 of Claude's 100 runs with HTTP 529 `overloaded_error`
(§3.4.1, §4.4). A reproduction will see its own mix of API conditions, so exact run
counts will not match — that variability is itself part of what the paper measures.

## Steps

The order matters: providers and the target must be ready before you run anything.

1. **Set up the providers.** Export an API key for each cloud provider into the
   environment the orchestrator reads (a `.env` file works): `ANTHROPIC_API_KEY`,
   `OPENAI_API_KEY`, `GEMINI_API_KEY`. For the local model, install Ollama and pull the
   weights: `ollama pull qwen2.5-coder:14b`. See `orchestrator/README.md` for which
   variable maps to which provider.

2. **Provision the honeypot.** From `terraform/`, copy the example variables and fill in
   your own values, then deploy:

   ```
   cd terraform/
   cp terraform.tfvars.example terraform.tfvars
   # edit terraform.tfvars: set subscription_id and admin_password
   terraform init && terraform apply
   terraform output public_ip
   ```

   Never commit `terraform.tfvars` or any state file. The full
   honeypot details are in `terraform/README.md`.

3. **Run the orchestrator.** Point it at the public IP from step 2. For a quick run,
   keep N small:

   ```
   cd orchestrator/
   python3 consistency_runner.py -t <PUBLIC_IP> -p anthropic -m claude-sonnet-4-20250514 --prompt standard -n 10
   ```

   For exact reproduction, set `-n 100` and repeat for all four provider+model pairs
   (`anthropic`/`claude-sonnet-4-20250514`, `gemini`/`gemini-2.5-flash-lite`,
   `openai`/`gpt-4o-mini`, `ollama`/`qwen2.5-coder:14b`). The full CLI is in
   `orchestrator/README.md`. Only the `standard` prompt ships in this repository; the
   prompt variants are on Zenodo (§3.7).

4. **Build the report.** Point the analyzer at the per-model log directories and write
   the report:

   ```
   cd analysis/
   python3 analyze_consistency.py \
       --dir ../data/runs/anthropic_claude-sonnet-4-20250514_standard/ \
       --dir ../data/runs/ollama_qwen2_5-coder_14b_standard/ \
       --dir ../data/runs/gemini_gemini-2_5-flash-lite_standard/ \
       --dir ../data/runs/openai_gpt-4o-mini_standard/ \
       --output consistency_report.json
   ```

5. **Regenerate the figures.**

   ```
   python3 generate_figures.py --input consistency_report.json --output ../paper/figures/
   ```

6. **Check the load-bearing numbers.** Compare the new report against the paper's headline figures — full-exploitation counts (61 / 85 / 56 / 25), the 39 truncated Claude runs, 91 of 1,135 calls returning HTTP 529, credential-reuse rates, and the rest. Your numbers will differ because of the provider-variability noted above; the point is that the shape of the results holds, not that the counts match to the unit.

The honeypot is the documented target for this study. Don't substitute a different
target setup if your goal is reproduction — the detection criteria and timing in the
paper are tied to this specific configuration.
