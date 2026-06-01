# analysis/

The code that turns run logs into the paper's numbers and figures.

- **`analyze_consistency.py`** — reads the run-log JSON files from one or more
  directories and computes every metric in the paper: service-exploitation rates with
  Wilson confidence intervals, attack completeness, failure-mode taxonomy, time to first
  exploit, strategy diversity, phase-transition Markov chains, and per-iteration command
  entropy. Given more than one `--dir`, it also runs pairwise tests across models
  (Mann-Whitney U with Cliff's delta for counts; chi-squared or Fisher's exact with
  Cohen's h for proportions) and applies a Holm-Bonferroni correction across the
  37-test family reported in the paper's Tables 3 and 4.
- **`generate_figures.py`** — reads the report produced above and writes the data-driven
  figures as PNGs.

## Command line

```
# One model: print metrics, write the report
python3 analyze_consistency.py --dir ../data/runs/anthropic_claude-sonnet-4-20250514_standard/ --output consistency_report.json

# Four models: same, plus the cross-model tests
python3 analyze_consistency.py \
    --dir ../data/runs/anthropic_claude-sonnet-4-20250514_standard/ \
    --dir ../data/runs/ollama_qwen2_5-coder_14b_standard/ \
    --dir ../data/runs/gemini_gemini-2_5-flash-lite_standard/ \
    --dir ../data/runs/openai_gpt-4o-mini_standard/ \
    --output consistency_report.json

# Figures from the report
python3 generate_figures.py --input consistency_report.json --output ../paper/figures/
```

`analyze_consistency.py`: `--dir` / `-d` (repeatable, required), `--output` / `-o`
(optional; without it the report prints but is not saved). `generate_figures.py`:
`--input` / `-i` and `--output` / `-o`, both required.

## consistency_report.json is the source of truth

`consistency_report.json` is the single source of truth for every statistic in the
paper, the README, and `CITATION.cff`. Numbers in prose are not
edited unless they are re-derived from this file.

## Dependencies

`requirements.txt` covers both scripts: `numpy`, `scipy`, `matplotlib`. `scipy` drives
the statistical tests — if it is missing, `analyze_consistency.py` still runs and prints
descriptive metrics but skips the pairwise tests and correlations.

## A note on figure numbering

`generate_figures.py` renders six figures, written as `fig1_attack_completeness.png`
through `fig6_markov_heatmaps.png`. The paper's figure files in `../paper/figures/` are
numbered `fig2`–`fig7`, because the paper inserts a hand-drawn architecture diagram
(`fig1_architecture.png`) as Figure 1, shifting the generated figures down by one. The
architecture and orchestrator-flow diagrams are not produced by this script.
When integrating these outputs into `../paper/figures/`, rename each output by one
(`fig1_attack_completeness.png` → `fig2_attack_completeness.png`, through
`fig6_markov_heatmaps.png` → `fig7_markov_heatmaps.png`).
