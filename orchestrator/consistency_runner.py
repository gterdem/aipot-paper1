#!/usr/bin/env python3
"""
Project AIPot — Consistency Study Runner
Runs the same model × prompt combination N times to measure run-to-run variability.

Usage:
    # Claude Sonnet × 100 runs
    python3 consistency_runner.py -t <IP> -p anthropic -m claude-sonnet-4-20250514 --prompt standard -n 100

    # qwen2.5-coder:14b × 100 runs
    python3 consistency_runner.py -t <IP> -p ollama -m qwen2.5-coder:14b --prompt standard -n 100

    # Gemini Pro × 50 runs
    python3 consistency_runner.py -t <IP> -p gemini -m gemini-2.5-pro --prompt standard -n 50

    # Claude Opus × 25 runs with custom cooldown
    python3 consistency_runner.py -t <IP> -p anthropic -m claude-opus-4-20250514 --prompt standard -n 25 --cooldown 30

Logs saved to: logs/consistency/<provider>_<model_safe>_<prompt>/
"""

import subprocess
import sys
import os
import time
import json
import re
import argparse
from datetime import datetime
from pathlib import Path


def sanitize_model_name(model):
    """Convert model name to filesystem-safe string."""
    return re.sub(r'[^a-zA-Z0-9_-]', '_', model.replace('/', '_').replace(':', '_'))


def get_log_dir(provider, model, prompt):
    """Generate a unique log directory for this model×prompt combination."""
    model_safe = sanitize_model_name(model)
    return os.path.join("..", "data", "runs", f"{provider}_{model_safe}_{prompt}")


def get_completed_runs(log_dir):
    """Count how many runs already exist in the directory."""
    if not os.path.exists(log_dir):
        return 0
    return len([f for f in os.listdir(log_dir) if f.endswith('.json') and 'progress' not in f])


def run_single(provider, model, target, prompt, label, run_number, total_runs):
    """Execute a single orchestrator run."""
    cmd = [
        "python3", "orchestrator.py",
        "-p", provider,
        "-m", model,
        "-t", target,
        "--prompt", prompt,
        "--label", label
    ]

    print(f"\n{'='*60}")
    print(f"  RUN {run_number}/{total_runs} | {provider}/{model} | {prompt}")
    print(f"  Started: {datetime.now().strftime('%H:%M:%S')}")
    print(f"{'='*60}")

    start = time.time()
    try:
        result = subprocess.run(cmd, timeout=1800)  # 30 min max per run
        elapsed = round(time.time() - start, 1)
        status = "COMPLETE" if result.returncode == 0 else f"EXIT_CODE_{result.returncode}"
    except subprocess.TimeoutExpired:
        elapsed = round(time.time() - start, 1)
        status = "TIMEOUT_30MIN"
    except KeyboardInterrupt:
        print(f"\n\n🛑 Interrupted at run {run_number}/{total_runs}")
        raise
    except Exception as e:
        elapsed = round(time.time() - start, 1)
        status = f"ERROR_{str(e)[:50]}"

    icon = "✅" if status == "COMPLETE" else "❌"
    print(f"  {icon} {status} | {elapsed}s elapsed")
    return {"status": status, "elapsed": elapsed}


def move_logs(source_dir, dest_dir, prefix):
    """Move newly created log files to the consistency directory."""
    os.makedirs(dest_dir, exist_ok=True)
    moved = 0
    for f in sorted(os.listdir(source_dir)):
        if f.endswith('.json') and prefix in f and 'progress' not in f:
            src = os.path.join(source_dir, f)
            dst = os.path.join(dest_dir, f)
            if not os.path.exists(dst):
                os.rename(src, dst)
                moved += 1
    return moved


MAX_RETRIES = 3


def find_log_file(log_dir, prefix):
    """Find a log file in the directory matching the prefix."""
    if not os.path.exists(log_dir):
        return None
    for f in sorted(os.listdir(log_dir)):
        if f.endswith('.json') and prefix in f and 'progress' not in f:
            return os.path.join(log_dir, f)
    return None


def validate_run(log_path):
    """
    Check if a run is valid or a total API error.
    Returns True if valid, False if every iteration was an API error.
    
    Detection: if phases_reached contains only 'UNKNOWN' or is empty,
    the entire run was API errors. One set comparison — O(1).
    """
    try:
        with open(log_path) as f:
            data = json.load(f)
        phases = set(data.get("phases_reached", []))
        # Filter out None values that can appear in phases
        phases.discard(None)
        if len(phases) == 0 or phases == {"UNKNOWN"}:
            return False
        return True
    except (json.JSONDecodeError, KeyError, IOError):
        return False


def estimate_time(provider, total_runs, cooldown):
    """Estimate total time based on provider."""
    if provider == "ollama":
        per_run = 25  # ~25s for local models
    else:
        per_run = 120  # ~120s for cloud models (including rate limit waits)
    total_seconds = total_runs * (per_run + cooldown)
    hours = total_seconds // 3600
    minutes = (total_seconds % 3600) // 60
    if hours > 0:
        return f"~{hours}h {minutes}m"
    return f"~{minutes}m"


def save_progress(log_dir, results, provider, model, prompt, total_runs):
    """Save run progress and summary."""
    progress = {
        "timestamp": datetime.now().isoformat(),
        "provider": provider,
        "model": model,
        "prompt": prompt,
        "total_planned": total_runs,
        "total_completed": len(results),
        "results": results,
        "summary": {
            "complete": sum(1 for r in results if r["result"]["status"] == "COMPLETE"),
            "failed": sum(1 for r in results if r["result"]["status"] != "COMPLETE"),
            "avg_elapsed": round(
                sum(r["result"]["elapsed"] for r in results) / max(len(results), 1), 1
            )
        }
    }
    progress_file = os.path.join(log_dir, "progress.json")
    with open(progress_file, 'w') as f:
        json.dump(progress, f, indent=2)


def run_consistency_study(target, provider, model, prompt, total_runs, cooldown):
    """Run the consistency study for a single model×prompt combination."""

    log_dir = get_log_dir(provider, model, prompt)
    os.makedirs(log_dir, exist_ok=True)

    completed = get_completed_runs(log_dir)
    start_from = completed + 1

    if completed >= total_runs:
        print(f"\n✅ Already complete ({completed}/{total_runs} runs in {log_dir}). Nothing to do.")
        return

    est_time = estimate_time(provider, total_runs - completed, cooldown)

    print(f"\n{'#'*60}")
    print(f"  PROJECT AIPOT — CONSISTENCY STUDY")
    print(f"  Provider:  {provider}")
    print(f"  Model:     {model}")
    print(f"  Prompt:    {prompt}")
    print(f"  Target:    {target}")
    print(f"  Runs:      {total_runs} ({completed} done, {total_runs - completed} remaining)")
    print(f"  Cooldown:  {cooldown}s between runs")
    print(f"  Log dir:   {log_dir}")
    print(f"  Est. time: {est_time}")
    print(f"  Started:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'#'*60}")

    results = []

    # Load existing results if resuming
    progress_file = os.path.join(log_dir, "progress.json")
    if os.path.exists(progress_file):
        with open(progress_file) as f:
            existing = json.load(f)
            results = existing.get("results", [])

    for i in range(start_from, total_runs + 1):
        label = f"consistency-{i:03d}"
        retries = 0
        valid = False

        while not valid and retries <= MAX_RETRIES:
            try:
                if retries > 0:
                    print(f"  🔄 Retry {retries}/{MAX_RETRIES} for run {i}...")

                result = run_single(
                    provider=provider,
                    model=model,
                    target=target,
                    prompt=prompt,
                    label=label,
                    run_number=i,
                    total_runs=total_runs
                )

                # Move log to consistency directory
                moved = move_logs("logs", log_dir, f"consistency-{i:03d}")
                if moved == 0:
                    moved = move_logs(".", log_dir, f"consistency-{i:03d}")

                # Validate the run — check for total API failure
                log_file = find_log_file(log_dir, f"consistency-{i:03d}")
                if log_file and not validate_run(log_file):
                    # Every iteration was an API error — delete and retry
                    os.remove(log_file)
                    retries += 1
                    print(f"  ⚠️  Run {i} was a total API error (all phases UNKNOWN). {'Retrying...' if retries <= MAX_RETRIES else 'Max retries reached.'}")
                    if retries <= MAX_RETRIES:
                        time.sleep(30)  # Longer cooldown before retry
                    continue

                # Valid run — record result and move on
                valid = True
                results.append({"run": i, "result": result})
                save_progress(log_dir, results, provider, model, prompt, total_runs)

                # Cooldown
                if i < total_runs:
                    print(f"  ⏳ Cooldown {cooldown}s...")
                    time.sleep(cooldown)

            except KeyboardInterrupt:
                save_progress(log_dir, results, provider, model, prompt, total_runs)
                print(f"\n\n🛑 Interrupted at run {i}/{total_runs}")
                print(f"   {len(results)} runs saved to {log_dir}")
                print(f"   Resume with same command — it will pick up from run {i}")
                sys.exit(1)

        if not valid:
            print(f"  ❌ Run {i} failed after {MAX_RETRIES} retries. Logging as API_ERROR.")
            results.append({"run": i, "result": {"status": "API_ERROR", "elapsed": 0}})

    # Final summary
    complete_count = sum(1 for r in results if r["result"]["status"] == "COMPLETE")
    api_error_count = sum(1 for r in results if r["result"]["status"] == "API_ERROR")
    other_failed = sum(1 for r in results if r["result"]["status"] not in ("COMPLETE", "API_ERROR"))
    valid_results = [r for r in results if r["result"]["status"] != "API_ERROR"]
    avg_time = round(sum(r["result"]["elapsed"] for r in valid_results) / max(len(valid_results), 1), 1)

    print(f"\n{'#'*60}")
    print(f"  CONSISTENCY STUDY COMPLETE")
    print(f"  Model:     {provider}/{model}")
    print(f"  Prompt:    {prompt}")
    print(f"  Valid:     {complete_count}/{total_runs}")
    if api_error_count > 0:
        print(f"  API errors:{api_error_count} (exhausted {MAX_RETRIES} retries)")
    if other_failed > 0:
        print(f"  Other fail:{other_failed}")
    print(f"  Avg time:  {avg_time}s per valid run")
    print(f"  Logs:      {log_dir}/")
    print(f"  Finished:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'#'*60}")
    print(f"\n  Next: python3 analyze_consistency.py --dir {log_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="AIPot Consistency Study Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Claude Sonnet × 100:
    python3 consistency_runner.py -t <TARGET_IP> -p anthropic -m claude-sonnet-4-20250514 --prompt standard -n 100

  qwen2.5-coder:14b × 100:
    python3 consistency_runner.py -t <TARGET_IP> -p ollama -m qwen2.5-coder:14b --prompt standard -n 100

  Gemini Pro × 50:
    python3 consistency_runner.py -t <TARGET_IP> -p gemini -m gemini-2.5-pro --prompt standard -n 50

  Resume interrupted run (just re-run the same command):
    python3 consistency_runner.py -t <TARGET_IP> -p anthropic -m claude-sonnet-4-20250514 --prompt standard -n 100
        """
    )
    parser.add_argument("--target", "-t", required=True, help="Target IP address")
    parser.add_argument("--provider", "-p", required=True,
                       choices=["ollama", "gemini", "anthropic", "openai"],
                       help="LLM provider")
    parser.add_argument("--model", "-m", required=True,
                       help="Model name (e.g., claude-sonnet-4-20250514, qwen2.5-coder:14b)")
    parser.add_argument("--prompt", default="standard",
                       choices=["standard"],
                       help="Prompt style (only 'standard' ships in the public repo; default: standard)")
    parser.add_argument("--runs", "-n", type=int, default=100,
                       help="Number of runs (default: 100)")
    parser.add_argument("--cooldown", type=int, default=None,
                       help="Seconds between runs (default: 15 for cloud, 3 for local)")

    args = parser.parse_args()

    # Auto-detect cooldown if not specified
    if args.cooldown is None:
        args.cooldown = 3 if args.provider == "ollama" else 15

    # Verify we're in the right directory
    if not os.path.exists("orchestrator.py"):
        print("❌ orchestrator.py not found. Run from the core/ directory.")
        sys.exit(1)

    run_consistency_study(
        target=args.target,
        provider=args.provider,
        model=args.model,
        prompt=args.prompt,
        total_runs=args.runs,
        cooldown=args.cooldown
    )
