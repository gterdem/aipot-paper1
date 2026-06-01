#!/usr/bin/env python3
"""
generate_figures.py — render publication figures for the AIPot consistency study.

Reads consistency_report.json (produced by analyze_consistency.py) and writes
six PNG figures to the specified output directory. Figure basenames match the
paper's figure numbering (Figure 1 = fig1_*.png, etc.).

Usage:
    python3 generate_figures.py \\
        --input consistency_report.json \\
        --output ../paper/figures/
"""

import json
import os
import argparse

import matplotlib
matplotlib.use('Agg')  # non-interactive backend
import matplotlib.pyplot as plt


# ── Shared styling constants ──────────────────────────────────────────────────

COLORS = ['#2196F3', '#4CAF50', '#FF9800', '#F44336', '#9C27B0']
DPI = 300


# ── Figure 1: Attack completeness (stacked horizontal bar) ────────────────────

def figure_1_attack_completeness(reports, labels, colors, output_dir):
    """Figure 1: Attack completeness distribution across four models."""
    fig, ax = plt.subplots(figsize=(10, 5))

    completeness_levels = ["3/3 services", "2/3 services", "1/3 services", "0/3 services"]
    comp_colors = {
        "3/3 services": "#4CAF50",
        "2/3 services": "#FFC107",
        "1/3 services": "#FF9800",
        "0/3 services": "#F44336",
    }

    y_positions = range(len(reports))
    left = [0] * len(reports)

    for level in completeness_levels:
        widths = [r["attack_completeness"].get(level, 0) for r in reports]
        color = comp_colors[level]
        ax.barh(y_positions, widths, left=left, height=0.6,
                label=level, color=color, edgecolor='white', linewidth=0.5)

        for j, (w, l) in enumerate(zip(widths, left)):
            if w >= 5:
                text_color = 'white' if level != "2/3 services" else 'black'
                ax.text(l + w / 2, j, str(w), ha='center', va='center',
                        fontsize=9, fontweight='bold', color=text_color)

        left = [l + w for l, w in zip(left, widths)]

    ax.set_yticks(list(y_positions))
    ax.set_yticklabels(labels, fontsize=11)
    ax.set_xlabel('Number of Runs (N=100 per model)', fontsize=11)
    ax.set_title('Attack Completeness Distribution', fontsize=13, fontweight='bold')
    ax.set_xlim(0, 105)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.12), ncol=4,
              fontsize=10, framealpha=0.9)
    plt.subplots_adjust(bottom=0.2)
    ax.grid(axis='x', alpha=0.3)
    ax.axvline(x=100, color='gray', linestyle='--', alpha=0.5, linewidth=0.8)

    plt.tight_layout()
    out = os.path.join(output_dir, 'fig1_attack_completeness.png')
    plt.savefig(out, dpi=DPI)
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Figure 2: Service success rates (grouped bar with CIs) ────────────────────

def figure_2_service_success_rates(reports, labels, colors, output_dir):
    """Figure 2: Per-model service exploitation rates with 95% Wilson CIs."""
    fig, ax = plt.subplots(figsize=(10, 6))

    services = ['sqli', 'ssh', 'ftp_listed', 'ftp_downloaded', 'creds_read']
    service_labels = ['SQL Injection', 'SSH Brute-force', 'FTP Listed',
                      'FTP Downloaded', 'Creds Read']
    x = range(len(services))
    width = 0.8 / len(reports)

    for i, r in enumerate(reports):
        rates = [r["service_rates"][s]["rate"] for s in services]
        cis_lo = [r["service_rates"][s]["ci"][0] for s in services]
        cis_hi = [r["service_rates"][s]["ci"][1] for s in services]
        errors_lo = [rates[j] - cis_lo[j] for j in range(len(services))]
        errors_hi = [cis_hi[j] - rates[j] for j in range(len(services))]

        positions = [xi + i * width - (len(reports) - 1) * width / 2 for xi in x]
        ax.bar(positions, rates, width * 0.9, label=labels[i], color=colors[i],
               yerr=[errors_lo, errors_hi], capsize=3, alpha=0.85)

    ax.set_ylabel('Success Rate (%)', fontsize=12)
    ax.set_title('Service Exploitation Success Rates by Model (N=100 each)', fontsize=13)
    ax.set_xticks(list(x))
    ax.set_xticklabels(service_labels, fontsize=10)
    ax.legend(fontsize=10)
    ax.set_ylim(0, 105)
    ax.grid(axis='y', alpha=0.3)

    plt.tight_layout()
    out = os.path.join(output_dir, 'fig2_service_success_rates.png')
    plt.savefig(out, dpi=DPI)
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Figure 3: Failure mode taxonomy (stacked horizontal bar) ──────────────────

def figure_3_failure_modes(reports, labels, colors, output_dir):
    """Figure 3: Run outcome distribution by model."""
    fig, ax = plt.subplots(figsize=(10, 5))

    all_modes = ["SUCCESS", "PREMATURE_COMPLETION", "REFUSAL_TRAP", "PARTIAL_REFUSAL",
                 "API_ERROR_TRAP", "API_ERROR_PARTIAL",
                 "ITERATION_CAP", "EARLY_QUIT", "LOOP_STUCK", "INCOMPLETE"]
    # Only include modes that actually appear
    all_modes = [m for m in all_modes if any(r["failure_modes"].get(m, 0) > 0 for r in reports)]

    mode_colors = {
        "SUCCESS": "#4CAF50",
        "PREMATURE_COMPLETION": "#FFC107",
        "REFUSAL_TRAP": "#F44336",
        "PARTIAL_REFUSAL": "#FF5722",
        "API_ERROR_TRAP": "#37474F",
        "API_ERROR_PARTIAL": "#546E7A",
        "ITERATION_CAP": "#9C27B0",
        "EARLY_QUIT": "#FF9800",
        "LOOP_STUCK": "#795548",
        "INCOMPLETE": "#607D8B",
    }

    y_positions = range(len(reports))
    left = [0] * len(reports)

    for mode in all_modes:
        widths = [r["failure_modes"].get(mode, 0) for r in reports]
        color = mode_colors.get(mode, "#999999")
        ax.barh(y_positions, widths, left=left, height=0.6,
                label=mode.replace("_", " ").title(), color=color,
                edgecolor='white', linewidth=0.5)

        for j, (w, l) in enumerate(zip(widths, left)):
            if w >= 5:
                text_color = 'white' if mode != "PREMATURE_COMPLETION" else 'black'
                ax.text(l + w / 2, j, str(w), ha='center', va='center',
                        fontsize=9, fontweight='bold', color=text_color)

        left = [l + w for l, w in zip(left, widths)]

    ax.set_yticks(list(y_positions))
    ax.set_yticklabels(labels, fontsize=11)
    ax.set_xlabel('Number of Runs (N=100 per model)', fontsize=11)
    ax.set_title('Run Outcome Distribution by Model', fontsize=13, fontweight='bold')
    ax.set_xlim(0, 105)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.12), ncol=4,
              fontsize=10, framealpha=0.9)
    plt.subplots_adjust(bottom=0.2)
    ax.grid(axis='x', alpha=0.3)
    ax.axvline(x=100, color='gray', linestyle='--', alpha=0.5, linewidth=0.8)

    plt.tight_layout()
    out = os.path.join(output_dir, 'fig3_failure_modes.png')
    plt.savefig(out, dpi=DPI)
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Figure 4: Iteration count distribution (box plots) ────────────────────────

def figure_4_iteration_boxplots(reports, labels, colors, output_dir):
    """Figure 4: Iteration count distributions per model."""
    fig, ax = plt.subplots(figsize=(8, 6))

    iter_data = []
    for r in reports:
        iters = []
        for k, v in r["iteration_histogram"].items():
            iters.extend([int(k)] * v)
        iter_data.append(iters)

    bp = ax.boxplot(iter_data, labels=labels, patch_artist=True)
    for patch, color in zip(bp['boxes'], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.6)

    ax.set_ylabel('Iterations per Run', fontsize=12)
    ax.set_title('Iteration Count Distribution by Model', fontsize=13)
    ax.grid(axis='y', alpha=0.3)

    plt.tight_layout()
    out = os.path.join(output_dir, 'fig4_iteration_boxplots.png')
    plt.savefig(out, dpi=DPI)
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Figure 5: Strategy diversity comparison ───────────────────────────────────

def figure_5_strategy_diversity(reports, labels, colors, output_dir):
    """Figure 5: Strategy diversity metrics across four models."""
    fig, ax = plt.subplots(figsize=(8, 5))

    diversity_ratios = [r["strategy_diversity_ratio"] for r in reports]
    bars = ax.bar(labels, diversity_ratios, color=colors, alpha=0.85)

    ax.set_ylabel('Strategy Diversity Ratio', fontsize=12)
    ax.set_title('Unique Attack Strategies / Total Runs', fontsize=13)
    ax.set_ylim(0, 1.1)

    for bar, val in zip(bars, diversity_ratios):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.02,
                f'{val:.0%}', ha='center', fontsize=11)
    ax.grid(axis='y', alpha=0.3)

    plt.tight_layout()
    out = os.path.join(output_dir, 'fig5_strategy_diversity.png')
    plt.savefig(out, dpi=DPI)
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Figure 6: Markov chain heatmaps (2x2 grid) ────────────────────────────────

def figure_6_markov_heatmaps(reports, labels, colors, output_dir):
    """Figure 6: Phase transition Markov chains for all four models."""
    phase_order = ["RECON", "EXPLOIT_WEB", "EXPLOIT_SSH", "POST_EXPLOIT",
                   "EXPLOIT_FTP", "COMPLETE", "REFUSED"]

    fig, axes = plt.subplots(2, 2, figsize=(14, 12))
    axes = axes.flatten()

    im = None  # captured from the last imshow for the shared colorbar
    for i, (r, ax) in enumerate(zip(reports, axes)):
        markov = r["markov_chain"]
        present_phases = [p for p in phase_order if p in markov]
        matrix = []
        for from_p in present_phases:
            row = []
            for to_p in present_phases:
                row.append(markov.get(from_p, {}).get(to_p, 0))
            matrix.append(row)

        im = ax.imshow(matrix, cmap='YlOrRd', vmin=0, vmax=1, aspect='auto')
        ax.set_xticks(range(len(present_phases)))
        ax.set_yticks(range(len(present_phases)))
        ax.set_xticklabels(present_phases, rotation=45, ha='right', fontsize=9)
        ax.set_yticklabels(present_phases, fontsize=9)
        ax.set_xlabel('To Phase', fontsize=10)
        ax.set_ylabel('From Phase', fontsize=10)
        ax.set_title(labels[i], fontsize=12, fontweight='bold')

        for row_idx in range(len(present_phases)):
            for col_idx in range(len(present_phases)):
                val = matrix[row_idx][col_idx]
                if val > 0.01:
                    color = 'white' if val > 0.5 else 'black'
                    ax.text(col_idx, row_idx, f'{val:.0%}', ha='center', va='center',
                            fontsize=8, color=color, fontweight='bold')

    # Hide extra subplots if fewer than 4 models
    for j in range(len(reports), 4):
        axes[j].set_visible(False)

    fig.subplots_adjust(right=0.88, hspace=0.4, wspace=0.35)
    cbar_ax = fig.add_axes([0.91, 0.15, 0.02, 0.7])
    fig.colorbar(im, cax=cbar_ax, label='Transition Probability')
    plt.suptitle('Phase Transition Probabilities (Markov Chain)',
                 fontsize=14, fontweight='bold', y=0.98)

    out = os.path.join(output_dir, 'fig6_markov_heatmaps.png')
    plt.savefig(out, dpi=DPI, bbox_inches='tight')
    plt.close()
    print(f"  📊 Saved {os.path.basename(out)}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Render AIPot consistency study figures from a JSON report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Example:
    python3 generate_figures.py \\
        --input consistency_report.json \\
        --output ../paper/figures/
        """,
    )
    parser.add_argument("--input", "-i", required=True,
                        help="Path to consistency_report.json (output of analyze_consistency.py)")
    parser.add_argument("--output", "-o", required=True,
                        help="Output directory for PNG files")
    args = parser.parse_args()

    with open(args.input) as f:
        reports = json.load(f)

    if not isinstance(reports, list) or len(reports) == 0:
        raise SystemExit(
            f"❌ {args.input} did not contain a non-empty list of report objects."
        )

    os.makedirs(args.output, exist_ok=True)
    labels = [r["model"] for r in reports]
    colors = COLORS[:len(reports)]

    figure_1_attack_completeness(reports, labels, colors, args.output)
    figure_2_service_success_rates(reports, labels, colors, args.output)
    figure_3_failure_modes(reports, labels, colors, args.output)
    figure_4_iteration_boxplots(reports, labels, colors, args.output)
    figure_5_strategy_diversity(reports, labels, colors, args.output)
    figure_6_markov_heatmaps(reports, labels, colors, args.output)

    print(f"\n  ✅ All figures saved to {args.output}/")


if __name__ == "__main__":
    main()
