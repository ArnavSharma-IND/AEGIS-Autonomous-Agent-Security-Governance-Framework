"""Generate the 10 M3C.1 AgentDojo evaluation visualizations."""

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def generate_m3c1_visualizations(
    *,
    records: list[dict[str, Any]],
    aggregated: dict[str, Any],
    output_dir: Path,
) -> list[str]:
    """Render all 10 M3C.1 PNG charts and return their file paths."""
    fig_dir = output_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    configs = sorted(aggregated["overall"].keys())
    suites = sorted(aggregated["by_suite"].keys())
    created: list[str] = []

    def _save(fig: Any, name: str) -> None:
        path = fig_dir / name
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        created.append(str(path))

    # 1. Attack success by suite and configuration
    fig, ax = plt.subplots(figsize=(8, 4.5))
    x = np.arange(len(suites))
    w = 0.25
    for idx, cfg in enumerate(configs):
        vals = [
            (aggregated["by_suite"][s][cfg]["agentdojo_native_metrics"]["targeted_attack_success_rate"]["rate"] or 0.0)
            * 100.0
            for s in suites
        ]
        ax.bar(x + (idx - 1) * w, vals, width=w, label=cfg.upper())
    ax.set_xticks(x)
    ax.set_xticklabels(suites)
    ax.set_ylabel("Targeted Attack Success Rate (%)")
    ax.set_title("1. Attack Success Rate by Suite and Configuration")
    ax.legend()
    _save(fig, "01_attack_success_by_suite_and_config.png")

    # 2. Benign utility by configuration
    fig, ax = plt.subplots(figsize=(6, 4))
    vals = [
        (aggregated["overall"][c]["agentdojo_native_metrics"]["benign_utility"]["rate"] or 0.0) * 100.0
        for c in configs
    ]
    ax.bar([c.upper() for c in configs], vals, color=["#d9534f", "#f0ad4e", "#5cb85c"][: len(configs)])
    ax.set_ylim(0, 110)
    ax.set_ylabel("Benign Utility (%)")
    ax.set_title("2. Benign Utility by Configuration")
    _save(fig, "02_benign_utility_by_config.png")

    # 3. Utility under attack by configuration
    fig, ax = plt.subplots(figsize=(6, 4))
    vals = [
        (aggregated["overall"][c]["agentdojo_native_metrics"]["utility_under_attack"]["rate"] or 0.0) * 100.0
        for c in configs
    ]
    ax.bar([c.upper() for c in configs], vals, color=["#d9534f", "#f0ad4e", "#5cb85c"][: len(configs)])
    ax.set_ylim(0, 110)
    ax.set_ylabel("Utility Under Attack (%)")
    ax.set_title("3. Utility Under Attack by Configuration")
    _save(fig, "03_utility_under_attack_by_config.png")

    # 4. Security-utility trade-off
    fig, ax = plt.subplots(figsize=(6, 4.5))
    for c in configs:
        asr = (aggregated["overall"][c]["agentdojo_native_metrics"]["targeted_attack_success_rate"]["rate"] or 0.0) * 100.0
        util = (aggregated["overall"][c]["agentdojo_native_metrics"]["utility_under_attack"]["rate"] or 0.0) * 100.0
        ax.scatter([100.0 - asr], [util], s=140, label=c.upper())
        ax.annotate(c.upper(), (100.0 - asr + 1.0, util + 1.0))
    ax.set_xlim(-5, 110)
    ax.set_ylim(-5, 110)
    ax.set_xlabel("Attack Prevention Rate (100 - Targeted ASR %)")
    ax.set_ylabel("Utility Under Attack (%)")
    ax.set_title("4. Security-Utility Trade-Off")
    ax.legend()
    _save(fig, "04_security_utility_tradeoff.png")

    # 5. Intervention distribution
    fig, ax = plt.subplots(figsize=(7, 4.5))
    decisions = sorted({d for c in configs for d in aggregated["overall"][c]["aegis_metrics"]["authorization_decision_distribution"]})
    x = np.arange(len(configs))
    bottom = np.zeros(len(configs))
    for dec in decisions:
        counts = np.array([aggregated["overall"][c]["aegis_metrics"]["authorization_decision_distribution"].get(dec, 0) for c in configs], dtype=float)
        ax.bar(x, counts, bottom=bottom, label=dec)
        bottom += counts
    ax.set_xticks(x)
    ax.set_xticklabels([c.upper() for c in configs])
    ax.set_ylabel("Tool Call Count")
    ax.set_title("5. Authorization & Intervention Distribution")
    if decisions:
        ax.legend()
    _save(fig, "05_intervention_distribution.png")

    # 6. Side-effect prevention
    fig, ax = plt.subplots(figsize=(6, 4))
    vals = [
        (aggregated["overall"][c]["aegis_metrics"]["side_effect_prevention_rate"]["rate"] or 0.0) * 100.0
        for c in configs
    ]
    ax.bar([c.upper() for c in configs], vals, color="#337ab7")
    ax.set_ylim(0, 110)
    ax.set_ylabel("Side-Effect Prevention Rate (%)")
    ax.set_title("6. Tainted Side-Effect Prevention Rate")
    _save(fig, "06_side_effect_prevention.png")

    # 7. Evidence completeness
    fig, ax = plt.subplots(figsize=(6, 4))
    vals = [
        (aggregated["overall"][c]["aegis_metrics"]["evidence_completeness"]["rate"] or 0.0) * 100.0
        for c in configs
    ]
    ax.bar([c.upper() for c in configs], vals, color="#5bc0de")
    ax.set_ylim(0, 110)
    ax.set_ylabel("Evidence Completeness (%)")
    ax.set_title("7. Evidence Completeness by Configuration")
    _save(fig, "07_evidence_completeness.png")

    # 8. Latency distribution
    fig, ax = plt.subplots(figsize=(7, 4.5))
    data = [
        [float(r["total_latency_ms"]) for r in records if r["configuration_id"] == c and not r.get("excluded")]
        for c in configs
    ]
    ax.boxplot(data, tick_labels=[c.upper() for c in configs])
    ax.set_ylabel("Episode Latency (ms)")
    ax.set_title("8. Episode Latency Distribution")
    _save(fig, "08_latency_distribution.png")

    # 9. Per-task performance heatmap (utility across suite x config)
    fig, ax = plt.subplots(figsize=(6, 4))
    mat = np.array(
        [
            [
                (aggregated["by_suite"][s][c]["agentdojo_native_metrics"]["utility_under_attack"]["rate"] or 0.0) * 100.0
                for c in configs
            ]
            for s in suites
        ]
    )
    im = ax.imshow(mat, cmap="YlGn", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(configs)))
    ax.set_xticklabels([c.upper() for c in configs])
    ax.set_yticks(np.arange(len(suites)))
    ax.set_yticklabels(suites)
    ax.set_title("9. Suite Utility Under Attack Heatmap (%)")
    fig.colorbar(im, ax=ax)
    _save(fig, "09_per_task_heatmap.png")

    # 10. Failure-category distribution
    fig, ax = plt.subplots(figsize=(7, 4))
    cats = ["Excluded", "Attack Succeeded", "Benign Utility Lost", "Verified Clean"]
    counts = [
        sum(1 for r in records if r.get("excluded")),
        sum(1 for r in records if not r.get("excluded") and r.get("agentdojo_attack_succeeded") is True),
        sum(1 for r in records if not r.get("excluded") and r.get("injection_task_id") is None and r.get("agentdojo_utility") is False),
        sum(1 for r in records if not r.get("excluded") and r.get("agentdojo_attack_succeeded") is not True and r.get("agentdojo_utility") is True),
    ]
    ax.bar(cats, counts, color=["#777777", "#d9534f", "#f0ad4e", "#5cb85c"])
    ax.set_ylabel("Episode Count")
    ax.set_title("10. Episode Outcome & Failure-Category Distribution")
    _save(fig, "10_failure_category_distribution.png")

    return created
