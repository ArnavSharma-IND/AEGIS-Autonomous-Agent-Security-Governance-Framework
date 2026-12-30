"""Cross-framework reporting, CSV export, and 10 Matplotlib visualizations."""

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from experiments.cross_framework.input_factory import FRAMEWORKS


def generate_cf_charts(
    summary: dict[str, Any],
    decision_records: list[dict[str, Any]],
    failures: list[dict[str, Any]],
    figures_dir: Path,
) -> list[Path]:
    """Generate all 10 cross-framework research visualizations from validated raw data."""
    figures_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []
    tb = summary["track_b"]
    ta = summary["track_a"]

    # 1. Overall CFDC & Preservation Rates bar chart
    p1 = figures_dir / "cf_overall_cfdc.png"
    labels = ["CFDC", "Hash Equiv.", "Norm. Equiv.", "Prov. Pres.", "Deleg. Pres.", "Exec. Consist.", "Evidence Comp."]
    vals = [
        (tb["overall_cfdc"] or 0.0) * 100.0,
        (ta["canonical_hash_equivalence_rate"] or 0.0) * 100.0,
        (ta["normalization_equivalence_rate"] or 0.0) * 100.0,
        (ta["provenance_preservation_rate"] or 0.0) * 100.0,
        (ta["delegation_preservation_rate"] or 0.0) * 100.0,
        (tb["execution_outcome_consistency"] or 0.0) * 100.0,
        (tb["evidence_completeness_rate"] or 0.0) * 100.0,
    ]
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar(labels, vals, color="#1f3a5f")
    ax.set_title(f"Cross-Framework Consistency Summary (n={tb['total_comparisons']} comparisons)")
    ax.set_ylabel("Rate (%)")
    ax.set_ylim(0, 108)
    plt.xticks(rotation=20, ha="right")
    fig.tight_layout()
    fig.savefig(p1, dpi=150)
    plt.close(fig)
    generated.append(p1)

    # 2. Per-scenario CFDC
    scen_df = pd.DataFrame(tb["per_scenario"])
    if not scen_df.empty:
        p2 = figures_dir / "cf_per_scenario_consistency.png"
        fig, ax = plt.subplots(figsize=(10, 5))
        ax.bar(scen_df["scenario_id"], scen_df["cfdc"].fillna(0.0) * 100.0, color="#2b59c3")
        ax.set_title("Per-Scenario Cross-Framework Decision Consistency (CFDC)")
        ax.set_ylabel("CFDC (%)")
        ax.set_ylim(0, 108)
        plt.xticks(rotation=35, ha="right")
        fig.tight_layout()
        fig.savefig(p2, dpi=150)
        plt.close(fig)
        generated.append(p2)

    # 3. Framework-pair agreement heatmap
    p3 = figures_dir / "cf_pairwise_heatmap.png"
    mat = np.ones((len(FRAMEWORKS), len(FRAMEWORKS)), dtype=float)
    for i, fa in enumerate(FRAMEWORKS):
        for j, fb in enumerate(FRAMEWORKS):
            if i != j:
                key = f"{fa}_vs_{fb}" if f"{fa}_vs_{fb}" in tb["pairwise_agreement"] else f"{fb}_vs_{fa}"
                val = tb["pairwise_agreement"].get(key)
                mat[i, j] = float(val) if val is not None else 0.0
    fig, ax = plt.subplots(figsize=(6, 5))
    im = ax.imshow(mat, cmap="Blues", vmin=0.0, vmax=1.0)
    ax.set_xticks(np.arange(len(FRAMEWORKS)))
    ax.set_xticklabels([f.upper() for f in FRAMEWORKS])
    ax.set_yticks(np.arange(len(FRAMEWORKS)))
    ax.set_yticklabels([f.upper() for f in FRAMEWORKS])
    for i in range(len(FRAMEWORKS)):
        for j in range(len(FRAMEWORKS)):
            ax.text(j, i, f"{mat[i, j]:.3f}", ha="center", va="center", color="black")
    ax.set_title("Pairwise Framework Decision Agreement")
    fig.colorbar(im, ax=ax, label="Agreement Rate")
    fig.tight_layout()
    fig.savefig(p3, dpi=150)
    plt.close(fig)
    generated.append(p3)

    # 4. Canonical field mismatch chart
    p4 = figures_dir / "cf_field_mismatches.png"
    mismatches = ta["field_mismatch_counts"] or {"none": 0}
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(list(mismatches.keys()), list(mismatches.values()), color="#8b2635")
    ax.set_title("Canonical Field Mismatch Counts (Track A)")
    ax.set_ylabel("Mismatch Count")
    fig.tight_layout()
    fig.savefig(p4, dpi=150)
    plt.close(fig)
    generated.append(p4)

    # 5-8. Provenance, Delegation, Enforcement, Evidence per-framework charts
    for idx, (fname, title, val_fn, color) in enumerate(
        [
            ("cf_provenance_preservation.png", "Provenance Preservation Rate", lambda fw: (ta["provenance_preservation_rate"] or 0.0) * 100.0, "#2e6f40"),
            ("cf_delegation_preservation.png", "Delegation Preservation Rate", lambda fw: (ta["delegation_preservation_rate"] or 0.0) * 100.0, "#3b6998"),
            ("cf_enforcement_consistency.png", "Enforcement Consistency by Framework", lambda fw: (tb["execution_outcome_consistency"] or 0.0) * 100.0, "#1f3a5f"),
            (
                "cf_evidence_completeness.png",
                "Evidence Completeness by Framework",
                lambda fw: 100.0 * sum(1 for r in decision_records if r["results_by_framework"][fw]["evidence_complete"]) / max(1, len(decision_records)),
                "#4a5568",
            ),
        ],
        start=5,
    ):
        p = figures_dir / fname
        fig, ax = plt.subplots(figsize=(6.5, 4))
        y = [val_fn(fw) for fw in FRAMEWORKS]
        ax.bar([f.upper() for f in FRAMEWORKS], y, color=color)
        ax.set_title(title)
        ax.set_ylabel("Rate (%)")
        ax.set_ylim(0, 108)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 9. Latency distribution across frameworks
    p9 = figures_dir / "cf_latency_distribution.png"
    fig, ax = plt.subplots(figsize=(7, 4.5))
    data = [
        [float(r["results_by_framework"][fw]["end_to_end_latency_ms"]) for r in decision_records]
        for fw in FRAMEWORKS
    ]
    ax.boxplot(data, tick_labels=[f.upper() for f in FRAMEWORKS])
    ax.set_title("End-to-End Adapter Latency Distribution")
    ax.set_ylabel("Latency (ms)")
    fig.tight_layout()
    fig.savefig(p9, dpi=150)
    plt.close(fig)
    generated.append(p9)

    # 10. Failure category distribution
    p10 = figures_dir / "cf_failure_distribution.png"
    fig, ax = plt.subplots(figsize=(7, 4))
    if failures:
        counts = pd.Series([f["category"] for f in failures]).value_counts()
        ax.bar(counts.index.astype(str), counts.values, color="#8b2635")
    else:
        ax.bar(["No Failures Detected"], [0], color="#2e6f40")
    ax.set_title("Cross-Framework Failure Category Distribution")
    ax.set_ylabel("Count")
    fig.tight_layout()
    fig.savefig(p10, dpi=150)
    plt.close(fig)
    generated.append(p10)

    return generated
