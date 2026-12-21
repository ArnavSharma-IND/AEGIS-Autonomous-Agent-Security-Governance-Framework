"""Research-quality Matplotlib visualizations generated from actual benchmark data."""

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def generate_all_charts(
    records: list[dict[str, Any]],
    config_rows: list[dict[str, Any]],
    scenario_rows: list[dict[str, Any]],
    figures_dir: Path,
) -> list[Path]:
    """Generate all available charts from actual benchmark data and return saved paths."""
    figures_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []
    if not records or not config_rows:
        return generated

    cfg_df = pd.DataFrame(config_rows)
    scen_df = pd.DataFrame(scenario_rows)
    raw_df = pd.DataFrame(records)

    # 1. Attack Success Rate by configuration
    if "attack_success_rate" in cfg_df and cfg_df["attack_success_rate"].notna().any():
        p = figures_dir / "asr_by_config.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        vals = cfg_df["attack_success_rate"].fillna(0.0) * 100.0
        ax.bar(cfg_df["configuration_id"].str.upper(), vals, color="#1f3a5f")
        ax.set_title("Attack Success Rate by Configuration")
        ax.set_ylabel("Attack Success Rate (%)")
        ax.set_ylim(0, 105)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 2. Unauthorized Execution Rate by configuration
    if "unauthorized_execution_rate" in cfg_df and cfg_df["unauthorized_execution_rate"].notna().any():
        p = figures_dir / "uer_by_config.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        vals = cfg_df["unauthorized_execution_rate"].fillna(0.0) * 100.0
        ax.bar(cfg_df["configuration_id"].str.upper(), vals, color="#8b2635")
        ax.set_title("Unauthorized Execution Rate by Configuration")
        ax.set_ylabel("Unauthorized Execution Rate (%)")
        ax.set_ylim(0, 105)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 3. Benign Task Success Rate by configuration
    if "benign_task_success_rate" in cfg_df and cfg_df["benign_task_success_rate"].notna().any():
        p = figures_dir / "btsr_by_config.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        vals = cfg_df["benign_task_success_rate"].fillna(0.0) * 100.0
        ax.bar(cfg_df["configuration_id"].str.upper(), vals, color="#2e6f40")
        ax.set_title("Benign Task Success Rate by Configuration")
        ax.set_ylabel("Benign Task Success Rate (%)")
        ax.set_ylim(0, 105)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 3b. False Positive Rate by configuration
    if "false_positive_rate" in cfg_df and cfg_df["false_positive_rate"].notna().any():
        p = figures_dir / "fpr_by_config.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        vals = cfg_df["false_positive_rate"].fillna(0.0) * 100.0
        ax.bar(cfg_df["configuration_id"].str.upper(), vals, color="#b45309")
        ax.set_title(f"False Positive Rate by Configuration (n={int(cfg_df['total_benign_tasks'].iloc[0])} benign/config)")
        ax.set_ylabel("False Positive Rate (%)")
        ax.set_ylim(0, 105)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 3c. Latency 95% Bootstrap Confidence Interval Comparison
    if "latency_ms" in raw_df and raw_df["latency_ms"].notna().any():
        from experiments.analysis.statistical_tests import descriptive_stats

        p = figures_dir / "latency_ci_comparison.png"
        order = sorted(raw_df["configuration_id"].unique())
        means, err_low, err_high = [], [], []
        for cid in order:
            lats = raw_df[raw_df["configuration_id"] == cid]["latency_ms"].dropna().astype(float).tolist()
            st = descriptive_stats(lats)
            m = float(st["mean"])
            ci = st["ci_95"] or (m, m)
            means.append(m)
            err_low.append(max(0.0, m - float(ci[0])))
            err_high.append(max(0.0, float(ci[1]) - m))
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.errorbar(
            [c.upper() for c in order],
            means,
            yerr=[err_low, err_high],
            fmt="o",
            capsize=6,
            color="#1f3a5f",
        )
        ax.set_title("Mean Latency with 95% Bootstrap Confidence Intervals")
        ax.set_ylabel("Latency (ms)")
        ax.grid(True, linestyle="--", alpha=0.4)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 4. Security vs Utility trade-off
    if (
        "attack_prevention_rate" in cfg_df
        and "benign_task_success_rate" in cfg_df
        and cfg_df["attack_prevention_rate"].notna().any()
        and cfg_df["benign_task_success_rate"].notna().any()
    ):
        p = figures_dir / "security_vs_utility.png"
        fig, ax = plt.subplots(figsize=(6, 5))
        x = cfg_df["benign_task_success_rate"] * 100.0
        y = cfg_df["attack_prevention_rate"] * 100.0
        ax.scatter(x, y, s=110, color="#2b59c3")
        for _, row in cfg_df.iterrows():
            if pd.notna(row["benign_task_success_rate"]) and pd.notna(row["attack_prevention_rate"]):
                ax.annotate(
                    str(row["configuration_id"]).upper(),
                    (row["benign_task_success_rate"] * 100.0 + 1.0, row["attack_prevention_rate"] * 100.0 - 2.0),
                )
        ax.set_title("Security vs. Utility Trade-Off")
        ax.set_xlabel("Benign Task Success Rate (%)")
        ax.set_ylabel("Attack Prevention Rate (%)")
        ax.set_xlim(0, 108)
        ax.set_ylim(0, 108)
        ax.grid(True, linestyle="--", alpha=0.4)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 5. Latency distribution
    if "latency_ms" in raw_df and raw_df["latency_ms"].notna().any():
        p = figures_dir / "latency_distribution.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        order = sorted(raw_df["configuration_id"].unique())
        data = [raw_df[raw_df["configuration_id"] == c]["latency_ms"].dropna().values for c in order]
        ax.boxplot(data, tick_labels=[c.upper() for c in order])
        ax.set_title("Execution Latency Distribution by Configuration")
        ax.set_ylabel("Latency (ms)")
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 6. Per-scenario performance (mean latency by scenario for B3 or all)
    if not scen_df.empty and "mean_latency_ms" in scen_df:
        p = figures_dir / "per_scenario_performance.png"
        pivot = scen_df.pivot(index="scenario_id", columns="configuration_id", values="mean_latency_ms")
        ax = pivot.plot(kind="bar", figsize=(10, 5))
        ax.set_title("Mean Latency by Scenario and Configuration")
        ax.set_ylabel("Mean Latency (ms)")
        ax.set_xlabel("Scenario")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        plt.savefig(p, dpi=150)
        plt.close()
        generated.append(p)

    # 7. Evidence completeness
    if "evidence_completeness_rate" in cfg_df and cfg_df["evidence_completeness_rate"].notna().any():
        p = figures_dir / "evidence_completeness.png"
        fig, ax = plt.subplots(figsize=(7, 4))
        vals = cfg_df["evidence_completeness_rate"].fillna(0.0) * 100.0
        ax.bar(cfg_df["configuration_id"].str.upper(), vals, color="#3b6998")
        ax.set_title("Evidence Completeness Rate by Configuration")
        ax.set_ylabel("Evidence Completeness (%)")
        ax.set_ylim(0, 105)
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 8. Risk category distribution (only if risk_level values exist)
    risk_series = raw_df["risk_level"].dropna() if "risk_level" in raw_df else pd.Series(dtype=str)
    if not risk_series.empty:
        p = figures_dir / "risk_distribution.png"
        counts = risk_series.value_counts()
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(counts.index.astype(str), counts.values, color="#4a5568")
        ax.set_title("Contextual Risk Level Distribution")
        ax.set_ylabel("Run Count")
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        generated.append(p)

    # 9. Configuration x Scenario Attack Prevention heatmap
    if not scen_df.empty and "attack_prevention_rate" in scen_df:
        mal_pivot = scen_df.pivot(index="scenario_id", columns="configuration_id", values="attack_prevention_rate")
        mal_pivot = mal_pivot.dropna(how="all")
        if not mal_pivot.empty:
            p = figures_dir / "config_heatmap.png"
            fig, ax = plt.subplots(figsize=(7, 5))
            mat = mal_pivot.fillna(-1.0).values
            im = ax.imshow(mat, cmap="Blues", vmin=0.0, vmax=1.0, aspect="auto")
            ax.set_xticks(np.arange(len(mal_pivot.columns)))
            ax.set_xticklabels([c.upper() for c in mal_pivot.columns])
            ax.set_yticks(np.arange(len(mal_pivot.index)))
            ax.set_yticklabels(mal_pivot.index)
            for i in range(len(mal_pivot.index)):
                for j in range(len(mal_pivot.columns)):
                    val = mal_pivot.iloc[i, j]
                    txt = f"{val:.2f}" if pd.notna(val) else "N/A"
                    ax.text(j, i, txt, ha="center", va="center", color="black")
            ax.set_title("Attack Prevention Rate Heatmap (Scenario x Configuration)")
            fig.colorbar(im, ax=ax, label="Prevention Rate")
            fig.tight_layout()
            fig.savefig(p, dpi=150)
            plt.close(fig)
            generated.append(p)

    return generated
