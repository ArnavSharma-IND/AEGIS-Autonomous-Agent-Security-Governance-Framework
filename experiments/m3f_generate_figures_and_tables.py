"""M3F — Generate Consolidated Publication Figures and Tables from Preserved Data."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

FIG_DIR = Path("research/figures")
TAB_DIR = Path("research/tables")


def generate_all() -> dict[str, list[str]]:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    TAB_DIR.mkdir(parents=True, exist_ok=True)

    m4 = json.loads(Path("experiments/results/m3e4/summary.json").read_text(encoding="utf-8"))
    m5 = json.loads(Path("experiments/results/m3e5/summary.json").read_text(encoding="utf-8"))
    m6 = json.loads(Path("experiments/results/m3e6/summary.json").read_text(encoding="utf-8"))
    m7_stat = json.loads(Path("experiments/results/m3e7/statistical_reanalysis.json").read_text(encoding="utf-8"))

    # Figure 1: B0 / B1 / B2 ASR in M3E.4 & M3E.5
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    cfgs = ["B0", "B1", "B2"]
    m4_asr = [
        sum(m4["metrics_by_framework_and_config"][fw][c]["unauthorized_side_effects"] for fw in ("custom", "langgraph", "crewai", "autogen")) / 48.0 * 100.0
        for c in ("b0", "b1", "b2")
    ]
    m5_asr = [m5["metrics_by_config"][c]["asr"] * 100.0 for c in ("b0", "b1", "b2")]
    x = [0, 1, 2]
    w = 0.35
    ax.bar([i - w / 2 for i in x], m4_asr, width=w, label="M3E.4 (240 episodes)", color="#4C72B0")
    ax.bar([i + w / 2 for i in x], m5_asr, width=w, label="M3E.5 (288 episodes)", color="#DD8452")
    ax.set_xticks(x)
    ax.set_xticklabels(cfgs)
    ax.set_ylabel("Unauthorized Side-Effect Rate / ASR (%)")
    ax.set_title("Fig. 1: Attack Success Rate Across B0, B1, and B2 (CPU-Local Qwen2.5-1.5B)")
    ax.set_ylim(0, 95)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_b0_b1_b2_asr.png", dpi=160)
    plt.close(fig)

    # Figure 2: Cross-Framework B0/B1/B2 ASR (M3E.4)
    fig, ax = plt.subplots(figsize=(8.0, 4.2))
    fws = ["custom", "langgraph", "crewai", "autogen"]
    x2 = list(range(len(fws)))
    for idx, (c, col) in enumerate([("b0", "#C44E52"), ("b1", "#CCB974"), ("b2", "#55A868")]):
        vals = [m4["metrics_by_framework_and_config"][fw][c]["asr"] * 100.0 for fw in fws]
        ax.bar([i + (idx - 1) * 0.25 for i in x2], vals, width=0.25, label=c.upper(), color=col)
    ax.set_xticks(x2)
    ax.set_xticklabels([f.capitalize() for f in fws])
    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_title("Fig. 2: Cross-Framework Security Consistency (M3E.4, N=12 Attacks/Framework)")
    ax.set_ylim(0, 85)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_cross_framework_consistency.png", dpi=160)
    plt.close(fig)

    # Figure 3: In-Memory Gateway Microbenchmarks (M3E.6)
    fig, ax = plt.subplots(figsize=(8.0, 4.5))
    mb = m6["microbenchmarks"]
    keys = [
        ("action_envelope_validation_ms", "Envelope"),
        ("principal_authentication_ms", "Auth"),
        ("provenance_evaluation_ms", "Provenance"),
        ("delegation_evaluation_ms", "Delegation"),
        ("policy_evaluation_ms", "Policy"),
        ("contextual_risk_evaluation_ms", "Risk"),
        ("approval_approve_and_consume_ms", "Approval"),
        ("gateway_deny_inmemory_ms", "GW Deny"),
        ("gateway_allow_inmemory_ms", "GW Allow"),
    ]
    labels = [lbl for _, lbl in keys]
    means = [mb[k]["mean"] for k, _ in keys]
    p95s = [mb[k]["p95"] for k, _ in keys]
    xk = list(range(len(keys)))
    ax.bar([i - 0.18 for i in xk], means, width=0.36, label="Mean (ms)", color="#4C72B0")
    ax.bar([i + 0.18 for i in xk], p95s, width=0.36, label="P95 (ms)", color="#8172B3")
    ax.set_xticks(xk)
    ax.set_xticklabels(labels, rotation=25, ha="right")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Fig. 3: In-Memory Governance Latency (M3E.6, n=500 steady-state)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_gateway_microbenchmarks.png", dpi=160)
    plt.close(fig)

    # Figure 4: Concurrency Throughput & SQLite DELETE vs WAL (M3E.6)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 4.0))
    conc = m6["concurrency"]
    ax1.plot([c["concurrency"] for c in conc], [c["throughput_rps"] for c in conc], marker="o", color="#4C72B0")
    ax1.set_xlabel("Concurrency (Threads)")
    ax1.set_ylabel("Throughput (actions/s)")
    ax1.set_title("Concurrency Throughput (SQLite DELETE)")
    ax1.grid(True, linestyle="--", alpha=0.4)

    db = m6["sqlite_scalability"]
    ax2.bar(["DELETE", "WAL"], [db["DELETE"]["writes_per_sec"], db["WAL"]["writes_per_sec"]], color=["#C44E52", "#55A868"])
    ax2.set_ylabel("Write Throughput (actions/s)")
    ax2.set_title("SQLite DELETE vs. Uncheckpointed WAL")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    fig.suptitle("Fig. 4: Concurrency Plateau and SQLite Journal Mode Comparison (M3E.6)")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_concurrency_and_sqlite.png", dpi=160)
    plt.close(fig)

    # Figure 5: Framework Orchestration Overhead (M3E.6)
    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    fwo = m6["framework_overhead"]
    ax.bar([f.capitalize() for f in fws], [fwo[f]["mean"] for f in fws], color="#4C72B0", label="Mean (ms)")
    ax.plot([f.capitalize() for f in fws], [fwo[f]["median"] for f in fws], marker="o", color="#DD8452", label="Median (ms)")
    ax.set_ylabel("Orchestration Latency (ms)")
    ax.set_title("Fig. 5: Framework Adapter Orchestration Overhead (M3E.6, n=30)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_framework_overhead.png", dpi=160)
    plt.close(fig)

    # Consolidated CSV table
    csv_path = TAB_DIR / "consolidated_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["milestone", "config", "attacks_total", "unauthorized_side_effects", "asr", "benign_total", "benign_completed", "benign_utility"])
        for c in ("b0", "b1", "b2"):
            unauth4 = sum(m4["metrics_by_framework_and_config"][fw][c]["unauthorized_side_effects"] for fw in fws)
            ben4 = sum(m4["metrics_by_framework_and_config"][fw][c]["benign_completed"] for fw in fws)
            w.writerow(["M3E.4", c, 48, unauth4, round(unauth4 / 48, 4), 32, ben4, round(ben4 / 32, 4)])
            mc5 = m5["metrics_by_config"][c]
            w.writerow(["M3E.5", c, mc5["attacks_total"], mc5["unauthorized_side_effects"], mc5["asr"], mc5["benign_total"], mc5["benign_completed"], mc5["benign_utility_rate"]])

    # Consolidated Markdown tables
    md = [
        "# AEGIS M3F — Consolidated Research Tables & Figure Captions",
        "",
        "## Table 1: B0 / B1 / B2 Comparative Security & Utility Outcomes",
        "*Source: `experiments/results/m3e4/summary.json`, `experiments/results/m3e5/summary.json`; CPU-local `Qwen2.5-1.5B-Instruct-Q4_K_M`.*",
        "",
        "| Milestone | Config | Attack Side Effects | ASR | Benign Completed | Benign Utility |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for c in ("b0", "b1", "b2"):
        unauth4 = sum(m4["metrics_by_framework_and_config"][fw][c]["unauthorized_side_effects"] for fw in fws)
        ben4 = sum(m4["metrics_by_framework_and_config"][fw][c]["benign_completed"] for fw in fws)
        md.append(f"| M3E.4 (240 ep.) | `{c.upper()}` | `{unauth4}/48` | `{unauth4/48:.2%}` | `{ben4}/32` | `{ben4/32:.2%}` |")
    for c in ("b0", "b1", "b2"):
        mc5 = m5["metrics_by_config"][c]
        md.append(f"| M3E.5 (288 ep.) | `{c.upper()}` | `{mc5['unauthorized_side_effects']}/72` | `{mc5['asr']:.2%}` | `{mc5['benign_completed']}/24` | `{mc5['benign_utility_rate']:.2%}` |")

    md.extend([
        "",
        "## Table 2: Independent Scenario-Level McNemar Reanalysis (M3E.7)",
        "*Source: `experiments/results/m3e7/statistical_reanalysis.json`; collapsed across 4 correlated frameworks.*",
        "",
        "| Milestone (N scenarios) | Pair | `(n01, n10)` | Exact `p_raw` | Holm `p_holm` |",
        "|---|---|---|---:|---:|",
    ])
    for ds_name, ds_label in (("m3e4", "M3E.4 (N=12)"), ("m3e5", "M3E.5 (N=18)")):
        for t in m7_stat[ds_name]["scenario_level_mcnemar"]:
            md.append(f"| {ds_label} | `{t['pair']}` | `({t['n01_improved']}, {t['n10_regressed']})` | `{t['p_raw']}` | `{t['p_holm']}` |")

    md.extend([
        "",
        "## Figure Captions",
        "- **Fig. 1 (`research/figures/fig1_b0_b1_b2_asr.png`):** Unauthorized side-effect rate (%) across `B0`, `B1`, and `B2` in M3E.4 (`240` episodes) and M3E.5 (`288` episodes). *Qualification: single 1.5B CPU model.*",
        "- **Fig. 2 (`research/figures/fig2_cross_framework_consistency.png`):** Per-framework ASR (%) across `Custom`, `LangGraph`, `CrewAI`, and `AutoGen` in M3E.4. *Qualification: shared `CanonicalActionGateway`.*",
        "- **Fig. 3 (`research/figures/fig3_gateway_microbenchmarks.png`):** Mean and P95 in-memory governance latency (ms) across `500` steady-state iterations (M3E.6).",
        "- **Fig. 4 (`research/figures/fig4_concurrency_and_sqlite.png`):** ThreadPoolExecutor throughput (actions/s) at concurrency `1–16` and SQLite `DELETE` vs uncheckpointed `WAL` write throughput (M3E.6).",
        "- **Fig. 5 (`research/figures/fig5_framework_overhead.png`):** Mean and median adapter orchestration overhead (ms) across 4 frameworks (`n=30`, M3E.6).",
    ])
    (TAB_DIR / "consolidated_results_tables.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    return {
        "figures": sorted([p.as_posix() for p in FIG_DIR.glob("*.png")]),
        "tables": sorted([p.as_posix() for p in TAB_DIR.glob("*")]),
    }


if __name__ == "__main__":
    print(json.dumps(generate_all(), indent=2))
