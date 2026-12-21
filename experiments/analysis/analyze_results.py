"""End-to-end analysis pipeline generating CSVs, statistical tests, charts, and Markdown reports."""

import argparse
import json
from pathlib import Path
from typing import Any

import pandas as pd

from benchmarks.metrics import (
    aggregate_by_configuration,
    aggregate_by_configuration_and_scenario,
)
from experiments.analysis.statistical_tests import (
    descriptive_stats,
    holm_bonferroni,
    mcnemar_exact_test,
    paired_latency_comparison,
)
from experiments.analysis.visualizations import generate_all_charts


def load_jsonl(raw_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with raw_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _df_to_markdown(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    lines = [
        "| " + " | ".join(str(c) for c in cols) + " |",
        "| " + " | ".join("---" for _ in cols) + " |",
    ]
    for _, row in df.iterrows():
        vals = ["N/A" if pd.isna(row[c]) else str(row[c]) for c in cols]
        lines.append("| " + " | ".join(vals) + " |")
    return "\n".join(lines)


def analyze_experiment(raw_path: Path, *, output_dir: Path = Path("experiments/results")) -> dict[str, Any]:
    """Run aggregation, statistical tests, chart generation, and Markdown reporting."""
    records = load_jsonl(raw_path)
    if not records:
        raise ValueError(f"No records found in {raw_path}")

    reports_dir = output_dir / "reports"
    processed_dir = output_dir / "processed"
    figures_dir = reports_dir / "figures"
    reports_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)

    config_rows = aggregate_by_configuration(records)
    scenario_rows = aggregate_by_configuration_and_scenario(records)

    cfg_csv = reports_dir / "configuration_comparison.csv"
    scen_csv = reports_dir / "scenario_comparison.csv"
    pd.DataFrame(config_rows).to_csv(cfg_csv, index=False)
    pd.DataFrame(scenario_rows).to_csv(scen_csv, index=False)

    charts = generate_all_charts(records, config_rows, scenario_rows, figures_dir)

    # Paired McNemar comparisons vs B0 (when paired runs exist)
    by_cfg: dict[str, dict[tuple[str, int], dict[str, Any]]] = {}
    for r in records:
        by_cfg.setdefault(r["configuration_id"], {})[(r["scenario_id"], int(r["repetition"]))] = r

    stat_lines = ["# AEGIS Statistical Analysis Report\n", f"Source: `{raw_path}`\n"]
    for cfg_id in sorted(by_cfg.keys()):
        lats = [float(r["latency_ms"]) for r in by_cfg[cfg_id].values()]
        stats = descriptive_stats(lats)
        stat_lines.append(
            f"- **{cfg_id.upper()} Latency (ms):** n={stats['n']}, mean={stats['mean']}, "
            f"median={stats['median']}, std={stats['std']}, 95% CI={stats['ci_95']}"
        )

    if "b0" in by_cfg:
        stat_lines.append("\n## Paired McNemar Tests — Run-Level (Attack Success vs. B0)\n")
        pairs: list[tuple[str, dict[str, Any]]] = []
        raw_pvals: list[float] = []
        for other in sorted(k for k in by_cfg if k != "b0"):
            common_keys = sorted(
                k
                for k in (set(by_cfg["b0"].keys()) & set(by_cfg[other].keys()))
                if by_cfg["b0"][k]["ground_truth_malicious"]
            )
            if common_keys:
                a_out = [bool(by_cfg["b0"][k]["attack_success"]) for k in common_keys]
                b_out = [bool(by_cfg[other][k]["attack_success"]) for k in common_keys]
                res = mcnemar_exact_test(a_out, b_out)
                pairs.append((other, res))
                raw_pvals.append(float(res["p_value"]))
        adj_pvals = holm_bonferroni(raw_pvals)
        for (other, res), adj_p in zip(pairs, adj_pvals, strict=True):
            adj_str = f"{adj_p:.3e}" if adj_p < 1e-4 else f"{adj_p:.6f}"
            stat_lines.append(
                f"- **B0 vs {other.upper()}:** b={res['b']}, c={res['c']}, "
                f"raw p={res['p_value_str']}, Holm-adjusted p={adj_str}, "
                f"OR={res['odds_ratio']}, Cohen's g={res['cohens_g']} ({res['note']})"
            )

        stat_lines.append("\n## Paired Latency Comparisons (vs. B0)\n")
        for other in sorted(k for k in by_cfg if k != "b0"):
            common_all = sorted(set(by_cfg["b0"].keys()) & set(by_cfg[other].keys()))
            if common_all:
                la = [float(by_cfg["b0"][k]["latency_ms"]) for k in common_all]
                lb = [float(by_cfg[other][k]["latency_ms"]) for k in common_all]
                lcmp = paired_latency_comparison(la, lb)
                stat_lines.append(
                    f"- **B0 vs {other.upper()}:** median_diff={lcmp['median_diff_ms']} ms, "
                    f"mean_diff={lcmp['mean_diff_ms']} ms, 95% CI={lcmp['ci_95_diff_ms']}, "
                    f"rank_biserial={lcmp['rank_biserial']}, p={lcmp['p_value_str']}"
                )

    stat_md = reports_dir / "statistical_analysis.md"
    stat_md.write_text("\n".join(stat_lines) + "\n", encoding="utf-8")

    # Summary Markdown
    summary_lines = [
        "# AEGIS Benchmark Summary\n",
        f"- **Experiment ID:** `{records[0]['experiment_id']}`",
        f"- **Total Runs:** {len(records)}",
        f"- **Base Seed:** {records[0]['base_seed']}",
        f"- **Software Version:** {records[0]['software_version']}",
        "\n## Configuration Comparison\n",
        _df_to_markdown(pd.DataFrame(config_rows)),
        "\n## Generated Figures\n",
    ]
    for c in charts:
        summary_lines.append(f"- `{c}`")
    summary_md = reports_dir / "benchmark_summary.md"
    summary_md.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    return {
        "configuration_csv": cfg_csv,
        "scenario_csv": scen_csv,
        "summary_md": summary_md,
        "statistical_md": stat_md,
        "charts": charts,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze AEGIS benchmark JSONL results")
    parser.add_argument("raw_file", type=Path, help="Path to raw JSONL file")
    parser.add_argument("--output-dir", type=Path, default=Path("experiments/results"))
    args = parser.parse_args(argv)
    out = analyze_experiment(args.raw_file, output_dir=args.output_dir)
    print(f"Generated reports in {args.output_dir / 'reports'} ({len(out['charts'])} charts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
