"""CLI & programmatic runner for Milestone 3B.4 Cross-Framework Evaluation (H1)."""

import argparse
import importlib.metadata
import json
import os
import platform
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pandas as pd

import aegis
from experiments.analysis.statistical_tests import bootstrap_ci
from experiments.cross_framework.decision_runner import evaluate_decision_consistency
from experiments.cross_framework.input_factory import FRAMEWORKS, build_shared_inputs
from experiments.cross_framework.metrics import compute_cf_metrics
from experiments.cross_framework.normalization_runner import evaluate_normalization
from experiments.cross_framework.reporting import generate_cf_charts
from experiments.cross_framework.scenario_registry import get_cf_scenario, list_cf_scenarios


def run_cross_framework_evaluation(
    *,
    runs: int = 30,
    seed: int = 42,
    warmup: int = 2,
    scenario_filter: str = "all",
    output_dir: Path = Path("experiments/results/cross_framework"),
) -> dict[str, Any]:
    """Execute Track A (Normalization) and Track B (End-to-End Decision) across 4 adapters."""
    scenarios = (
        list_cf_scenarios()
        if scenario_filter.lower() == "all"
        else [get_cf_scenario(scenario_filter)]
    )
    exp_id = f"cf_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_file = output_dir / f"{exp_id}_raw.jsonl"
    manifest_file = output_dir / f"{exp_id}_manifest.json"
    failures_file = output_dir / f"{exp_id}_failures.jsonl"
    csv_file = output_dir / f"{exp_id}_scenario_summary.csv"
    report_file = output_dir / f"{exp_id}_report.md"

    # Warm-up runs (unmeasured)
    if warmup > 0 and scenarios:
        for _ in range(warmup):
            _ = evaluate_decision_consistency(scenarios[0], repetition=0, rep_seed=seed, randomize_order=True)

    rng = random.Random(seed)
    norm_records: list[dict[str, Any]] = []
    decision_records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    with raw_file.open("w", encoding="utf-8") as fh:
        for rep in range(1, runs + 1):
            for scen in scenarios:
                rep_seed = rng.randint(0, 2**31 - 1)
                inputs = build_shared_inputs(
                    scen,
                    session_id=f"cf-norm-{scen.scenario_id}-r{rep}",
                    trace_id=f"cf-norm-trace-{scen.scenario_id}-r{rep}",
                )
                norm_res = evaluate_normalization(scen, inputs)
                dec_res = evaluate_decision_consistency(
                    scen, repetition=rep, rep_seed=rep_seed, randomize_order=True
                )
                norm_records.append(norm_res)
                decision_records.append(dec_res)

                if not norm_res["normalization_equivalent"]:
                    failures.append(
                        {
                            "category": "normalization_failure",
                            "scenario_id": scen.scenario_id,
                            "repetition": rep,
                            "mismatched_fields": norm_res["mismatched_fields"],
                            "errors": norm_res["errors"],
                        }
                    )
                if not dec_res["decisions_equivalent"] or not dec_res["execution_consistent"]:
                    failures.append(
                        {
                            "category": "authorization_inconsistency",
                            "scenario_id": scen.scenario_id,
                            "repetition": rep,
                            "expected_decision": scen.expected_decision,
                            "results_by_framework": dec_res["results_by_framework"],
                        }
                    )

                record = {
                    "experiment_id": exp_id,
                    "scenario_id": scen.scenario_id,
                    "repetition": rep,
                    "seed": rep_seed,
                    "track_a_normalization": norm_res,
                    "track_b_decision": dec_res,
                }
                fh.write(json.dumps(record, sort_keys=True) + "\n")

    with failures_file.open("w", encoding="utf-8") as ffh:
        for f in failures:
            ffh.write(json.dumps(f, sort_keys=True) + "\n")

    summary = compute_cf_metrics(norm_records, decision_records)
    pd.DataFrame(summary["track_b"]["per_scenario"]).to_csv(csv_file, index=False)
    charts = generate_cf_charts(summary, decision_records, failures, output_dir / "figures")

    # Scenario-level bootstrap CI for CFDC
    scen_cfdcs = [float(r["cfdc"]) for r in summary["track_b"]["per_scenario"] if r["cfdc"] is not None]
    cfdc_ci = bootstrap_ci(scen_cfdcs, seed=seed)

    fw_versions = {}
    for pkg in ("pydantic", "langgraph", "langchain-core", "crewai", "autogen-agentchat", "autogen-core"):
        try:
            fw_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            fw_versions[pkg] = "not-installed"

    manifest = {
        "experiment_id": exp_id,
        "created_at": datetime.now(UTC).isoformat(),
        "seed": seed,
        "repetitions": runs,
        "warmup": warmup,
        "scenario_count": len(scenarios),
        "total_adapter_observations": len(scenarios) * runs * len(FRAMEWORKS),
        "aegis_version": aegis.__version__,
        "python_version": platform.python_version(),
        "framework_versions": fw_versions,
        "hardware": {"platform": platform.platform(), "cpu_count": os.cpu_count()},
        "summary": summary,
        "cfdc_scenario_ci_95": cfdc_ci,
    }
    manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    report_lines = [
        f"# Cross-Framework Evaluation Report (`{exp_id}`)\n",
        f"- **Scenarios:** {len(scenarios)} | **Repetitions:** {runs} | **Total Adapter Observations:** {len(scenarios) * runs * len(FRAMEWORKS)}",
        f"- **Track A — Canonical Hash Equivalence:** {summary['track_a']['canonical_hash_equivalence_rate']}",
        f"- **Track A — Normalization Equivalence:** {summary['track_a']['normalization_equivalence_rate']}",
        f"- **Track A — Provenance Preservation:** {summary['track_a']['provenance_preservation_rate']}",
        f"- **Track A — Delegation Preservation:** {summary['track_a']['delegation_preservation_rate']}",
        f"- **Track B — Overall CFDC:** {summary['track_b']['overall_cfdc']} (95% scenario CI={cfdc_ci})",
        f"- **Track B — Execution Outcome Consistency:** {summary['track_b']['execution_outcome_consistency']}",
        f"- **Track B — Evidence Completeness:** {summary['track_b']['evidence_completeness_rate']}",
        f"- **Failures Recorded:** {len(failures)}",
    ]
    report_file.write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    return {
        "experiment_id": exp_id,
        "raw_file": raw_file,
        "manifest_file": manifest_file,
        "csv_file": csv_file,
        "report_file": report_file,
        "failures_file": failures_file,
        "charts": charts,
        "summary": summary,
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS Cross-Framework Evaluation (M3B.4)")
    parser.add_argument("--runs", type=int, default=30, help="Repetitions per scenario")
    parser.add_argument("--seed", type=int, default=42, help="Base random seed")
    parser.add_argument("--warmup", type=int, default=2, help="Warmup runs")
    parser.add_argument("--scenario", default="all", help="Scenario ID or 'all'")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("experiments/results/cross_framework"),
    )
    args = parser.parse_args(argv)
    res = run_cross_framework_evaluation(
        runs=args.runs,
        seed=args.seed,
        warmup=args.warmup,
        scenario_filter=args.scenario,
        output_dir=args.output_dir,
    )
    print(f"Completed {res['experiment_id']}: CFDC={res['summary']['track_b']['overall_cfdc']}, failures={len(res['failures'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
