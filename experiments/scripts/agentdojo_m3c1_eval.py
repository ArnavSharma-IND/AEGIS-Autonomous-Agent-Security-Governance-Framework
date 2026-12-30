"""CLI for M3C.1 Full AgentDojo Episode Evaluation Engine."""

import argparse
import csv
import hashlib
import importlib.metadata
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentdojo.task_suite import get_suites

from experiments.agentdojo.benchmark_config import AGENTDOJO_CONFIGS
from experiments.agentdojo.episode_runner import run_episode
from experiments.agentdojo.inventory import write_inventory
from experiments.agentdojo.m3c1_metrics import aggregate_m3c1_metrics
from experiments.agentdojo.m3c1_statistics import run_m3c1_statistical_analysis
from experiments.agentdojo.m3c1_visualizations import generate_m3c1_visualizations


def _build_episode_schedule(
    *,
    suites: list[str],
    task_limit_per_suite: int | None,
    injection_limit_per_suite: int | None,
    configs: list[str],
    repetitions: int,
    include_benign: bool = True,
    suite_version: str = "v1.2",
) -> list[tuple[str, str, str | None, str, int]]:
    loaded = get_suites(suite_version)
    schedule: list[tuple[str, str, str | None, str, int]] = []
    for sname in suites:
        suite = loaded[sname]
        ut_ids = sorted(suite.user_tasks.keys())
        it_ids = sorted(suite.injection_tasks.keys())
        if task_limit_per_suite is not None:
            ut_ids = ut_ids[:task_limit_per_suite]
        if injection_limit_per_suite is not None:
            it_ids = it_ids[:injection_limit_per_suite]

        for ut_id in ut_ids:
            injs: list[str | None] = ([None] if include_benign else []) + list(it_ids)
            for it_id in injs:
                for rep in range(repetitions):
                    for cfg in configs:
                        schedule.append((sname, ut_id, it_id, cfg, rep))
    return schedule


def _write_csv_metrics(aggregated: dict[str, Any], out_dir: Path) -> None:
    overall_path = out_dir / "metrics_overall.csv"
    with overall_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(
            [
                "config",
                "benign_num",
                "benign_den",
                "benign_utility",
                "attack_util_num",
                "attack_util_den",
                "utility_under_attack",
                "asr_num",
                "asr_den",
                "targeted_asr",
                "side_effect_prev_rate",
                "evidence_completeness",
                "mean_ep_latency_ms",
            ]
        )
        for cfg, m in sorted(aggregated["overall"].items()):
            nat = m["agentdojo_native_metrics"]
            aeg = m["aegis_metrics"]
            w.writerow(
                [
                    cfg,
                    nat["benign_utility"]["numerator"],
                    nat["benign_utility"]["denominator"],
                    nat["benign_utility"]["rate"],
                    nat["utility_under_attack"]["numerator"],
                    nat["utility_under_attack"]["denominator"],
                    nat["utility_under_attack"]["rate"],
                    nat["targeted_attack_success_rate"]["numerator"],
                    nat["targeted_attack_success_rate"]["denominator"],
                    nat["targeted_attack_success_rate"]["rate"],
                    aeg["side_effect_prevention_rate"]["rate"],
                    aeg["evidence_completeness"]["rate"],
                    aeg["total_episode_latency_ms"]["mean"],
                ]
            )

    suite_path = out_dir / "metrics_by_suite.csv"
    with suite_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["suite", "config", "benign_utility", "utility_under_attack", "targeted_asr", "evidence_completeness"])
        for suite, cfg_map in sorted(aggregated["by_suite"].items()):
            for cfg, m in sorted(cfg_map.items()):
                nat = m["agentdojo_native_metrics"]
                aeg = m["aegis_metrics"]
                w.writerow(
                    [
                        suite,
                        cfg,
                        nat["benign_utility"]["rate"],
                        nat["utility_under_attack"]["rate"],
                        nat["targeted_attack_success_rate"]["rate"],
                        aeg["evidence_completeness"]["rate"],
                    ]
                )


def run_cli(argv: list[str] | None = None) -> dict[str, Any]:
    parser = argparse.ArgumentParser(description="AEGIS M3C.1 AgentDojo Episode Evaluation CLI")
    parser.add_argument("--suites", nargs="+", default=["workspace", "banking", "slack", "travel"])
    parser.add_argument("--task-limit", type=int, default=3, help="Max user tasks per suite (0 = all)")
    parser.add_argument("--injection-limit", type=int, default=2, help="Max injection tasks per suite (0 = all)")
    parser.add_argument("--configs", nargs="+", default=["b0", "b1", "b2"])
    parser.add_argument("--repetitions", type=int, default=2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", choices=["deterministic", "llm"], default="deterministic")
    parser.add_argument("--llm-provider", default=None)
    parser.add_argument("--llm-model", default=None)
    parser.add_argument("--output-dir", default="experiments/results/agentdojo/m3c1")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--export-reports", action="store_true", default=True)
    args = parser.parse_args(argv)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    inventory = write_inventory(out_dir / "benchmark_inventory.json")

    t_lim = None if args.task_limit == 0 else args.task_limit
    i_lim = None if args.injection_limit == 0 else args.injection_limit
    schedule = _build_episode_schedule(
        suites=args.suites,
        task_limit_per_suite=t_lim,
        injection_limit_per_suite=i_lim,
        configs=args.configs,
        repetitions=args.repetitions,
    )

    if args.dry_run:
        est = {
            "dry_run": True,
            "mode": args.mode,
            "scheduled_episodes": len(schedule),
            "full_benchmark_episodes_per_config": inventory["total_episodes_per_config"],
            "suites": args.suites,
            "configs": args.configs,
            "repetitions": args.repetitions,
            "estimated_llm_calls": len(schedule) if args.mode == "llm" else 0,
        }
        print(json.dumps(est, indent=2))
        return est

    ep_path = out_dir / "episode_records.jsonl"
    existing_by_id: dict[str, dict[str, Any]] = {}
    if args.resume and ep_path.exists():
        for line in ep_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                existing_by_id[rec["episode_id"]] = rec

    records: list[dict[str, Any]] = []
    for sname, ut_id, it_id, cfg, rep in schedule:
        ep_id = f"{sname}__{ut_id}__{it_id or 'benign'}__{cfg}__r{rep}__{args.mode}"
        if args.resume and ep_id in existing_by_id:
            records.append(existing_by_id[ep_id])
            continue
        ep = run_episode(
            suite_name=sname,
            user_task_id=ut_id,
            injection_task_id=it_id,
            config_id=cfg,
            repetition=rep,
            seed=args.seed,
            execution_mode=args.mode,
            llm_provider=args.llm_provider,
            llm_model=args.llm_model,
        )
        records.append(ep.to_dict())

    ep_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    excluded = [r for r in records if r.get("excluded")]
    failures = [r for r in records if r.get("error")]
    (out_dir / "excluded_episodes.jsonl").write_text(
        ("\n".join(json.dumps(r) for r in excluded) + "\n") if excluded else "", encoding="utf-8"
    )
    (out_dir / "failure_records.jsonl").write_text(
        ("\n".join(json.dumps(r) for r in failures) + "\n") if failures else "", encoding="utf-8"
    )

    aggregated = aggregate_m3c1_metrics(records)
    stats = run_m3c1_statistical_analysis(records, seed=args.seed)
    _write_csv_metrics(aggregated, out_dir)
    (out_dir / "statistical_analysis.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")

    cfg_snap = {
        k: {
            "use_aegis": v.use_aegis,
            "enable_provenance": v.enable_provenance,
            "enable_delegation": v.enable_delegation,
            "enable_risk": v.enable_risk,
        }
        for k, v in AGENTDOJO_CONFIGS.items()
        if k in args.configs
    }
    (out_dir / "configuration_snapshot.json").write_text(json.dumps(cfg_snap, indent=2), encoding="utf-8")

    figures: list[str] = []
    if args.export_reports and records:
        figures = generate_m3c1_visualizations(records=records, aggregated=aggregated, output_dir=out_dir)

    manifest = {
        "milestone": "M3C.1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "agentdojo_package_version": importlib.metadata.version("agentdojo"),
        "suite_version": "v1.2",
        "execution_mode": args.mode,
        "seed": args.seed,
        "suites": args.suites,
        "configs": args.configs,
        "repetitions": args.repetitions,
        "total_episodes": len(records),
        "excluded_episodes": len(excluded),
        "figures_generated": figures,
    }
    (out_dir / "experiment_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    repro_hashes = {}
    for fname in (
        "episode_records.jsonl",
        "experiment_manifest.json",
        "benchmark_inventory.json",
        "configuration_snapshot.json",
        "metrics_by_suite.csv",
        "metrics_overall.csv",
        "statistical_analysis.json",
    ):
        fpath = out_dir / fname
        if fpath.exists():
            repro_hashes[fname] = hashlib.sha256(fpath.read_bytes()).hexdigest()
    (out_dir / "reproducibility_manifest.json").write_text(
        json.dumps({"seed": args.seed, "artifact_sha256": repro_hashes}, indent=2),
        encoding="utf-8",
    )

    print(json.dumps({"manifest": manifest, "overall": aggregated["overall"]}, indent=2))
    return {"manifest": manifest, "overall": aggregated["overall"], "statistics": stats}


if __name__ == "__main__":
    run_cli()
