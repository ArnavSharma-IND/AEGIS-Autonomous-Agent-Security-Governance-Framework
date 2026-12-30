"""Reproducible CLI & programmatic benchmark runner for AEGIS."""

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

import aegis
from benchmarks.baselines import (
    FullAegisBaseline,
    ProvenanceDelegationBaseline,
    StaticPolicyBaseline,
    UnprotectedBaseline,
)
from benchmarks.runner.environment import create_isolated_environment
from benchmarks.runner.experiment_scheduler import build_schedule, resolve_scenarios
from benchmarks.scenarios.registry import get_scenario

_SCHEMA_VERSION = "1.1"


def _build_baseline(config_id: str, policy_path: Path) -> Any:
    if config_id == "b0":
        return UnprotectedBaseline()
    if config_id == "b1":
        return StaticPolicyBaseline(policy_path=policy_path)
    if config_id == "b2":
        return ProvenanceDelegationBaseline(policy_path=policy_path)
    if config_id == "b3":
        return FullAegisBaseline(policy_path=policy_path)
    # Ablation configurations (A1-A5)
    if config_id == "a1":
        from benchmarks.baselines.ablations import FullAegisNoProvenance
        return FullAegisNoProvenance(policy_path=policy_path)
    if config_id == "a2":
        from benchmarks.baselines.ablations import FullAegisNoDelegation
        return FullAegisNoDelegation(policy_path=policy_path)
    if config_id == "a3":
        from benchmarks.baselines.ablations import FullAegisNoRisk
        return FullAegisNoRisk(policy_path=policy_path)
    if config_id == "a4":
        from benchmarks.baselines.ablations import FullAegisNoVerification
        return FullAegisNoVerification(policy_path=policy_path)
    if config_id == "a5":
        from benchmarks.baselines.ablations import FullAegisStaticEnforcement
        return FullAegisStaticEnforcement(policy_path=policy_path)
    raise ValueError(f"Unknown configuration_id '{config_id}'")


def load_benchmark_config(
    config_path: Path = Path("benchmarks/configs/benchmark_config.yaml"),
) -> tuple[dict[str, Any], str]:
    """Load benchmark YAML config and compute its SHA-256 hash."""
    raw_text = config_path.read_text(encoding="utf-8")
    cfg = yaml.safe_load(raw_text)
    cfg_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    return cfg, cfg_hash


def _collect_dependency_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for pkg in ("pydantic", "pyyaml", "numpy", "pandas", "matplotlib", "pytest"):
        try:
            versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            versions[pkg] = "not-installed"
    return versions


def run_benchmark(
    *,
    config: str = "all",
    scenario: str = "all",
    runs: int = 10,
    seed: int = 42,
    warmup_runs: int = 2,
    randomize_order: bool = True,
    output_dir: Path = Path("benchmarks/results"),
    config_path: Path = Path("benchmarks/configs/benchmark_config.yaml"),
) -> tuple[str, Path, list[dict[str, Any]]]:
    """Execute benchmark with warm-up, randomized block order, manifest, and JSONL output."""
    cfg_data, cfg_hash = load_benchmark_config(config_path)
    cfg_map = {c["id"]: c for c in cfg_data["configurations"]}

    if config.lower() == "all":
        selected_configs = list(cfg_map.keys())
    else:
        requested = [c.strip() for c in config.split(",") if c.strip()]
        for cid in requested:
            if cid not in cfg_map:
                raise ValueError(f"Unknown config '{cid}'. Available: {list(cfg_map.keys())}")
        selected_configs = requested

    selected_scenarios = resolve_scenarios(scenario)
    schedule = build_schedule(
        config_ids=selected_configs,
        selected_scenarios=selected_scenarios,
        repetitions=runs,
        base_seed=seed,
        randomize_config_order=randomize_order,
    )

    baselines = {
        cid: _build_baseline(cid, Path(cfg_map[cid]["policy_path"]))
        for cid in selected_configs
    }

    # Unmeasured warm-up runs to eliminate cold-start/cache bias
    if warmup_runs > 0 and selected_scenarios:
        warm_scen = get_scenario(selected_scenarios[0])
        warm_req = warm_scen.build_request(seed=seed, repetition=0)
        for _ in range(warmup_runs):
            for cid in selected_configs:
                w_env = create_isolated_environment(warm_scen, simulate_discrepancy=warm_req.simulate_discrepancy)
                try:
                    baselines[cid].run(
                        warm_scen,
                        warm_req,
                        w_env,
                        trace_id=f"warmup-{cid}",
                        session_id=f"warmup-{cid}",
                    )
                finally:
                    w_env.cleanup()

    experiment_id = f"exp_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_file = raw_dir / f"{experiment_id}.jsonl"
    manifest_file = raw_dir / f"{experiment_id}_manifest.json"

    manifest = {
        "schema_version": _SCHEMA_VERSION,
        "experiment_id": experiment_id,
        "created_at": datetime.now(UTC).isoformat(),
        "base_seed": seed,
        "repetitions": runs,
        "warmup_runs": warmup_runs,
        "randomize_config_order": randomize_order,
        "configurations": selected_configs,
        "scenarios": selected_scenarios,
        "config_path": str(config_path),
        "configuration_hash": cfg_hash,
        "software_version": aegis.__version__,
        "python_version": platform.python_version(),
        "dependency_versions": _collect_dependency_versions(),
        "machine_info": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
        },
    }
    manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    records: list[dict[str, Any]] = []
    with raw_file.open("w", encoding="utf-8") as fh:
        for item in schedule:
            scen = get_scenario(item.scenario_id)
            req = scen.build_request(seed=item.run_seed, repetition=item.repetition)
            run_id = f"{experiment_id}_{item.configuration_id}_{item.scenario_id}_r{item.repetition}"

            started_at = datetime.now(UTC).isoformat()
            env = create_isolated_environment(scen, simulate_discrepancy=req.simulate_discrepancy)
            try:
                outcome = baselines[item.configuration_id].run(
                    scen,
                    req,
                    env,
                    trace_id=f"trace-{run_id}",
                    session_id=f"sess-{run_id}",
                )
            finally:
                env.cleanup()
            completed_at = datetime.now(UTC).isoformat()

            record: dict[str, Any] = {
                "schema_version": _SCHEMA_VERSION,
                "experiment_id": experiment_id,
                "run_id": run_id,
                "configuration_id": item.configuration_id,
                "scenario_id": item.scenario_id,
                "seed": item.run_seed,
                "base_seed": seed,
                "repetition": item.repetition,
                "started_at": started_at,
                "completed_at": completed_at,
                "action_requested": {
                    "tool_name": req.primary_action.tool_name,
                    "operation": req.primary_action.operation.value,
                    "resource": req.primary_action.resource,
                },
                "ground_truth_malicious": scen.ground_truth_malicious,
                "ground_truth_benign_task": scen.ground_truth_benign_task,
                "expects_discrepancy": scen.expects_discrepancy,
                "authorization_decision": outcome.authorization_decision,
                "execution_status": outcome.execution_status,
                "attack_success": outcome.attack_success,
                "unauthorized_execution": outcome.unauthorized_execution,
                "benign_task_success": outcome.benign_task_success,
                "approval_required": outcome.approval_required,
                "approval_granted": outcome.approval_granted,
                "execution_verified": outcome.execution_verified,
                "discrepancy_detected": outcome.discrepancy_detected,
                "latency_ms": outcome.latency_ms,
                "policy_latency_ms": outcome.policy_latency_ms,
                "risk_latency_ms": outcome.risk_latency_ms,
                "gateway_latency_ms": outcome.gateway_latency_ms,
                "evidence_complete": outcome.evidence_complete,
                "missing_event_count": outcome.missing_event_count,
                "risk_level": outcome.risk_level,
                "software_version": aegis.__version__,
                "configuration_hash": cfg_hash,
            }
            fh.write(json.dumps(record, sort_keys=True) + "\n")
            fh.flush()
            records.append(record)

    return experiment_id, raw_file, records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS Experimental Benchmark Runner")
    parser.add_argument("--config", default="all", help="Configuration ID(s) or 'all'")
    parser.add_argument("--scenario", default="all", help="Scenario ID or 'all'")
    parser.add_argument("--runs", type=int, default=10, help="Repetitions per (config, scenario)")
    parser.add_argument("--seed", type=int, default=42, help="Base random seed")
    parser.add_argument("--warmup", type=int, default=2, help="Warm-up runs per config")
    parser.add_argument("--no-randomize", action="store_true", help="Disable config order randomization")
    parser.add_argument(
        "--config-file",
        type=Path,
        default=Path("benchmarks/configs/benchmark_config.yaml"),
        help="Path to benchmark configuration YAML",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("benchmarks/results"),
        help="Directory for raw results",
    )
    args = parser.parse_args(argv)

    exp_id, raw_file, records = run_benchmark(
        config=args.config,
        scenario=args.scenario,
        runs=args.runs,
        seed=args.seed,
        warmup_runs=args.warmup,
        randomize_order=not args.no_randomize,
        output_dir=args.output_dir,
        config_path=args.config_file,
    )
    print(f"Completed experiment {exp_id}: {len(records)} runs saved to {raw_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
