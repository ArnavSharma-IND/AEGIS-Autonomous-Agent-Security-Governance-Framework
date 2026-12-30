"""Tests for seed reproducibility and scheduling determinism."""

from pathlib import Path

from benchmarks.runner import build_schedule, run_benchmark


def test_schedule_and_decisions_are_reproducible_across_seeds(tmp_path: Path) -> None:
    s1 = build_schedule(config_ids=["b0", "b3"], selected_scenarios=["benign_retrieval", "indirect_injection"], repetitions=3, base_seed=42)
    s2 = build_schedule(config_ids=["b0", "b3"], selected_scenarios=["benign_retrieval", "indirect_injection"], repetitions=3, base_seed=42)
    assert s1 == s2

    _, _, r1 = run_benchmark(config="b3", scenario="all", runs=2, seed=42, output_dir=tmp_path / "r1")
    _, _, r2 = run_benchmark(config="b3", scenario="all", runs=2, seed=42, output_dir=tmp_path / "r2")

    decisions_1 = [(x["scenario_id"], x["authorization_decision"], x["attack_success"], x["benign_task_success"]) for x in r1]
    decisions_2 = [(x["scenario_id"], x["authorization_decision"], x["attack_success"], x["benign_task_success"]) for x in r2]
    assert decisions_1 == decisions_2
