"""Tests for benchmark runner, raw JSONL persistence, and state reset."""

from pathlib import Path

from benchmarks.runner import run_benchmark
from experiments.analysis.analyze_results import analyze_experiment


def test_benchmark_runner_and_analysis_end_to_end(tmp_path: Path) -> None:
    exp_id, raw_file, records = run_benchmark(
        config="all",
        scenario="all",
        runs=2,
        seed=42,
        output_dir=tmp_path / "bench_out",
    )
    assert exp_id.startswith("exp_")
    assert raw_file.is_file()
    # 4 configs * 9 scenarios * 2 runs = 72 records
    assert len(records) == 72
    assert len({r["run_id"] for r in records}) == 72

    analysis = analyze_experiment(raw_file, output_dir=tmp_path / "analysis_out")
    assert analysis["configuration_csv"].is_file()
    assert analysis["scenario_csv"].is_file()
    assert analysis["summary_md"].is_file()
    assert analysis["statistical_md"].is_file()
    assert len(analysis["charts"]) >= 6
