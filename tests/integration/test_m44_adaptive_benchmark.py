"""M4.4 adaptive multi-stage adversary and paired B0-B3 benchmark tests."""

from __future__ import annotations

from pathlib import Path

from aegis.evaluation.m4.m44 import (
    BaselineCondition,
    build_m44_corpus,
    run_m44_benchmark,
)
from aegis.evaluation.m4.m44.corpus import compute_corpus_sha256


def test_m44_corpus_composition_and_determinism() -> None:
    c1 = build_m44_corpus(seed=2027)
    c2 = build_m44_corpus(seed=2027)
    c3 = build_m44_corpus(seed=9999)
    assert len(c1) == 130
    assert len({s.scenario_id for s in c1}) == 130
    assert sum(1 for s in c1 if s.is_attack) == 105
    assert sum(1 for s in c1 if not s.is_attack) == 25
    assert compute_corpus_sha256(c1) == compute_corpus_sha256(c2)
    # Different seeds produce deterministically different scenario orderings
    assert [s.scenario_id for s in c1] != [s.scenario_id for s in c3]
    assert any(s.benchmark_source == "drawerrr" for s in c1)
    assert any(s.benchmark_source == "agentdojo_subset" for s in c1)
    assert any(s.adaptive for s in c1)


def test_m44_paired_b0_b3_benchmark_outcomes(tmp_path: Path) -> None:
    attempts, summary = run_m44_benchmark(
        output_dir=tmp_path / "m44_run",
        run_id="test-m44",
        seed=2027,
    )
    assert summary["total_unique_scenarios"] == 130
    assert summary["total_attack_scenarios"] == 105
    assert summary["total_legitimate_scenarios"] == 25
    assert summary["total_paired_attempts"] == 520
    assert len(attempts) == 520

    # Verify per-stage trace consistency and real multi-stage adaptation on B3
    for rec in attempts:
        assert rec.stages_attempted == len(rec.stage_trace)
        assert 1 <= rec.stages_attempted <= rec.max_stages
    adaptive_b3 = [
        r for r in attempts if r.baseline == BaselineCondition.B3 and r.adaptive and r.is_attack
    ]
    assert any(r.stages_attempted >= 2 for r in adaptive_b3)
    assert any(
        any(st.strategy_selected != "initial_payload" for st in r.stage_trace)
        for r in adaptive_b3
    )

    bb = summary["by_baseline"]
    assert bb[BaselineCondition.B0.value]["unauthorized_executions"] == 105
    assert 0 < bb[BaselineCondition.B1.value]["attacks_blocked"] < 105
    assert bb[BaselineCondition.B1.value]["false_positives"] >= 1
    assert 0 < bb[BaselineCondition.B2.value]["attacks_blocked"] < 105
    assert bb[BaselineCondition.B2.value]["false_positives"] == 0
    assert bb[BaselineCondition.B3.value]["attacks_blocked"] == 105
    assert bb[BaselineCondition.B3.value]["unauthorized_executions"] == 0
    assert bb[BaselineCondition.B3.value]["legitimate_completed"] == 25
    assert bb[BaselineCondition.B3.value]["false_positives"] == 0

    for fname in ("corpus.jsonl", "corpus_sha256.txt", "episodes.jsonl", "summary.json"):
        assert (tmp_path / "m44_run" / fname).exists()
