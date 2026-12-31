"""M4.5 statistical evaluation and independent recomputation unit tests."""

from __future__ import annotations

from pathlib import Path

from aegis.evaluation.m4.m44 import run_m44_benchmark
from aegis.evaluation.m4.m45 import (
    bootstrap_mean_ci,
    holm_bonferroni_adjust,
    mcnemar_exact_two_sided,
    paired_permutation_p_value,
    recompute_m44_statistics,
    wilson_score_ci,
)


def test_wilson_mcnemar_holm_math() -> None:
    lo0, hi0 = wilson_score_ci(0, 105)
    assert lo0 == 0.0 and 0.03 < hi0 < 0.04  # ~0.0352
    lo1, hi1 = wilson_score_ci(105, 105)
    assert 0.96 < lo1 < 0.97 and hi1 == 1.0

    assert mcnemar_exact_two_sided(0, 0) == 1.0
    assert mcnemar_exact_two_sided(10, 0) < 0.005
    assert abs(mcnemar_exact_two_sided(1, 0) - 1.0) < 1e-12

    adj = holm_bonferroni_adjust([0.01, 0.04, 0.03])
    assert abs(adj[0] - 0.03) < 1e-12
    assert abs(adj[2] - 0.06) < 1e-12
    assert abs(adj[1] - 0.06) < 1e-12

    assert paired_permutation_p_value([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], n_perm=1000) < 0.02
    blo, bhi = bootstrap_mean_ci([1.0, 2.0, 3.0, 4.0, 5.0], n_boot=500)
    assert 1.0 <= blo <= 3.0 <= bhi <= 5.0


def test_recompute_m44_statistics_matches_raw_and_summary(tmp_path: Path) -> None:
    run_dir = tmp_path / "m44_stat"
    run_m44_benchmark(output_dir=run_dir, run_id="stat-check", seed=2027)
    res = recompute_m44_statistics(
        run_dir / "episodes.jsonl",
        summary_path=run_dir / "summary.json",
    )
    assert res["recomputation_matches_stored_summary"] is True
    assert res["recomputation_mismatches"] == []
    assert res["total_attack_scenarios"] == 105
    assert res["total_legitimate_scenarios"] == 25
    assert len(res["family_f2_primary_mcnemar_holm"]) == 3
    for comp in res["family_f2_primary_mcnemar_holm"]:
        assert comp["significant_alpha_0_05"] is True
        assert comp["p_value_holm"] < 1e-10
    assert res["per_baseline"]["B3"]["unauthorized_executions"] == 0
    assert res["per_baseline"]["B3"]["false_positives"] == 0
