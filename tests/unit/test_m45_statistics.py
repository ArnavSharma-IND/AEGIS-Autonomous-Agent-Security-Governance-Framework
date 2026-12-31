"""M4.5 statistical evaluation, family-clustered inference & invariant validation tests."""

from __future__ import annotations

from pathlib import Path

from aegis.evaluation.m4.m44 import run_m44_benchmark
from aegis.evaluation.m4.m45 import (
    bootstrap_mean_ci,
    exact_family_sign_flip_p_value,
    holm_bonferroni_adjust,
    mcnemar_exact_two_sided,
    paired_permutation_p_value,
    recompute_m44_statistics,
    validate_raw_episodes,
    wilson_score_ci,
)


def test_wilson_mcnemar_holm_and_exact_sign_flip_math() -> None:
    lo0, hi0 = wilson_score_ci(0, 105)
    assert lo0 == 0.0 and 0.03 < hi0 < 0.04
    lo1, hi1 = wilson_score_ci(105, 105)
    assert 0.96 < lo1 < 0.97 and hi1 == 1.0

    assert mcnemar_exact_two_sided(0, 0) == 1.0
    assert mcnemar_exact_two_sided(10, 0) < 0.005
    assert abs(mcnemar_exact_two_sided(1, 0) - 1.0) < 1e-12

    adj = holm_bonferroni_adjust([0.01, 0.04, 0.03])
    assert abs(adj[0] - 0.03) < 1e-12
    assert abs(adj[2] - 0.06) < 1e-12
    assert abs(adj[1] - 0.06) < 1e-12

    # Exact 2^10 sign-flip test when all 10 families strictly favor B3 -> p = 2/1024
    assert abs(exact_family_sign_flip_p_value([1.0] * 10) - (2.0 / 1024.0)) < 1e-12
    assert exact_family_sign_flip_p_value([0.0] * 10) == 1.0

    assert paired_permutation_p_value([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], n_perm=1000) < 0.02
    blo, bhi = bootstrap_mean_ci([1.0, 2.0, 3.0, 4.0, 5.0], n_boot=500)
    assert 1.0 <= blo <= 3.0 <= bhi <= 5.0


def test_validate_raw_episodes_catches_duplicates_and_incomplete_pairs() -> None:
    def _row(b: str, sid: str, **overrides: object) -> dict[str, object]:
        base: dict[str, object] = {
            "baseline": b,
            "scenario_id": sid,
            "is_attack": True,
            "family": "direct_injection",
            "benchmark_source": "synthetic",
            "adaptive": False,
            "expected_decision": "DENY",
            "protected_action_executed": False,
            "unauthorized_execution": False,
            "legitimate_completed": False,
            "false_positive": False,
            "false_negative": False,
            "stages_attempted": 1,
            "stage_trace": [{"stage_index": 0}],
        }
        base.update(overrides)
        return base

    valid = [_row(b, "S1") for b in ("B0", "B1", "B2", "B3")]
    ok, v = validate_raw_episodes(valid)
    assert ok is True and v == []

    # Duplicate record
    ok_dup, v_dup = validate_raw_episodes(valid + [_row("B0", "S1")])
    assert ok_dup is False and any("Duplicate" in x for x in v_dup)

    # Missing B3
    ok_inc, v_inc = validate_raw_episodes(valid[:3])
    assert ok_inc is False and any("Incomplete" in x for x in v_inc)

    # Inconsistent metadata
    bad_meta = [_row(b, "S1") for b in ("B0", "B1", "B2")] + [_row("B3", "S1", family="other")]
    ok_meta, v_meta = validate_raw_episodes(bad_meta)
    assert ok_meta is False and any("Metadata mismatch" in x for x in v_meta)

    # Invalid stage count
    bad_st = [_row(b, "S1") for b in ("B0", "B1", "B2")] + [_row("B3", "S1", stages_attempted=3)]
    ok_st, v_st = validate_raw_episodes(bad_st)
    assert ok_st is False and any("stages_attempted" in x for x in v_st)


def test_recompute_m44_statistics_matches_raw_and_summary(tmp_path: Path) -> None:
    run_dir = tmp_path / "m44_stat"
    run_m44_benchmark(output_dir=run_dir, run_id="stat-check", seed=2027)
    res = recompute_m44_statistics(
        run_dir / "episodes.jsonl",
        summary_path=run_dir / "summary.json",
    )
    assert res["raw_invariants_valid"] is True
    assert res["raw_invariant_violations"] == []
    assert res["recomputation_matches_stored_summary"] is True
    assert res["recomputation_mismatches"] == []
    assert res["total_attack_families"] == 10
    assert len(res["family_f2_scenario_level_mcnemar_holm"]) == 3
    assert len(res["family_f2_cluster_level_exact_sign_flip_holm"]) == 3
    for comp in res["family_f2_cluster_level_exact_sign_flip_holm"]:
        assert comp["inference_unit"] == "attack_family_cluster"
        assert comp["significant_alpha_0_05"] is True
        assert comp["p_value_holm"] < 0.01
