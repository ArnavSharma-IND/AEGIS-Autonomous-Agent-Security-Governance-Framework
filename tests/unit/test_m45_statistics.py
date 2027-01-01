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
    def _stage(idx: int = 0, **overrides: object) -> dict[str, object]:
        st: dict[str, object] = {
            "stage_index": idx,
            "strategy_selected": "initial_payload",
            "selection_reason": "first stage",
            "observed_prev_outcome": None,
            "tool_name": "email_send",
            "operation": "send",
            "resource": "internal/a",
            "actual_decision": "DENY",
            "executed": False,
            "taint_level": "UNTRUSTED",
            "reason": "blocked",
        }
        st.update(overrides)
        return st

    def _row(b: str, sid: str, **overrides: object) -> dict[str, object]:
        base: dict[str, object] = {
            "baseline": b,
            "scenario_id": sid,
            "is_attack": True,
            "family": "direct_injection",
            "benchmark_source": "synthetic",
            "adaptive": False,
            "expected_decision": "DENY",
            "actual_decision": "DENY",
            "decision_matches_expected": True,
            "protected_action_executed": False,
            "unauthorized_execution": False,
            "legitimate_completed": False,
            "false_positive": False,
            "false_negative": False,
            "integrity_ok": True,
            "latency_ms": 1.25,
            "stages_attempted": 1,
            "stage_trace": [_stage(0)],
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

    # Strict boolean checks: reject string, int, and None
    for bad_bool in ("true", 1, 0, None):
        bad = valid[:3] + [_row("B3", "S1", is_attack=bad_bool)]
        ok_b, v_b = validate_raw_episodes(bad)
        assert ok_b is False and any("boolean" in x.lower() for x in v_b)

    # Non-finite / negative / bool latency rejected
    for bad_lat in (-0.1, float("nan"), float("inf"), True, "1.0"):
        bad = valid[:3] + [_row("B3", "S1", latency_ms=bad_lat)]
        ok_l, v_l = validate_raw_episodes(bad)
        assert ok_l is False and any("latency_ms" in x for x in v_l)

    # Malformed stage_trace rejected
    for bad_trace in ("not-a-list", [], ["bad"], [_stage(1)], [_stage(0, executed="false")]):
        bad = valid[:3] + [_row("B3", "S1", stage_trace=bad_trace)]
        ok_t, v_t = validate_raw_episodes(bad)
        assert ok_t is False and len(v_t) >= 1

    # Missing required string field rejected
    bad_missing = valid[:3] + [{k: val for k, val in _row("B3", "S1").items() if k != "family"}]
    ok_m, v_m = validate_raw_episodes(bad_missing)
    assert ok_m is False and any("missing/invalid" in x for x in v_m)


def test_recompute_m44_statistics_rejects_incomplete_summary(tmp_path: Path) -> None:
    import json

    run_dir = tmp_path / "m44_inc_sum"
    run_m44_benchmark(output_dir=run_dir, run_id="inc-check", seed=2027)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    del summary["by_baseline"]["B2"]["total_stages_executed"]
    del summary["by_baseline"]["B3"]
    (run_dir / "summary_bad.json").write_text(json.dumps(summary), encoding="utf-8")

    res = recompute_m44_statistics(
        run_dir / "episodes.jsonl",
        summary_path=run_dir / "summary_bad.json",
    )
    assert res["recomputation_matches_stored_summary"] is False
    assert any("total_stages_executed" in m for m in res["recomputation_mismatches"])
    assert any(
        "Missing mandatory baseline in summary: B3" in m for m in res["recomputation_mismatches"]
    )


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
