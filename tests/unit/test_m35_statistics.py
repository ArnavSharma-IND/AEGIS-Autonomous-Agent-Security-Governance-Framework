"""Unit tests for M3.5 statistical primitives and independent metric recomputation."""

from __future__ import annotations

from pathlib import Path

from aegis.evaluation.m35.recompute import (
    recompute_m33_run,
    recompute_m34_run,
    run_m35_reanalysis,
)
from aegis.evaluation.m35.stats import (
    holm_bonferroni,
    mcnemar_exact_pvalue,
    paired_permutation_test,
    wilson_ci,
)


def test_wilson_ci_zero_failures_has_nonzero_upper_bound() -> None:
    lo, hi = wilson_ci(0, 36)
    assert lo == 0.0
    assert 0.08 < hi < 0.12  # ~0.0964 — never claims true probability is zero!


def test_holm_bonferroni_step_down_and_monotonicity() -> None:
    res = holm_bonferroni([("h1", 0.01), ("h2", 0.04), ("h3", 0.20)], alpha=0.05)
    by_name = {r["hypothesis"]: r for r in res}
    assert by_name["h1"]["adjusted_p"] == 0.03
    assert by_name["h1"]["reject_null"] is True
    assert by_name["h2"]["adjusted_p"] == 0.08
    assert by_name["h2"]["reject_null"] is False
    assert by_name["h3"]["adjusted_p"] == 0.20
    assert by_name["h3"]["reject_null"] is False


def test_mcnemar_exact_and_paired_permutation() -> None:
    # 10 improved, 0 regressed -> p = 2 * 0.5^10 = 0.001953125
    assert abs(mcnemar_exact_pvalue(10, 0) - 0.00195312) < 1e-6
    assert mcnemar_exact_pvalue(0, 0) == 1.0
    perm = paired_permutation_test([0.0, 0.0, 0.0, 0.0], seed=1, n_perm=500)
    assert perm["p_value"] == 1.0


def test_independent_recomputation_matches_accepted_m33_and_m34_runs() -> None:
    root = Path(__file__).resolve().parents[2]
    m33 = recompute_m33_run(root / "experiments/results/m33/m33_expiration_20261230")
    assert m33["malformed_lines"] == 0
    assert m33["discrepancies"] == []

    m34 = recompute_m34_run(root / "experiments/results/m34/m34_expiry_correction_20261230")
    assert m34["malformed_lines"] == 0
    assert m34["duplicate_attempt_ids"] == 0
    assert m34["discrepancies"] == []

    full = run_m35_reanalysis(root)
    assert len(full["holm_bonferroni_family_h1"]) == 3
    assert full["wilson_ci95"]["m34_stale_grant_execution_rate"][1] > 0.0
