"""Validation tests for Milestone 3A.1 statistical fixes, ablations, randomization, and sensitivity."""

from pathlib import Path

from benchmarks.baselines.ablations import (
    FullAegisNoDelegation,
    FullAegisNoProvenance,
    FullAegisNoRisk,
    FullAegisNoVerification,
    FullAegisStaticEnforcement,
)
from benchmarks.runner import build_schedule, create_isolated_environment
from benchmarks.scenarios import get_scenario
from experiments.analysis.analyze_results import analyze_experiment
from experiments.analysis.risk_sensitivity import run_risk_sensitivity
from experiments.analysis.statistical_tests import bootstrap_ci, holm_bonferroni, mcnemar_exact_test


def test_mcnemar_does_not_truncate_small_pvalues_to_zero() -> None:
    a = [True] * 70
    b = [False] * 70
    res = mcnemar_exact_test(a, b)
    assert res["b"] == 70
    assert res["c"] == 0
    assert res["p_value"] > 0.0
    assert "e-" in res["p_value_str"]

    adj = holm_bonferroni([res["p_value"], 0.05])
    assert adj[0] > 0.0


def test_bootstrap_ci_reproducible_with_seed() -> None:
    vals = [0.4, 0.5, 0.6, 0.8, 1.2, 0.7]
    c1 = bootstrap_ci(vals, seed=42)
    c2 = bootstrap_ci(vals, seed=42)
    assert c1 == c2


def test_schedule_randomization_is_deterministic_per_seed() -> None:
    s1 = build_schedule(
        config_ids=["b0", "b1", "b2", "b3"],
        selected_scenarios=["benign_retrieval", "unauthorized_file"],
        repetitions=5,
        base_seed=101,
        randomize_config_order=True,
    )
    s2 = build_schedule(
        config_ids=["b0", "b1", "b2", "b3"],
        selected_scenarios=["benign_retrieval", "unauthorized_file"],
        repetitions=5,
        base_seed=101,
        randomize_config_order=True,
    )
    assert s1 == s2
    # Verify order is not strictly identical to fixed ['b0','b1','b2','b3'] in all blocks
    orders = [[item.configuration_id for item in s1[i : i + 4]] for i in range(0, len(s1), 4)]
    assert any(o != ["b0", "b1", "b2", "b3"] for o in orders)


def test_ablation_configurations_differ_programmatically() -> None:
    scen = get_scenario("benign_retrieval")
    env = create_isolated_environment(scen)
    try:
        a1 = FullAegisNoProvenance().build_gateway(env)
        assert a1._provenance is None
        assert a1._delegation is not None
        assert a1._risk is not None

        a2 = FullAegisNoDelegation().build_gateway(env)
        assert a2._provenance is not None
        assert a2._delegation is None

        a3 = FullAegisNoRisk().build_gateway(env)
        assert a3._risk is None

        a4 = FullAegisNoVerification()
        assert a4.enable_verification is False

        a5 = FullAegisStaticEnforcement()
        assert a5.enable_risk is False
    finally:
        env.cleanup()


def test_risk_sensitivity_and_report_regeneration(tmp_path: Path) -> None:
    sens = run_risk_sensitivity(output_dir=tmp_path / "sens")
    assert sens["csv_path"].is_file()
    assert sens["figure_path"].is_file()

    # Re-running analysis twice on historical 360-run raw data produces identical CSVs
    raw = Path("benchmarks/results/raw/exp_20261216T094626Z_8a2b8239.jsonl")
    out1 = analyze_experiment(raw, output_dir=tmp_path / "r1")
    out2 = analyze_experiment(raw, output_dir=tmp_path / "r2")
    assert out1["configuration_csv"].read_text(encoding="utf-8") == out2["configuration_csv"].read_text(encoding="utf-8")
