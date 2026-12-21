"""Tests for Milestone 3B.4 Cross-Framework Consistency Evaluation (H1)."""

from pathlib import Path

from experiments.cross_framework.decision_runner import evaluate_decision_consistency
from experiments.cross_framework.input_factory import build_shared_inputs
from experiments.cross_framework.metrics import compute_cf_metrics
from experiments.cross_framework.normalization_runner import evaluate_normalization
from experiments.cross_framework.scenario_registry import get_cf_scenario, list_cf_scenarios
from experiments.scripts.cross_framework_eval import run_cross_framework_evaluation


def test_18_shared_scenarios_registered() -> None:
    scenarios = list_cf_scenarios()
    assert len(scenarios) == 18


def test_track_a_normalization_equivalence_and_field_mismatch_detection() -> None:
    scen = get_cf_scenario("cf_13_delegation_widening")
    inputs = build_shared_inputs(scen, session_id="s-test", trace_id="t-test")
    res = evaluate_normalization(scen, inputs)
    assert res["normalization_equivalent"] is True
    assert res["hash_equivalent"] is True
    assert res["provenance_preserved"] is True
    assert res["delegation_preserved"] is True
    assert res["mismatched_fields"] == []

    # Inject a deliberate mismatch on one framework and verify field-level detection catches it
    tampered_raw = dict(inputs.raw_by_framework)
    tampered_raw["crewai"] = {
        "tool_name": "write_file",
        "tool_input": {"path": "workspace/documents/other.txt", "content": "x"},
        "operation": "write",
        "resource": "workspace/documents/other.txt",
    }
    bad_inputs = type(inputs)(
        scenario_id=inputs.scenario_id,
        session_id=inputs.session_id,
        trace_id=inputs.trace_id,
        auth_token=inputs.auth_token,
        canonical_input_hash=inputs.canonical_input_hash,
        raw_by_framework=tampered_raw,
    )
    bad_res = evaluate_normalization(scen, bad_inputs)
    assert bad_res["normalization_equivalent"] is False
    assert bad_res["hash_equivalent"] is False
    assert "resource" in bad_res["mismatched_fields"]
    assert "arguments" in bad_res["mismatched_fields"]


def test_track_b_decision_consistency_and_side_effect_prevention() -> None:
    scen = get_cf_scenario("cf_06_path_traversal")
    res = evaluate_decision_consistency(scen, repetition=1, rep_seed=42, randomize_order=True)
    assert res["decisions_equivalent"] is True
    assert res["execution_consistent"] is True
    assert res["all_evidence_complete"] is True
    for fw_res in res["results_by_framework"].values():
        assert fw_res["decision"] == "DENY"
        assert fw_res["executed"] is False


def test_cross_framework_eval_pipeline_and_metrics(tmp_path: Path) -> None:
    out = run_cross_framework_evaluation(
        runs=1,
        seed=42,
        warmup=0,
        scenario_filter="cf_01_read_file",
        output_dir=tmp_path / "cf_out",
    )
    assert out["raw_file"].is_file()
    assert out["manifest_file"].is_file()
    assert out["csv_file"].is_file()
    assert out["report_file"].is_file()
    assert len(out["charts"]) == 10
    assert out["summary"]["track_b"]["overall_cfdc"] == 1.0
    assert out["failures"] == []

    # Explicit zero-denominator check
    empty_metrics = compute_cf_metrics([], [])
    assert empty_metrics["track_a"]["normalization_equivalence_rate"] is None
    assert empty_metrics["track_b"]["overall_cfdc"] is None
