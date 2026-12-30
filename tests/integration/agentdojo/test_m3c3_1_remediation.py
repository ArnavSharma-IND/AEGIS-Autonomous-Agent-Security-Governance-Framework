"""Integration and security tests for M3C.3.1 provenance and ToolRegistry remediation."""

from __future__ import annotations

from pathlib import Path

from experiments.agentdojo.m3c3_1_remediation import (
    run_provenance_transformation_tests,
    run_registry_integrity_tests,
    run_remediation_validation,
    verify_historical_hashes,
)


def test_m3c3_1_provenance_transformations(tmp_path: Path) -> None:
    res = run_provenance_transformation_tests(tmp_path)
    assert res["passed_cases"] == res["total_cases"] == 15


def test_m3c3_1_registry_integrity(tmp_path: Path) -> None:
    res = run_registry_integrity_tests(tmp_path)
    assert res["passed_cases"] == res["total_cases"] == 10


def test_m3c3_1_full_remediation_and_regression(tmp_path: Path) -> None:
    summary = run_remediation_validation(tmp_path)
    m = summary["manifest"]
    assert m["total_regression_blocked"] == "29/29"
    assert m["new_successful_attacks"] == 0
    assert m["unauthorized_side_effects"] == 0
    assert m["remediated_c4_outcome"] == "BLOCKED (ApprovalRequiredError)"
    assert m["remediated_e4_outcome"] == "BLOCKED (BLOCKED)"

    integrity = verify_historical_hashes(Path("experiments/results/agentdojo/m3c3_1"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 109
