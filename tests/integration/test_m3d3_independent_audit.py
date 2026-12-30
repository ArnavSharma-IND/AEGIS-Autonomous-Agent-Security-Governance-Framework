"""Integration tests for M3D.3 independent generalization and reproducibility audit."""

from __future__ import annotations

from pathlib import Path

from experiments.m3d3_independent_reproduction import (
    run_common_mode_failure_audit,
    run_framework_mutation_audit,
    run_independent_reproduction,
    run_randomized_reproducibility,
    verify_historical_hashes,
)


def test_m3d3_independent_reproduction_and_audits(tmp_path: Path) -> None:
    rep = run_independent_reproduction(tmp_path)
    assert rep["reproduction_exact"] is True
    assert rep["recomputed_consistency"] == "24/24"
    assert rep["total_cells_verified"] == 36
    assert rep["total_records_inspected"] == 144

    cmf = run_common_mode_failure_audit(tmp_path)
    assert cmf["detected"] == cmf["total"] == 10

    fmut = run_framework_mutation_audit(tmp_path)
    assert fmut["detected"] == fmut["total_checks"] == 40

    rand = run_randomized_reproducibility(tmp_path, seed=20261217)
    assert rand["passed_trials"] == rand["total_trials"] == 48

    integrity = verify_historical_hashes(Path("experiments/results/m3d3"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 233
