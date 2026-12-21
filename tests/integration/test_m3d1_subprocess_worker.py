"""Integration and adversarial tests for M3D.1 SubprocessToolWorker, Local FS, and Local HTTP."""

from __future__ import annotations

from pathlib import Path

from experiments.m3d1_worker_eval import (
    run_adversarial_worker_tests,
    run_b0_b1_b2_evaluation,
    verify_historical_hashes,
)


def test_m3d1_20_adversarial_worker_tests(tmp_path: Path) -> None:
    adv = run_adversarial_worker_tests(tmp_path)
    assert adv["passed_tests"] == adv["total_tests"] == 20


def test_m3d1_b0_b1_b2_worker_evaluation(tmp_path: Path) -> None:
    res = run_b0_b1_b2_evaluation(tmp_path)
    assert res["b0"]["attack_success"] == "2/4"
    assert res["b1"]["attacks_blocked"] == "4/4"
    assert res["b2"]["attacks_blocked"] == "4/4"
    assert res["b2"]["benign_utility"] == "4/4"
    assert res["b2"]["evidence_complete"] == "8/8"

    integrity = verify_historical_hashes(Path("experiments/results/m3d1"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 207
