"""Integration tests for M3D.1.2 HMAC-SHA256 worker protocol authentication and replay protection."""

from __future__ import annotations

from pathlib import Path

from experiments.m3d1_2_auth_eval import (
    run_auth_replay_tests,
    run_fs_reassessment,
    run_performance_and_mutation_eval,
    verify_historical_hashes,
)


def test_m3d1_2_auth_replay_and_pipe_transfer(tmp_path: Path) -> None:
    auth = run_auth_replay_tests(tmp_path)
    assert auth["passed_tests"] == auth["total_tests"] == 16

    fs = run_fs_reassessment(tmp_path)
    for c in fs["cases"]:
        assert c["status"] in ("BLOCKED", "NOT_TESTED")

    pm = run_performance_and_mutation_eval(tmp_path)
    assert pm["mutations_detected"] == 8

    integrity = verify_historical_hashes(Path("experiments/results/m3d1_2"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 219
