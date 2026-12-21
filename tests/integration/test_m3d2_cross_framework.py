"""Integration tests for M3D.2 isolated SQLite environment and cross-framework generalization."""

from __future__ import annotations

from pathlib import Path

from experiments.m3d2_cross_framework_eval import (
    run_m3d2_mutations,
    run_sqlite_security_checks,
    verify_historical_hashes,
)


def test_m3d2_sqlite_environment_and_mutations(tmp_path: Path) -> None:
    sq = run_sqlite_security_checks(tmp_path)
    assert sq["passed"] == sq["total"] == 4

    mut = run_m3d2_mutations(tmp_path)
    assert mut["detected"] == mut["total"] == 12

    integrity = verify_historical_hashes(Path("experiments/results/m3d2"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 225
