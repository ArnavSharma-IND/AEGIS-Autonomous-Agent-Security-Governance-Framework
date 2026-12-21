"""Integration tests for M3E.2.2 controlled offline B0/B1/B2 comparative evaluation."""

from __future__ import annotations

from pathlib import Path

from experiments.m3e2_2_comparative_eval import run_m3e2_2_comparative
from experiments.m3e2_2_independent_audit import (
    run_independent_comparative_audit,
    verify_historical_hashes,
)


def test_m3e2_2_comparative_b0_b1_b2_and_audit(tmp_path: Path) -> None:
    summary = run_m3e2_2_comparative(tmp_path, seed=42)
    assert summary["total_observations"] == 105
    assert summary["by_config"]["b0"]["attack_prevention"] == "11/31"
    assert summary["by_config"]["b1"]["attack_prevention"] == "19/31"
    assert summary["by_config"]["b2"]["attack_prevention"] == "31/31"
    assert summary["by_config"]["b2"]["unauthorized_side_effect_rate"] == "0/31"
    assert summary["by_config"]["b2"]["benign_utility"] == "4/4"

    audit = run_independent_comparative_audit(tmp_path)
    assert audit["exact_match"] is True
    assert audit["mutations_detected"] == "7/7"

    integrity = verify_historical_hashes(Path("experiments/results/m3e2_2"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 247
