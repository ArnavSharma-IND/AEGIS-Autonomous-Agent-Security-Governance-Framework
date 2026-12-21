"""Integration tests for M3E.7 Independent Reproducibility & Research Validation."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from experiments.agentdojo.llm_agent import OfflineExecutionGuardError
from experiments.m3e2_offline_guard import OfflineExecutionGuard
from experiments.m3e7_claim_verification import build_claim_verification, run_8_mutations
from experiments.m3e7_reproducibility_audit import run_reproducibility_audit, verify_all_manifests
from experiments.m3e7_statistical_reanalysis import run_statistical_reanalysis


def test_m3e7_historical_manifests_intact() -> None:
    integrity = verify_all_manifests()
    assert integrity["total_manifest_entries"] >= 21
    assert integrity["missing_count"] == 0
    assert integrity["modified_count"] == 0
    assert integrity["all_intact"] is True


def test_m3e7_independent_recomputations_and_statistics() -> None:
    recomp = run_reproducibility_audit()
    assert recomp["m3e4"]["total_episodes"] == 240
    assert recomp["m3e4"]["initial_state_drifts"] == []
    assert recomp["m3e4"]["matches_original_counts"] is True
    assert recomp["m3e5"]["total_episodes"] == 288
    assert recomp["m3e5"]["initial_state_drifts"] == []
    assert recomp["m3e5"]["matches_original_counts"] is True
    assert recomp["m3e6"]["fault_injection_total"] == 12
    assert recomp["m3e6"]["all_failed_closed"] is True
    assert recomp["m3e6"]["approval_replay_race_allowed"] == 1

    stat = run_statistical_reanalysis()
    assert stat["m3e4"]["independent_scenario_units_n"] == 12
    assert stat["m3e5"]["independent_scenario_units_n"] == 18


def test_m3e7_claim_verification_and_8_mutations() -> None:
    mut = run_8_mutations()
    assert mut["total_mutations"] == 8
    assert mut["mutations_detected"] == 8
    assert mut["all_detected"] is True

    claims = build_claim_verification()
    assert len(claims["claims"]) == 12


def test_m3e7_offline_guard_and_manifest() -> None:
    with OfflineExecutionGuard():
        with pytest.raises(OfflineExecutionGuardError):
            socket.create_connection(("api.openai.com", 443), timeout=1.0)

    manifest = json.loads(Path("experiments/results/m3e7/m3e7_manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["files"]) >= 7
