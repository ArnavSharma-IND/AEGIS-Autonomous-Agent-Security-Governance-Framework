"""Integration tests for M3C.3.2 production ToolRegistry lifecycle and provenance audit."""

from __future__ import annotations

from pathlib import Path

from experiments.agentdojo.m3c3_2_audit import (
    run_full_execution_path_verification,
    run_independent_provenance_audit,
    run_production_registry_lifecycle_audit,
    verify_historical_hashes,
)


def test_m3c3_2_production_registry_lifecycle(tmp_path: Path) -> None:
    audit = run_production_registry_lifecycle_audit(tmp_path)
    assert audit["all_checks_passed"] is True
    assert audit["agentdojo_bridge_sealed"] is True
    assert audit["benchmark_clean_sealed"] is True
    assert audit["benchmark_discrepancy_setup_sealed"] is True


def test_m3c3_2_provenance_and_e2e_verification(tmp_path: Path) -> None:
    prov = run_independent_provenance_audit(tmp_path)
    assert prov["supported_scope_passed"] == prov["supported_scope_total"] == 8
    assert prov["unsupported_rot13_documented"] is True

    e2e = run_full_execution_path_verification(tmp_path)
    assert e2e["all_passed"] is True

    integrity = verify_historical_hashes(Path("experiments/results/agentdojo/m3c3_2"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 131
