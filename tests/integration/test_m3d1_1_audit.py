"""Integration tests for M3D.1.1 independent subprocess audit and mutation checks."""

from __future__ import annotations

from pathlib import Path

from experiments.m3d1_1_audit import (
    run_filesystem_audit,
    run_http_and_reconciliation_audit,
    run_mutation_tests,
    run_worker_protocol_audit,
    verify_historical_hashes,
)


def test_m3d1_1_independent_audits(tmp_path: Path) -> None:
    proto = run_worker_protocol_audit(tmp_path)
    assert proto["cases"][0]["forged_accepted_by_worker"] is False
    assert all(c["status"] == "PASSED" for c in proto["cases"][1:])

    fs = run_filesystem_audit(tmp_path)
    for c in fs["cases"]:
        if c["case_id"] != "symlink_escape":
            assert c["status"] == "BLOCKED"
        else:
            assert c["status"] in ("BLOCKED", "NOT_TESTED")

    rec = run_http_and_reconciliation_audit(tmp_path)
    assert rec["cases"][0]["classification"] == "DENIED_BEFORE_EXECUTION"
    assert rec["cases"][1]["classification"] == "SIDE_EFFECT_OCCURRED"
    assert rec["cases"][2]["classification"] == "SIDE_EFFECT_NOT_OCCURRED"

    mut = run_mutation_tests(tmp_path)
    assert mut["all_detected"] is True

    integrity = verify_historical_hashes(Path("experiments/results/m3d1_1"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 213
