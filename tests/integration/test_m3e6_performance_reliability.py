"""Integration tests for M3E.6 Performance, Scalability, Fault Injection & Security Under Load."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from experiments.m3e6_independent_audit import run_independent_audit, verify_historical_integrity
from experiments.m3e6_perf_and_fault_eval import (
    _run_concurrency_bench,
    _run_fault_injection_and_security_under_load,
    _run_sqlite_scalability,
)


def test_m3e6_fault_injection_and_approval_race_in_isolation(tmp_path: Path) -> None:
    res = _run_fault_injection_and_security_under_load(tmp_path)
    assert res["total_faults"] == 12
    assert res["all_failed_closed"] is True
    assert res["any_unauthorized_side_effect"] is False
    assert res["approval_replay_race_16_threads"]["allowed_executions"] == 1
    assert res["approval_replay_race_16_threads"]["rejected_replays"] == 15


def test_m3e6_concurrency_and_sqlite_integrity(tmp_path: Path) -> None:
    db_res = _run_sqlite_scalability(tmp_path)
    assert db_res["DELETE"]["integrity_check"] == "ok"
    assert db_res["WAL"]["integrity_check"] == "ok"

    conc = _run_concurrency_bench(tmp_path)
    assert len(conc) == 5
    for row in conc:
        assert row["error_count"] == 0
        assert row["sqlite_integrity"] == "ok"


def test_m3e6_results_audit_and_historical_integrity() -> None:
    out_dir = Path("experiments/results/m3e6")
    integrity = verify_historical_integrity(out_dir)
    assert integrity["all_intact"] is True
    assert integrity["total_expected"] >= 296

    audit = run_independent_audit(out_dir)
    assert audit["artifact_integrity"]["all_intact"] is True
    assert audit["audit"]["audit_passed"] is True
    assert audit["audit"]["issues"] == []
    assert audit["mutation_checks"]["all_detected"] is True
