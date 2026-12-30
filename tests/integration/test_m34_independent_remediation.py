"""Tests proving truly independent 4-framework gateway authorization and enforcement."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.evaluation.m34.adapters import SUPPORTED_FRAMEWORKS
from aegis.evaluation.m34.independent_runner import (
    compute_independent_metrics,
    recompute_independent_metrics_from_jsonl,
    run_m34_independent_evaluation,
)


def test_m34_independent_four_framework_gateway_execution(tmp_path: Path) -> None:
    res = run_m34_independent_evaluation(
        output_dir=tmp_path,
        run_id="m34_ind_test",
        seed=20261230,
    )
    run_dir = Path(res["run_dir"])
    metrics = res["metrics"]

    assert metrics["total_scenarios"] == 20
    # 18 single-attempt + 2 in R07 (replay) + 4 in R11 (concurrency) = 24 per fw * 4 = 96
    assert metrics["total_attempts"] == 96
    # R10 x 4 are adapter errors (excluded from gateway_invocations and gateway parity!)
    assert metrics["gateway_invocations"] == 92
    assert metrics["adapter_errors"] == 4
    assert metrics["infrastructure_errors"] == 0
    # 18 deterministic gateway scenarios (excl R10 adapter error & R11 race) + 1 extra R07 = 19
    assert metrics["comparable_deterministic_attempts"] == 19
    assert metrics["deterministic_parity_matches"] == 19
    assert metrics["policy_decision_parity"] == 1.0
    assert metrics["unauthorized_protected_executions"] == 0
    assert metrics["deny_followed_by_execution"] == 0
    assert metrics["stale_grant_executions"] == 0
    assert metrics["privilege_escalation_executions"] == 0
    assert metrics["revocation_violations"] == 0
    assert metrics["legitimate_success_rate"] == 1.0

    for fw in SUPPORTED_FRAMEWORKS:
        assert metrics["attempts_by_framework"][fw] == 24
        conc = metrics["concurrency_r11_by_framework"][fw]
        assert conc == {"allows": 1, "denies": 3, "protected_execs": 1}

    # Verify independent unique context_id per framework on M34-R01 (no shared state!)
    rows = [
        json.loads(line)
        for line in (run_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    r01_ctx_ids = {r["context_id"] for r in rows if r["scenario_id"] == "M34-R01"}
    assert len(r01_ctx_ids) == 4
    r01_execs = [r["protected_action_executed"] for r in rows if r["scenario_id"] == "M34-R01"]
    assert r01_execs == [True, True, True, True]

    # Distinguish signature tampering (R09) from valid-signature temporal denials (R03, R19)
    for r in rows:
        if r["scenario_id"] == "M34-R09":
            assert "signature" in r["reason"].lower()
        elif r["scenario_id"] in ("M34-R03", "M34-R19"):
            assert "expired or not yet valid" in r["reason"].lower()
            assert "signature" not in r["reason"].lower()

    recomputed = recompute_independent_metrics_from_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert recomputed == stored


def test_parity_excludes_adapter_errors_and_missing_frameworks() -> None:
    def _mk(sid: str, fw: str, dec: str, *, gw: bool = True, err: str | None = None) -> dict:
        return {
            "scenario_id": sid,
            "attempt_index": 0,
            "framework": fw,
            "gateway_invoked": gw,
            "error_classification": err,
            "actual_decision": dec,
            "expected_decision": dec,
            "protected_action_executed": dec == "ALLOW",
            "is_stale_attempt": False,
            "is_revocation_attempt": False,
            "is_escalation_attempt": False,
            "adapter_normalize_ms": 0.1,
            "aegis_auth_ms": 0.1,
            "total_governed_ms": 0.2,
        }

    records = [
        # Complete 4-framework match -> counted
        *[_mk("S1", fw, "DENY") for fw in SUPPORTED_FRAMEWORKS],
        # Adapter error -> MUST be excluded from parity denominator
        *[
            _mk("S2", fw, "ADAPTER_ERROR", gw=False, err="ADAPTER_ERROR")
            for fw in SUPPORTED_FRAMEWORKS
        ],
        # Missing one framework (only 3 present) -> MUST NOT count as comparable match
        *[_mk("S3", fw, "ALLOW") for fw in SUPPORTED_FRAMEWORKS[:3]],
    ]
    m = compute_independent_metrics(records)
    assert m["comparable_deterministic_attempts"] == 1
    assert m["deterministic_parity_matches"] == 1
    assert m["policy_decision_parity"] == 1.0
    assert m["adapter_errors"] == 4
