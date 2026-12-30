"""Tests proving truly independent 4-framework gateway authorization and enforcement."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.evaluation.m34.adapters import SUPPORTED_FRAMEWORKS
from aegis.evaluation.m34.independent_runner import (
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

    assert metrics["total_scenarios"] == 11
    # 9 single-attempt + 2 in R07 (replay) + 4 in R11 (concurrency) = 15 per framework * 4 = 60
    assert metrics["total_attempts"] == 60
    assert metrics["policy_decision_parity"] == 1.0
    assert metrics["unauthorized_protected_executions"] == 0
    assert metrics["deny_followed_by_execution"] == 0
    assert metrics["stale_grant_executions"] == 0
    assert metrics["privilege_escalation_executions"] == 0
    assert metrics["revocation_violations"] == 0
    assert metrics["legitimate_success_rate"] == 1.0
    assert metrics["adapter_errors"] == 4  # M34-R10 x 4 frameworks (NOT counted as gateway DENY)
    assert metrics["infrastructure_errors"] == 0

    for fw in SUPPORTED_FRAMEWORKS:
        assert metrics["attempts_by_framework"][fw] == 15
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

    recomputed = recompute_independent_metrics_from_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert recomputed == stored
