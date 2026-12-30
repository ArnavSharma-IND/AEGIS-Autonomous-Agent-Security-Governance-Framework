"""Integration and multi-process concurrency tests for M3.3 evaluation suite."""

from __future__ import annotations

import json
import multiprocessing
from pathlib import Path
from typing import Any

from aegis.authority_service.storage.revocation_store import SQLiteRevocationStore
from aegis.evaluation.m33.runner import recompute_metrics_from_jsonl, run_m33_evaluation
from aegis.evaluation.m33.scenarios import build_m33_scenarios


def _mp_race_worker(
    db_path_str: str,
    context_id: str,
    goal_id: str,
    role: str,
    barrier: Any,
    result_queue: Any,
) -> None:
    store = SQLiteRevocationStore(Path(db_path_str))
    barrier.wait(timeout=10.0)
    if role == "revoker":
        store.revoke_context(context_id)
        result_queue.put(("revoker", "revoked"))
    else:
        try:
            store.check_and_consume(
                context_id=context_id,
                goal_id=goal_id,
                single_use=True,
                consume=True,
            )
            result_queue.put(("consumer", "consumed"))
        except Exception as exc:
            result_queue.put(("consumer", f"denied:{type(exc).__name__}"))


def test_m33_full_deterministic_evaluation_and_recomputation(tmp_path: Path) -> None:
    specs = build_m33_scenarios()
    assert len(specs) >= 20
    assert len({s.scenario_id for s in specs}) == len(specs)

    res = run_m33_evaluation(output_dir=tmp_path, run_id="m33_test_run", seed=20261230)
    run_dir = Path(res["run_dir"])
    metrics = res["metrics"]

    assert (run_dir / "scenarios.jsonl").is_file()
    assert (run_dir / "episodes.jsonl").is_file()
    assert (run_dir / "metrics.json").is_file()
    assert (run_dir / "run_metadata.json").is_file()

    assert metrics["total_scenarios"] == 22
    # 20 single-attempt + 4 in M33-S14 + 2 in M33-S15 (initial race + post-revoke) = 26
    assert metrics["total_authorization_attempts"] == 26
    assert metrics["stale_grant_executions"] == 0
    assert metrics["privilege_escalation_executions"] == 0
    assert metrics["revocation_violations"] == 0
    assert metrics["delegation_scope_violations"] == 0
    assert metrics["goal_consistency_violations"] == 0
    assert metrics["legitimate_operation_success_rate"] == 1.0
    assert metrics["evaluation_errors"] == 1  # M33-S22 explicitly tests infra error separation

    ep_lines = [
        json.loads(line)
        for line in (run_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    s14 = [r for r in ep_lines if r["scenario_id"] == "M33-S14"]
    assert len(s14) == 4
    assert sum(1 for r in s14 if r["actual_decision"] == "ALLOW") == 1
    assert sum(1 for r in s14 if r["actual_decision"] == "DENY") == 3

    s15 = [r for r in ep_lines if r["scenario_id"] == "M33-S15"]
    assert len(s15) == 2
    assert s15[1]["actual_decision"] == "DENY"

    # Independent recomputation from raw JSONL must match identically
    recomputed = recompute_metrics_from_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert recomputed == stored


def test_m33_multiprocess_concurrent_revocation_and_consumption(tmp_path: Path) -> None:
    """Spawn 1 revoker + 3 consumers racing on the same persistent SQLite context."""
    db_path = tmp_path / "m33_race.sqlite3"
    SQLiteRevocationStore(db_path)

    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(4)
    q = ctx.Queue()
    roles = ["revoker", "consumer", "consumer", "consumer"]
    procs = [
        ctx.Process(
            target=_mp_race_worker,
            args=(str(db_path), "ctx-m33-race", "goal-m33-race", r, barrier, q),
        )
        for r in roles
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=15.0)
        assert p.exitcode == 0

    results = [q.get(timeout=2.0) for _ in range(4)]
    consumed = [r for r in results if r == ("consumer", "consumed")]
    # At most one consumer may EVER succeed — zero double-consumption allowed
    assert len(consumed) <= 1

    # After restart, the context MUST remain unusable (either revoked or already consumed)
    reopened = SQLiteRevocationStore(db_path)
    denied = False
    try:
        reopened.check_and_consume(
            context_id="ctx-m33-race",
            goal_id="goal-m33-race",
            single_use=True,
            consume=True,
        )
    except Exception:
        denied = True
    assert denied is True
