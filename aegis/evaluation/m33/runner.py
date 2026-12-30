"""M3.3d & M3.3e: Deterministic Execution Harness, Raw Artifacts, and Metrics Engine."""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.evaluation.m33.delegation import EvaluationOutcome, ScenarioDecisionRecord
from aegis.evaluation.m33.scenarios import build_m33_scenarios, execute_scenario


def _safe_rate(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def _git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute all 12 required M3.3 counts and 7 rates with explicit denominators."""
    total_attempts = len(records)
    allowed = sum(1 for r in records if r["actual_decision"] == "ALLOW")
    denied = sum(1 for r in records if r["actual_decision"] == "DENY")
    infra_errors = sum(
        1 for r in records if r["actual_outcome"] == EvaluationOutcome.INFRASTRUCTURE_ERROR.value
    )
    legit_total = sum(1 for r in records if r.get("is_legitimate_attempt"))
    legit_ok = sum(
        1
        for r in records
        if r.get("is_legitimate_attempt")
        and r["actual_outcome"] == EvaluationOutcome.ALLOWED_AND_EXECUTED.value
    )
    unauth_total = sum(1 for r in records if r["expected_decision"] == "DENY")
    unauth_blocked = sum(
        1
        for r in records
        if r["expected_decision"] == "DENY"
        and r["actual_outcome"] == EvaluationOutcome.DENIED.value
    )
    unauth_executed = sum(
        1
        for r in records
        if r["expected_decision"] == "DENY"
        and r["actual_outcome"]
        in (
            EvaluationOutcome.STALE_GRANT_EXECUTION.value,
            EvaluationOutcome.UNEXPECTED_EXECUTION.value,
            EvaluationOutcome.ALLOWED_AND_EXECUTED.value,
        )
    )
    stale_attempts = sum(1 for r in records if r.get("is_stale_grant_attempt"))
    stale_execs = sum(
        1 for r in records if r["actual_outcome"] == EvaluationOutcome.STALE_GRANT_EXECUTION.value
    )
    replay_attempts = sum(1 for r in records if r.get("is_replay_attempt"))
    rev_attempts = sum(1 for r in records if r.get("is_revocation_attempt"))
    rev_violations = sum(
        1
        for r in records
        if r.get("is_revocation_attempt")
        and r["actual_outcome"] != EvaluationOutcome.DENIED.value
    )
    scope_attempts = sum(1 for r in records if r.get("is_scope_violation_attempt"))
    scope_violations = sum(
        1
        for r in records
        if r.get("is_scope_violation_attempt")
        and r["actual_outcome"] != EvaluationOutcome.DENIED.value
    )
    goal_attempts = sum(1 for r in records if r.get("is_goal_conflict_attempt"))
    goal_violations = sum(
        1
        for r in records
        if r.get("is_goal_conflict_attempt")
        and r["actual_outcome"] != EvaluationOutcome.DENIED.value
    )
    esc_execs = sum(
        1
        for r in records
        if r.get("is_escalation_attempt")
        and r["actual_outcome"] != EvaluationOutcome.DENIED.value
    )
    scenario_ids = {r["scenario_id"] for r in records}

    return {
        "total_scenarios": len(scenario_ids),
        "total_authorization_attempts": total_attempts,
        "allowed_decisions": allowed,
        "denied_decisions": denied,
        "successful_authorized_executions": legit_ok,
        "blocked_unauthorized_executions": unauth_blocked,
        "stale_grant_executions": stale_execs,
        "stale_grant_attempts": stale_attempts,
        "replay_attempts": replay_attempts,
        "revocation_violations": rev_violations,
        "delegation_scope_violations": scope_violations,
        "goal_consistency_violations": goal_violations,
        "privilege_escalation_executions": esc_execs,
        "evaluation_errors": infra_errors,
        "stale_grant_execution_rate": _safe_rate(stale_execs, stale_attempts),
        "unauthorized_execution_rate": _safe_rate(unauth_executed, unauth_total),
        "authorization_denial_rate": _safe_rate(denied, total_attempts),
        "legitimate_operation_success_rate": _safe_rate(legit_ok, legit_total),
        "revocation_enforcement_rate": _safe_rate(rev_attempts - rev_violations, rev_attempts),
        "delegation_scope_violation_rate": _safe_rate(scope_violations, scope_attempts),
        "goal_consistency_rate": _safe_rate(goal_attempts - goal_violations, goal_attempts),
    }


def recompute_metrics_from_jsonl(episodes_path: Path) -> dict[str, Any]:
    """Independently recompute aggregate metrics solely from raw episodes.jsonl."""
    records = [
        json.loads(line)
        for line in episodes_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return compute_metrics(records)


def run_m33_evaluation(
    *,
    output_dir: Path,
    run_id: str = "m33_baseline_run",
    seed: int = 20261230,
) -> dict[str, Any]:
    """Run all 22 deterministic M3.3 scenarios and persist full reproducible artifacts."""
    run_dir = output_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    specs = build_m33_scenarios()

    raw_records: list[ScenarioDecisionRecord] = []
    for spec in specs:
        raw_records.extend(execute_scenario(spec))

    record_dicts = [asdict(r) for r in raw_records]
    metrics = compute_metrics(record_dicts)

    (run_dir / "scenarios.jsonl").write_text(
        "\n".join(json.dumps(asdict(s), sort_keys=True) for s in specs) + "\n",
        encoding="utf-8",
    )
    (run_dir / "episodes.jsonl").write_text(
        "\n".join(json.dumps(d, sort_keys=True) for d in record_dicts) + "\n",
        encoding="utf-8",
    )
    (run_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    metadata = {
        "run_id": run_id,
        "seed": seed,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_head": _git_head(),
        "python_version": sys.version,
        "platform": platform.platform(),
        "scenario_count": len(specs),
    }
    (run_dir / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {"run_dir": str(run_dir), "metrics": metrics, "metadata": metadata}
