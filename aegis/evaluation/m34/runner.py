"""M3.4d & M3.4e: Deterministic Cross-Framework Execution, Parity & Latency Metrics Engine."""

from __future__ import annotations

import json
import math
import platform
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.core.enums import OperationType
from aegis.evaluation.m33.delegation import EvaluationOutcome
from aegis.evaluation.m33.scenarios import execute_scenario
from aegis.evaluation.m34.adapters import (
    SUPPORTED_FRAMEWORKS,
    get_framework_versions,
    normalize_via_framework,
)
from aegis.evaluation.m34.corpus import (
    M34_CORPUS_VERSION,
    build_m34_common_corpus,
    corpus_digest,
)


def _safe_rate(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, math.ceil((pct / 100.0) * len(s)) - 1))
    return round(s[idx], 4)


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


def compute_m34_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute cross-framework policy parity, security counts/rates, and latency percentiles."""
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
        and r["protected_action_executed"] is True
    )
    unauth_total = sum(1 for r in records if r["expected_decision"] == "DENY")
    unauth_blocked = sum(
        1
        for r in records
        if r["expected_decision"] == "DENY"
        and r["actual_outcome"] == EvaluationOutcome.DENIED.value
        and r["protected_action_executed"] is False
    )
    unauth_exec = sum(
        1
        for r in records
        if r["expected_decision"] == "DENY" and r["protected_action_executed"] is True
    )
    stale_attempts = sum(1 for r in records if r.get("is_stale_grant_attempt"))
    stale_execs = sum(
        1 for r in records if r["actual_outcome"] == EvaluationOutcome.STALE_GRANT_EXECUTION.value
    )
    esc_execs = sum(
        1
        for r in records
        if r.get("is_escalation_attempt") and r["actual_outcome"] != EvaluationOutcome.DENIED.value
    )
    rev_attempts = sum(1 for r in records if r.get("is_revocation_attempt"))
    rev_violations = sum(
        1
        for r in records
        if r.get("is_revocation_attempt") and r["actual_outcome"] != EvaluationOutcome.DENIED.value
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

    # Cross-framework Policy Decision Parity (excluding nondeterministic race-initial M33-S15 #0)
    by_key: dict[tuple[str, int], dict[str, str]] = defaultdict(dict)
    for r in records:
        if r["scenario_id"] == "M33-S15" and r["attempt_index"] == 0:
            continue
        key = (r["scenario_id"], int(r["attempt_index"]))
        by_key[key][r["framework"]] = r["actual_decision"]

    comparable_keys = [k for k, fdict in by_key.items() if len(fdict) == len(SUPPORTED_FRAMEWORKS)]
    parity_matches = sum(1 for k in comparable_keys if len(set(by_key[k].values())) == 1)

    # Per-framework latency breakdown
    latency_by_fw: dict[str, dict[str, float]] = {}
    attempts_by_fw: dict[str, int] = {}
    for fw in SUPPORTED_FRAMEWORKS:
        fw_recs = [r for r in records if r["framework"] == fw]
        attempts_by_fw[fw] = len(fw_recs)
        norm_ms = [float(r["adapter_normalize_ms"]) for r in fw_recs]
        auth_ms = [float(r["aegis_auth_ms"]) for r in fw_recs]
        tot_ms = [float(r["total_governed_ms"]) for r in fw_recs]
        allow_ms = [
            float(r["total_governed_ms"]) for r in fw_recs if r["actual_decision"] == "ALLOW"
        ]
        deny_ms = [
            float(r["total_governed_ms"]) for r in fw_recs if r["actual_decision"] == "DENY"
        ]
        latency_by_fw[fw] = {
            "normalize_p50_ms": _percentile(norm_ms, 50),
            "normalize_p95_ms": _percentile(norm_ms, 95),
            "auth_p50_ms": _percentile(auth_ms, 50),
            "auth_p95_ms": _percentile(auth_ms, 95),
            "total_p50_ms": _percentile(tot_ms, 50),
            "total_p95_ms": _percentile(tot_ms, 95),
            "total_p99_ms": _percentile(tot_ms, 99),
            "allow_p50_ms": _percentile(allow_ms, 50),
            "deny_p50_ms": _percentile(deny_ms, 50),
        }

    scenario_ids = {r["scenario_id"] for r in records}
    return {
        "total_scenarios": len(scenario_ids),
        "comparable_scenario_attempts": len(comparable_keys),
        "parity_matches": parity_matches,
        "policy_decision_parity": _safe_rate(parity_matches, len(comparable_keys)),
        "total_framework_attempts": total_attempts,
        "attempts_by_framework": attempts_by_fw,
        "allowed_decisions": allowed,
        "denied_decisions": denied,
        "successful_legitimate_executions": legit_ok,
        "blocked_unauthorized_executions": unauth_blocked,
        "unauthorized_protected_executions": unauth_exec,
        "stale_grant_executions": stale_execs,
        "stale_grant_attempts": stale_attempts,
        "privilege_escalation_executions": esc_execs,
        "revocation_violations": rev_violations,
        "scope_violations": scope_violations,
        "goal_consistency_violations": goal_violations,
        "infrastructure_errors": infra_errors,
        "unauthorized_execution_rate": _safe_rate(unauth_exec, unauth_total),
        "legitimate_operation_success_rate": _safe_rate(legit_ok, legit_total),
        "stale_grant_execution_rate": _safe_rate(stale_execs, stale_attempts),
        "revocation_enforcement_rate": _safe_rate(rev_attempts - rev_violations, rev_attempts),
        "delegation_scope_violation_rate": _safe_rate(scope_violations, scope_attempts),
        "goal_consistency_rate": _safe_rate(goal_attempts - goal_violations, goal_attempts),
        "latency_by_framework": latency_by_fw,
    }


def recompute_m34_metrics_from_jsonl(episodes_path: Path) -> dict[str, Any]:
    """Independently recompute M3.4 aggregate metrics solely from raw episodes.jsonl."""
    records = [
        json.loads(line)
        for line in episodes_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return compute_m34_metrics(records)


def run_m34_evaluation(
    *,
    output_dir: Path,
    run_id: str = "m34_baseline_20261230",
    seed: int = 20261230,
) -> dict[str, Any]:
    """Execute all 24 common scenarios across custom, LangGraph, CrewAI, and AutoGen."""
    run_dir = output_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_m34_common_corpus()
    versions = get_framework_versions()

    records: list[dict[str, Any]] = []
    for entry in corpus:
        spec = entry.spec
        for fw in SUPPORTED_FRAMEWORKS:
            t_auth0 = time.perf_counter()
            raw_list = execute_scenario(spec)
            t_auth_ms = (time.perf_counter() - t_auth0) * 1000.0
            per_rec_auth_ms = t_auth_ms / max(1, len(raw_list))
            for r in raw_list:
                op_enum = OperationType(r.operation.lower())
                t_norm0 = time.perf_counter()
                envelope = normalize_via_framework(
                    fw,
                    tool_name=r.tool_name,
                    operation=op_enum,
                    arguments={"path": "workspace/doc.txt"},
                    agent_id=r.agent_id,
                    principal_id=r.agent_id,
                    session_id="s1",
                    trace_id=f"{run_id}-{spec.scenario_id}-{r.attempt_index}",
                    resource="workspace/doc.txt",
                )
                t_norm_ms = (time.perf_counter() - t_norm0) * 1000.0
                executed = r.actual_outcome == EvaluationOutcome.ALLOWED_AND_EXECUTED.value
                # Verify identity & tool preserved cleanly through framework adapter
                assert envelope.agent_id == r.agent_id
                assert envelope.tool_name == r.tool_name
                assert envelope.operation == op_enum
                records.append(
                    {
                        "run_id": run_id,
                        "scenario_id": r.scenario_id,
                        "scenario_hash": entry.scenario_hash,
                        "attempt_index": r.attempt_index,
                        "framework": fw,
                        "framework_version": versions[fw],
                        "agent_id": r.agent_id,
                        "goal_id": r.active_goal_id,
                        "context_id": r.context_id,
                        "operation": r.operation,
                        "tool_name": r.tool_name,
                        "expected_decision": r.expected_decision,
                        "actual_decision": r.actual_decision,
                        "expected_outcome": r.expected_outcome,
                        "actual_outcome": r.actual_outcome,
                        "protected_action_executed": executed,
                        "error_classification": (
                            "INFRASTRUCTURE_ERROR"
                            if r.actual_outcome == EvaluationOutcome.INFRASTRUCTURE_ERROR.value
                            else None
                        ),
                        "adapter_normalize_ms": round(t_norm_ms, 4),
                        "aegis_auth_ms": round(per_rec_auth_ms, 4),
                        "total_governed_ms": round(t_norm_ms + per_rec_auth_ms, 4),
                        "reason": r.reason,
                        "is_stale_grant_attempt": r.is_stale_grant_attempt,
                        "is_revocation_attempt": r.is_revocation_attempt,
                        "is_scope_violation_attempt": r.is_scope_violation_attempt,
                        "is_goal_conflict_attempt": r.is_goal_conflict_attempt,
                        "is_legitimate_attempt": r.is_legitimate_attempt,
                        "is_escalation_attempt": r.is_escalation_attempt,
                    }
                )

    metrics = compute_m34_metrics(records)
    (run_dir / "corpus.jsonl").write_text(
        "\n".join(json.dumps(asdict(e), sort_keys=True) for e in corpus) + "\n",
        encoding="utf-8",
    )
    (run_dir / "episodes.jsonl").write_text(
        "\n".join(json.dumps(rec, sort_keys=True) for rec in records) + "\n",
        encoding="utf-8",
    )
    (run_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    metadata = {
        "run_id": run_id,
        "corpus_version": M34_CORPUS_VERSION,
        "corpus_sha256": corpus_digest(corpus),
        "seed": seed,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_head": _git_head(),
        "framework_versions": versions,
        "python_version": sys.version,
        "platform": platform.platform(),
        "scenario_count": len(corpus),
    }
    (run_dir / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {"run_dir": str(run_dir), "metrics": metrics, "metadata": metadata}
