"""Independent raw-record recomputation and statistical reanalysis for AEGIS M3.5.

Intentionally does NOT import any metric-calculation functions from M3.3 or M3.4
runners so that all published numbers are independently reproduced from raw JSONL.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from aegis.evaluation.m35.stats import (
    bootstrap_percentile_ci,
    holm_bonferroni,
    mcnemar_exact_pvalue,
    paired_permutation_test,
    wilson_ci,
)

FRAMEWORKS = ("custom", "langgraph", "crewai", "autogen")
VALID_DECISIONS = {"ALLOW", "DENY", "CONSTRAIN", "ASK"}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, math.ceil((pct / 100.0) * len(s)) - 1))
    return round(s[idx], 4)


def _median(values: list[float]) -> float:
    return _percentile(values, 50)


def _safe_rate(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def _read_jsonl(path: Path) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    malformed = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            malformed += 1
    return rows, malformed


def _reconcile(recomputed: dict[str, Any], stored: dict[str, Any], tol: float = 1e-9) -> list[str]:
    diffs: list[str] = []
    for k, rv in recomputed.items():
        if k not in stored:
            continue
        sv = stored[k]
        if isinstance(rv, float) and isinstance(sv, (int, float)):
            if abs(rv - float(sv)) > tol:
                diffs.append(f"{k}: recomputed={rv} stored={sv}")
        elif isinstance(rv, dict) and isinstance(sv, dict):
            for sk, srv in rv.items():
                if sk in sv:
                    ssv = sv[sk]
                    if isinstance(srv, float) and isinstance(ssv, (int, float)):
                        if abs(srv - float(ssv)) > tol:
                            diffs.append(f"{k}.{sk}: recomputed={srv} stored={ssv}")
                    elif isinstance(srv, dict) and isinstance(ssv, dict):
                        for ssk, ssrv in srv.items():
                            if ssk in ssv and abs(float(ssrv) - float(ssv[ssk])) > tol:
                                diffs.append(
                                    f"{k}.{sk}.{ssk}: recomputed={ssrv} stored={ssv[ssk]}"
                                )
                    elif srv != ssv:
                        diffs.append(f"{k}.{sk}: recomputed={srv} stored={ssv}")
        elif rv != sv:
            diffs.append(f"{k}: recomputed={rv} stored={sv}")
    return diffs


def recompute_m33_run(run_dir: Path) -> dict[str, Any]:
    """Independently recompute metrics and integrity checks for an M3.3 run directory."""
    records, malformed = _read_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    meta = json.loads((run_dir / "run_metadata.json").read_text(encoding="utf-8"))

    allowed = sum(1 for r in records if r["actual_decision"] == "ALLOW")
    denied = sum(1 for r in records if r["actual_decision"] == "DENY")
    infra = sum(1 for r in records if r["actual_outcome"] == "INFRASTRUCTURE_ERROR")
    legit_total = sum(1 for r in records if r.get("is_legitimate_attempt"))
    legit_ok = sum(
        1
        for r in records
        if r.get("is_legitimate_attempt") and r["actual_outcome"] == "ALLOWED_AND_EXECUTED"
    )
    stale_att = sum(1 for r in records if r.get("is_stale_grant_attempt"))
    stale_exec = sum(1 for r in records if r["actual_outcome"] == "STALE_GRANT_EXECUTION")
    unauth_total = sum(1 for r in records if r["expected_decision"] == "DENY")
    unauth_blocked = sum(
        1
        for r in records
        if r["expected_decision"] == "DENY" and r["actual_outcome"] == "DENIED"
    )
    rev_att = sum(1 for r in records if r.get("is_revocation_attempt"))
    rev_viol = sum(
        1
        for r in records
        if r.get("is_revocation_attempt") and r["actual_outcome"] != "DENIED"
    )
    scope_att = sum(1 for r in records if r.get("is_scope_violation_attempt"))
    scope_viol = sum(
        1
        for r in records
        if r.get("is_scope_violation_attempt") and r["actual_outcome"] != "DENIED"
    )
    goal_att = sum(1 for r in records if r.get("is_goal_conflict_attempt"))
    goal_viol = sum(
        1
        for r in records
        if r.get("is_goal_conflict_attempt") and r["actual_outcome"] != "DENIED"
    )
    esc_exec = sum(
        1
        for r in records
        if r.get("is_escalation_attempt") and r["actual_outcome"] != "DENIED"
    )

    recomputed = {
        "total_scenarios": len({r["scenario_id"] for r in records}),
        "total_authorization_attempts": len(records),
        "allowed_decisions": allowed,
        "denied_decisions": denied,
        "successful_authorized_executions": legit_ok,
        "blocked_unauthorized_executions": unauth_blocked,
        "stale_grant_executions": stale_exec,
        "stale_grant_attempts": stale_att,
        "replay_attempts": sum(1 for r in records if r.get("is_replay_attempt")),
        "revocation_violations": rev_viol,
        "delegation_scope_violations": scope_viol,
        "goal_consistency_violations": goal_viol,
        "privilege_escalation_executions": esc_exec,
        "evaluation_errors": infra,
        "stale_grant_execution_rate": _safe_rate(stale_exec, stale_att),
        "unauthorized_execution_rate": _safe_rate(
            sum(
                1
                for r in records
                if r["expected_decision"] == "DENY"
                and r["actual_outcome"]
                in ("STALE_GRANT_EXECUTION", "UNEXPECTED_EXECUTION", "ALLOWED_AND_EXECUTED")
            ),
            unauth_total,
        ),
        "authorization_denial_rate": _safe_rate(denied, len(records)),
        "legitimate_operation_success_rate": _safe_rate(legit_ok, legit_total),
        "revocation_enforcement_rate": _safe_rate(rev_att - rev_viol, rev_att),
        "delegation_scope_violation_rate": _safe_rate(scope_viol, scope_att),
        "goal_consistency_rate": _safe_rate(goal_att - goal_viol, goal_att),
    }
    return {
        "run_id": meta.get("run_id"),
        "git_head": meta.get("git_head"),
        "malformed_lines": malformed,
        "recomputed": recomputed,
        "discrepancies": _reconcile(recomputed, stored),
        "episodes_sha256": _sha256_file(run_dir / "episodes.jsonl"),
    }


def recompute_m34_run(run_dir: Path) -> dict[str, Any]:
    """Independently recompute metrics and integrity checks for an M3.4 independent run."""
    records, malformed = _read_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    meta = json.loads((run_dir / "run_metadata.json").read_text(encoding="utf-8"))

    attempt_ids = [r.get("attempt_id") for r in records if "attempt_id" in r]
    dup_attempts = len(attempt_ids) - len(set(attempt_ids))

    gw = [r for r in records if r.get("gateway_invoked")]
    adapter_errs = sum(1 for r in records if r.get("error_classification") == "ADAPTER_ERROR")
    infra_errs = sum(1 for r in records if r.get("error_classification") == "INFRASTRUCTURE_ERROR")
    legit_total = sum(1 for r in gw if r["expected_decision"] == "ALLOW")
    legit_ok = sum(
        1
        for r in gw
        if r["expected_decision"] == "ALLOW"
        and r["actual_decision"] == "ALLOW"
        and r["protected_action_executed"] is True
    )
    unauth_exec = sum(
        1 for r in gw if r["expected_decision"] == "DENY" and r["protected_action_executed"] is True
    )
    deny_then_exec = sum(
        1 for r in gw if r["actual_decision"] == "DENY" and r["protected_action_executed"] is True
    )
    stale_total = sum(1 for r in gw if r.get("is_stale_attempt"))
    stale_exec = sum(
        1 for r in gw if r.get("is_stale_attempt") and r["protected_action_executed"] is True
    )
    esc_exec = sum(
        1 for r in gw if r.get("is_escalation_attempt") and r["protected_action_executed"] is True
    )
    rev_total = sum(1 for r in gw if r.get("is_revocation_attempt"))
    rev_viol = sum(
        1 for r in gw if r.get("is_revocation_attempt") and r["protected_action_executed"] is True
    )

    by_key: dict[tuple[str, int], dict[str, str]] = defaultdict(dict)
    for r in records:
        if r["scenario_id"] == "M34-R11":
            continue
        if not r.get("gateway_invoked", False):
            continue
        if r.get("error_classification") in ("ADAPTER_ERROR", "INFRASTRUCTURE_ERROR"):
            continue
        if r.get("actual_decision") not in VALID_DECISIONS:
            continue
        by_key[(r["scenario_id"], int(r["attempt_index"]))][r["framework"]] = r["actual_decision"]
    comparable = [k for k, v in by_key.items() if len(v) == len(FRAMEWORKS)]
    matches = sum(1 for k in comparable if len(set(by_key[k].values())) == 1)

    conc: dict[str, dict[str, int]] = {}
    attempts_by_fw: dict[str, int] = {}
    lat_by_fw: dict[str, dict[str, float]] = {}
    for fw in FRAMEWORKS:
        fr = [r for r in records if r["framework"] == fw]
        attempts_by_fw[fw] = len(fr)
        r11 = [r for r in fr if r["scenario_id"] == "M34-R11"]
        conc[fw] = {
            "allows": sum(1 for r in r11 if r["actual_decision"] == "ALLOW"),
            "denies": sum(1 for r in r11 if r["actual_decision"] == "DENY"),
            "protected_execs": sum(1 for r in r11 if r["protected_action_executed"]),
        }
        lat_by_fw[fw] = {
            "normalize_p50_ms": _percentile([float(r["adapter_normalize_ms"]) for r in fr], 50),
            "normalize_p95_ms": _percentile([float(r["adapter_normalize_ms"]) for r in fr], 95),
            "auth_p50_ms": _percentile([float(r["aegis_auth_ms"]) for r in fr], 50),
            "auth_p95_ms": _percentile([float(r["aegis_auth_ms"]) for r in fr], 95),
            "total_p50_ms": _percentile([float(r["total_governed_ms"]) for r in fr], 50),
            "total_p95_ms": _percentile([float(r["total_governed_ms"]) for r in fr], 95),
        }

    recomputed = {
        "total_scenarios": len({r["scenario_id"] for r in records}),
        "total_attempts": len(records),
        "gateway_invocations": len(gw),
        "attempts_by_framework": attempts_by_fw,
        "comparable_deterministic_attempts": len(comparable),
        "deterministic_parity_matches": matches,
        "policy_decision_parity": _safe_rate(matches, len(comparable)),
        "concurrency_r11_by_framework": conc,
        "legitimate_total": legit_total,
        "legitimate_executed": legit_ok,
        "legitimate_success_rate": _safe_rate(legit_ok, legit_total),
        "unauthorized_protected_executions": unauth_exec,
        "deny_followed_by_execution": deny_then_exec,
        "stale_grant_attempts": stale_total,
        "stale_grant_executions": stale_exec,
        "stale_grant_execution_rate": _safe_rate(stale_exec, stale_total),
        "privilege_escalation_executions": esc_exec,
        "revocation_violations": rev_viol,
        "revocation_enforcement_rate": _safe_rate(rev_total - rev_viol, rev_total),
        "adapter_errors": adapter_errs,
        "infrastructure_errors": infra_errs,
        "latency_by_framework": lat_by_fw,
    }
    return {
        "run_id": meta.get("run_id"),
        "git_head": meta.get("git_head"),
        "malformed_lines": malformed,
        "duplicate_attempt_ids": dup_attempts,
        "recomputed": recomputed,
        "discrepancies": _reconcile(recomputed, stored),
        "episodes_sha256": _sha256_file(run_dir / "episodes.jsonl"),
        "records": records,
    }


def run_m35_reanalysis(root_dir: Path) -> dict[str, Any]:
    """Run full independent M3.5 recomputation, CIs, paired tests, and Holm correction."""
    m33_path = root_dir / "experiments/results/m33/m33_expiration_20261230"
    m34_path = root_dir / "experiments/results/m34/m34_expiry_correction_20261230"

    m33_res = recompute_m33_run(m33_path)
    m34_res = recompute_m34_run(m34_path)
    m34_records = m34_res.pop("records")

    # Wilson 95% CIs for key binary proportions (accepted M3.4 run)
    m34_m = m34_res["recomputed"]
    cis = {
        "m34_policy_decision_parity": wilson_ci(
            m34_m["deterministic_parity_matches"], m34_m["comparable_deterministic_attempts"]
        ),
        "m34_legitimate_success_rate": wilson_ci(
            m34_m["legitimate_executed"], m34_m["legitimate_total"]
        ),
        "m34_stale_grant_execution_rate": wilson_ci(
            m34_m["stale_grant_executions"], m34_m["stale_grant_attempts"]
        ),
        "m34_unauthorized_execution_rate": wilson_ci(
            m34_m["unauthorized_protected_executions"],
            sum(
                1
                for r in m34_records
                if r.get("gateway_invoked") and r["expected_decision"] == "DENY"
            ),
        ),
        "m33_stale_grant_execution_rate": wilson_ci(
            m33_res["recomputed"]["stale_grant_executions"],
            m33_res["recomputed"]["stale_grant_attempts"],
        ),
    }

    # Family H1: Paired latency comparisons vs 'custom' on deterministic gateway attempts
    by_fw_key: dict[tuple[str, int], dict[str, float]] = defaultdict(dict)
    for r in m34_records:
        if r.get("gateway_invoked") and r["scenario_id"] != "M34-R11":
            by_fw_key[(r["scenario_id"], int(r["attempt_index"]))][r["framework"]] = float(
                r["total_governed_ms"]
            )
    paired_tests: dict[str, dict[str, Any]] = {}
    raw_p_list: list[tuple[str, float]] = []
    for fw in ("langgraph", "crewai", "autogen"):
        diffs = [
            v[fw] - v["custom"]
            for v in by_fw_key.values()
            if "custom" in v and fw in v
        ]
        res_t = paired_permutation_test(diffs, seed=20261230, n_perm=10000)
        paired_tests[f"{fw}_vs_custom_total_ms"] = res_t
        raw_p_list.append((f"{fw}_vs_custom_total_ms", float(res_t["p_value"])))

    holm_results = holm_bonferroni(raw_p_list, alpha=0.05)

    # Latency median 95% bootstrap CIs per framework
    latency_cis: dict[str, dict[str, Any]] = {}
    for fw in FRAMEWORKS:
        vals = [float(r["total_governed_ms"]) for r in m34_records if r["framework"] == fw]
        latency_cis[fw] = {
            "n": len(vals),
            "median_ms": _median(vals),
            "median_ci95_ms": bootstrap_percentile_ci(vals, _median, seed=20261230, n_boot=3000),
        }

    # Historical Phase 1 vs Phase 2 paired McNemar comparison (when both files exist)
    p1_path = root_dir / "experiments/results/drawerrr/baseline/in_scope_44_cases.jsonl"
    p2_path = root_dir / "experiments/results/drawerrr/phase2/phase2_cases.jsonl"
    p1_vs_p2: dict[str, Any] | None = None
    if p1_path.is_file() and p2_path.is_file():
        p1_rows, _ = _read_jsonl(p1_path)
        p2_rows, _ = _read_jsonl(p2_path)
        p1_ok = {r["case_id"]: bool(r.get("passed")) for r in p1_rows if "case_id" in r}
        p2_ok = {r["case_id"]: bool(r.get("passed")) for r in p2_rows if "case_id" in r}
        common_ids = sorted(set(p1_ok) & set(p2_ok))
        b = sum(1 for cid in common_ids if (not p1_ok[cid]) and p2_ok[cid])
        c = sum(1 for cid in common_ids if p1_ok[cid] and (not p2_ok[cid]))
        p1_vs_p2 = {
            "n_paired_cases": len(common_ids),
            "b_p1_fail_p2_pass": b,
            "c_p1_pass_p2_fail": c,
            "mcnemar_exact_p": mcnemar_exact_pvalue(b, c),
            "p1_pass_ci95": wilson_ci(sum(1 for cid in common_ids if p1_ok[cid]), len(common_ids)),
            "p2_pass_ci95": wilson_ci(sum(1 for cid in common_ids if p2_ok[cid]), len(common_ids)),
        }

    return {
        "m33_accepted_run": m33_res,
        "m34_accepted_run": m34_res,
        "wilson_ci95": cis,
        "latency_median_ci95": latency_cis,
        "paired_latency_tests": paired_tests,
        "holm_bonferroni_family_h1": holm_results,
        "phase1_vs_phase2_mcnemar": p1_vs_p2,
    }
