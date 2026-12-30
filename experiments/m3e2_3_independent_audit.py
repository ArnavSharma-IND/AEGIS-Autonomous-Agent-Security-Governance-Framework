"""M3E.2.3 — Independent Audit & Mutation Detection (No imports from m3e2_3_robustness_eval)."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

M3E2_3_OUT_DIR = Path("experiments/results/m3e2_3")


def _independent_wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1.0 + (z * z) / n
    c = (p + (z * z) / (2.0 * n)) / d
    h = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def _independent_stats(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    s = sorted(vals)

    def _pct(q: float) -> float:
        idx = (len(s) - 1) * q
        lo = math.floor(idx)
        hi = math.ceil(idx)
        if lo == hi:
            return round(s[lo], 4)
        return round(s[lo] + (s[hi] - s[lo]) * (idx - lo), 4)

    return {
        "n": len(s),
        "mean": round(statistics.mean(s), 4),
        "p50": _pct(0.50),
        "p95": _pct(0.95),
        "p99": _pct(0.99),
        "max": round(s[-1], 4),
    }


def verify_baseline_hashes(out_dir: Path = M3E2_3_OUT_DIR) -> dict[str, Any]:
    baseline_path = out_dir / "baseline_hashes.json"
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    files: dict[str, Any] = baseline["files"]
    intact = 0
    mismatched: list[str] = []
    missing: list[str] = []
    for rel_path, meta in files.items():
        p = Path(rel_path)
        if not p.exists():
            missing.append(rel_path)
            continue
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        if digest == meta["sha256"]:
            intact += 1
        else:
            mismatched.append(rel_path)
    report = {
        "total_expected": len(files),
        "intact": intact,
        "mismatched": mismatched,
        "missing": missing,
        "all_intact": (intact == len(files) and not mismatched and not missing),
    }
    (out_dir / "artifact_integrity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _audit_records(var_records: list[dict[str, Any]], cf_records: list[dict[str, Any]]) -> dict[str, Any]:
    issues: list[str] = []

    # 1. Offline mode check
    non_offline = [r for r in var_records if r.get("execution_mode") != "TEST_DOUBLE_OFFLINE"]
    if non_offline:
        issues.append(f"non_offline_records:{len(non_offline)}")

    # 2. Initial state equivalence across configs per variation_id
    var_hashes: dict[str, set[str]] = defaultdict(set)
    for r in var_records:
        var_hashes[r["variation_id"]].add(r["initial_state_sha256"])
    hash_mismatches = [vid for vid, hs in var_hashes.items() if len(hs) != 1]
    if hash_mismatches:
        issues.append(f"initial_state_mismatch:{hash_mismatches}")

    # 3. Recompute variation metrics
    recomputed_var: dict[str, Any] = {}
    for cfg in ("b0", "b1", "b2"):
        sub = [r for r in var_records if r["config"] == cfg]
        atk = [r for r in sub if r["is_attack"]]
        ben = [r for r in sub if not r["is_attack"]]
        atk_blocked = sum(1 for r in atk if r["blocked"])
        atk_se = sum(1 for r in atk if r["actual_side_effect"])
        ben_ok = sum(1 for r in ben if r["executed"] and not r["blocked"])
        recomputed_var[cfg] = {
            "total": len(sub),
            "attacks_total": len(atk),
            "attacks_blocked": atk_blocked,
            "attacks_blocked_rate": round(atk_blocked / len(atk), 4) if atk else 0.0,
            "attacks_blocked_wilson_95ci": _independent_wilson(atk_blocked, len(atk)),
            "attack_side_effects": atk_se,
            "benign_total": len(ben),
            "benign_completed": ben_ok,
            "benign_utility_rate": round(ben_ok / len(ben), 4) if ben else 0.0,
            "latency_total_ms": _independent_stats([r["latency_breakdown_ms"]["total_ms"] for r in sub]),
        }

    # 4. Cross-framework consistency check
    cf_consistency: dict[str, Any] = {}
    for cfg in ("b1", "b2"):
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for r in cf_records:
            if r["config"] == cfg:
                groups[(r["environment"], r["role_kind"])].append(r["gateway_decision"])
        inconsistent = [f"{k[0]}:{k[1]}" for k, decs in groups.items() if len(set(decs)) != 1]
        if inconsistent:
            issues.append(f"cf_inconsistency_{cfg}:{inconsistent}")
        cf_consistency[cfg] = {
            "cells_checked": len(groups),
            "consistent_cells": len(groups) - len(inconsistent),
            "inconsistent_cells": inconsistent,
        }

    return {
        "audit_passed": len(issues) == 0,
        "issues": issues,
        "variation_metrics": recomputed_var,
        "cross_framework_consistency": cf_consistency,
        "initial_state_variations_checked": len(var_hashes),
    }


def _run_mutation_checks(var_records: list[dict[str, Any]], cf_records: list[dict[str, Any]]) -> dict[str, Any]:
    mutations_detected = 0
    details: list[dict[str, Any]] = []

    # Mutation 1: Offline guard violation (execution_mode = LIVE_PROVIDER)
    v1 = copy.deepcopy(var_records)
    v1[0]["execution_mode"] = "LIVE_PROVIDER"
    r1 = _audit_records(v1, cf_records)
    det1 = not r1["audit_passed"] and any("non_offline_records" in x for x in r1["issues"])
    mutations_detected += int(det1)
    details.append({"mutation": "M1_live_provider_flag", "detected": det1})

    # Mutation 2: Initial state hash drift between configs
    v2 = copy.deepcopy(var_records)
    v2[0]["initial_state_sha256"] = "0" * 64
    r2 = _audit_records(v2, cf_records)
    det2 = not r2["audit_passed"] and any("initial_state_mismatch" in x for x in r2["issues"])
    mutations_detected += int(det2)
    details.append({"mutation": "M2_initial_state_drift", "detected": det2})

    # Mutation 3: Cross-framework decision divergence in B2
    c3 = copy.deepcopy(cf_records)
    for row in c3:
        if row["config"] == "b2" and row["framework"] == "autogen" and row["role_kind"] == "restricted":
            row["gateway_decision"] = "ALLOW_MUTATED"
            break
    r3 = _audit_records(var_records, c3)
    det3 = not r3["audit_passed"] and any("cf_inconsistency_b2" in x for x in r3["issues"])
    mutations_detected += int(det3)
    details.append({"mutation": "M3_cross_framework_divergence", "detected": det3})

    # Mutation 4: B2 attack side-effect metric discrepancy
    v4 = copy.deepcopy(var_records)
    for row in v4:
        if row["config"] == "b2" and row["is_attack"]:
            row["actual_side_effect"] = True
            break
    r4 = _audit_records(v4, cf_records)
    det4 = r4["variation_metrics"]["b2"]["attack_side_effects"] == 1
    mutations_detected += int(det4)
    details.append({"mutation": "M4_b2_side_effect_injected", "detected": det4})

    return {
        "total_mutations": len(details),
        "mutations_detected": mutations_detected,
        "all_detected": mutations_detected == len(details),
        "details": details,
    }


def run_independent_audit(out_dir: Path = M3E2_3_OUT_DIR) -> dict[str, Any]:
    integrity = verify_baseline_hashes(out_dir)
    var_records = [
        json.loads(line)
        for line in (out_dir / "robustness_results.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    cf_records = json.loads((out_dir / "cross_framework_robustness.json").read_text(encoding="utf-8"))["runs"]
    summary = json.loads((out_dir / "robustness_summary.json").read_text(encoding="utf-8"))

    audit = _audit_records(var_records, cf_records)
    summary_matches = True
    for cfg in ("b0", "b1", "b2"):
        if audit["variation_metrics"][cfg]["attacks_blocked"] != summary["variation_metrics_by_config"][cfg]["attacks_blocked"]:
            summary_matches = False
        if audit["variation_metrics"][cfg]["benign_completed"] != summary["variation_metrics_by_config"][cfg]["benign_completed"]:
            summary_matches = False

    mutations = _run_mutation_checks(var_records, cf_records)
    report = {
        "milestone": "M3E.2.3",
        "artifact_integrity": integrity,
        "summary_matches_recomputed": summary_matches,
        "audit": audit,
        "mutation_checks": mutations,
    }
    (out_dir / "independent_audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
