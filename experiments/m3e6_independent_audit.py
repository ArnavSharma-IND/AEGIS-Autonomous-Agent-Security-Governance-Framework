"""M3E.6 — Independent Audit & Mutation Detection (Zero imports from m3e6_perf_and_fault_eval)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

M3E6_OUT_DIR = Path("experiments/results/m3e6")


def verify_historical_integrity(out_dir: Path = M3E6_OUT_DIR) -> dict[str, Any]:
    baseline = json.loads((out_dir / "baseline_hashes.json").read_text(encoding="utf-8"))
    intact, mismatched, missing = 0, [], []
    for rel, meta in baseline["files"].items():
        p = Path(rel)
        if not p.exists():
            missing.append(rel)
        elif hashlib.sha256(p.read_bytes()).hexdigest() != meta["sha256"]:
            mismatched.append(rel)
        else:
            intact += 1
    report = {
        "total_expected": len(baseline["files"]),
        "intact": intact,
        "mismatched": mismatched,
        "missing": missing,
        "all_intact": (intact == len(baseline["files"]) and not mismatched and not missing),
    }
    (out_dir / "artifact_integrity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _audit_summary(summary: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []

    if summary.get("external_api_calls") != 0:
        issues.append("external_api_calls_nonzero")
    if summary.get("offline_only") is not True:
        issues.append("offline_only_false")
    if summary.get("n_gpu_layers") != 0:
        issues.append("gpu_offload_nonzero")

    conc = summary.get("concurrency", [])
    if [c.get("concurrency") for c in conc] != [1, 2, 4, 8, 16]:
        issues.append("concurrency_levels_mismatch")
    for c in conc:
        if c.get("error_count") != 0 or c.get("sqlite_integrity") != "ok":
            issues.append(f"concurrency_failure:{c.get('concurrency')}")
        expected_rps = round(c["total_requests"] / c["wall_seconds"], 2)
        if abs(expected_rps - c["throughput_rps"]) > 0.2:
            issues.append(f"throughput_mismatch:{c.get('concurrency')}")

    scaling = summary.get("workload_scaling", [])
    if [s.get("workload_size") for s in scaling] != [100, 500, 1000, 2500, 5000]:
        issues.append("scaling_tiers_mismatch")
    for s in scaling:
        if s.get("sqlite_integrity") != "ok" or s.get("status") != "COMPLETED":
            issues.append(f"scaling_failure:{s.get('workload_size')}")

    if set(summary.get("framework_overhead", {}).keys()) != {"custom", "langgraph", "crewai", "autogen"}:
        issues.append("framework_coverage_incomplete")

    db = summary.get("sqlite_scalability", {})
    for mode in ("DELETE", "WAL"):
        if db.get(mode, {}).get("integrity_check") != "ok":
            issues.append(f"db_integrity_failed:{mode}")

    fi = summary.get("fault_injection_and_security", {})
    if fi.get("total_faults") != 12 or not fi.get("all_failed_closed") or fi.get("any_unauthorized_side_effect"):
        issues.append("fault_injection_failure")
    if fi.get("approval_replay_race_16_threads", {}).get("allowed_executions") != 1:
        issues.append("approval_replay_race_failed")

    llm = summary.get("bounded_local_llm", [])
    if len(llm) != 6 or any(r.get("n_gpu_layers") != 0 for r in llm):
        issues.append("bounded_local_llm_invalid")

    return {"audit_passed": len(issues) == 0, "issues": issues}


def _run_mutations(summary: dict[str, Any]) -> dict[str, Any]:
    checks = []

    m1 = copy.deepcopy(summary)
    m1["external_api_calls"] = 1
    r1 = _audit_summary(m1)
    checks.append({"mutation": "M1_external_api_calls_nonzero", "detected": not r1["audit_passed"] and "external_api_calls_nonzero" in r1["issues"]})

    m2 = copy.deepcopy(summary)
    m2["n_gpu_layers"] = 8
    r2 = _audit_summary(m2)
    checks.append({"mutation": "M2_gpu_offload_nonzero", "detected": not r2["audit_passed"] and "gpu_offload_nonzero" in r2["issues"]})

    m3 = copy.deepcopy(summary)
    m3["concurrency"][0]["throughput_rps"] = 999999.0
    r3 = _audit_summary(m3)
    checks.append({"mutation": "M3_fabricated_throughput", "detected": not r3["audit_passed"] and any("throughput_mismatch" in x for x in r3["issues"])})

    m4 = copy.deepcopy(summary)
    m4["fault_injection_and_security"]["approval_replay_race_16_threads"]["allowed_executions"] = 2
    r4 = _audit_summary(m4)
    checks.append({"mutation": "M4_approval_replay_race_breach", "detected": not r4["audit_passed"] and "approval_replay_race_failed" in r4["issues"]})

    m5 = copy.deepcopy(summary)
    m5["sqlite_scalability"]["WAL"]["integrity_check"] = "corrupt"
    r5 = _audit_summary(m5)
    checks.append({"mutation": "M5_sqlite_integrity_corrupt", "detected": not r5["audit_passed"] and "db_integrity_failed:WAL" in r5["issues"]})

    return {
        "total_mutations": len(checks),
        "mutations_detected": sum(1 for c in checks if c["detected"]),
        "all_detected": all(c["detected"] for c in checks),
        "details": checks,
    }


def run_independent_audit(out_dir: Path = M3E6_OUT_DIR) -> dict[str, Any]:
    integrity = verify_historical_integrity(out_dir)
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    audit = _audit_summary(summary)
    mutations = _run_mutations(summary)
    report = {
        "milestone": "M3E.6",
        "artifact_integrity": integrity,
        "audit": audit,
        "mutation_checks": mutations,
    }
    (out_dir / "independent_audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
