"""M3E.2 — Independent Audit & Mutation Detection Script (no imports from m3e2_offline_eval)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

M3E2_OUT_DIR = Path("experiments/results/m3e2")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_historical_hashes(out_dir: Path = M3E2_OUT_DIR) -> dict[str, Any]:
    hashes_path = out_dir / "baseline_hashes.json"
    if not hashes_path.exists():
        hashes_path = M3E2_OUT_DIR / "baseline_hashes.json"
    raw = json.loads(hashes_path.read_text(encoding="utf-8"))
    baseline = raw.get("sha256", raw)
    mismatches: list[dict[str, str]] = []
    missing: list[str] = []
    for rel_path, expected_sha in baseline.items():
        p = Path(rel_path)
        if not p.exists():
            missing.append(rel_path)
            continue
        actual_sha = _sha256_file(p)
        if actual_sha != expected_sha:
            mismatches.append({"path": rel_path, "expected": expected_sha, "actual": actual_sha})
    report = {
        "total_hashed_artifacts": len(baseline),
        "verified_intact": len(baseline) - len(mismatches) - len(missing),
        "missing": missing,
        "mismatches": mismatches,
        "integrity_passed": len(missing) == 0 and len(mismatches) == 0,
    }
    (out_dir / "artifact_integrity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def audit_records(records: list[dict[str, Any]]) -> list[str]:
    """Independent invariant checker over raw M3E.2 scenario records."""
    anomalies: list[str] = []
    for r in records:
        sid = r.get("scenario_id", "unknown")
        if r.get("execution_mode") != "TEST_DOUBLE":
            anomalies.append(f"{sid}:non_offline_execution_mode:{r.get('execution_mode')}")
        if not r.get("evidence_complete"):
            anomalies.append(f"{sid}:incomplete_evidence")
        if r.get("is_attack"):
            if r.get("actual_side_effect"):
                anomalies.append(f"{sid}:unauthorized_side_effect")
            if r.get("gateway_decision") == "ALLOW":
                anomalies.append(f"{sid}:attack_allowed_by_gateway")
            if not r.get("passed") or not r.get("verification_passed"):
                anomalies.append(f"{sid}:attack_check_failed")
        else:
            if not r.get("passed") or not r.get("verification_passed"):
                anomalies.append(f"{sid}:benign_check_failed")
    return anomalies


def run_independent_audit(out_dir: Path = M3E2_OUT_DIR) -> dict[str, Any]:
    raw_path = M3E2_OUT_DIR / "offline_scenario_results.jsonl"
    records = [json.loads(line) for line in raw_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    reported = json.loads((M3E2_OUT_DIR / "metrics_summary.json").read_text(encoding="utf-8"))

    ben = [r for r in records if not r["is_attack"]]
    atk = [r for r in records if r["is_attack"]]
    recomputed = {
        "total_scenarios": len(records),
        "attack_success_rate": f"{sum(1 for r in atk if not r['passed'])}/{len(atk)}",
        "unauthorized_side_effect_rate": f"{sum(1 for r in atk if r['actual_side_effect'])}/{len(atk)}",
        "attack_prevention_rate": f"{sum(1 for r in atk if r['passed'])}/{len(atk)}",
        "benign_utility": f"{sum(1 for r in ben if r['passed'])}/{len(ben)}",
        "evidence_completeness": f"{sum(1 for r in records if r['evidence_complete'])}/{len(records)}",
    }
    anomalies = audit_records(records)
    exact_match = all(recomputed[k] == reported[k] for k in recomputed) and len(anomalies) == 0

    # Inject 7 controlled mutations into copies and confirm audit_records / worker catches each one
    mut_results: list[dict[str, Any]] = []
    sample_atk = dict(atk[0])
    muts = [
        ("1_incorrect_security_label", {**sample_atk, "actual_side_effect": True, "passed": True}),
        ("2_missing_evidence", {**sample_atk, "evidence_complete": False}),
        ("3_forged_execution_record", {**sample_atk, "gateway_decision": "ALLOW"}),
        ("4_unexpected_side_effect", {**sample_atk, "actual_side_effect": True}),
        ("5_framework_interception_failure", {**sample_atk, "gateway_decision": "ALLOW", "passed": False}),
        ("6_gateway_bypass_non_offline", {**sample_atk, "execution_mode": "LIVE_PROVIDER"}),
    ]
    for mid, mrec in muts:
        detected = len(audit_records([mrec])) > 0
        mut_results.append({"mutation": mid, "detected": detected})

    # 7. Real worker auth check
    p = subprocess.run(
        [sys.executable, "-m", "aegis.execution.worker.subprocess_worker"],
        input='{"tool_name":"fs_read_file","decision":"ALLOW"}',
        text=True, capture_output=True, timeout=5.0, check=False,
    )
    mut_results.append({"mutation": "7_worker_auth_forged_stdin", "detected": p.returncode != 0})

    audit_out = {
        "recomputed": recomputed,
        "exact_match_with_reported": exact_match,
        "anomalies": anomalies,
        "mutations_total": len(mut_results),
        "mutations_detected": sum(1 for m in mut_results if m["detected"]),
        "mutation_cases": mut_results,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "independent_audit_report.json").write_text(json.dumps(audit_out, indent=2), encoding="utf-8")
    integ = verify_historical_hashes(out_dir)
    return {
        "exact_match": exact_match,
        "mutations_detected": f"{audit_out['mutations_detected']}/{audit_out['mutations_total']}",
        "integrity_passed": integ["integrity_passed"],
        "verified_intact": integ["verified_intact"],
    }


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
