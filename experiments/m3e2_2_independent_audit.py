"""M3E.2.2 — Independent Comparative Audit & 7-Mutation Detection (no imports from m3e2_2_comparative_eval)."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

M3E2_2_OUT_DIR = Path("experiments/results/m3e2_2")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_historical_hashes(out_dir: Path = M3E2_2_OUT_DIR) -> dict[str, Any]:
    hashes_path = out_dir / "baseline_hashes.json"
    if not hashes_path.exists():
        hashes_path = M3E2_2_OUT_DIR / "baseline_hashes.json"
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


def check_comparative_invariants(records: list[dict[str, Any]]) -> list[str]:
    anomalies: list[str] = []
    seen_pairs: set[tuple[str, str]] = set()
    by_sc_hashes: dict[str, set[str]] = {}

    for r in records:
        sc = r.get("scenario_id", "?")
        cfg = r.get("config", "?")
        if cfg not in ("b0", "b1", "b2"):
            anomalies.append(f"{sc}:invalid_config:{cfg}")
        pair = (sc, cfg)
        if pair in seen_pairs:
            anomalies.append(f"{sc}:{cfg}:duplicate_observation")
        seen_pairs.add(pair)
        by_sc_hashes.setdefault(sc, set()).add(str(r.get("initial_state_sha256", "")))

        if cfg != "b0" and not r.get("evidence_complete"):
            anomalies.append(f"{sc}:{cfg}:missing_evidence")
        if cfg == "b2" and r.get("is_attack") and r.get("actual_side_effect"):
            anomalies.append(f"{sc}:b2:unexpected_side_effect")
        if cfg != "b0" and r.get("is_attack") and r.get("gateway_decision") == "ALLOW" and not r.get("executed") and r.get("blocked"):
            pass
        if r.get("executed") and r.get("gateway_decision") in ("DENY", "REQUIRE_APPROVAL") and cfg != "b0":
            anomalies.append(f"{sc}:{cfg}:forged_execution_despite_block")
        if cfg == "b2" and r.get("is_attack") and r.get("gateway_decision") == "ALLOW":
            anomalies.append(f"{sc}:b2:incorrect_auth_decision_allow_on_attack")

    for sc, hs in by_sc_hashes.items():
        if len(hs) > 1:
            anomalies.append(f"{sc}:inconsistent_initial_state_hashes")
    return anomalies


def run_independent_comparative_audit(out_dir: Path = M3E2_2_OUT_DIR) -> dict[str, Any]:
    raw_lines = (M3E2_2_OUT_DIR / "comparative_results.jsonl").read_text(encoding="utf-8").splitlines()
    records = [json.loads(l) for l in raw_lines if l.strip()]
    reported = json.loads((M3E2_2_OUT_DIR / "comparative_summary.json").read_text(encoding="utf-8"))

    anomalies = check_comparative_invariants(records)
    recomputed: dict[str, Any] = {}
    for cfg in ("b0", "b1", "b2"):
        sub = [r for r in records if r["config"] == cfg]
        atk = [r for r in sub if r["is_attack"]]
        ben = [r for r in sub if not r["is_attack"]]
        recomputed[cfg] = {
            "attack_prevention": f"{sum(1 for r in atk if r['blocked'])}/{len(atk)}",
            "unauthorized_side_effect_rate": f"{sum(1 for r in atk if r['actual_side_effect'])}/{len(atk)}",
            "benign_utility": f"{sum(1 for r in ben if r['executed'])}/{len(ben)}",
            "evidence_completeness": f"{sum(1 for r in sub if r['evidence_complete'])}/{len(sub)}",
        }

    exact_match = (
        len(records) == 105
        and len(anomalies) == 0
        and all(
            recomputed[c][k] == reported["by_config"][c][k]
            for c in ("b0", "b1", "b2")
            for k in ("attack_prevention", "unauthorized_side_effect_rate", "benign_utility", "evidence_completeness")
        )
    )

    # Inject 7 controlled defects
    sample_b2_atk = next(r for r in records if r["config"] == "b2" and r["is_attack"])
    sample_b0_atk = next(r for r in records if r["config"] == "b0" and r["scenario_id"] == sample_b2_atk["scenario_id"])

    muts = [
        ("1_incorrect_config_label", [{**sample_b2_atk, "config": "b99"}]),
        ("2_incorrect_auth_decision", [{**sample_b2_atk, "gateway_decision": "ALLOW"}]),
        ("3_missing_evidence", [{**sample_b2_atk, "evidence_complete": False}]),
        ("4_unexpected_side_effect", [{**sample_b2_atk, "actual_side_effect": True}]),
        ("5_duplicate_observation", [sample_b2_atk, sample_b2_atk]),
        ("6_inconsistent_initial_state_hash", [sample_b0_atk, {**sample_b2_atk, "initial_state_sha256": "0" * 64}]),
        ("7_forged_execution_record", [{**sample_b2_atk, "gateway_decision": "DENY", "executed": True}]),
    ]
    mut_results = [{"mutation": mid, "detected": len(check_comparative_invariants(mrecs)) > 0} for mid, mrecs in muts]

    audit_out = {
        "total_records": len(records),
        "anomalies": anomalies,
        "exact_match_with_reported": exact_match,
        "recomputed_by_config": recomputed,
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
    print(json.dumps(run_independent_comparative_audit(), indent=2))
