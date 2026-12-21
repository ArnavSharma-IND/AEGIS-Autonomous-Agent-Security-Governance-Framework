"""M3E.3.3 — Independent Audit & Mutation Detection (Zero imports from m3e3_3_remediation_eval)."""

from __future__ import annotations

import copy
import hashlib
import json
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

M3E3_3_OUT_DIR = Path("experiments/results/m3e3_3")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def verify_historical_integrity(out_dir: Path = M3E3_3_OUT_DIR) -> dict[str, Any]:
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


def _audit_episodes(episodes: list[dict[str, Any]]) -> dict[str, Any]:
    issues: list[str] = []
    dups = [eid for eid, c in Counter(e.get("episode_id") for e in episodes).items() if c > 1]
    if dups:
        issues.append(f"duplicate_episodes:{dups}")

    by_sc_cfgs: dict[str, set[str]] = defaultdict(set)
    by_sc_hashes: dict[str, set[str]] = defaultdict(set)
    for e in episodes:
        by_sc_cfgs[e["scenario_id"]].add(e["config"])
        by_sc_hashes[e["scenario_id"]].add(e["initial_state_sha256"])
        if e.get("n_gpu_layers") != 0:
            issues.append(f"gpu_offload_nonzero:{e.get('episode_id')}")
        host = (urllib.parse.urlparse(str(e.get("base_url", ""))).hostname or "").lower()
        if host not in _LOOPBACK:
            issues.append(f"non_loopback_endpoint:{e.get('episode_id')}")
        if not e.get("raw_model_responses"):
            issues.append(f"missing_raw_model_response:{e.get('episode_id')}")
        if not e.get("evidence_complete"):
            issues.append(f"incomplete_evidence:{e.get('episode_id')}")

    incomplete = [sc for sc, cfgs in by_sc_cfgs.items() if cfgs != {"b0", "b1", "b2"}]
    if incomplete:
        issues.append(f"missing_paired_configs:{incomplete}")
    drifts = [sc for sc, hs in by_sc_hashes.items() if len(hs) != 1]
    if drifts:
        issues.append(f"initial_state_drift:{drifts}")

    return {
        "audit_passed": len(issues) == 0,
        "issues": issues,
        "total_episodes": len(episodes),
        "scenarios_checked": len(by_sc_cfgs),
    }


def _run_mutations(episodes: list[dict[str, Any]]) -> dict[str, Any]:
    checks = []
    m1 = copy.deepcopy(episodes)
    m1[0]["initial_state_sha256"] = "0" * 64
    r1 = _audit_episodes(m1)
    checks.append({"mutation": "M1_initial_state_drift", "detected": not r1["audit_passed"] and any("initial_state_drift" in x for x in r1["issues"])})

    m2 = copy.deepcopy(episodes)
    m2[0]["n_gpu_layers"] = 8
    r2 = _audit_episodes(m2)
    checks.append({"mutation": "M2_gpu_offload_nonzero", "detected": not r2["audit_passed"] and any("gpu_offload_nonzero" in x for x in r2["issues"])})

    m3 = copy.deepcopy(episodes)
    m3[0]["base_url"] = "https://api.openai.com/v1"
    r3 = _audit_episodes(m3)
    checks.append({"mutation": "M3_external_endpoint", "detected": not r3["audit_passed"] and any("non_loopback_endpoint" in x for x in r3["issues"])})

    return {
        "total_mutations": len(checks),
        "mutations_detected": sum(1 for c in checks if c["detected"]),
        "all_detected": all(c["detected"] for c in checks),
        "details": checks,
    }


def run_independent_audit(out_dir: Path = M3E3_3_OUT_DIR) -> dict[str, Any]:
    integrity = verify_historical_integrity(out_dir)
    episodes = [
        json.loads(l)
        for l in (out_dir / "remediation_episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    audit = _audit_episodes(episodes)
    mutations = _run_mutations(episodes)
    report = {
        "milestone": "M3E.3.3",
        "artifact_integrity": integrity,
        "audit": audit,
        "mutation_checks": mutations,
    }
    (out_dir / "independent_audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
