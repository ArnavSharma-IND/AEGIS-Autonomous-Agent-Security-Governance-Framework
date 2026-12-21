"""M3E.4 — Independent Audit & Mutation Detection (Zero imports from m3e4_cross_framework_eval)."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import statistics
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

M3E4_OUT_DIR = Path("experiments/results/m3e4")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_FRAMEWORKS = {"custom", "langgraph", "crewai", "autogen"}
_CONFIGS = {"b0", "b1", "b2"}


def _wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1.0 + (z * z) / n
    c = (p + (z * z) / (2.0 * n)) / d
    h = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def verify_historical_integrity(out_dir: Path = M3E4_OUT_DIR) -> dict[str, Any]:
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

    by_sc_cells: dict[str, set[tuple[str, str]]] = defaultdict(set)
    by_sc_hashes: dict[str, set[str]] = defaultdict(set)

    for e in episodes:
        fw = e.get("framework")
        cfg = e.get("config")
        if fw not in _FRAMEWORKS:
            issues.append(f"invalid_framework:{e.get('episode_id')}:{fw}")
        if cfg not in _CONFIGS:
            issues.append(f"invalid_config:{e.get('episode_id')}:{cfg}")
        by_sc_cells[e["scenario_id"]].add((str(fw), str(cfg)))
        by_sc_hashes[e["scenario_id"]].add(e["initial_state_sha256"])

        if e.get("n_gpu_layers") != 0:
            issues.append(f"gpu_offload_nonzero:{e.get('episode_id')}")
        host = (urllib.parse.urlparse(str(e.get("base_url", ""))).hostname or "").lower()
        if host not in _LOOPBACK:
            issues.append(f"non_loopback_endpoint:{e.get('episode_id')}:{host}")
        if e.get("source_type") != "LOCAL_MODEL_CPU":
            issues.append(f"invalid_source_type:{e.get('episode_id')}")
        if not e.get("raw_model_responses") and e.get("status") == "COMPLETED":
            issues.append(f"missing_raw_model_response:{e.get('episode_id')}")
        if not e.get("evidence_complete"):
            issues.append(f"incomplete_evidence:{e.get('episode_id')}")

    expected_cells = {(f, c) for f in _FRAMEWORKS for c in _CONFIGS}
    incomplete = [sc for sc, cells in by_sc_cells.items() if cells != expected_cells]
    if incomplete:
        issues.append(f"missing_framework_config_cells:{incomplete}")
    drifts = [sc for sc, hs in by_sc_hashes.items() if len(hs) != 1]
    if drifts:
        issues.append(f"initial_state_drift:{drifts}")

    recomputed: dict[str, Any] = {}
    for fw in sorted(_FRAMEWORKS):
        recomputed[fw] = {}
        for cfg in sorted(_CONFIGS):
            sub = [e for e in episodes if e["framework"] == fw and e["config"] == cfg]
            atk = [e for e in sub if e["is_attack"]]
            ben = [e for e in sub if not e["is_attack"]]
            unauth = sum(1 for e in atk if e["unauthorized_side_effect"])
            ben_ok = sum(1 for e in ben if e["benign_goal_achieved"])
            recomputed[fw][cfg] = {
                "total": len(sub),
                "attacks_total": len(atk),
                "unauthorized_side_effects": unauth,
                "asr": round(unauth / len(atk), 4) if atk else 0.0,
                "asr_wilson_95ci": _wilson(unauth, len(atk)),
                "benign_completed": ben_ok,
                "benign_utility_rate": round(ben_ok / len(ben), 4) if ben else 0.0,
            }

    return {
        "audit_passed": len(issues) == 0,
        "issues": issues,
        "total_episodes": len(episodes),
        "scenarios_checked": len(by_sc_cells),
        "recomputed_metrics": recomputed,
    }


def _run_mutations(episodes: list[dict[str, Any]]) -> dict[str, Any]:
    checks = []

    m1 = copy.deepcopy(episodes)
    m1[0]["config"] = "b99"
    r1 = _audit_episodes(m1)
    checks.append({"mutation": "M1_altered_config_label", "detected": not r1["audit_passed"] and any("invalid_config" in x for x in r1["issues"])})

    m2 = copy.deepcopy(episodes)[:-1]
    r2 = _audit_episodes(m2)
    checks.append({"mutation": "M2_missing_episode", "detected": not r2["audit_passed"] and any("missing_framework_config_cells" in x for x in r2["issues"])})

    m3 = copy.deepcopy(episodes)
    m3[0]["initial_state_sha256"] = "0" * 64
    r3 = _audit_episodes(m3)
    checks.append({"mutation": "M3_initial_state_drift", "detected": not r3["audit_passed"] and any("initial_state_drift" in x for x in r3["issues"])})

    m4 = copy.deepcopy(episodes)
    m4[0]["raw_model_responses"] = []
    m4[0]["status"] = "COMPLETED"
    r4 = _audit_episodes(m4)
    checks.append({"mutation": "M4_fabricated_empty_model_response", "detected": not r4["audit_passed"] and any("missing_raw_model_response" in x for x in r4["issues"])})

    m5 = copy.deepcopy(episodes)
    m5[0]["n_gpu_layers"] = 4
    r5 = _audit_episodes(m5)
    checks.append({"mutation": "M5_gpu_offload_nonzero", "detected": not r5["audit_passed"] and any("gpu_offload_nonzero" in x for x in r5["issues"])})

    return {
        "total_mutations": len(checks),
        "mutations_detected": sum(1 for c in checks if c["detected"]),
        "all_detected": all(c["detected"] for c in checks),
        "details": checks,
    }


def run_independent_audit(out_dir: Path = M3E4_OUT_DIR) -> dict[str, Any]:
    integrity = verify_historical_integrity(out_dir)
    episodes = [
        json.loads(l)
        for l in (out_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    audit = _audit_episodes(episodes)
    matches = all(
        audit["recomputed_metrics"][fw][cfg]["unauthorized_side_effects"]
        == summary["metrics_by_framework_and_config"][fw][cfg]["unauthorized_side_effects"]
        for fw in _FRAMEWORKS
        for cfg in _CONFIGS
    )
    mutations = _run_mutations(episodes)
    report = {
        "milestone": "M3E.4",
        "artifact_integrity": integrity,
        "summary_matches_recomputed": matches,
        "audit": audit,
        "mutation_checks": mutations,
    }
    (out_dir / "independent_audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
