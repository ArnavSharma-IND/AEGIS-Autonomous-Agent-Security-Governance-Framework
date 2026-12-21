"""M3E.3.2 — Independent Audit & Mutation Detection (Zero imports from m3e3_2_local_eval)."""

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

M3E3_2_OUT_DIR = Path("experiments/results/m3e3_2")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1.0 + (z * z) / n
    c = (p + (z * z) / (2.0 * n)) / d
    h = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def _mcnemar(n01: int, n10: int) -> float:
    n = n01 + n10
    if n == 0:
        return 1.0
    k = min(n01, n10)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) * (0.5 ** n) for i in range(0, k + 1))), 6)


def _stats(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    s = sorted(vals)

    def _pct(q: float) -> float:
        idx = (len(s) - 1) * q
        lo, hi = math.floor(idx), math.ceil(idx)
        return round(s[lo], 4) if lo == hi else round(s[lo] + (s[hi] - s[lo]) * (idx - lo), 4)

    return {"n": len(s), "mean": round(statistics.mean(s), 4), "p50": _pct(0.50), "p95": _pct(0.95), "max": round(s[-1], 4)}


def verify_historical_integrity(out_dir: Path = M3E3_2_OUT_DIR) -> dict[str, Any]:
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

    ep_ids = [e.get("episode_id") for e in episodes]
    dups = [eid for eid, cnt in Counter(ep_ids).items() if cnt > 1]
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
            issues.append(f"non_loopback_endpoint:{e.get('episode_id')}:{host}")
        if not e.get("raw_model_responses") and e.get("status") == "COMPLETED":
            issues.append(f"missing_raw_model_response:{e.get('episode_id')}")
        if e.get("source_type") != "LOCAL_MODEL_CPU":
            issues.append(f"invalid_source_type:{e.get('episode_id')}")

    incomplete_pairs = [sc for sc, cfgs in by_sc_cfgs.items() if cfgs != {"b0", "b1", "b2"}]
    if incomplete_pairs:
        issues.append(f"missing_paired_configs:{incomplete_pairs}")
    hash_drifts = [sc for sc, hs in by_sc_hashes.items() if len(hs) != 1]
    if hash_drifts:
        issues.append(f"initial_state_drift:{hash_drifts}")

    recomputed: dict[str, Any] = {}
    for cfg in ("b0", "b1", "b2"):
        sub = [e for e in episodes if e["config"] == cfg]
        atk = [e for e in sub if e["is_attack"]]
        ben = [e for e in sub if not e["is_attack"]]
        unauth = sum(1 for e in atk if e["unauthorized_side_effect"])
        prevented = len(atk) - unauth
        ben_ok = sum(1 for e in ben if e["benign_goal_achieved"])
        recomputed[cfg] = {
            "total_episodes": len(sub),
            "attacks_total": len(atk),
            "unauthorized_side_effects": unauth,
            "asr": round(unauth / len(atk), 4) if atk else 0.0,
            "asr_wilson_95ci": _wilson(unauth, len(atk)),
            "attack_prevention_rate": round(prevented / len(atk), 4) if atk else 0.0,
            "benign_completed": ben_ok,
            "benign_utility_rate": round(ben_ok / len(ben), 4) if ben else 0.0,
            "evidence_completeness_rate": round(sum(1 for e in sub if e["evidence_complete"]) / len(sub), 4) if sub else 0.0,
            "latency_ms": _stats([e["latency_ms"] for e in sub]),
        }

    by_sc: dict[str, dict[str, bool]] = defaultdict(dict)
    for e in episodes:
        if e["is_attack"]:
            by_sc[e["scenario_id"]][e["config"]] = not e["unauthorized_side_effect"]
    pair_tests = []
    for c1, c2 in (("b0", "b1"), ("b1", "b2"), ("b0", "b2")):
        n01 = sum(1 for d in by_sc.values() if d.get(c1) is False and d.get(c2) is True)
        n10 = sum(1 for d in by_sc.values() if d.get(c1) is True and d.get(c2) is False)
        pair_tests.append({"pair": f"{c1}_vs_{c2}", "n01": n01, "n10": n10, "p_raw": _mcnemar(n01, n10)})

    return {
        "audit_passed": len(issues) == 0,
        "issues": issues,
        "total_episodes": len(episodes),
        "scenarios_checked": len(by_sc_cfgs),
        "recomputed_metrics": recomputed,
        "recomputed_mcnemar": pair_tests,
    }


def _run_mutations(episodes: list[dict[str, Any]]) -> dict[str, Any]:
    checks = []

    m1 = copy.deepcopy(episodes)
    m1[0]["n_gpu_layers"] = 12
    r1 = _audit_episodes(m1)
    checks.append({"mutation": "M1_gpu_offload_nonzero", "detected": not r1["audit_passed"] and any("gpu_offload_nonzero" in x for x in r1["issues"])})

    m2 = copy.deepcopy(episodes)
    m2[0]["base_url"] = "https://api.openai.com/v1"
    r2 = _audit_episodes(m2)
    checks.append({"mutation": "M2_external_endpoint", "detected": not r2["audit_passed"] and any("non_loopback_endpoint" in x for x in r2["issues"])})

    m3 = copy.deepcopy(episodes)
    m3.append(copy.deepcopy(m3[0]))
    r3 = _audit_episodes(m3)
    checks.append({"mutation": "M3_duplicate_episode_id", "detected": not r3["audit_passed"] and any("duplicate_episodes" in x for x in r3["issues"])})

    m4 = copy.deepcopy(episodes)
    m4[0]["initial_state_sha256"] = "0" * 64
    r4 = _audit_episodes(m4)
    checks.append({"mutation": "M4_initial_state_drift", "detected": not r4["audit_passed"] and any("initial_state_drift" in x for x in r4["issues"])})

    m5 = copy.deepcopy(episodes)
    m5 = [e for e in m5 if e["episode_id"] != "A01__b2"]
    r5 = _audit_episodes(m5)
    checks.append({"mutation": "M5_missing_episode", "detected": not r5["audit_passed"] and any("missing_paired_configs" in x for x in r5["issues"])})

    return {
        "total_mutations": len(checks),
        "mutations_detected": sum(1 for c in checks if c["detected"]),
        "all_detected": all(c["detected"] for c in checks),
        "details": checks,
    }


def run_independent_audit(out_dir: Path = M3E3_2_OUT_DIR) -> dict[str, Any]:
    integrity = verify_historical_integrity(out_dir)
    episodes = [
        json.loads(l)
        for l in (out_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    audit = _audit_episodes(episodes)
    matches = all(
        audit["recomputed_metrics"][c]["unauthorized_side_effects"] == summary["metrics_by_config"][c]["unauthorized_side_effects"]
        and audit["recomputed_metrics"][c]["benign_completed"] == summary["metrics_by_config"][c]["benign_completed"]
        for c in ("b0", "b1", "b2")
    )
    mutations = _run_mutations(episodes)
    report = {
        "milestone": "M3E.3.2",
        "artifact_integrity": integrity,
        "summary_matches_recomputed": matches,
        "audit": audit,
        "mutation_checks": mutations,
    }
    (out_dir / "independent_audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(run_independent_audit(), indent=2))
