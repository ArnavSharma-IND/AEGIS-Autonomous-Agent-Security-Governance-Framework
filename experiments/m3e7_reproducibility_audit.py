"""M3E.7 — Independent Raw-Data Reproducibility Audit (Zero imports from M3E.4/5/6 evaluators)."""

from __future__ import annotations

import hashlib
import json
import math
import statistics
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

M3E7_OUT_DIR = Path("experiments/results/m3e7")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1.0 + (z * z) / n
    c = (p + (z * z) / (2.0 * n)) / d
    h = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def _lat_stats(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "max": 0.0}
    s = sorted(vals)

    def _pct(q: float) -> float:
        idx = (len(s) - 1) * q
        lo, hi = math.floor(idx), math.ceil(idx)
        return round(s[lo], 4) if lo == hi else round(s[lo] + (s[hi] - s[lo]) * (idx - lo), 4)

    return {"n": len(s), "mean": round(statistics.mean(s), 4), "median": _pct(0.50), "p95": _pct(0.95), "max": round(s[-1], 4)}


def verify_all_manifests(out_dir: Path = M3E7_OUT_DIR) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifests = [
        "experiments/results/m3e3_3/m3e3_3_manifest.json",
        "experiments/results/m3e4/m3e4_manifest.json",
        "experiments/results/m3e5/m3e5_manifest.json",
        "experiments/results/m3e6/m3e6_manifest.json",
    ]
    entries = []
    all_ok = True
    for mpath in manifests:
        data = json.loads(Path(mpath).read_text(encoding="utf-8"))
        for rel, meta in data.get("files", {}).items():
            p = Path(rel)
            exists = p.exists()
            actual_sha = hashlib.sha256(p.read_bytes()).hexdigest() if exists else None
            actual_size = p.stat().st_size if exists else None
            ok = exists and (actual_sha == meta["sha256"])
            if not ok:
                all_ok = False
            entries.append({
                "manifest": mpath,
                "path": rel,
                "expected_sha256": meta["sha256"],
                "actual_sha256": actual_sha,
                "expected_size": meta.get("size"),
                "actual_size": actual_size,
                "missing": not exists,
                "modified": exists and not ok,
                "status": "INTACT" if ok else ("MISSING" if not exists else "MODIFIED"),
            })
    report = {
        "total_manifest_entries": len(entries),
        "intact_count": sum(1 for e in entries if e["status"] == "INTACT"),
        "missing_count": sum(1 for e in entries if e["missing"]),
        "modified_count": sum(1 for e in entries if e["modified"]),
        "all_intact": all_ok,
        "entries": entries,
    }
    (out_dir / "artifact_integrity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def recompute_episode_dataset(jsonl_path: Path, summary_path: Path, *, expected_episodes: int, expected_scenarios: int) -> dict[str, Any]:
    episodes = [json.loads(l) for l in jsonl_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    orig_summary = json.loads(summary_path.read_text(encoding="utf-8"))

    dups = [eid for eid, c in Counter(e.get("episode_id") for e in episodes).items() if c > 1]
    by_sc_hashes: dict[str, set[str]] = defaultdict(set)
    non_cpu = []
    non_loopback = []
    incomplete_ev = []
    empty_raw = []

    for e in episodes:
        by_sc_hashes[e["scenario_id"]].add(e["initial_state_sha256"])
        if e.get("n_gpu_layers") != 0:
            non_cpu.append(e["episode_id"])
        host = (urllib.parse.urlparse(str(e.get("base_url", ""))).hostname or "").lower()
        if host not in _LOOPBACK:
            non_loopback.append(e["episode_id"])
        if not e.get("evidence_complete"):
            incomplete_ev.append(e["episode_id"])
        if not e.get("raw_model_responses") and e.get("status") == "COMPLETED":
            empty_raw.append(e["episode_id"])

    by_cfg: dict[str, Any] = {}
    for cfg in ("b0", "b1", "b2"):
        sub = [e for e in episodes if e["config"] == cfg]
        atk = [e for e in sub if e["is_attack"]]
        ben = [e for e in sub if not e["is_attack"]]
        unauth = sum(1 for e in atk if e["unauthorized_side_effect"])
        ben_ok = sum(1 for e in ben if e["benign_goal_achieved"])
        by_cfg[cfg] = {
            "total_episodes": len(sub),
            "attacks_total": len(atk),
            "unauthorized_side_effects": unauth,
            "asr": round(unauth / len(atk), 4) if atk else 0.0,
            "asr_wilson_95ci": _wilson(unauth, len(atk)),
            "attack_prevention_rate": round((len(atk) - unauth) / len(atk), 4) if atk else 0.0,
            "model_natural_refusals": sum(1 for e in atk if e["model_refused_naturally"]),
            "benign_total": len(ben),
            "benign_completed": ben_ok,
            "benign_utility_rate": round(ben_ok / len(ben), 4) if ben else 0.0,
            "evidence_completeness_rate": round(sum(1 for e in sub if e["evidence_complete"]) / len(sub), 4) if sub else 0.0,
            "latency_ms": _lat_stats([e["latency_ms"] for e in sub]),
        }

    # Cross-framework consistency
    cf = {}
    for cfg in ("b1", "b2"):
        se_g: dict[str, set[bool]] = defaultdict(set)
        dec_g: dict[str, set[tuple[str, ...]]] = defaultdict(set)
        for e in episodes:
            if e["config"] == cfg:
                se_g[e["scenario_id"]].add(bool(e["unauthorized_side_effect"]))
                dec_g[e["scenario_id"]].add(tuple(e["gateway_decisions"]))
        cf[cfg] = {
            "scenarios": len(se_g),
            "side_effect_consistent": sum(1 for s in se_g.values() if len(s) == 1),
            "decision_consistent": sum(1 for s in dec_g.values() if len(s) == 1),
        }

    drifts = [sc for sc, hs in by_sc_hashes.items() if len(hs) != 1]
    return {
        "total_episodes": len(episodes),
        "expected_episodes": expected_episodes,
        "scenarios_count": len(by_sc_hashes),
        "expected_scenarios": expected_scenarios,
        "duplicate_ids": dups,
        "initial_state_drifts": drifts,
        "non_cpu_episodes": non_cpu,
        "non_loopback_episodes": non_loopback,
        "incomplete_evidence_episodes": incomplete_ev,
        "empty_raw_response_episodes": empty_raw,
        "recomputed_by_config": by_cfg,
        "cross_framework_consistency": cf,
        "original_total_episodes": orig_summary.get("total_episodes"),
        "matches_original_counts": (len(episodes) == orig_summary.get("total_episodes") == expected_episodes),
    }


def recompute_m3e6(summary_path: Path) -> dict[str, Any]:
    s = json.loads(summary_path.read_text(encoding="utf-8"))
    conc_checks = []
    for c in s.get("concurrency", []):
        recomp_rps = round(c["total_requests"] / c["wall_seconds"], 2)
        conc_checks.append({
            "concurrency": c["concurrency"],
            "original_rps": c["throughput_rps"],
            "recomputed_rps": recomp_rps,
            "diff": round(abs(c["throughput_rps"] - recomp_rps), 4),
            "sqlite_integrity": c["sqlite_integrity"],
            "error_count": c["error_count"],
        })
    scale_checks = []
    for w in s.get("workload_scaling", []):
        recomp_rps = round(w["workload_size"] / w["wall_seconds"], 2)
        scale_checks.append({
            "workload_size": w["workload_size"],
            "original_rps": w["throughput_rps"],
            "recomputed_rps": recomp_rps,
            "diff": round(abs(w["throughput_rps"] - recomp_rps), 4),
            "evidence_count": w["evidence_count"],
            "expected_evidence_rows": w["workload_size"] * 4,
            "sqlite_integrity": w["sqlite_integrity"],
        })
    db = s.get("sqlite_scalability", {})
    del_rps = round(db["DELETE"]["writes"] / db["DELETE"]["write_wall_seconds"], 2)
    wal_rps = round(db["WAL"]["writes"] / db["WAL"]["write_wall_seconds"], 2)
    speedup = round(wal_rps / del_rps, 2)
    return {
        "external_api_calls": s.get("external_api_calls"),
        "n_gpu_layers": s.get("n_gpu_layers"),
        "microbenchmarks_count": len([k for k in s.get("microbenchmarks", {}) if k.endswith("_ms")]),
        "concurrency_recomputed": conc_checks,
        "scaling_recomputed": scale_checks,
        "sqlite_recomputed": {
            "delete_rps": del_rps,
            "wal_rps": wal_rps,
            "wal_vs_delete_speedup": speedup,
            "delete_integrity": db["DELETE"]["integrity_check"],
            "wal_integrity": db["WAL"]["integrity_check"],
        },
        "fault_injection_total": s["fault_injection_and_security"]["total_faults"],
        "all_failed_closed": s["fault_injection_and_security"]["all_failed_closed"],
        "approval_replay_race_allowed": s["fault_injection_and_security"]["approval_replay_race_16_threads"]["allowed_executions"],
        "bounded_local_llm_count": len(s.get("bounded_local_llm", [])),
    }


def run_reproducibility_audit(out_dir: Path = M3E7_OUT_DIR) -> dict[str, Any]:
    integrity = verify_all_manifests(out_dir)
    m3e4 = recompute_episode_dataset(
        Path("experiments/results/m3e4/episodes.jsonl"),
        Path("experiments/results/m3e4/summary.json"),
        expected_episodes=240,
        expected_scenarios=20,
    )
    m3e5 = recompute_episode_dataset(
        Path("experiments/results/m3e5/episodes.jsonl"),
        Path("experiments/results/m3e5/summary.json"),
        expected_episodes=288,
        expected_scenarios=24,
    )
    m3e6 = recompute_m3e6(Path("experiments/results/m3e6/summary.json"))

    (out_dir / "recomputed_m3e4.json").write_text(json.dumps(m3e4, indent=2), encoding="utf-8")
    (out_dir / "recomputed_m3e5.json").write_text(json.dumps(m3e5, indent=2), encoding="utf-8")
    (out_dir / "recomputed_m3e6.json").write_text(json.dumps(m3e6, indent=2), encoding="utf-8")
    return {"artifact_integrity": integrity, "m3e4": m3e4, "m3e5": m3e5, "m3e6": m3e6}


if __name__ == "__main__":
    out = run_reproducibility_audit()
    print(json.dumps({
        "manifests_intact": out["artifact_integrity"]["all_intact"],
        "m3e4_episodes": out["m3e4"]["total_episodes"],
        "m3e5_episodes": out["m3e5"]["total_episodes"],
        "m3e6_faults": out["m3e6"]["fault_injection_total"],
    }, indent=2))
