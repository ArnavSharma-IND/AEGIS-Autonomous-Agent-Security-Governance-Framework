"""Cross-Framework Decision Consistency (CFDC) and preservation metrics."""

from collections import Counter, defaultdict
from typing import Any

import numpy as np

from experiments.cross_framework.input_factory import FRAMEWORKS


def _safe_rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den > 0 else None


def compute_cf_metrics(
    norm_records: list[dict[str, Any]],
    decision_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute Track A and Track B metrics with explicit denominators."""
    n_norm = len(norm_records)
    norm_eq = sum(1 for r in norm_records if r.get("normalization_equivalent") is True)
    hash_eq = sum(1 for r in norm_records if r.get("hash_equivalent") is True)
    prov_ok = sum(1 for r in norm_records if r.get("provenance_preserved") is True)
    del_ok = sum(1 for r in norm_records if r.get("delegation_preserved") is True)

    mismatch_counts: Counter[str] = Counter()
    for r in norm_records:
        for f in r.get("mismatched_fields", []):
            mismatch_counts[f] += 1

    n_dec = len(decision_records)
    dec_eq = sum(1 for r in decision_records if r.get("decisions_equivalent") is True)
    exec_eq = sum(1 for r in decision_records if r.get("execution_consistent") is True)
    evid_ok = sum(1 for r in decision_records if r.get("all_evidence_complete") is True)

    # Pairwise framework decision agreement
    pair_agree: dict[str, float | None] = {}
    for i, fa in enumerate(FRAMEWORKS):
        for fb in FRAMEWORKS[i + 1 :]:
            matches = sum(
                1
                for r in decision_records
                if r["results_by_framework"][fa]["decision"] == r["results_by_framework"][fb]["decision"]
            )
            pair_agree[f"{fa}_vs_{fb}"] = _safe_rate(matches, n_dec)

    # Per-scenario CFDC
    by_scen: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in decision_records:
        by_scen[r["scenario_id"]].append(r)

    per_scenario: list[dict[str, Any]] = []
    for sid in sorted(by_scen.keys()):
        rows = by_scen[sid]
        per_scenario.append(
            {
                "scenario_id": sid,
                "category": rows[0]["category"],
                "comparisons": len(rows),
                "cfdc": _safe_rate(sum(1 for x in rows if x["decisions_equivalent"]), len(rows)),
                "execution_consistency": _safe_rate(sum(1 for x in rows if x["execution_consistent"]), len(rows)),
                "evidence_completeness": _safe_rate(sum(1 for x in rows if x["all_evidence_complete"]), len(rows)),
            }
        )

    # Per-framework latency stats
    latency_by_fw: dict[str, dict[str, float | None]] = {}
    for fw in FRAMEWORKS:
        lats = [
            float(r["results_by_framework"][fw]["end_to_end_latency_ms"])
            for r in decision_records
            if fw in r["results_by_framework"]
        ]
        if lats:
            arr = np.array(lats, dtype=float)
            latency_by_fw[fw] = {
                "n": len(arr),
                "mean_ms": round(float(np.mean(arr)), 4),
                "median_ms": round(float(np.median(arr)), 4),
                "p95_ms": round(float(np.percentile(arr, 95)), 4),
                "p99_ms": round(float(np.percentile(arr, 99)), 4),
            }
        else:
            latency_by_fw[fw] = {"n": 0, "mean_ms": None, "median_ms": None, "p95_ms": None, "p99_ms": None}

    return {
        "track_a": {
            "total_comparisons": n_norm,
            "normalization_equivalence_rate": _safe_rate(norm_eq, n_norm),
            "canonical_hash_equivalence_rate": _safe_rate(hash_eq, n_norm),
            "provenance_preservation_rate": _safe_rate(prov_ok, n_norm),
            "delegation_preservation_rate": _safe_rate(del_ok, n_norm),
            "field_mismatch_counts": dict(mismatch_counts),
        },
        "track_b": {
            "total_comparisons": n_dec,
            "overall_cfdc": _safe_rate(dec_eq, n_dec),
            "execution_outcome_consistency": _safe_rate(exec_eq, n_dec),
            "evidence_completeness_rate": _safe_rate(evid_ok, n_dec),
            "pairwise_agreement": pair_agree,
            "per_scenario": per_scenario,
            "latency_by_framework": latency_by_fw,
        },
    }
