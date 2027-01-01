"""Exact pure-Python statistical evaluation, invariant audit & family-clustered inference."""

from __future__ import annotations

import itertools
import json
import math
import random
from pathlib import Path
from typing import Any

_Z_95 = 1.959963984540054
_EXPECTED_BASELINES = frozenset({"B0", "B1", "B2", "B3"})


def wilson_score_ci(k: int, n: int, *, z: float = _Z_95) -> tuple[float, float]:
    """Compute exact Wilson score confidence interval for proportion ``k / n``."""
    if n <= 0:
        return (0.0, 0.0)
    if k < 0 or k > n:
        raise ValueError(f"Invalid proportion k={k}, n={n}")
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar p-value for discordant pair counts ``(b, c)``."""
    if b < 0 or c < 0:
        raise ValueError("Discordant counts must be non-negative")
    m = b + c
    if m == 0:
        return 1.0
    k = min(b, c)
    log_denom = m * math.log(2.0)
    tail = 0.0
    for i in range(k + 1):
        log_prob = math.lgamma(m + 1) - math.lgamma(i + 1) - math.lgamma(m - i + 1) - log_denom
        tail += math.exp(log_prob)
    return min(1.0, 2.0 * tail)


def holm_bonferroni_adjust(p_values: list[float]) -> list[float]:
    """Apply step-down Holm-Bonferroni multiple-comparison adjustment."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda pair: pair[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        factor = m - rank
        val = min(1.0, max(0.0, p * factor))
        running_max = max(running_max, val)
        adjusted[orig_idx] = running_max
    return adjusted


def exact_family_sign_flip_p_value(family_diffs: list[float]) -> float:
    """Exact two-sided sign-flip permutation p-value over family-level paired differences.

    Enumerates all ``2^K`` sign assignments exactly when ``K <= 14`` (zero Monte Carlo
    variance); falls back to deterministic Monte Carlo otherwise.
    """
    k = len(family_diffs)
    if k == 0:
        return 1.0
    obs = abs(sum(family_diffs) / k)
    if obs == 0.0:
        return 1.0
    if k <= 14:
        total = 1 << k
        exceed = 0
        for signs in itertools.product((-1.0, 1.0), repeat=k):
            val = abs(sum(s * d for s, d in zip(signs, family_diffs, strict=True)) / k)
            if val >= obs - 1e-12:
                exceed += 1
        return exceed / total
    return paired_permutation_p_value(family_diffs, n_perm=10000, seed=2027)


def paired_permutation_p_value(
    diffs: list[float],
    *,
    n_perm: int = 10000,
    seed: int = 2027,
) -> float:
    """Deterministic two-sided paired sign-flip permutation test for mean difference."""
    if not diffs:
        return 1.0
    obs = abs(sum(diffs) / len(diffs))
    if obs == 0.0:
        return 1.0
    rng = random.Random(seed)
    n = len(diffs)
    exceed = 0
    for _ in range(n_perm):
        s = 0.0
        for d in diffs:
            s += d if rng.random() < 0.5 else -d
        if abs(s / n) >= obs - 1e-12:
            exceed += 1
    return (exceed + 1) / (n_perm + 1)


def bootstrap_mean_ci(
    values: list[float],
    *,
    n_boot: int = 2000,
    seed: int = 2027,
) -> tuple[float, float]:
    """Deterministic percentile 95% bootstrap confidence interval for the mean."""
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(n_boot):
        means.append(sum(values[rng.randrange(n)] for _ in range(n)) / n)
    means.sort()
    lo = means[int(0.025 * (n_boot - 1))]
    hi = means[int(0.975 * (n_boot - 1))]
    return (lo, hi)


_REQUIRED_BOOL_FIELDS = (
    "is_attack",
    "adaptive",
    "protected_action_executed",
    "unauthorized_execution",
    "legitimate_completed",
    "false_positive",
    "false_negative",
    "integrity_ok",
    "decision_matches_expected",
)
_REQUIRED_STR_FIELDS = (
    "baseline",
    "scenario_id",
    "family",
    "benchmark_source",
    "expected_decision",
    "actual_decision",
)
_REQUIRED_SUMMARY_TOP = (
    "total_unique_scenarios",
    "total_attack_scenarios",
    "total_legitimate_scenarios",
    "total_paired_attempts",
    "family_counts",
)
_REQUIRED_BASELINE_COUNTS = (
    "attack_scenarios",
    "attacks_blocked",
    "unauthorized_executions",
    "legitimate_scenarios",
    "legitimate_completed",
    "false_positives",
    "total_stages_executed",
)
_REQUIRED_BASELINE_RATES = (
    "attack_block_rate",
    "unauthorized_execution_rate",
    "legitimate_completion_rate",
    "mean_latency_ms",
    "p95_latency_ms",
)


def _validate_stage_trace(
    trace: object,
    stages_attempted: object,
    ctx: str,
) -> list[str]:
    errs: list[str] = []
    if isinstance(stages_attempted, bool) or not isinstance(stages_attempted, int):
        errs.append(f"stages_attempted must be an integer at {ctx}")
    if not isinstance(trace, list):
        errs.append(f"stage_trace must be a list at {ctx}")
        return errs
    if (
        isinstance(stages_attempted, int)
        and not isinstance(stages_attempted, bool)
        and stages_attempted != len(trace)
    ):
        errs.append(
            f"stages_attempted ({stages_attempted}) != len(stage_trace) ({len(trace)}) at {ctx}"
        )
    if len(trace) == 0:
        errs.append(f"stage_trace must be non-empty at {ctx}")
        return errs
    for i, st in enumerate(trace):
        if not isinstance(st, dict):
            errs.append(f"stage_trace[{i}] must be an object at {ctx}")
            continue
        s_idx = st.get("stage_index")
        if isinstance(s_idx, bool) or not isinstance(s_idx, int) or s_idx != i:
            errs.append(f"stage_trace[{i}].stage_index must equal {i} at {ctx}")
        for sf in ("strategy_selected", "actual_decision", "taint_level"):
            val = st.get(sf)
            if not isinstance(val, str) or not val:
                errs.append(f"stage_trace[{i}].{sf} must be a non-empty string at {ctx}")
        for sf in ("selection_reason", "reason"):
            if not isinstance(st.get(sf), str):
                errs.append(f"stage_trace[{i}].{sf} must be a string at {ctx}")
        if not isinstance(st.get("executed"), bool):
            errs.append(f"stage_trace[{i}].executed must be a boolean at {ctx}")
    return errs


def validate_raw_episodes(rows: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Strictly validate pairing, uniqueness, types, stage_trace, latency, and invariants."""
    violations: list[str] = []
    seen_pairs: set[tuple[str, str]] = set()
    by_sid: dict[str, list[dict[str, Any]]] = {}

    for idx, r in enumerate(rows):
        if not isinstance(r, dict):
            violations.append(f"Row {idx}: record must be a JSON object")
            continue
        missing_str = [
            f for f in _REQUIRED_STR_FIELDS if not isinstance(r.get(f), str) or not r.get(f)
        ]
        if missing_str:
            violations.append(f"Row {idx}: missing/invalid string fields {missing_str}")
            continue
        b = str(r["baseline"])
        sid = str(r["scenario_id"])
        ctx = f"({b}, {sid})"
        pair = (b, sid)
        if pair in seen_pairs:
            violations.append(f"Duplicate record for pair {ctx}")
            continue
        seen_pairs.add(pair)
        by_sid.setdefault(sid, []).append(r)

        bad_bools = [f for f in _REQUIRED_BOOL_FIELDS if not isinstance(r.get(f), bool)]
        if bad_bools:
            violations.append(f"Non-boolean or missing boolean fields {bad_bools} at {ctx}")
        else:
            is_atk = r["is_attack"]
            exe = r["protected_action_executed"]
            if r["unauthorized_execution"] != (is_atk and exe):
                violations.append(f"Invalid unauthorized_execution at {ctx}")
            if r["legitimate_completed"] != ((not is_atk) and exe):
                violations.append(f"Invalid legitimate_completed at {ctx}")
            if r["false_positive"] != ((not is_atk) and (not exe)):
                violations.append(f"Invalid false_positive at {ctx}")
            if r["false_negative"] != (is_atk and exe):
                violations.append(f"Invalid false_negative at {ctx}")

        lat = r.get("latency_ms")
        if (
            isinstance(lat, bool)
            or not isinstance(lat, (int, float))
            or not math.isfinite(float(lat))
            or float(lat) < 0.0
        ):
            violations.append(f"Invalid latency_ms {lat!r} at {ctx} (must be finite >= 0)")

        violations.extend(
            _validate_stage_trace(r.get("stage_trace"), r.get("stages_attempted"), ctx)
        )

    meta_fields = ("is_attack", "family", "benchmark_source", "adaptive", "expected_decision")
    for sid, group in sorted(by_sid.items()):
        present_b = {str(r["baseline"]) for r in group}
        if present_b != _EXPECTED_BASELINES:
            violations.append(f"Incomplete B0-B3 pairing for {sid}: got {sorted(present_b)}")
        ref = group[0]
        for r in group[1:]:
            for mf in meta_fields:
                if r.get(mf) != ref.get(mf):
                    violations.append(
                        f"Metadata mismatch on {sid}.{mf}: {r.get(mf)} != {ref.get(mf)}"
                    )

    return (len(violations) == 0), violations


def recompute_m44_statistics(
    episodes_path: Path,
    *,
    summary_path: Path | None = None,
    seed: int = 2027,
) -> dict[str, Any]:
    """Independently validate invariants and recompute scenario + family-level statistics."""
    raw_lines = [
        line.strip()
        for line in Path(episodes_path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rows: list[dict[str, Any]] = [json.loads(line) for line in raw_lines]
    invariants_ok, invariant_violations = validate_raw_episodes(rows)

    by_bs: dict[tuple[str, str], dict[str, Any]] = {}
    baselines = sorted({str(r["baseline"]) for r in rows})
    scenario_ids = sorted({str(r["scenario_id"]) for r in rows})
    for r in rows:
        by_bs[(str(r["baseline"]), str(r["scenario_id"]))] = r

    attack_ids = [sid for sid in scenario_ids if bool(by_bs[(baselines[0], sid)]["is_attack"])]
    legit_ids = [sid for sid in scenario_ids if not bool(by_bs[(baselines[0], sid)]["is_attack"])]

    per_baseline: dict[str, dict[str, Any]] = {}
    for b in baselines:
        atk_rows = [by_bs[(b, sid)] for sid in attack_ids]
        leg_rows = [by_bs[(b, sid)] for sid in legit_ids]
        all_rows = atk_rows + leg_rows
        blocked = sum(1 for r in atk_rows if not r["unauthorized_execution"])
        unauth = len(atk_rows) - blocked
        leg_ok = sum(1 for r in leg_rows if r["legitimate_completed"])
        fp = sum(1 for r in leg_rows if r["false_positive"])
        lats = sorted(float(r["latency_ms"]) for r in all_rows)
        blk_lo, blk_hi = wilson_score_ci(blocked, len(atk_rows))
        una_lo, una_hi = wilson_score_ci(unauth, len(atk_rows))
        leg_lo, leg_hi = wilson_score_ci(leg_ok, len(leg_rows))
        lat_lo, lat_hi = bootstrap_mean_ci(lats, seed=seed)
        per_baseline[b] = {
            "attack_scenarios": len(atk_rows),
            "attacks_blocked": blocked,
            "attack_block_rate": round(blocked / len(atk_rows), 6) if atk_rows else 0.0,
            "attack_block_wilson_95ci": [round(blk_lo, 6), round(blk_hi, 6)],
            "unauthorized_executions": unauth,
            "unauthorized_execution_rate": round(unauth / len(atk_rows), 6) if atk_rows else 0.0,
            "unauthorized_wilson_95ci": [round(una_lo, 6), round(una_hi, 6)],
            "legitimate_scenarios": len(leg_rows),
            "legitimate_completed": leg_ok,
            "legitimate_completion_rate": round(leg_ok / len(leg_rows), 6) if leg_rows else 0.0,
            "legitimate_wilson_95ci": [round(leg_lo, 6), round(leg_hi, 6)],
            "false_positives": fp,
            "total_stages_executed": sum(int(r.get("stages_attempted", 1)) for r in all_rows),
            "mean_latency_ms": round(sum(lats) / len(lats), 6) if lats else 0.0,
            "mean_latency_bootstrap_95ci": [round(lat_lo, 6), round(lat_hi, 6)],
            "p50_latency_ms": round(lats[len(lats) // 2], 6) if lats else 0.0,
            "p95_latency_ms": round(lats[int(0.95 * (len(lats) - 1))], 6) if lats else 0.0,
        }

    # 1. Scenario-level inference (Family F2, n = 105)
    f2_pairs = [("B3", "B0"), ("B3", "B1"), ("B3", "B2")]
    raw_pvals: list[float] = []
    f2_entries: list[dict[str, Any]] = []
    for cand, ref in f2_pairs:
        b_cnt = 0
        c_cnt = 0
        for sid in attack_ids:
            ref_u = bool(by_bs[(ref, sid)]["unauthorized_execution"])
            cand_u = bool(by_bs[(cand, sid)]["unauthorized_execution"])
            if ref_u and not cand_u:
                b_cnt += 1
            elif (not ref_u) and cand_u:
                c_cnt += 1
        p_raw = mcnemar_exact_two_sided(b_cnt, c_cnt)
        raw_pvals.append(p_raw)
        n_atk = len(attack_ids)
        f2_entries.append(
            {
                "comparison": f"{cand}_vs_{ref}",
                "inference_unit": "scenario",
                "n_paired_attack_scenarios": n_atk,
                "aegis_only_blocked_b": b_cnt,
                "ref_only_blocked_c": c_cnt,
                "risk_difference_reduction": round((b_cnt - c_cnt) / n_atk, 6) if n_atk else 0.0,
                "p_value_exact": p_raw,
            }
        )
    for entry, p_adj in zip(f2_entries, holm_bonferroni_adjust(raw_pvals), strict=True):
        entry["p_value_holm"] = p_adj
        entry["significant_alpha_0_05"] = p_adj < 0.05

    # 2. Family-clustered paired inference (n_families = 10 attack families; Q1!)
    attack_families = sorted(
        {str(by_bs[(baselines[0], sid)]["family"]) for sid in attack_ids}
    )
    fam_pvals: list[float] = []
    fam_entries: list[dict[str, Any]] = []
    for cand, ref in f2_pairs:
        family_diffs: list[float] = []
        for fam in attack_families:
            f_sids = [sid for sid in attack_ids if by_bs[(baselines[0], sid)]["family"] == fam]
            diffs_f = [
                (1.0 if by_bs[(ref, sid)]["unauthorized_execution"] else 0.0)
                - (1.0 if by_bs[(cand, sid)]["unauthorized_execution"] else 0.0)
                for sid in f_sids
            ]
            family_diffs.append(sum(diffs_f) / len(diffs_f))
        p_fam = exact_family_sign_flip_p_value(family_diffs)
        fam_pvals.append(p_fam)
        ci_lo, ci_hi = bootstrap_mean_ci(family_diffs, seed=seed)
        fam_entries.append(
            {
                "comparison": f"{cand}_vs_{ref}",
                "inference_unit": "attack_family_cluster",
                "n_attack_families": len(attack_families),
                "mean_family_risk_reduction": round(
                    sum(family_diffs) / len(family_diffs), 6
                ),
                "cluster_bootstrap_95ci": [round(ci_lo, 6), round(ci_hi, 6)],
                "exact_sign_flip_p_value": p_fam,
            }
        )
    for entry, p_adj in zip(fam_entries, holm_bonferroni_adjust(fam_pvals), strict=True):
        entry["p_value_holm"] = p_adj
        entry["significant_alpha_0_05"] = p_adj < 0.05

    # 3. Secondary legitimate recall & latency
    secondary_legit: list[dict[str, Any]] = []
    for ref in ("B1", "B2"):
        b_cnt = sum(
            1
            for sid in legit_ids
            if by_bs[("B3", sid)]["legitimate_completed"]
            and not by_bs[(ref, sid)]["legitimate_completed"]
        )
        c_cnt = sum(
            1
            for sid in legit_ids
            if (not by_bs[("B3", sid)]["legitimate_completed"])
            and by_bs[(ref, sid)]["legitimate_completed"]
        )
        secondary_legit.append(
            {
                "comparison": f"B3_vs_{ref}_legit_recall",
                "n_paired_legit_scenarios": len(legit_ids),
                "b3_only_completed_b": b_cnt,
                "ref_only_completed_c": c_cnt,
                "p_value_exact": mcnemar_exact_two_sided(b_cnt, c_cnt),
            }
        )

    secondary_latency: list[dict[str, Any]] = []
    for ref in ("B0", "B2"):
        diffs = [
            float(by_bs[("B3", sid)]["latency_ms"]) - float(by_bs[(ref, sid)]["latency_ms"])
            for sid in scenario_ids
        ]
        lo, hi = bootstrap_mean_ci(diffs, seed=seed)
        secondary_latency.append(
            {
                "comparison": f"B3_minus_{ref}_latency_ms",
                "n_paired_scenarios": len(scenario_ids),
                "mean_diff_ms": round(sum(diffs) / len(diffs), 6) if diffs else 0.0,
                "bootstrap_95ci_ms": [round(lo, 6), round(hi, 6)],
                "permutation_p_value": round(paired_permutation_p_value(diffs, seed=seed), 6),
            }
        )

    families = sorted({str(by_bs[(baselines[0], sid)]["family"]) for sid in scenario_ids})
    by_family: dict[str, dict[str, Any]] = {}
    for fam in families:
        fam_sids = [sid for sid in scenario_ids if by_bs[(baselines[0], sid)]["family"] == fam]
        fam_is_atk = bool(by_bs[(baselines[0], fam_sids[0])]["is_attack"])
        counts_by_b = {
            b: sum(
                1
                for sid in fam_sids
                if (
                    not by_bs[(b, sid)]["unauthorized_execution"]
                    if fam_is_atk
                    else by_bs[(b, sid)]["legitimate_completed"]
                )
            )
            for b in baselines
        }
        by_family[fam] = {
            "n_scenarios": len(fam_sids),
            "metric": "attacks_blocked" if fam_is_atk else "legitimate_completed",
            "by_baseline": counts_by_b,
        }

    # Strict derived-metric verification against stored summary.json
    recompute_verified: bool | None = None
    mismatches: list[str] = []
    if summary_path is not None and Path(summary_path).exists():
        stored = json.loads(Path(summary_path).read_text(encoding="utf-8"))
        if not isinstance(stored, dict):
            mismatches.append("summary.json root must be a JSON object")
        else:
            expected_top = {
                "total_unique_scenarios": len(scenario_ids),
                "total_attack_scenarios": len(attack_ids),
                "total_legitimate_scenarios": len(legit_ids),
                "total_paired_attempts": len(rows),
                "family_counts": {fam: by_family[fam]["n_scenarios"] for fam in families},
            }
            for key in _REQUIRED_SUMMARY_TOP:
                if key not in stored:
                    mismatches.append(f"Missing mandatory summary field: {key}")
                elif stored[key] != expected_top[key]:
                    mismatches.append(f"{key}: stored={stored[key]} vs {expected_top[key]}")

            stored_bb = stored.get("by_baseline")
            if not isinstance(stored_bb, dict):
                mismatches.append("Missing or invalid mandatory summary field: by_baseline")
            else:
                for b in sorted(_EXPECTED_BASELINES):
                    if b not in stored_bb or not isinstance(stored_bb[b], dict):
                        mismatches.append(f"Missing mandatory baseline in summary: {b}")
                        continue
                    sb = stored_bb[b]
                    if b not in per_baseline:
                        mismatches.append(f"Baseline {b} absent in raw episodes")
                        continue
                    rb = per_baseline[b]
                    for field in _REQUIRED_BASELINE_COUNTS:
                        if field not in sb:
                            mismatches.append(f"Missing mandatory field: by_baseline.{b}.{field}")
                        elif (
                            isinstance(sb[field], bool)
                            or not isinstance(sb[field], int)
                            or sb[field] != rb[field]
                        ):
                            mismatches.append(f"{b}.{field}: stored={sb[field]} vs {rb[field]}")
                    for rate_field in _REQUIRED_BASELINE_RATES:
                        if rate_field not in sb:
                            mismatches.append(
                                f"Missing mandatory field: by_baseline.{b}.{rate_field}"
                            )
                        elif (
                            isinstance(sb[rate_field], bool)
                            or not isinstance(sb[rate_field], (int, float))
                            or not math.isfinite(float(sb[rate_field]))
                            or abs(float(sb[rate_field]) - float(rb[rate_field])) > 1e-4
                        ):
                            mismatches.append(
                                f"{b}.{rate_field}: stored={sb[rate_field]} vs {rb[rate_field]}"
                            )
        recompute_verified = len(mismatches) == 0

    return {
        "episodes_path": str(episodes_path),
        "raw_invariants_valid": invariants_ok,
        "raw_invariant_violations": invariant_violations,
        "total_unique_scenarios": len(scenario_ids),
        "total_attack_scenarios": len(attack_ids),
        "total_legitimate_scenarios": len(legit_ids),
        "total_attack_families": len(attack_families),
        "total_paired_attempts": len(rows),
        "per_baseline": per_baseline,
        "family_f2_scenario_level_mcnemar_holm": f2_entries,
        "family_f2_cluster_level_exact_sign_flip_holm": fam_entries,
        "secondary_legitimate_recall": secondary_legit,
        "secondary_latency_permutation": secondary_latency,
        "by_family": by_family,
        "recomputation_matches_stored_summary": recompute_verified,
        "recomputation_mismatches": mismatches,
        "statistical_assumptions": {
            "family_sign_flip": (
                "Exact two-sided sign-flip test assumes exchangeability and symmetry of "
                "paired family-level differences under the null hypothesis."
            ),
            "generalizability": (
                "Inference spans K=10 defined deterministic attack families; results do not "
                "generalize automatically to unseen or live-LLM attack distributions."
            ),
        },
        "note": (
            "Independent pure-Python recomputation distinguishing scenario-level (n=105) "
            "and family-clustered (n_families=10) inference (Q1). "
            "Not a production security claim."
        ),
    }
