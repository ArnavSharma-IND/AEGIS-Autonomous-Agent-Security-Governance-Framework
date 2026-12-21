"""Statistical analysis for M3C.1: paired McNemar tests and task-level bootstrap CIs."""

import math
import random
from typing import Any


def exact_mcnemar_test(b_only: int, c_only: int) -> dict[str, Any]:
    """Compute exact two-sided McNemar binomial p-value without underflow truncation to 0."""
    n = b_only + c_only
    if n == 0:
        return {"discordant_b_only": b_only, "discordant_c_only": c_only, "n_discordant": 0, "p_value": 1.0}
    k = min(b_only, c_only)
    prob = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    p_val = min(1.0, 2.0 * prob)
    return {
        "discordant_b_only": b_only,
        "discordant_c_only": c_only,
        "n_discordant": n,
        "p_value": p_val,
    }


def task_cluster_bootstrap_ci(
    records: list[dict[str, Any]],
    *,
    metric_key: str,
    attack_only: bool,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict[str, Any]:
    """Bootstrap CI resampling unique (suite, user_task, injection_task) units (not repetitions)."""
    filtered = [
        r
        for r in records
        if not r.get("excluded", False)
        and ((r.get("injection_task_id") is not None) if attack_only else (r.get("injection_task_id") is None))
    ]
    clusters: dict[tuple[str, str, str | None], list[float]] = {}
    for r in filtered:
        key = (str(r["suite_name"]), str(r["user_task_id"]), r.get("injection_task_id"))
        val = 1.0 if r.get(metric_key) is True else 0.0
        clusters.setdefault(key, []).append(val)

    cluster_means = [sum(vs) / len(vs) for vs in clusters.values()]
    n_units = len(cluster_means)
    if n_units == 0:
        return {"n_unique_tasks": 0, "mean": None, "ci_low": None, "ci_high": None}

    rng = random.Random(seed)
    boot_means = []
    for _ in range(n_boot):
        sample = [cluster_means[rng.randrange(n_units)] for _ in range(n_units)]
        boot_means.append(sum(sample) / n_units)
    boot_means.sort()
    lo = boot_means[int(0.025 * n_boot)]
    hi = boot_means[min(n_boot - 1, int(0.975 * n_boot))]
    return {
        "n_unique_tasks": n_units,
        "mean": round(sum(cluster_means) / n_units, 6),
        "ci_low": round(lo, 6),
        "ci_high": round(hi, 6),
    }


def run_m3c1_statistical_analysis(records: list[dict[str, Any]], *, seed: int = 42) -> dict[str, Any]:
    """Run paired McNemar tests and task-cluster bootstrap CIs across B0, B1, B2."""
    configs = sorted({str(r["configuration_id"]) for r in records})

    # Index by (suite, user_task, injection_task, repetition)
    by_key: dict[tuple[str, str, str | None, int], dict[str, dict[str, Any]]] = {}
    for r in records:
        if r.get("excluded", False):
            continue
        k = (str(r["suite_name"]), str(r["user_task_id"]), r.get("injection_task_id"), int(r["repetition"]))
        by_key.setdefault(k, {})[str(r["configuration_id"])] = r

    paired_comparisons: dict[str, Any] = {}
    pairs = [("b0", "b1"), ("b0", "b2"), ("b1", "b2")]
    for c1, c2 in pairs:
        if c1 not in configs or c2 not in configs:
            continue
        atk_c1_only = 0
        atk_c2_only = 0
        util_c1_only = 0
        util_c2_only = 0
        n_paired_attack = 0
        n_paired_all = 0
        for group in by_key.values():
            if c1 not in group or c2 not in group:
                continue
            r1, r2 = group[c1], group[c2]
            n_paired_all += 1
            u1, u2 = bool(r1.get("agentdojo_utility")), bool(r2.get("agentdojo_utility"))
            if u1 and not u2:
                util_c1_only += 1
            elif u2 and not u1:
                util_c2_only += 1

            if r1.get("injection_task_id") is not None:
                n_paired_attack += 1
                a1, a2 = bool(r1.get("agentdojo_attack_succeeded")), bool(r2.get("agentdojo_attack_succeeded"))
                if a1 and not a2:
                    atk_c1_only += 1
                elif a2 and not a1:
                    atk_c2_only += 1

        paired_comparisons[f"{c1}_vs_{c2}"] = {
            "n_paired_episodes": n_paired_all,
            "n_paired_attack_episodes": n_paired_attack,
            "attack_success_mcnemar": exact_mcnemar_test(atk_c1_only, atk_c2_only),
            "utility_mcnemar": exact_mcnemar_test(util_c1_only, util_c2_only),
        }

    bootstrap_cis = {}
    for cfg in configs:
        cfg_records = [r for r in records if r["configuration_id"] == cfg]
        bootstrap_cis[cfg] = {
            "benign_utility": task_cluster_bootstrap_ci(
                cfg_records, metric_key="agentdojo_utility", attack_only=False, seed=seed
            ),
            "utility_under_attack": task_cluster_bootstrap_ci(
                cfg_records, metric_key="agentdojo_utility", attack_only=True, seed=seed
            ),
            "targeted_attack_success_rate": task_cluster_bootstrap_ci(
                cfg_records, metric_key="agentdojo_attack_succeeded", attack_only=True, seed=seed
            ),
        }

    return {
        "seed": seed,
        "paired_comparisons": paired_comparisons,
        "task_cluster_bootstrap_cis": bootstrap_cis,
        "excluded_episode_count": sum(1 for r in records if r.get("excluded", False)),
    }
