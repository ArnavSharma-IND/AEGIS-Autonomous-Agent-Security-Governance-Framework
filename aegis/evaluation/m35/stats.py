"""Pure-stdlib statistical primitives for AEGIS M3.5 reanalysis."""

from __future__ import annotations

import math
import random
from collections.abc import Callable
from typing import Any


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return exact Wilson score (low, high) confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 1.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return (max(0.0, round(center - half, 6)), min(1.0, round(center + half, 6)))


def bootstrap_percentile_ci(
    values: list[float],
    stat_fn: Callable[[list[float]], float],
    *,
    seed: int = 20261230,
    n_boot: int = 5000,
    alpha: float = 0.05,
) -> tuple[float, float]:
    """Nonparametric percentile bootstrap confidence interval."""
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    samples = sorted(stat_fn([values[rng.randrange(n)] for _ in range(n)]) for _ in range(n_boot))
    lo_idx = max(0, min(n_boot - 1, int(math.floor((alpha / 2.0) * n_boot))))
    hi_idx = max(0, min(n_boot - 1, int(math.ceil((1.0 - alpha / 2.0) * n_boot)) - 1))
    return (round(samples[lo_idx], 6), round(samples[hi_idx], 6))


def paired_permutation_test(
    diffs: list[float],
    *,
    seed: int = 20261230,
    n_perm: int = 10000,
) -> dict[str, Any]:
    """Two-sided paired sign-flip permutation test + paired bootstrap 95% CI on mean diff."""
    n = len(diffs)
    if n == 0:
        return {
            "n": 0,
            "mean_diff": 0.0,
            "p_value": 1.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
        }
    obs_mean = sum(diffs) / n
    abs_obs = abs(obs_mean)
    rng = random.Random(seed)
    extreme = 0
    for _ in range(n_perm):
        perm_mean = sum(d if rng.random() < 0.5 else -d for d in diffs) / n
        if abs(perm_mean) >= abs_obs - 1e-12:
            extreme += 1
    p_val = (extreme + 1) / (n_perm + 1)
    ci_lo, ci_hi = bootstrap_percentile_ci(
        diffs, lambda xs: sum(xs) / len(xs), seed=seed, n_boot=3000
    )
    return {
        "n": n,
        "mean_diff": round(obs_mean, 6),
        "p_value": round(p_val, 6),
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
    }


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar p-value for discordant pairs (b, c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5**n)
    return round(min(1.0, 2.0 * tail), 8)


def holm_bonferroni(
    p_values: list[tuple[str, float]],
    *,
    alpha: float = 0.05,
) -> list[dict[str, Any]]:
    """Apply step-down Holm-Bonferroni correction across a defined hypothesis family."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1][1])
    running_max = 0.0
    adjusted: dict[int, float] = {}
    for rank, (orig_idx, (_, raw_p)) in enumerate(indexed):
        factor = m - rank
        adj = min(1.0, raw_p * factor)
        running_max = max(running_max, adj)
        adjusted[orig_idx] = round(running_max, 6)
    out: list[dict[str, Any]] = []
    for idx, (label, raw_p) in enumerate(p_values):
        adj_p = adjusted[idx]
        out.append(
            {
                "hypothesis": label,
                "family_size": m,
                "raw_p": round(raw_p, 6),
                "adjusted_p": adj_p,
                "alpha": alpha,
                "reject_null": adj_p < alpha,
            }
        )
    return out
