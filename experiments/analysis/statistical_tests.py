"""Numerically stable statistical analysis utilities for AEGIS benchmarks."""

import math
from typing import Any

import numpy as np


def bootstrap_ci(
    values: list[float],
    *,
    n_bootstrap: int = 1000,
    alpha: float = 0.05,
    seed: int = 42,
) -> tuple[float, float] | None:
    """Compute percentile bootstrap confidence interval for the mean."""
    if len(values) < 2:
        return None
    arr = np.array(values, dtype=float)
    if np.all(arr == arr[0]):
        val = round(float(arr[0]), 6)
        return (val, val)
    rng = np.random.default_rng(seed)
    means = np.empty(n_bootstrap, dtype=float)
    n = len(arr)
    for i in range(n_bootstrap):
        sample = rng.choice(arr, size=n, replace=True)
        means[i] = float(np.mean(sample))
    low = float(np.percentile(means, 100.0 * (alpha / 2.0)))
    high = float(np.percentile(means, 100.0 * (1.0 - alpha / 2.0)))
    return (round(low, 6), round(high, 6))


def descriptive_stats(values: list[float]) -> dict[str, float | int | tuple[float, float] | None]:
    """Compute mean, median, std, and 95% bootstrap CI."""
    if not values:
        return {"n": 0, "mean": None, "median": None, "std": None, "ci_95": None}
    arr = np.array(values, dtype=float)
    std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0
    return {
        "n": len(arr),
        "mean": round(float(np.mean(arr)), 4),
        "median": round(float(np.median(arr)), 4),
        "std": round(std, 4),
        "ci_95": bootstrap_ci(values),
    }


def _log_binom_pmf(i: int, n: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * math.log(2.0)


def mcnemar_exact_test(outcomes_a: list[bool], outcomes_b: list[bool]) -> dict[str, Any]:
    """Numerically stable exact two-sided McNemar test on paired binary outcomes."""
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError("Paired outcome lists must have equal length")
    b = sum(1 for a, c in zip(outcomes_a, outcomes_b, strict=True) if a and not c)
    c = sum(1 for a, d in zip(outcomes_a, outcomes_b, strict=True) if not a and d)
    n_disc = b + c
    if n_disc == 0:
        return {
            "b": b,
            "c": c,
            "n_discordant": 0,
            "p_value": 1.0,
            "p_value_str": "1.0",
            "odds_ratio": None,
            "cohens_g": 0.0,
            "note": "No discordant pairs; outcomes identical.",
        }
    k = min(b, c)
    # Log-sum-exp for exact two-sided binomial p-value without underflow/truncation to 0.0
    log_terms = [_log_binom_pmf(i, n_disc) for i in range(k + 1)]
    max_lt = max(log_terms)
    tail = math.exp(max_lt) * sum(math.exp(lt - max_lt) for lt in log_terms)
    p_val = min(1.0, max(1e-300, 2.0 * tail))
    odds_ratio = (b / c) if c > 0 else float("inf")
    cohens_g = abs((b / n_disc) - 0.5)
    return {
        "b": b,
        "c": c,
        "n_discordant": n_disc,
        "p_value": p_val,
        "p_value_str": f"{p_val:.3e}" if p_val < 1e-4 else f"{p_val:.6f}",
        "odds_ratio": round(odds_ratio, 4) if math.isfinite(odds_ratio) else "inf",
        "cohens_g": round(cohens_g, 4),
        "note": "Small discordant sample; interpret cautiously." if n_disc < 10 else "Sufficient discordant pairs.",
    }


def holm_bonferroni(p_values: list[float]) -> list[float]:
    """Apply Holm-Bonferroni step-down correction without truncating small p-values to 0.0."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = min(1.0, (m - rank) * p)
        running_max = max(running_max, adj)
        adjusted[orig_idx] = running_max
    return adjusted


def paired_latency_comparison(lat_a: list[float], lat_b: list[float]) -> dict[str, Any]:
    """Non-parametric paired comparison of latency distributions (median diff + sign test)."""
    if len(lat_a) != len(lat_b) or not lat_a:
        raise ValueError("Paired latency lists must be non-empty and equal length")
    diffs = [b - a for a, b in zip(lat_a, lat_b, strict=True)]
    pos = sum(1 for d in diffs if d > 0)
    neg = sum(1 for d in diffs if d < 0)
    n_non_zero = pos + neg
    if n_non_zero == 0:
        p_val = 1.0
        rb_corr = 0.0
    else:
        k = min(pos, neg)
        log_terms = [_log_binom_pmf(i, n_non_zero) for i in range(k + 1)]
        max_lt = max(log_terms)
        tail = math.exp(max_lt) * sum(math.exp(lt - max_lt) for lt in log_terms)
        p_val = min(1.0, max(1e-300, 2.0 * tail))
        rb_corr = (pos - neg) / n_non_zero
    return {
        "n": len(diffs),
        "median_diff_ms": round(float(np.median(diffs)), 4),
        "mean_diff_ms": round(float(np.mean(diffs)), 4),
        "ci_95_diff_ms": bootstrap_ci(diffs),
        "rank_biserial": round(rb_corr, 4),
        "p_value": p_val,
        "p_value_str": f"{p_val:.3e}" if p_val < 1e-4 else f"{p_val:.6f}",
    }
