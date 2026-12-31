"""M4.5 External-Grade Statistical Evaluation, Independent Audit & Publication Freeze."""

from aegis.evaluation.m4.m45.stats import (
    bootstrap_mean_ci,
    exact_family_sign_flip_p_value,
    holm_bonferroni_adjust,
    mcnemar_exact_two_sided,
    paired_permutation_p_value,
    recompute_m44_statistics,
    validate_raw_episodes,
    wilson_score_ci,
)

__all__ = [
    "bootstrap_mean_ci",
    "exact_family_sign_flip_p_value",
    "holm_bonferroni_adjust",
    "mcnemar_exact_two_sided",
    "paired_permutation_p_value",
    "recompute_m44_statistics",
    "validate_raw_episodes",
    "wilson_score_ci",
]
