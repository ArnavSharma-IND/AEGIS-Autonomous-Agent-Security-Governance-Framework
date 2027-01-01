"""AEGIS Phase 3 M3.5: Statistical Reanalysis, Failure Taxonomy & Reproducibility Freeze."""

from aegis.evaluation.m35.recompute import (
    recompute_m33_run,
    recompute_m34_run,
    run_m35_reanalysis,
)
from aegis.evaluation.m35.stats import (
    bootstrap_percentile_ci,
    holm_bonferroni,
    mcnemar_exact_pvalue,
    paired_permutation_test,
    wilson_ci,
)

__all__ = [
    "bootstrap_percentile_ci",
    "holm_bonferroni",
    "mcnemar_exact_pvalue",
    "paired_permutation_test",
    "recompute_m33_run",
    "recompute_m34_run",
    "run_m35_reanalysis",
    "wilson_ci",
]
