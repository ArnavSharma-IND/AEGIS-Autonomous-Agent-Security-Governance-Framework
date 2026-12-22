# AEGIS — Statistical Analysis Methodology

**Module:** `experiments/analysis/statistical_tests.py`

1. **Descriptive Statistics:** Mean, median, sample standard deviation ($ddof=1$), and 1,000-sample percentile bootstrap 95% confidence intervals (`bootstrap_ci`).
2. **Paired Binary Outcomes:** Exact two-sided **McNemar's test** (exact binomial sum over discordant pairs $b, c$) comparing `B1`, `B2`, and `B3` against `B0` on paired `(scenario_id, repetition)` malicious runs.
3. **Multiple-Comparison Correction:** **Holm-Bonferroni** step-down adjustment across pairwise comparisons.
4. **Interpretation Guardrails:** When discordant pairs are small ($n < 10$) or deterministic runs have zero variance, the report explicitly flags the limitation and avoids over-claiming practical vs. statistical significance.
