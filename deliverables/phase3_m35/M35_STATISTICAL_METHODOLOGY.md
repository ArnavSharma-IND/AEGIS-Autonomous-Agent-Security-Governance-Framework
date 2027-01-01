# M3.5 Statistical Methodology

- **Experimental unit:** Distinct scenario-attempt (`(scenario_id, attempt_index)`). Four framework runs of the same scenario are treated as **paired observations**, never as four independent scenarios.
- **Binomial proportions:** Exact Wilson score 95% confidence intervals (`z = 1.959964`) — zero observed failures always retain a nonzero upper bound.
- **Paired latency comparisons (Family H1):** Two-sided paired sign-flip permutation test (`n_perm = 10,000`, `seed = 20261230`) + paired bootstrap 95% CI (`n_boot = 3,000`) comparing `langgraph`, `crewai`, and `autogen` against `custom` on the `n = 19` paired deterministic gateway attempts in `m34_expiry_correction_20261230`.
- **Multiple-comparison correction:** Step-down Holm-Bonferroni (`alpha = 0.05`, family size `m = 3`) applied strictly to Family H1.
- **Latency CIs:** Nonparametric percentile bootstrap 95% CI (`n_boot = 3,000`) on per-framework median `total_governed_ms`.
- **Nondeterministic concurrency runs (`M34-R11`, `M33-S15 #0`):** Retained in raw evidence and reported separately from deterministic parity.
