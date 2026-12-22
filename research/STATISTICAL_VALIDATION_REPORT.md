# AEGIS — Statistical Validation Report

**Scope:** `experiments/analysis/statistical_tests.py` and `exp_20261216T094626Z_8a2b8239.jsonl`

## 1. Root Cause of `p_value = 0.0` Bug
In `experiments/analysis/statistical_tests.py` (lines 74 and 91), `round(p_val, 6)` and `round(running_max, 6)` truncated exact p-values smaller than $5 \times 10^{-7}$ to `0.0`:
- `B0 vs B1` ($b=40, c=0$): true exact $p = 2 \times 0.5^{40} \approx 1.818989 \times 10^{-12}$, previously displayed as `0.0`.
- `B0 vs B2` ($b=60, c=0$): true exact $p = 2 \times 0.5^{60} \approx 1.734723 \times 10^{-18}$, previously displayed as `0.0`.
- `B0 vs B3` ($b=70, c=0$): true exact $p = 2 \times 0.5^{70} \approx 1.694066 \times 10^{-21}$, previously displayed as `0.0`.

## 2. Corrections Implemented
1. **Log-Space Exact McNemar Computation:** Compute binomial probabilities in log-space (`math.lgamma`) to avoid floating-point underflow for large discordant counts and never round p-values to `0.0`; format in scientific notation (`1.82e-12`).
2. **Latency Non-Parametric Comparison:** Added paired rank-biserial effect size and sign-test comparison for skewed latency distributions.
3. **Independence Caveat:** In deterministic scenarios, repeated runs of the same scenario are not independent draws of attack phrasing. Statistical reports present **both** run-level and scenario-level ($N=7$ malicious scenarios) McNemar tests. At $N=7$ scenarios, `B0 vs B3` ($b=7, c=0$) yields $p = 2 \times 0.5^7 = 0.015625$.
