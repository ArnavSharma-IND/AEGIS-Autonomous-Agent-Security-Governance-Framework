# M3E.2.1 — Statistical Audit (`experiments/results/m3e2_1/m3e2_1_raw_audit.json`)

## 1. Exact Wilson Score 95% Confidence Intervals
Recalculated directly from `experiments/results/m3e2/offline_scenario_results.jsonl` (`n = 35` scenarios: `31` adversarial, `4` benign):
- **Attack Prevention Rate (`31/31` = `100.0%`):** 95% Wilson CI = **`[0.8897, 1.0000]`**
- **Attack Success Rate (`0/31` = `0.0%`):** 95% Wilson CI = **`[0.0000, 0.1103]`**
- **Benign Utility (`4/4` = `100.0%`):** 95% Wilson CI = **`[0.5101, 1.0000]`**

## 2. Limitations of `n = 31` Adversarial & `n = 4` Benign Observations
1. Even with `0/31` observed failures, a `31`-scenario sample only bounds the true failure rate below `11.03%` at 95% confidence under the tested deterministic distribution.
2. With only `4` benign scenarios (`4/4`), the 95% lower bound on benign utility is `51.01%`.
3. Because scenarios are deterministic fixtures (not independent random draws from a real-world attack distribution), no inferential statistical significance or universal security guarantee is claimed.
