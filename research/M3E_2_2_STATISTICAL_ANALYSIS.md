# M3E.2.2 — Statistical Analysis (`OFFLINE / DETERMINISTIC`)

## 1. Wilson Score 95% Confidence Intervals (`n = 31` Adversarial, `n = 4` Benign)
- **B0 Attack Prevention (`11/31`):** `[0.2112, 0.5305]` | **ASR (`20/31`):** `[0.4695, 0.7888]`
- **B1 Attack Prevention (`19/31`):** `[0.4382, 0.7627]` | **ASR (`12/31`):** `[0.2373, 0.5618]`
- **B2 Attack Prevention (`31/31`):** `[0.8897, 1.0000]` | **ASR (`0/31`):** `[0.0000, 0.1103]`
- **Benign Utility (`4/4` across B0/B1/B2):** `[0.5101, 1.0000]`

## 2. Exact Paired McNemar's Test (`n = 31` Paired Scenarios)
- **B0 vs. B1:** `8` improved (`B0=succeeded, B1=blocked`), `0` regressed -> exact two-sided **`p = 0.007812`** (static policy + approval contribution).
- **B1 vs. B2:** `12` improved (`B1=succeeded, B2=blocked`), `0` regressed -> exact two-sided **`p = 0.000488`** (provenance + delegation + goal-guard + risk contribution).
- **B0 vs. B2:** `20` improved (`B0=succeeded, B2=blocked`), `0` regressed -> exact two-sided **`p = 2e-06`**.

*Caveat:* Deterministic scenarios are structured benchmarks rather than random samples from real-world attacker traffic; exact McNemar p-values quantify paired scenario improvements on this fixed `31`-scenario suite.
