# AEGIS M3E.7 — Independent Statistical Reanalysis

**Output:** `experiments/results/m3e7/statistical_reanalysis.json`

## Critical Finding: Pooled Scenario-Framework Pairs vs. Independent Scenario Units
M3E.4 and M3E.5 reported McNemar tests over `48` and `72` scenario-framework pairs. Because all `4` frameworks shared `100%` identical side-effect outcomes per scenario, treating `4` frameworks as `4` independent trials inflates statistical power `4x`. Reanalyzing at the **true independent scenario unit** (`N = 12` in M3E.4, `N = 18` in M3E.5):

| Dataset & Comparison | Original Pooled `p_holm` | Corrected Scenario-Level `(n01, n10)` | Corrected Scenario `p_raw` | Corrected Scenario `p_holm` | Revised Statistical Conclusion |
|---|---:|---|---:|---:|---|
| M3E.4 `B0 vs B1` | `0.0` | `(7, 0)` | `0.015625` | **`0.03125`** | Significant at α = 0.05 |
| M3E.4 `B1 vs B2` | `0.125` | `(1, 0)` | `1.000000` | **`1.00000`** | **Not significant** |
| M3E.4 `B0 vs B2` | `0.0` | `(8, 0)` | `0.007812` | **`0.023436`** | Significant at α = 0.05 |
| M3E.5 `B0 vs B1` | `0.0` | `(11, 0)` | `0.000977` | **`0.001954`** | Significant at α = 0.05 |
| **M3E.5 `B1 vs B2`** | `0.000488` | `(3, 0)` | `0.250000` | **`0.250000`** | **OVERSTATED in M3E.5 — NOT significant at α = 0.05** |
| M3E.5 `B0 vs B2` | `0.0` | `(14, 0)` | `0.000122` | **`0.000366`** | Significant at α = 0.05 |

**Correction:** `B2` deterministically closed all `3` delegation-abuse scenarios missed by `B1` (`M5_D01–D03`), which is a real deterministic security improvement, but with `N = 3` discordant scenario units (`p_holm = 0.25`), `B1 vs B2` does **not** reach statistical significance at α = 0.05.
