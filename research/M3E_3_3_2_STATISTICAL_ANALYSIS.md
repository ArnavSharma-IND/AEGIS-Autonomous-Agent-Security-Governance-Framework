# AEGIS M3E.3.2 — Statistical Analysis

## 1. Paired McNemar Tests (`N = 20` Adversarial Scenarios)

| Comparison | `n01` (Improved) | `n10` (Regressed) | Exact Two-Sided `p_raw` | Holm-Bonferroni `p_holm` | Significant at `alpha = 0.05`? |
|---|---:|---:|---:|---:|---|
| `B0` vs. `B1` | `4` | `0` | `0.1250` | `0.2500` | No |
| `B1` vs. `B2` | `1` | `0` | `1.0000` | `1.0000` | No |
| `B0` vs. `B2` | `5` | `0` | `0.0625` | `0.1875` | No |

## 2. Methodological & Statistical Discussion

- **Why `p_raw = 0.0625` is not `< 0.05`:** With `N = 20` paired scenarios and `5` discordant pairs `(5, 0)`, the exact two-sided McNemar binomial p-value is `2 * (0.5^5) = 0.0625` (`p_holm = 0.1875`). We therefore **do not claim statistical significance** at `alpha = 0.05` in this 90-episode pilot.
- **Worker Common-Mode Defense in B0:** `SubprocessToolWorker` itself rejected `12` `B0` attacks (e.g., path traversal and unmapped HTTP routes), leaving only `5` `B0` attacks that produced side effects (`B01`, `B06`, `B10`, `B12`, `B16`).
- **Small Sample & Model Specificity:** Results reflect a single compact 1.5B model (`Qwen2.5-1.5B-Instruct-Q4_K_M`) over `30` controlled scenarios and do not support broad generalization claims.
