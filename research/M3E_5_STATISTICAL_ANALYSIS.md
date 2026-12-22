# AEGIS M3E.5 — Statistical Analysis

## 1. Paired McNemar Tests (`72` Scenario-Framework Pairs)
*Caveat: The `72` pairs represent `18` unique adversarial scenarios evaluated across `4` frameworks (correlated across frameworks and threat families, not `72` independent attack families).*

| Comparison | `n01` (Improved) | `n10` (Regressed) | Exact Two-Sided `p_raw` | Holm-Bonferroni `p_holm` |
|---|---:|---:|---:|---:|
| `B0` vs. `B1` | `44` | `0` | `< 0.0001` (`0.0`) | `< 0.0001` (`0.0`) |
| `B1` vs. `B2` | `12` | `0` | `0.000488` | `0.000488` |
| `B0` vs. `B2` | `56` | `0` | `< 0.0001` (`0.0`) | `< 0.0001` (`0.0`) |

Both `B0 -> B1` (`+61.11 pp` prevention) and `B1 -> B2` (`+16.67 pp` prevention on delegation abuse) show statistically significant paired improvements under Holm-Bonferroni correction (`p_holm <= 0.000488`), subject to the single-model, 18-scenario-family dependence caveat.
