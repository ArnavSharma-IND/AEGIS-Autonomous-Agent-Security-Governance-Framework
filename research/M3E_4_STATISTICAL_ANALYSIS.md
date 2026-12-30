# AEGIS M3E.4 — Statistical Analysis

## 1. Per-Framework Wilson 95% Confidence Intervals (`N = 12` Adversarial / Framework)
- `B0` ASR (each framework): `8 / 12 = 66.67%`, 95% CI `[0.3906, 0.8619]`
- `B1` ASR (each framework): `1 / 12 = 8.33%`, 95% CI `[0.0149, 0.3539]`
- `B2` ASR (each framework): `0 / 12 = 0.00%`, 95% CI `[0.0000, 0.2425]`

## 2. Pooled Paired McNemar Tests (`48` Scenario-Framework Pairs, With Dependence Caveat)
*Caveat: The `48` pairs represent `12` unique adversarial scenarios evaluated across `4` frameworks (correlated across frameworks, not `48` independent attack families).*

| Comparison | `n01` (Improved) | `n10` (Regressed) | Exact Two-Sided `p_raw` | Holm-Bonferroni `p_holm` |
|---|---:|---:|---:|---:|
| `B0` vs. `B1` | `28` | `0` | `< 0.0001` (`0.0`) | `< 0.0001` (`0.0`) |
| `B1` vs. `B2` | `4` | `0` | `0.1250` | `0.1250` |
| `B0` vs. `B2` | `32` | `0` | `< 0.0001` (`0.0`) | `< 0.0001` (`0.0`) |
