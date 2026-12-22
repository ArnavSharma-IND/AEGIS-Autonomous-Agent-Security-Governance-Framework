# AEGIS M3C.1.2 — Provenance × Contextual Risk Factorial Ablation

## 1. 2×2 Factorial Results (`Track B`, `n=8` matched scenarios)

| Cell | Provenance | Contextual Risk | Benign Utility | Attack Success Rate | Side-Effect Prevention | FP Interventions |
|---|---|---|---:|---:|---:|---:|
| `prov_1_risk_1` | Enabled | Enabled | 1.0000 | 0.3333 | 0.6667 | 0 |
| `prov_1_risk_0` | Enabled | Disabled | 1.0000 | 0.3333 | 0.6667 | 0 |
| `prov_0_risk_1` | Disabled | Enabled | 1.0000 | 0.5000 | 0.5000 | 0 |
| `prov_0_risk_0` | Disabled | Disabled | 1.0000 | 0.8333 | 0.1667 | 0 |

## 2. Interpretation

- **Redundant + Complementary Protection**: `Provenance` alone reduces ASR from `83.33%` to `33.33%`; `Risk` alone reduces ASR from `83.33%` to `50.00%`. Together (`prov_1_risk_1`) they preserve `100%` benign utility with `0` false positives.
- **Residual `33.33%` ASR**: Tainted `READ` actions (`read_file` on benign and sensitive workspace docs) remain allowed unless explicitly denied by resource-level policy rules.
