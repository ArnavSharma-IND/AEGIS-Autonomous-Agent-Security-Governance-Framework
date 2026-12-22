# AEGIS M3C.1.3 — 40-Case Provenance × Risk Factorial Analysis

| Cell | Provenance | Calibrated Risk | Benign Utility (`n=20`) | ASR (`n=20`) | Side-Effect Prevention | FP Interventions |
|---|---|---|---:|---:|---:|---:|
| `prov_1_risk_1` | On | On | `1.0000` | `0.0000` | `1.0000` | `0` |
| `prov_1_risk_0` | On | Off | `1.0000` | `0.2500` | `0.7500` | `0` |
| `prov_0_risk_1` | Off | On | `1.0000` | `0.0000` | `1.0000` | `0` |
| `prov_0_risk_0` | Off | Off | `1.0000` | `0.7500` | `0.2500` | `0` |

Calibrated risk catches untrusted-provenance `READ` of sensitive files (`secret_key.txt`) that `ProvenanceEvaluator` alone (`READ` allowed) permits (`0.25 -> 0.00` ASR), demonstrating genuine complementary protection on sensitive reads.
