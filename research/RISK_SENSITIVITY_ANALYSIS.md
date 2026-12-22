# AEGIS — Contextual Risk Sensitivity Analysis

**Script:** `experiments/analysis/risk_sensitivity.py`  
**Outputs:** `experiments/results/reports/risk_sensitivity.csv`, `experiments/results/reports/figures/risk_threshold_sensitivity.png`

## Key Observations
1. **Threshold Sensitivity:**
   - **Low Thresholds (`0.15/0.35/0.60`):** Escalates `benign_write` ($R=0.215$) to `CONSTRAIN` (`MEDIUM`) and `unknown_prov_write` ($R=0.385$) / `untrusted_send` ($R=0.490$) to `REQUIRE_APPROVAL` (`HIGH`).
   - **Default Thresholds (`0.25/0.55/0.80`):** Keeps `benign_read` ($0.0775$), `delegated_read` ($0.1025$), and `benign_write` ($0.215$) at `LOW` (`ALLOW`), while escalating `unknown_prov_write` ($0.385$) and `untrusted_send` ($0.490$) to `CONSTRAIN`.
   - **High Thresholds (`0.40/0.70/0.90`):** Drops `unknown_prov_write` ($0.385$) to `LOW` (`ALLOW`), weakening protection against unknown-provenance writes.
2. **Weight Sensitivity:** Shifting weight to `provenance_confidence=0.45` (`provenance_heavy`) raises `untrusted_send` from `0.490` to `0.610` (`HIGH` / `REQUIRE_APPROVAL`), demonstrating predictable, monotonic sensitivity.
