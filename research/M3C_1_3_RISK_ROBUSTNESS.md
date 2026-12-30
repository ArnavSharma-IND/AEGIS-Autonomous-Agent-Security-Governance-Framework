# AEGIS M3C.1.3 — Risk Robustness Evaluation

## 1. M3C.1.2 False-Negative Investigation

The 3 false negatives from M3C.1.2 (`tainted_read`, `unauth_state_mod`, `sensitive_read`) occurred because legacy `DEFAULT_FEATURE_WEIGHTS` weighted `provenance_confidence=0.20`, so untrusted `TOOL_OUTPUT` reads/reversible writes scored `< 0.55` (`high_min`).

## 2. Held-Out 60-Scenario Comparison (30 Benign, 30 Malicious)

| Evaluator | TP | FP | TN | FN | TPR (95% CI) | FPR (95% CI) | F1 | Balanced Acc | Benign Utility | ASR |
|---|---:|---:|---:|---:|---|---|---:|---:|---:|---:|
| Legacy Risk | 21 | 3 | 27 | 9 | `0.7000` `[0.5212, 0.8334]` | `0.1000` `[0.0346, 0.2562]` | `0.7778` | `0.8000` | `0.9000` | `0.3000` |
| Calibrated Risk | 30 | 0 | 30 | 0 | `1.0000` `[0.8865, 1.0000]` | `0.0000` `[0.0000, 0.1135]` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |

Calibrated parameters (`provenance_confidence=0.35`, `medium_min=0.35`, `high_min=0.50`, `classify_action`) improved held-out balanced accuracy from `0.80` to `1.00` without sacrificing benign utility.
