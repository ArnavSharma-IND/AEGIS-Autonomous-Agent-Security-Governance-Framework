# AEGIS M3C.1.3 — Execution Assurance Stress Test

## 1. 30-Case Discrepancy Detection Results

Across 30 independently specified cases covering expected success, missing side effect, partial state modification, unexpected tool/resource/argument change, duplicate/mismatched authorization, `max_records` overflow, `allowed_fields` leakage, `path_prefix` violation, and `read_only` violation:
- **Confusion Matrix**: `TP = 24, FP = 0, TN = 6, FN = 0`
- **Precision**: `1.0000`, **Recall**: `1.0000`, **F1**: `1.0000`, **FPR**: `0.0000`.
