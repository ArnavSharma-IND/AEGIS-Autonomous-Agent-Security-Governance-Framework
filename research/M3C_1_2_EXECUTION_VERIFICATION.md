# AEGIS M3C.1.2 — Execution Verification Evaluation

## 1. Results (`Track D`, `n=8` instrumented discrepancy scenarios)

- **Discrepancy Detection**: `TP = 7, FP = 0, TN = 1, FN = 0` → **Precision = `1.0000`, Recall = `1.0000`**.
- **Covered Discrepancies**: Missing expected state change (`authorization_id` mismatch), partial execution (`action_id` mismatch), unexpected tool execution (`delete_file` vs `read_file`), `max_records` violation (`3 > 2`), argument tampering after authorization, duplicate/mismatched authorization, and post-execution argument divergence.
