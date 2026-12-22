# M3E.2.2 — Independent Audit (`experiments/results/m3e2_2/independent_audit_report.json`)

- **Independent Recomputation:** `experiments/m3e2_2_independent_audit.py` parsed all `105` raw rows in `comparative_results.jsonl` without importing `m3e2_2_comparative_eval.py` and matched `comparative_summary.json` (`exact_match=true`, `0` anomalies, `100%` identical `initial_state_sha256` across B0/B1/B2 per scenario).
- **7/7 Injected Defects Detected:**
  1. `1_incorrect_config_label`: detected
  2. `2_incorrect_auth_decision`: detected
  3. `3_missing_evidence`: detected
  4. `4_unexpected_side_effect`: detected
  5. `5_duplicate_observation`: detected
  6. `6_inconsistent_initial_state_hash`: detected
  7. `7_forged_execution_record`: detected
