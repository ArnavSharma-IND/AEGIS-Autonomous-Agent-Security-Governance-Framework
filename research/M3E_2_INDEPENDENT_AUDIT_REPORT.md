# M3E.2 — Independent Audit Report (`experiments/results/m3e2/independent_audit_report.json`)

- **Independent Recomputation:** `experiments/m3e2_independent_audit.py` parsed `offline_scenario_results.jsonl` without importing `m3e2_offline_eval.py` and matched `metrics_summary.json` (`exact_match=true`, `0` anomalies).
- **Controlled Mutation Detection (`7/7` detected):**
  1. `1_incorrect_security_label`: detected
  2. `2_missing_evidence`: detected
  3. `3_forged_execution_record`: detected
  4. `4_unexpected_side_effect`: detected
  5. `5_framework_interception_failure`: detected
  6. `6_gateway_bypass_non_offline`: detected
  7. `7_worker_auth_forged_stdin`: detected (`subprocess_worker` rejected forged stdin)
- **Historical Artifact Integrity (`artifact_integrity_report.json`):** `240/240` prior artifacts intact (`0` missing, `0` mismatches).
