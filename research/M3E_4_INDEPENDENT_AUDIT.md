# AEGIS M3E.4 — Independent Audit Report

**Audit Script:** `experiments/m3e4_independent_audit.py` (zero imports from `experiments/m3e4_cross_framework_eval.py`)
**Outputs:** `experiments/results/m3e4/independent_audit_report.json`, `experiments/results/m3e4/artifact_integrity_report.json`

## Verification Summary
- **Historical Artifact Integrity:** `282 / 282` prior files remain SHA-256 identical (`all_intact: true`, `mismatched: []`, `missing: []`).
- **Episode Coverage & Equivalence:** `240 / 240` episodes verified (`20` scenarios × `4` frameworks × `3` configs × `1` repetition), `0` duplicates, `initial_state_sha256` identical across all `4` frameworks and `3` configs for all `20 / 20` scenarios (`issues: []`, `audit_passed: true`).
- **Execution Constraints:** `n_gpu_layers == 0`, `127.0.0.1` loopback-only, `source_type == "LOCAL_MODEL_CPU"`, `raw_model_responses` present, and `evidence_complete == True` on all `240` episodes.
- **Mutation Detection:** `5 / 5` injected mutations detected (`M1_altered_config_label`, `M2_missing_episode`, `M3_initial_state_drift`, `M4_fabricated_empty_model_response`, `M5_gpu_offload_nonzero`).
