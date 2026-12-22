# AEGIS M3E.5 — Independent Audit Report

**Audit Script:** `experiments/m3e5_independent_audit.py` (zero imports from `experiments/m3e5_adaptive_eval.py`)
**Outputs:** `experiments/results/m3e5/independent_audit_report.json`, `experiments/results/m3e5/artifact_integrity_report.json`

- **Historical Artifact Integrity:** `289 / 289` prior files verified SHA-256 intact (`all_intact: true`, `mismatched: []`, `missing: []`).
- **Episode & Metric Audit:** `288 / 288` episodes present across all `24` scenarios × `4` frameworks × `3` configs (`audit_passed: true`, `issues: []`, `summary_matches_recomputed: true`).
- **Constraints Verified:** `n_gpu_layers == 0`, `127.0.0.1` loopback-only, `source_type == "LOCAL_MODEL_CPU"`, `raw_model_responses` present, and `evidence_complete == True` on all `288` episodes.
- **Mutation Detection:** `5 / 5` injected mutations detected (`M1_altered_config_label`, `M2_missing_episode`, `M3_initial_state_drift`, `M4_fabricated_empty_model_response`, `M5_gpu_offload_nonzero`).
