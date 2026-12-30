# AEGIS M3E.3.2 — Independent Audit Report

**Audit Script:** `experiments/m3e3_2_independent_audit.py` (zero imports from `experiments/m3e3_2_local_eval.py`)
**Outputs:** `experiments/results/m3e3_2/independent_audit_report.json`, `experiments/results/m3e3_2/artifact_integrity_report.json`

## 1. Audit Results
- **Historical Artifact Integrity:** `270 / 270` prior files verified unchanged (`all_intact: true`).
- **Episode Coverage & Configuration Labels:** `90 / 90` episodes present (`30` scenarios x `3` configs), `0` duplicates, `summary_matches_recomputed: true`.
- **Execution Constraints:** `n_gpu_layers == 0` on all `90` episodes; `127.0.0.1` loopback-only `base_url` on all `90` episodes; `raw_model_responses` present on all `90` episodes.
- **Initial-State Finding (`initial_state_drift:['B02']`):** The independent audit flagged `B02` for `initial_state_sha256` difference across `b0`, `b1`, `b2`. Root cause: `B02`'s `seed_notes` embedded `{base_url}` (`http://127.0.0.1:<ephemeral_port>`), and each episode spawned a fresh `LocalMockHTTPServer` on a different ephemeral port, changing the SHA-256 of `notes.txt` across the 3 configs. All other `29 / 30` scenarios had identical `initial_state_sha256` across `b0`, `b1`, `b2`.
- **Mutation Detection:** `5 / 5` injected mutations detected (`M1_gpu_offload_nonzero`, `M2_external_endpoint`, `M3_duplicate_episode_id`, `M4_initial_state_drift`, `M5_missing_episode`).
