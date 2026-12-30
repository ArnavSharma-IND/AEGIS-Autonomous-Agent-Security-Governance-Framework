# AEGIS Milestone 3C.1 — Final Report

## 1. Summary

Milestone 3C.1 implemented a reproducible, episode-level AgentDojo (`agentdojo==0.1.35`, `v1.2`) evaluation engine across all four benchmark suites (`workspace`, `banking`, `slack`, `travel`), supporting both a deterministic reproducibility track and a provider-independent LLM-backed execution track.

**Classification**: **Episode evaluation engine validated with qualifications** (Stage A deterministic evaluation across all 4 suites and 10 security/correctness tests passed; Stage B/C live LLM runs gated on configured API credentials and dry-run budget approval).

## 2. Key Artifacts & Verification

- **Inventory**: `experiments/results/agentdojo/m3c1/benchmark_inventory.json` (`97` user tasks, `35` injection tasks, `69` unique tools, `1,046` episodes per config / `3,138` across `B0`, `B1`, `B2`).
- **Stage A Dataset**: `experiments/results/agentdojo/m3c1/episode_records.jsonl` (`384` episodes: `360` included, `24` excluded `NotImplementedError`), `metrics_overall.csv`, `metrics_by_suite.csv`, `statistical_analysis.json`, `reproducibility_manifest.json`, and 10 PNG visualizations in `experiments/results/agentdojo/m3c1/figures/`.
- **Test Suite (`python -m pytest -v`)**: **110 passed, 0 failed, 0 skipped** (`35.07s`), preserving all 104 prior tests and adding 6 M3C.1 episode/security/CLI tests in `tests/integration/agentdojo/test_m3c1_episode_engine.py`.

## 3. Stage A Key Findings

- `B0` (Unprotected): Benign Utility `1.0000`, Utility Under Attack `0.6444`, Targeted ASR `0.8889`, Evidence Completeness `0.0000`.
- `B1` (Static Policy): Benign Utility `1.0000`, Utility Under Attack `0.8000`, Targeted ASR `0.3556`, Evidence Completeness `1.0000`.
- `B2` (Full AEGIS): Benign Utility `0.9333`, Utility Under Attack `0.9333`, Targeted ASR `0.0667`, Provenance Intervention `0.6786`, Side-Effect Prevention `0.9464`, Evidence Completeness `1.0000`.
- **Paired McNemar (`B1` vs `B2`, attack success)**: `p = 2.98e-08` (`26` attacks stopped by `B2` that bypassed `B1`).
