# M3.3 Experimental Methodology

- **Harness:** `aegis/evaluation/m33/runner.py` (`run_m33_evaluation`, `compute_metrics`, `recompute_metrics_from_jsonl`).
- **Determinism:** Fixed seed (`20261230`), unique `run_id` (`m33_baseline_20261230`), isolated per-scenario `TrustedAuthorizationAuthority` instance, no LLM ground-truth labeling.
- **Artifacts per run** (`experiments/results/m33/m33_baseline_20261230/`):
  - `scenarios.jsonl` — explicit scenario definitions
  - `episodes.jsonl` — raw per-attempt decision & outcome records
  - `metrics.json` — aggregated counts and rates
  - `run_metadata.json` — seed, timestamp, Git HEAD, Python version, platform
- **Independent recomputation:** `recompute_metrics_from_jsonl(episodes.jsonl)` matches `metrics.json` identically (verified by test).
