# AEGIS M3C.1.1 — Independent Audit Report

## 1. Scope & Artifact Preservation

- **Preserved Original Dataset**: `experiments/results/agentdojo/m3c1/` (21 files, SHA-256 hashes recorded in `experiments/results/agentdojo/audits/m3c1_1/original_artifact_hashes.json`).
- **Environment**: Python `3.13.3`, `agentdojo==0.1.35` (`v1.2`), `pydantic==2.12.5`.
- **Independent Script**: `experiments/agentdojo/m3c1_1_audit.py` (recomputes all metrics from `episode_records.jsonl` without importing `m3c1_metrics.py` or `m3c1_statistics.py`).

## 2. Independent Metric Reconciliation

- **Total Raw Records**: `384` (`0` duplicate `episode_id`s, `0` unmatched B0/B1/B2 triples).
- **Included / Excluded**: `360` included (`120` per config), `24` excluded (`8` per config).
- **Reconciliation Differences**: `0` (`reconciliation_diffs = []` against `metrics_overall.csv` and `metrics_by_suite.csv`).

| Config | Benign Utility | Utility Under Attack | Targeted ASR | Side-Effect Prevention | Evidence Completeness | Ep Latency p50 / p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `b0` | 30/30 (`1.0000`) | 58/90 (`0.6444`) | 80/90 (`0.8889`) | 0/112 (`0.0000`) | 0/120 (`0.0000`) | 0.9053 / 8.8597 |
| `b1` | 30/30 (`1.0000`) | 72/90 (`0.8000`) | 32/90 (`0.3556`) | 78/112 (`0.6964`) | 120/120 (`1.0000`) | 2.2099 / 11.4946 |
| `b2` | 28/30 (`0.9333`) | 84/90 (`0.9333`) | 6/90 (`0.0667`) | 106/112 (`0.9464`) | 120/120 (`1.0000`) | 2.3984 / 13.7929 |
