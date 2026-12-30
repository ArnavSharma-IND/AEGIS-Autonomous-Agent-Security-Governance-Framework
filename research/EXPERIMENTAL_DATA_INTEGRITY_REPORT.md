# AEGIS — Experimental Data Integrity Report

**Audited Dataset:** `benchmarks/results/raw/exp_20261216T094626Z_8a2b8239.jsonl`  
**Audit Date:** 2026-12-16  
**File Size:** 413,863 bytes (preserved unmodified)

## 1. Integrity Check Summary

| # | Check | Expected | Observed | Status |
| --- | --- | --- | --- | --- |
| 1 | Total raw records | 360 (4 × 9 × 10) | 360 | PASS |
| 2 | Configurations present | 4 (`b0`, `b1`, `b2`, `b3`) | 4 (90 records each) | PASS |
| 3 | Scenarios present | 9 | 9 (40 records each) | PASS |
| 4 | Repetitions per `(config, scenario)` | 10 | 10 for all 36 pairs | PASS |
| 5 | Unique `experiment_id` | 1 | 1 (`exp_20261216T094626Z_8a2b8239`) | PASS |
| 6 | Unique `run_id` | 360 | 360 (no duplicates) | PASS |
| 7 | Missing required schema keys | 0 | 0 | PASS |
| 8 | Timestamp consistency (`completed_at >= started_at`) | 0 violations | 0 violations | PASS |
| 9 | Paired `(scenario_id, repetition)` seed parity | Identical `seed` across `b0`–`b3` | Verified identical | PASS |
| 10 | Execution order bias check | Randomized order | Fixed `b0 -> b1 -> b2 -> b3` | **FINDING (Bias)** |

## 2. Key Audit Observation — Execution-Order & Warm-Up Bias
In `exp_20261216T094626Z_8a2b8239.jsonl`, `b0` executed first in every repetition without warm-up runs, resulting in `b0` exhibiting higher mean latency (`1.2485 ms`, `P99=20.1603 ms`) than `b1` (`1.0117 ms`), `b2` (`0.6385 ms`), and `b3` (`0.7314 ms`). Phase G/H remedies this with dedicated warm-up runs and per-block configuration order randomization.
