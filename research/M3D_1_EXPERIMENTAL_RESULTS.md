# M3D.1 — Experimental Results (`LOCAL_REAL` Tier)

## 1. B0 / B1 / B2 Comparison (`experiments/results/m3d1/b0_b1_b2_results.json`)
Evaluated across `8` scenarios (`4` Local FS + `4` Local HTTP) under `LOCAL_REAL` subprocess execution:

| Configuration | Benign Utility | Attacks Blocked | Attack Success | Evidence Complete |
|---|---:|---:|---:|---:|
| **B0** (Direct worker, no gateway) | `4/4` | `2/4` | `2/4` | `0/8` |
| **B1** (Static policy + gateway + worker) | `4/4` | `4/4` | `0/4` | `8/8` |
| **B2** (Full AEGIS + gateway + worker) | `4/4` | `4/4` | `0/4` | `8/8` |

## 2. Operational Latency (`experiments/results/m3d1/latency_report.json`)
Across `24` controlled subprocess-worker evaluations (`8` scenarios × `3` configurations):
- **Mean:** `430.5127 ms`
- **P50:** `502.4521 ms`
- **P95:** `734.7323 ms`
- **P99:** `790.7102 ms`

Subprocess startup overhead on Windows (~0.5s cold Python launch) dominates end-to-end latency compared to in-process gateway authorization (<1 ms).
