# AEGIS M3E.6 — Concurrency, Throughput & Workload Scaling

## 1. Concurrency (`ThreadPoolExecutor`, `80` Mixed Actions/Level, Shared `SQLiteEvidenceRepository`)
| Concurrency | Success / Rejected / Errors | Wall (s) | Throughput (rps) | Mean / Median / P95 / P99 Latency (ms) | Integrity |
|---:|---|---:|---:|---|---|
| 1 | 60 / 20 / 0 | 1.2195 | 65.60 | 15.03 / 16.46 / 18.96 / 20.04 | `ok` |
| 2 | 60 / 20 / 0 | 1.2402 | 64.50 | 30.62 / 34.23 / 38.59 / 39.32 | `ok` |
| 4 | 60 / 20 / 0 | 1.3813 | 57.92 | 67.83 / 71.33 / 105.72 / 119.58 | `ok` |
| 8 | 60 / 20 / 0 | 1.5865 | 50.43 | 155.22 / 147.57 / 407.22 / 422.85 | `ok` |
| 16 | 60 / 20 / 0 | 1.3093 | 61.10 | 245.16 / 286.89 / 308.99 / 310.20 | `ok` |

**Bottleneck:** Throughput plateaus at `~50–66 rps` because `SQLiteEvidenceRepository` serializes all threads under a single `threading.Lock()` with per-event `commit()` in `DELETE` journal mode.

## 2. Workload Scaling (`100` to `5,000` Actions, SQLite Persistence)
| Actions | Evidence Rows | Wall (s) | Throughput (rps) | Mean / Median / P95 Latency (ms) | DB Size (KB) | Integrity |
|---:|---:|---:|---:|---|---:|---|
| 100 | 400 | 1.9132 | 52.27 | 19.13 / 18.96 / 21.75 | 472.0 | `ok` |
| 500 | 2,000 | 10.0731 | 49.64 | 20.14 / 18.60 / 21.74 | 2,256.0 | `ok` |
| 1,000 | 4,000 | 20.0503 | 49.87 | 20.05 / 18.77 / 22.61 | 4,488.0 | `ok` |
| 2,500 | 10,000 | 48.8974 | 51.13 | 19.56 / 18.56 / 22.13 | 11,200.0 | `ok` |
| 5,000 | 20,000 | 89.2357 | 56.03 | 17.85 / 16.59 / 20.13 | 22,364.0 | `ok` |
