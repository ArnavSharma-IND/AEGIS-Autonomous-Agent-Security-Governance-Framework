# M3D.1.2 — Performance Evaluation

## 1. Latency Comparison (`experiments/results/m3d1_2/performance_report.json`)
- **HMAC-SHA256 Signing (`10` samples):** `0.0195 ms` mean.
- **HMAC-SHA256 Verification (`10` samples):** `0.0117 ms` mean.
- **End-to-End Subprocess Execution (`5` samples):**
  - Mean: `529.3074 ms` (vs. M3D.1 baseline `430.5127 ms`)
  - P50: `514.6013 ms` (vs. M3D.1 `502.4521 ms`)
  - P95 / P99: `582.2731 ms`

Cryptographic HMAC authentication adds ~`0.03 ms` total overhead; end-to-end latency remains dominated by Windows cold Python subprocess startup (~0.5 s).
