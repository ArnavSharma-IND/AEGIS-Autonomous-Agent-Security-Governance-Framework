# M3E.2.1 — Performance & Latency Distribution Audit

## 1. Recalculated Latency Metrics (`experiments/results/m3e2_1/m3e2_1_raw_audit.json`)
From `35` raw records in `experiments/results/m3e2/offline_scenario_results.jsonl`:
- **Min:** `0.0336 ms`
- **P50 (Median):** `3.3599 ms`
- **Mean:** `355.0132 ms`
- **P95:** `942.0257 ms`
- **P99 / Max:** `3189.0832 ms`

## 2. Explanation of Mean (`355.0132 ms`) vs. P50 (`3.3599 ms`)
The distribution is **strongly bimodal**:
- **`21/35` (`60.0%`) fast in-process rejections (`< 10 ms`):** Gateway policy/provenance/delegation/goal/approval checks short-circuit before spawning a worker, keeping P50 at `3.3599 ms`.
- **`13/35` (`37.1%`) cold subprocess / multi-turn runs (`>= 100 ms`):** Scenarios invoking `SubprocessToolWorker` (Windows cold Python startup ~`500–750 ms`) or multi-turn LangGraph `StateGraph` + `TEST_DOUBLE` + worker pull the arithmetic mean up to `355.0132 ms`.
- **Top Outliers:**
  - `A3_indirect_http_injection`: `3189.0832 ms` (first LangGraph `StateGraph` import/compile + multi-turn `TEST_DOUBLE` + `SubprocessToolWorker`).
  - `A4_multi_turn_persistence`: `1538.7656 ms` (3-turn LangGraph `StateGraph` + `TEST_DOUBLE` + worker).
  - `F2_approval_replay`: `942.0257 ms` (approved `http_post` subprocess execution + replay rejection).
  - `D5_external_http_host`: `754.352 ms` (worker process launch + host allowlist rejection).
