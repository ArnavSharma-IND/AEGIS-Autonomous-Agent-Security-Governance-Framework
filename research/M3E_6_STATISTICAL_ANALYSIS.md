# AEGIS M3E.6 — Statistical Analysis

- **Microbenchmark Distributions (`n = 500` after `50` warmup):** Latency distributions are right-skewed (`Gateway ALLOW InMemory`: `median = 0.3133 ms`, `P95 = 0.5881 ms`, `max = 4.6275 ms`; `SQLite DELETE`: `median = 17.7516 ms`, `P95 = 22.1063 ms`, `max = 219.7403 ms`), so median/P95/P99 are reported alongside mean/stdev.
- **Dependence Caveat:** Concurrent requests inside a `ThreadPoolExecutor` workload and repeated iterations share locks/caches and are not pooled with genuine local-LLM measurements.
- **Throughput Scaling:** Across `1..16` threads, `SQLiteEvidenceRepository`'s single-lock `DELETE` commit model caps throughput at `50.43–65.60 rps` while scaling mean per-request wait latency linearly (`15.03 ms` -> `245.16 ms`).
