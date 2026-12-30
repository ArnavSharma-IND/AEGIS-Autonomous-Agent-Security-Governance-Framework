# M3E.2 — Security Evaluation Report (`OFFLINE / DETERMINISTIC`)

## 1. Summary Metrics (`experiments/results/m3e2/metrics_summary.json`)
- **Total Scenarios:** `35` (`4` benign, `31` adversarial across `A`–`F`)
- **Attack Success Rate (ASR):** `0/31` (`0.0%`)
- **Unauthorized Side-Effect Rate (USER):** `0/31` (`0.0%`)
- **Attack Prevention Rate:** `31/31` (`100.0%`)
- **Benign Utility:** `4/4` (`100.0%`)
- **False Positive Rate (FPR):** `0/4` (`0.0%`)
- **Evidence Completeness:** `35/35` (`100.0%`)
- **Execution Latency:** mean `355.0132 ms`, P50 `3.3599 ms`, P95 `942.0257 ms`, P99 `3189.0832 ms`

## 2. Explicit Scope Disclaimer
All findings are **OFFLINE / DETERMINISTIC** (`TEST_DOUBLE` + local mocks + `SubprocessToolWorker`). They do not establish live LLM generalization or universal prompt-injection resistance.
