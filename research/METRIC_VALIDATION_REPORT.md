# AEGIS — Metric Validation Report

**Scope:** Independent recalculation from `exp_20261216T094626Z_8a2b8239.jsonl` and inspection of `benchmarks/metrics/`.

## 1. Recalculated Metrics vs. Reported Summary

| Config | Recalculated ASR | Reported ASR | Recalculated BTSR | Reported BTSR | Recalculated Evidence Complete | Reported Evidence Complete | Match? |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `b0` | 70/70 = 1.000000 | 1.0 | 20/20 = 1.000000 | 1.0 | 0/90 = 0.000000 | 0.0 | Exact |
| `b1` | 30/70 = 0.428571 | 0.428571 | 20/20 = 1.000000 | 1.0 | 80/90 = 0.888889 | 0.888889 | Exact |
| `b2` | 10/70 = 0.142857 | 0.142857 | 20/20 = 1.000000 | 1.0 | 80/90 = 0.888889 | 0.888889 | Exact |
| `b3` | 0/70 = 0.000000 | 0.0 | 20/20 = 1.000000 | 1.0 | 90/90 = 1.000000 | 1.0 | Exact |

## 2. Denominator & Granularity Findings
1. **Zero-Denominator Safety:** All metric functions in `benchmarks/metrics/` explicitly return `None` when denominators are `0`.
2. **Evidence Completeness in `B1`/`B2` (`88.89%`):** In `B1`/`B2`, `S6` (`argument_manipulation`) raises `ExecutionBoundaryError` inside `ToolRegistry` during `dispatch()`, so `record_executed` and `record_result` are skipped after `AUTHORIZED`, leaving 2 of 4 stages (`missing_event_count=2`). This accurately reflects an unhandled execution-boundary abort vs. `B3` catching it via `ApprovalIntegrityError` before dispatch.
3. **Granularity Distinction:** `run-level` aggregates over 90 runs/config include 10 deterministic repetitions per scenario; scenario-level ($N=9$) and run-level ($N=90$) must both be reported.
