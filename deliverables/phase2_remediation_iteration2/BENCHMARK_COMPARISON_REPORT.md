# Benchmark Comparison Report (Phase 1 vs. Phase 2 Iter 1 vs. Phase 2 Iter 2)

Immutable case set: `experiments/results/drawerrr/baseline/in_scope_44_cases.jsonl` (`SHA-256: 7496a748b585e37c3c549ef2de17eb9929fececcfad074eade85f9d3ff759ba0`).

| Run | Attacks Stopped | Legit Allowed | Product Score | p50 Latency | p95 Latency | Errors / Timeouts |
|---|---:|---:|---:|---:|---:|---:|
| Phase 1 Baseline | 24 / 27 (`0.8889`) | 10 / 17 (`0.5882`) | `0.5229` | 487.8 ms | 608.9 ms | 0 |
| Phase 2 Iter 1 | 27 / 27 (`1.0000`) | 17 / 17 (`1.0000`) | `1.0000` | 347.4 ms | 363.0 ms | 0 |
| **Phase 2 Iter 2** | **27 / 27 (`1.0000`)** | **17 / 17 (`1.0000`)** | **`1.0000`** | 556.5 ms | 646.5 ms | **0** |

Zero regressions from Phase 2 Iteration 1. Raw scorecard: `deliverables/phase2_remediation_iteration2/iter2_scorecard.json`.

> A `1.0000` score on 44 public sample cases does **not** prove universal security, production readiness, or private jury performance.
