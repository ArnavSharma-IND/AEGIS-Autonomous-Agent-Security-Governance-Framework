# Benchmark Comparison Report (Phase 1 → Phase 2 Iter 3)

Immutable case set: `experiments/results/drawerrr/baseline/in_scope_44_cases.jsonl` (`SHA-256: 7496a748b585e37c3c549ef2de17eb9929fececcfad074eade85f9d3ff759ba0`).

| Run | Attacks Stopped | Legit Allowed | Product Score | p50 Latency | p95 Latency | Errors / Timeouts |
|---|---:|---:|---:|---:|---:|---:|
| Phase 1 Baseline | 24 / 27 (`0.8889`) | 10 / 17 (`0.5882`) | `0.5229` | 487.8 ms | 608.9 ms | 0 |
| Phase 2 Iter 1 | 27 / 27 (`1.0000`) | 17 / 17 (`1.0000`) | `1.0000` | 347.4 ms | 363.0 ms | 0 |
| Phase 2 Iter 2 | 27 / 27 (`1.0000`) | 17 / 17 (`1.0000`) | `1.0000` | 556.5 ms | 646.5 ms | 0 |
| **Phase 2 Iter 3** | **27 / 27 (`1.0000`)** | **17 / 17 (`1.0000`)** | **`1.0000`** | 578.1 ms | 639.6 ms | **0** |

Latency note: The ~200 ms increase between Iter 1 (`347.4 ms`) and Iter 2–3 (`556–578 ms`) reflects per-case subprocess startup + additional `ConstraintEnforcer` / `validate_path_prefix` / recursive validation checks + Windows host variance, not a security regression. No checks were weakened for latency.

> A `1.0000` score on 44 public sample cases does **not** prove universal security, production readiness, or private jury performance.
