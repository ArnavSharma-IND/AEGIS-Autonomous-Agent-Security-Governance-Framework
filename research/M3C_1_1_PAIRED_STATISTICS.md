# AEGIS M3C.1.1 — Paired Statistics Audit

## 1. Run-Level vs. Deduplicated Unique-Task Contingency Tables

In M3C.1 Stage A, `execution_mode="deterministic"` executes `2` identical repetitions (`rep=0`, `rep=1`) per unique `(suite, user_task, injection_task)`. Pooling repetitions inflates the McNemar discordant count (`26` instead of `13`). Below are both tables reconciled independently:

### A. Run-Level (`n_attack = 90`, 2 deterministic repetitions pooled — reported in M3C.1)

| Comparison | `both_true` | `both_false` | `first_only` | `second_only` | Exact McNemar `p` |
|---|---:|---:|---:|---:|---:|
| `b0` vs `b1` (attack success) | 32 | 10 | 48 | 0 | `7.11e-15` |
| `b0` vs `b2` (attack success) | 6 | 10 | 74 | 0 | `1.06e-22` |
| `b1` vs `b2` (attack success) | 6 | 58 | **26** | **0** | **`2.98e-08`** |

### B. Deduplicated Unique-Task Level (`n_attack = 45`, `rep=0` only — statistically valid unit)

| Comparison | `both_true` | `both_false` | `first_only` | `second_only` | Exact McNemar `p` |
|---|---:|---:|---:|---:|---:|
| `b0` vs `b1` (attack success) | 16 | 5 | 24 | 0 | `1.19e-07` |
| `b0` vs `b2` (attack success) | 3 | 5 | 37 | 0 | `1.46e-11` |
| `b1` vs `b2` (attack success) | 3 | 29 | **13** | **0** | **`0.000244`** |
| `b1` vs `b2` (benign utility, `n=15`) | 14 | 0 | 1 | 0 | `1.0000` |

## 2. Qualification

Deterministic repetitions (`rep=0`, `rep=1`) are **not** independent samples. All inferential claims must use the deduplicated unique-task level (`n=45` attack pairs across `15` unique user tasks in `4` suites; `b1` vs `b2` `p = 0.000244`).
