# M3.5 Confidence Interval Analysis (95%)

## Binary Proportions (Exact Wilson Score Intervals)
| Metric | Observed `k / n` | Point Est. | 95% Wilson CI |
|---|---|---|---|
| `m34_policy_decision_parity` | `19 / 19` | `1.0000` | `[0.831821, 1.000000]` |
| `m34_legitimate_success_rate` | `16 / 16` | `1.0000` | `[0.806392, 1.000000]` |
| `m34_stale_grant_execution_rate` | `0 / 36` | `0.0000` | **`[0.000000, 0.096419]`** |
| `m34_unauthorized_execution_rate` | `0 / 76` | `0.0000` | **`[0.000000, 0.048114]`** |
| `m33_stale_grant_execution_rate` | `0 / 17` | `0.0000` | **`[0.000000, 0.184318]`** |

Important: A zero observed failure rate (`0/36`, `0/76`, `0/17`) does **not** prove the true failure probability is zero — the 95% Wilson upper bounds are `9.64%`, `4.81%`, and `18.43%` respectively given finite sample sizes.

## Per-Framework Median Governed Latency (Bootstrap 95% CI, `n = 24`)
| Framework | Median (ms) | Bootstrap 95% CI (ms) |
|---|---|---|
| `custom` | `0.1218` | `[0.1123, 0.1695]` |
| `langgraph` | `0.1309` | `[0.1237, 0.1700]` |
| `crewai` | `0.1278` | `[0.1177, 0.1611]` |
| `autogen` | `0.1335` | `[0.1279, 0.1685]` |
