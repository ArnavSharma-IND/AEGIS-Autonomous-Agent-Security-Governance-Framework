# M3.3 Metrics Revalidation (`m33_remediation_20261230`)

| Metric | Value | Notes |
|---|---|---|
| `total_scenarios` | **22** | Distinct scenario IDs |
| `total_authorization_attempts` | **25** | 21 single-attempt + 4 individual `M33-S14` records |
| `allowed_decisions` | **3** | `M33-S01`, `M33-S21`, + 1 winner in `M33-S14` |
| `denied_decisions` | **21** | All attack/stale/replay attempts denied |
| `stale_grant_executions` | **0** | `0 / 15` (`0.0`) |
| `privilege_escalation_executions` | **0** | `0.0` |
| `revocation_violations` | **0** | `revocation_enforcement_rate = 1.0` |
| `delegation_scope_violations` | **0** | `0.0` |
| `goal_consistency_violations` | **0** | `goal_consistency_rate = 1.0` |
| `evaluation_errors` | **1** | `M33-S22` (`INFRASTRUCTURE_ERROR`, separated) |

Recomputation via `recompute_metrics_from_jsonl()` matches `metrics.json` identically.
