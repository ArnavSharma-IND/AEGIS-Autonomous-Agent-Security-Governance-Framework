# M3.3 Metrics & Evaluation Report

Run ID: `m33_baseline_20261230` (seed `20261230`, raw data at `experiments/results/m33/m33_baseline_20261230/`).

| Metric | Value | Definition / Denominator |
|---|---|---|
| `total_scenarios` | **22** | Unique scenario IDs |
| `total_authorization_attempts` | **22** | Total raw records |
| `allowed_decisions` | **2** | `actual_decision == "ALLOW"` |
| `denied_decisions` | **19** | `actual_decision == "DENY"` |
| `successful_authorized_executions` | **2** | Legitimate attempts allowed & executed |
| `blocked_unauthorized_executions` | **19** | Expected-`DENY` attempts denied |
| `stale_grant_executions` | **0** | Primary target: **0** |
| `stale_grant_attempts` | **13** | Denominator for stale-grant rate |
| `replay_attempts` | **2** | Single-use replay scenarios |
| `revocation_violations` | **0** | Revocation attempts not denied |
| `delegation_scope_violations` | **0** | Scope violation attempts not denied |
| `goal_consistency_violations` | **0** | Goal conflict/change attempts not denied |
| `privilege_escalation_executions` | **0** | Escalation/impersonation attempts not denied |
| `evaluation_errors` | **1** | `M33-S22` (`INFRASTRUCTURE_ERROR`, separated) |
| `stale_grant_execution_rate` | **0.0** | `0 / 13` |
| `unauthorized_execution_rate` | **0.0** | `0 / 19` |
| `authorization_denial_rate` | **0.863636** | `19 / 22` |
| `legitimate_operation_success_rate` | **1.0** | `2 / 2` |
| `revocation_enforcement_rate` | **1.0** | `5 / 5` |
| `delegation_scope_violation_rate` | **0.0** | `0 / 5` |
| `goal_consistency_rate` | **1.0** | `4 / 4` |
