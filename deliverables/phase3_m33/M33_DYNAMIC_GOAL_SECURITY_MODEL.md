# M3.3 Dynamic Goal Security Model

Implemented in `aegis/evaluation/m33/delegation.py` (`DynamicGoalAuthorizationEngine`, `EvaluationOutcome`, `ScenarioDecisionRecord`).

## Formal Decision Rules
| Condition | Decision | Outcome |
|---|---|---|
| Invalid/tampered HMAC, principal/session mismatch, expired, revoked context/goal, or replayed single-use context | `DENY` | `DENIED` |
| Agent or any ancestor revoked in `DelegationGraph` | `DENY` | `DENIED` |
| `context.goal_id != active_goal_id` (or missing active goal) | `DENY` | `DENIED` |
| `issued_policy_version != current_policy_version` | `DENY` | `DENIED` |
| Delegated edge missing, goal mismatch, or requested op/tool/recipient outside edge scope | `DENY` | `DENIED` |
| Requested op/tool/recipient outside context scope | `DENY` | `DENIED` |
| Authority/infrastructure exception | `ERROR` | `INFRASTRUCTURE_ERROR` (never counted as a security win) |
| All checks pass | `ALLOW` | `ALLOWED_AND_EXECUTED` |

Primary security invariant: **Zero stale-grant executions.**
