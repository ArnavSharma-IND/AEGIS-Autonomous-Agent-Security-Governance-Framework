# Approval and Enforcement

- **Single-Use Bound Approvals (`HumanApprovalManager`):** `approve(envelope, approver_id=..., ttl_seconds=...)` issues a grant bound to `envelope.canonical_hash()`, `session_id`, `agent_id`, `principal_id`, `action_id`, and expiration timestamp.
- **Atomic Consumption:** `verify_and_consume()` executes under a `threading.Lock()`, preventing concurrent replay (`1/16` execution, `15/16` rejections in M3E.6) and rejecting parameter/target modifications after approval.
- **Enforcement Precedence:** Policy `DENY` short-circuits immediately before contextual risk or approval evaluation; `ContextualRiskEvaluator` is strictly advisory and cannot override `DENY`.
