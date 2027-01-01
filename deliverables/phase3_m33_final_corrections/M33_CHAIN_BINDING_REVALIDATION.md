# M3.3 Complete Delegation Chain Binding Revalidation

Every `DelegationEdge` created via `delegate_with_authority()` records both `parent_context_id` and `context_id`. At authorization time (`require_delegation=True`), `authorize_and_execute()` verifies:
- Every ancestor hop from leaf to root via `verify_ancestor_chain()` (non-revocation, acyclicity, op/tool/recipient scope).
- Exact binding `edge.context_id == verified.context_id` (context substitution blocked).
- Exact goal match `edge.goal_id == active_goal == verified.goal_id`.
