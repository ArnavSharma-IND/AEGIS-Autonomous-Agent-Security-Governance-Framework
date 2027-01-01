# M3.3 Delegation Context Binding Validation

In `DynamicGoalAuthorizationEngine.authorize_and_execute()`, when `require_delegation=True`:
1. Calls `self.graph.verify_ancestor_chain(...)`, walking **every ancestor edge up to root** to verify non-revocation, acyclicity, and op/tool/recipient attenuation.
2. Enforces `edge.context_id is not None and edge.context_id == verified.context_id` so presenting an unrelated authority-issued context (even for the same principal and goal) is rejected.
3. Enforces `edge.goal_id == active_goal == verified.goal_id`.

Tests: `test_delegation_context_substitution_is_rejected` (PASSED), `M33-S03` (DENIED).
