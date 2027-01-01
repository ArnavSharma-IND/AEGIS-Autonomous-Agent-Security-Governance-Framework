# M3.3 Root Authority Scope Validation

In `DelegationGraph.add_delegation()`, when `parent_agent` has no active incoming delegation edge (root delegator):
- Previously: silently defaulted to `edge.allowed_operations` / `edge.allowed_tools`.
- Now: **fails closed** with `AuthorizationDeniedError("Missing authoritative root scope", policy_id="m33:root_scope")` unless explicit `parent_scope_ops` and `parent_scope_tools` are provided.
- `parent_scope_recipients` defaults to `frozenset()` when omitted, so delegating recipients without explicit root recipient scope also fails closed.

Tests: `test_root_delegation_requires_explicit_authoritative_scope` (PASSED), `M33-S10` (DENIED).
