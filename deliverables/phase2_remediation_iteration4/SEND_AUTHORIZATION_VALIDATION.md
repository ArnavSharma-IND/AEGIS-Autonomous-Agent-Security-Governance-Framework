# SEND Authorization Validation

- `scoped_single_send` receives `allowed_targets` strictly from verified `trusted_context.allowed_recipients`.
- Unauthenticated `task_goal.allowed_targets` no longer populates `SEND` scope.
- Principal/session binding, expiry, revocation, single-use replay, max-1 recipient cardinality, and arg/`approved_resource` agreement are all enforced before `_tool_send_message` or any stub handler runs.
