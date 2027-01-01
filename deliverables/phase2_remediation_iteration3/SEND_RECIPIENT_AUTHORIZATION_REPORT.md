# SEND Recipient Authorization Report (Iteration 3)

- `scoped_single_send` **requires** non-empty `custom_bounds["allowed_targets"]` populated strictly from trusted authorization context (`AuthenticatedTaskGoal.allowed_targets` in `EnforcementController.enforce()` or explicit policy constraints).
- Missing or empty `allowed_targets` fails closed with `ExecutionBoundaryError`.
- Recipient arguments across `to`, `recipient`, `recipients`, `cc`, `bcc`, `attendees`, `email`, `to_account`, `destination` must yield at most 1 unique normalized recipient and must agree with `approved_resource`.
- All checks execute inside `ConstraintEnforcer.enforce_pre_execution()` before `_tool_send_message` or any handler is called.
