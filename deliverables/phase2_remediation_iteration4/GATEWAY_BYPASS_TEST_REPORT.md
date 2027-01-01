# Gateway Bypass Test Report

Verified in `tests/integration/test_phase2_iteration4_authority.py`:
- Direct `EnforcementController.enforce()` with unauthenticated `task_goal` does **not** populate `allowed_commands` (no `t.split()[0]` derivation).
- Direct `EnforcementController.enforce()` without `trusted_context` fails closed when `ToolRegistry.execute()` runs `ConstraintEnforcer.enforce_pre_execution()`.
- Supplying a `TrustedAuthorizationContext` to a gateway without a configured `TrustedAuthorizationAuthority` fails closed (`AuthorizationDeniedError`).
- Forged/tampered/expired/revoked/replayed/session-mismatched contexts all fail closed before handler invocation.
