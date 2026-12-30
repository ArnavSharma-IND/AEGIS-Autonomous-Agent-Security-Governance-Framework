# M3.3 Root Authority Revalidation

`DynamicGoalAuthorizationEngine.delegate_with_authority()` rejects:
- Forged/tampered root context signatures (`AuthorizationDeniedError`).
- Root contexts whose `principal_id` or `session_id` mismatches the delegating parent.
- Insufficient root contexts attempting to delegate operations/tools/recipients beyond the verified grant (`policy_id="m33:root_scope"`).
- Revoked or expired root contexts.
- Mismatched `goal_id` between parent and child contexts (`policy_id="m33:chain_binding"`).

Verified by `test_delegate_with_authority_rejects_fabricated_revoked_and_insufficient_root` (PASSED).
