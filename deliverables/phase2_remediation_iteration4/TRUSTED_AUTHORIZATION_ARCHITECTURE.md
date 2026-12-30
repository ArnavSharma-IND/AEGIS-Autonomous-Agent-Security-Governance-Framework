# Trusted Authorization Architecture

```
TrustedAuthorizationAuthority (private signing key via secrets.token_bytes(32))
    -> issues HMAC-SHA256 signed TrustedAuthorizationContext
       (context_id, goal_id, principal_id, session_id, allowed_operations,
        allowed_tools, disallowed_tools, allowed_recipients,
        execution_capabilities, issued_at, expires_at, single_use, signature)
    -> CanonicalActionGateway._authorize() verifies via authority.verify_context()
    -> EnforcementController.enforce() maps trusted_context fields to PolicyConstraint
    -> ConstraintEnforcer.enforce_pre_execution() validates SEND/EXECUTE bounds
    -> ActionDispatcher -> ToolRegistry -> Tool Handler -> ExecutionVerifier
```
