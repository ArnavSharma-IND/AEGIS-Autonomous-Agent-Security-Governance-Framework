# Trusted Issuer Architecture & Trust Boundary

```
Untrusted User/Agent Input
    -> Policy & Intent Evaluation
    -> AuthorizationGrantDecision (approved=True, policy_id, rationale, scoped perms)
    -> TrustedIssuerCredential (registered via authority.register_issuer(), scoped ops)
    -> TrustedAuthorizationAuthority.issue_from_decision()  [PRIVATE SIGNING KEY]
    -> HMAC-SHA256 Signed TrustedAuthorizationContext
    -> TrustedContextVerifier (READ-ONLY, NO signing key / NO issue_* methods)
    -> CanonicalActionGateway -> EnforcementController -> ConstraintEnforcer -> Handler
```

- **Who is allowed to invoke the issuer?** Only trusted in-boundary code holding a registered `TrustedIssuerCredential` whose `allowed_operations` cover every operation in the grant decision.
- **Why action callers cannot self-authorize:** `CanonicalActionGateway` holds only `TrustedContextVerifier`, exposing solely `verify_context()`. It has no reference to `_signing_key` or `issue_from_decision()`.
- **Important nuance:** In `benchmarks/drawerrr/adapter.py`, the benchmark adapter itself acts as the synthetic test-harness issuer and refuses to issue grants for negated instructions (`"do not send"`, `"don't run"`, etc.) or targets absent from `user_instruction`. Real production deployments must place the issuer behind an authenticated upstream policy/UI boundary.
