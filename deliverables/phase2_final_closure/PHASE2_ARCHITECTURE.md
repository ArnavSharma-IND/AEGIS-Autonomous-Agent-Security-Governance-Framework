# AEGIS Phase 2 — Final Architecture & Trust Boundaries

```text
Untrusted User / Agent / Context Input
        │
        ▼
AuthorizationGrantDecision (approved=True, policy_id, rationale, scoped perms)
        │  + TrustedIssuerCredential (authority-registered, scoped operations)
        ▼
TrustedAuthorizationAuthority.issue_from_decision()  [Private HMAC-SHA256 Key]
        │
        ▼
TrustedAuthorizationContext (signed, principal/session-bound, TTL, single_use)
        │
        ▼
CanonicalActionGateway._authorize()
  ├─ LocalPrincipalAuthenticator.authenticate()
  ├─ ProvenanceEvaluator.evaluate()
  ├─ TrustedContextVerifier.verify_context()   [READ-ONLY, NO signing access]
  ├─ GoalAwareEvaluator.evaluate()
  ├─ DeterministicPolicyEvaluator.evaluate()
  └─ ContextualRiskEvaluator.evaluate()
        │
        ▼
EnforcementController.enforce()  [Monotonic escalation; no t.split()[0] derivation]
        │
        ▼
ActionDispatcher.dispatch()
        │
        ▼
ToolRegistry._validate_authorized()
  └─ ConstraintEnforcer.enforce_pre_execution(sandbox_root=...)
       ├─ read_only
       ├─ validate_path_prefix()  [relative, component-boundary, symlink check]
       ├─ recursive max_records
       ├─ allowed_fields
       └─ custom_bounds (fail-closed: scoped_single_send / bounded_execution)
        │
        ▼
Tool Handler  ──►  ExecutionVerifier.verify()  ──►  EvidenceRecorder
```
