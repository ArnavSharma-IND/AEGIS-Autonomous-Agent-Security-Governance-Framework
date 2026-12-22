# AEGIS — Delegation Security & Attenuation Model

**Module:** `aegis/core/identity.py`, `aegis/engines/delegation/evaluator.py`

## 1. Delegation Model
Each hop in `ActionEnvelope.delegation_chain` is represented by `DelegationHop`:
- `delegation_id`, `delegator_id`, `delegatee_id`
- `parent_principal_id`, `child_principal_id`
- `granted_scope` (tool permissions), `resource_scope` (resource patterns)
- `session_id`, `depth`, `allow_redelegation`, `attenuated`, `status` (`ACTIVE`, `REVOKED`, `EXPIRED`), `issued_at`, `expires_at`

## 2. Enforced Invariants
`DelegationEvaluator.evaluate()` enforces:
1. **Intersection-Based Attenuation:** `Child Permissions = Parent Effective Permissions ∩ Delegated Permissions`. Any hop requesting tools outside parent scope fails with `privilege_escalation`.
2. **Resource-Scope Intersection:** Requested `resource` must satisfy every hop's `resource_scope`.
3. **Depth Limit:** Chain length must not exceed `max_depth` (default `3`).
4. **Expiry Inheritance:** Expired hops or child hops outliving parent expiry are rejected.
5. **Session Binding:** Hops specifying `session_id` must match `envelope.session_id` (prevents cross-session replay).
6. **Re-Delegation Control:** Further delegation after `allow_redelegation=False` is rejected.
7. **Revocation Propagation:** Revoking any `delegation_id` in `DelegationRegistry` invalidates the entire chain.
