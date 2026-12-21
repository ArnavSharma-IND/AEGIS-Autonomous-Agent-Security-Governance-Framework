# Provenance and Delegation

- **Provenance (`SessionProvenanceTracker` & `ProvenanceEvaluator`):** Records untrusted tool outputs (`RETRIEVED_DOCUMENT`, `EXTERNAL_TOOL`) and checks outgoing tool arguments across raw strings, Base64, double-Base64, URL encoding, and nested JSON objects. Tainted arguments upgrade `ProvenanceRecord.tainted = True` and block unauthorized `WRITE`/`SEND` operations.
- **Delegation (`DelegationEvaluator`):** Enforces chain continuity (final `delegatee_id == agent_id`), `max_depth` (default `3`), `allow_redelegation`, monotonic `granted_scope` intersection, `resource_scope` matching, expiry, and `DelegationRegistry` revocation.
