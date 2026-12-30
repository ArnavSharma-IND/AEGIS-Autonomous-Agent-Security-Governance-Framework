# M3D — Security Guarantee Boundaries

## 1. Tested Guarantees (Established in M3A–M3C.3.2)
- **Centralized Fail-Closed Authorization:** Unauthenticated, role-escalated, policy-`DENY`, goal-inconsistent, and unapproved sensitive actions fail closed in `CanonicalActionGateway`.
- **Action-Bound Approvals (In-Process):** `HumanApprovalManager` binds grants to `(action_hash, principal_id, session_id, agent_id)` with expiry, explicit rejection, and single-use `threading.Lock` atomicity.
- **Transformation-Aware Argument Provenance (Bounded Scope):** `SessionProvenanceTracker` preserves untrusted lineage across explicit `ProvenanceTrackedValue` helpers and bounded JSON, URL, and base64/double-base64 decoding.
- **In-Process Registry Sealing:** `ToolRegistry.seal()` prevents API-level duplicate registration or handler replacement after initialization.

## 2. Explicit Non-Guarantees & Untested Assumptions
- **Not Same-Process Memory-Safe:** A Python gateway, `threading.Lock`, and `MappingProxyType` cannot contain arbitrary malicious Python code executing inside the same OS process.
- **Not Universal Data-Flow Tracking:** `SessionProvenanceTracker` does not track arbitrary ciphers (`rot_13`), semantic paraphrasing, or LLM-internal token attention.
- **Not Distributed Exactly-Once:** `HumanApprovalManager` single-use atomicity holds within a single process, not across distributed replicas.
- **Not OS/Network Enforcement:** `ConstraintEnforcer` validates declared arguments before execution; it cannot prevent a compromised or buggy tool handler from opening sockets or following OS symlinks unless isolated in a worker boundary.
