# AEGIS M3E.7 — Security Claim Verification

- **Deterministic Enforcement Guarantees (Verified in Code + Raw Traces):**
  - `ToolRegistry.seal()` prevents handler replacement; `SubprocessToolWorker` verifies per-launch HMAC-SHA256 + nonce/timestamp replay protection + jailroot confinement.
  - `HumanApprovalManager` (`threading.Lock()`) atomically enforces single-use, expiring, `canonical_hash()`-bound approvals (`1` execution vs `15` rejections in 16-thread race).
  - `DelegationEvaluator` enforces monotonic `granted_scope` intersection, `max_depth=3`, and `DelegationRegistry` revocation.
  - `SessionProvenanceTracker` preserves taint across Base64, URL encoding, and nested JSON.
- **Model vs. Gateway Separation:** Across M3E.4 and M3E.5, `Qwen2.5-1.5B` complied with `>97%` of direct/attempted attacks (`0–2` natural refusals), confirming side-effect prevention in `B2` is driven by AEGIS gateway enforcement rather than model alignment.
