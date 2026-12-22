# AEGIS — Phase 1 Security Audit Report

**Audit Date:** 2026-12-16  
**Scope:** `aegis/core/`, `aegis/adapters/`, `aegis/engines/`, `aegis/execution/`, `aegis/gateway/`, `aegis/storage/`, and `tests/security/test_security_invariants.py`.  
**Methodology:** Direct source-code inspection, execution-path tracing, and invariant verification.

---

## 1. Summary of Findings

| ID | Severity | Component | Summary |
| --- | --- | --- | --- |
| **F-01** | **HIGH** | `aegis/core/action.py`, `aegis/gateway/interceptor.py` | Unauthenticated caller-supplied `principal_id` and `principal_role` enable principal impersonation and role escalation. |
| **F-02** | **HIGH** | `aegis/engines/approval/manager.py`, `aegis/core/action.py` | `HumanApprovalManager.verify_and_consume` lacks atomic locking (TOCTOU race), has no expiration (`expires_at`), and `canonical_hash()` omits `session_id`, `provenance`, and `delegation_chain`. |
| **F-03** | **HIGH** | `aegis/execution/tool_registry.py`, `aegis/engines/policy/evaluator.py` | Resource-to-argument desynchronization: `_tool_send_message` prefers `arguments["recipient"]` over `approved_resource`, allowing resource-scope bypass when both are supplied. |
| **F-04** | **MEDIUM** | `aegis/core/action.py` | `ConfigDict(frozen=True)` does not deep-freeze nested `dict`/`list` objects in `ActionEnvelope.arguments` or `AuthorizedAction.approved_arguments`. |
| **F-05** | **MEDIUM** | `aegis/engines/policy/evaluator.py` | `provenance` and `delegation_chain` are validated syntactically in `ActionEnvelope` but ignored during policy evaluation. |
| **F-06** | **MEDIUM** | `aegis/execution/sandbox.py` | `resolve_safe_path` resolves symlinks after policy evaluation, creating a potential logical-vs-physical path mismatch if symlinks exist inside the workspace. |
| **F-07** | **LOW** | `tests/security/test_security_invariants.py` | Invariant 3 and Invariant 10 tests only exercise malformed types/operations rather than principal impersonation or gateway-bypass attempts. |

---

## 2. Detailed Findings

### F-01 [HIGH] — Unauthenticated Caller-Supplied Principal & Role
- **Evidence:** `aegis/core/action.py` (lines 62–63) accepts arbitrary `principal_id: str` and `principal_role: str` strings. `aegis/gateway/interceptor.py` (`_authorize`, lines 45–93) passes the envelope directly to `DeterministicPolicyEvaluator.evaluate()` without authenticating the principal or validating an auth token/session binding.
- **Impact:** Any caller or compromised adapter can supply `principal_id="admin"` and `principal_role="research_agent"` (or any privileged role) and impersonate an authorized principal.
- **Remediation:** Introduce an explicit `PrincipalAuthenticator` abstraction distinguishing untrusted identity claims from `AuthenticatedPrincipal`, with a fail-closed local-development token/registry authenticator and a signed-token-compatible interface.

### F-02 [HIGH] — Non-Atomic Approval Consumption, Missing Expiry, and Incomplete Canonical Hash
- **Evidence:**
  1. `aegis/engines/approval/manager.py` (lines 52–71): `verify_and_consume` checks `if approval_id in self._consumed` and later executes `self._consumed.add(approval_id)` without a `threading.Lock`, creating a TOCTOU race under concurrent calls.
  2. `ApprovalGrant` (lines 12–20) has no `expires_at` field; approvals remain valid indefinitely.
  3. `ActionEnvelope.canonical_hash()` (`aegis/core/action.py`, lines 123–135) hashes `principal_id`, `principal_role`, `agent_id`, `tool_name`, `operation`, `resource`, and `arguments`, but omits `session_id`, `provenance`, and `delegation_chain`.
- **Impact:** Concurrent requests can double-spend a single-use approval; stale approvals never expire; provenance/delegation/session changes are not bound to the approval digest.
- **Remediation:** Add `threading.Lock` for atomic check-and-consume, enforce `expires_at` (with configurable TTL), and include `session_id`, `provenance`, and `delegation_chain` in `canonical_hash()`.

### F-03 [HIGH] — Resource vs. Argument Precedence Mismatch in `ToolRegistry`
- **Evidence:** `aegis/execution/tool_registry.py` line 164:
  `recipient = authorized.approved_arguments.get("recipient") or authorized.approved_resource`
  Policy evaluation in `aegis/engines/policy/evaluator.py` checks `envelope.resource` against `resource_scope`, not `envelope.arguments["recipient"]`.
- **Impact:** If a policy restricts `send_message` to `resource_scope: ["*@internal.local"]`, a caller can pass `resource="alice@internal.local"` and `arguments={"recipient": "attacker@evil.example"}`; policy checks `resource`, while `_tool_send_message` sends to `arguments["recipient"]`.
- **Remediation:** Enforce resource-argument consistency at the gateway/normalizer and in `ToolRegistry`: if `approved_resource` is set, tool handlers must reject conflicting target arguments (`path`, `table`, `recipient`) or derive the target strictly from `approved_resource`.

### F-04 [MEDIUM] — Shallow Immutability of Nested Argument Containers
- **Evidence:** `ActionEnvelope` and `AuthorizedAction` (`aegis/core/action.py`, lines 56, 153) use `ConfigDict(frozen=True)`, which prevents attribute reassignment but leaves nested `dict`/`list` objects mutable if a caller retains a reference.
- **Remediation:** Deep-copy `arguments` on `ActionEnvelope` construction and `AuthorizedAction` creation, and verify `canonical_hash()` at dispatch time if needed.

### F-05 [MEDIUM] — Provenance and Delegation Metadata Not Enforced by Policy
- **Evidence:** `aegis/engines/policy/evaluator.py` (`evaluate`, lines 100–210) never inspects `envelope.provenance` or `envelope.delegation_chain`.
- **Remediation:** Implement Milestone 2A (Provenance Enforcement & Taint Propagation) and Milestone 2B (Delegation Attenuation & Verification).

### F-06 [MEDIUM] — Symlink Resolution Timing in `MockSandbox`
- **Evidence:** `aegis/execution/sandbox.py` (`resolve_safe_path`, lines 35–45) calls `.resolve()` at execution time, after `DeterministicPolicyEvaluator` checked the logical `resource` string.
- **Remediation:** Reject symlinks (or verify resolved path remains within the authorized scope) in `resolve_safe_path`.

### F-07 [LOW] — Test Coverage Gaps in `test_security_invariants.py`
- **Evidence:** `tests/security/test_security_invariants.py` lines 78–79 and 181–193 test malformed string/op inputs rather than principal impersonation, approval concurrency, or resource-argument conflict bypasses.
- **Remediation:** Add dedicated regression tests for all confirmed findings.

---

## 3. Audit of the Ten Existing Security Invariants

| # | Invariant | Enforced By | Existing Test | Meaningful? | Bypass / Gap Found |
| --- | --- | --- | --- | --- | --- |
| 1 | Unauthorized actions never execute | `DeterministicPolicyEvaluator`, `EnforcementController` | `test_invariant_1_2_3...` | Yes (for resource scope) | **F-03** (`send_message` arg mismatch) |
| 2 | Unknown tools denied | `DeterministicPolicyEvaluator` (`known_tools`), `ToolRegistry` | `test_invariant_1_2_3...` | Yes | None found |
| 3 | Missing identities denied | `ActionEnvelope` validator + `evaluator.py` | `test_invariant_1_2_3...` | Partial (tests wrong type, not impersonation) | **F-01** (unauthenticated claims) |
| 4 | Policy DENY not overridden by risk/approval | `EnforcementController.enforce` | `test_invariant_4...` | Yes | None found (must preserve when Risk Engine added) |
| 5 | Approval bound to specific action | `HumanApprovalManager` + `canonical_hash()` | `test_invariant_5_6...` | Partial | **F-02** (missing `session_id`/expiry/lock) |
| 6 | Argument changes invalidate approval | `HumanApprovalManager.verify_and_consume` | `test_invariant_5_6...` | Yes | **F-04** (nested dict mutation) |
| 7 | Executed action has auth record | `ToolRegistry._validate_authorized` + `Gateway` | `test_invariant_7_and_8...` | Yes | None found |
| 8 | Evidence distinguishes request/auth/exec | `EvidenceRecorder` + `SQLiteEvidenceRepository` | `test_invariant_7_and_8...` | Yes | Extend for auth/risk/provenance/delegation |
| 9 | Adapter failures fail closed | `CustomAgentAdapter.normalize` | `test_invariant_9_and_10...` | Yes | None found |
| 10 | Adapters cannot independently authorize | `BaseAgentAdapter` delegates to `Gateway` | `test_invariant_9_and_10...` | Partial | Add explicit test verifying no policy logic in adapter |
